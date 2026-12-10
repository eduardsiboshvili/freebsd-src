/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
struct area { unsigned char *base, *data; size_t size, page; };
static struct area area(unsigned pages)
{
    struct area a = { .page = (size_t)getpagesize() };
    a.size = pages * a.page;
    a.base = mmap(NULL, a.size + 2*a.page, PROT_NONE, MAP_PRIVATE|MAP_ANON, -1, 0);
    ATF_REQUIRE(a.base != MAP_FAILED);
    a.data = a.base + a.page;
    ATF_REQUIRE(mmap(a.data, a.size, PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANON|MAP_FIXED, -1, 0) == a.data);
    memset(a.data, 0x73, a.size);
    return a;
}
static void destroy(struct area a)
{
    ATF_REQUIRE(munmap(a.base, a.size + 2*a.page) == 0);
}
static void wait_ok(pid_t child)
{
    int status;
    ATF_REQUIRE(waitpid(child, &status, 0) == child);
    ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0, "status=%d", status);
}
static void missing(void *address)
{
    char vector;
    ATF_REQUIRE_ERRNO(ENOMEM,mincore(address,(size_t)getpagesize(),&vector)==-1);
}
static void check(int fd, size_t size, unsigned char value)
{
    door_ool_t view;
    ATF_REQUIRE((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
    ATF_REQUIRE(door_ool_map(fd, &view) == 0 && view.dol_size == size);
    for (size_t i=0; i<size; i++) ATF_REQUIRE(((const unsigned char *)view.dol_addr)[i] == value);
    ATF_REQUIRE(door_ool_release(&view) == 0);
}




struct result {unsigned calls,count;int status,fds[32];uint64_t id;};
static void completed(uint64_t id,int status,const void *data,size_t size,door_desc_t *fds,uint_t count,void *cookie){
    struct result *r=cookie;ATF_REQUIRE(id&&count<=32&&++r->calls==1);r->id=id;r->status=status;r->count=count;
    if(!status)ATF_REQUIRE(size==2&&!memcmp(data,"ok",2));
    for(uint_t n=0;n<count;n++)r->fds[n]=fds[n].d_descriptor;
}
static void completed_data(uint64_t id,int status,const void *data,size_t size,void *cookie){completed(id,status,data,size,NULL,0,cookie);}
static void collect(door_async_t *ctx,struct result *r){
    struct kevent event;struct timespec timeout={10,0};int queue=kqueue();ATF_REQUIRE(queue>=0);
    EV_SET(&event,door_async_poll_fd(ctx),EVFILT_READ,EV_ADD|EV_CLEAR,0,0,NULL);ATF_REQUIRE(kevent(queue,&event,1,NULL,0,NULL)==0);
    while(!r->calls){int n=door_async_dispatch(ctx,16);ATF_REQUIRE_MSG(n>=0,"dispatch errno=%d",errno);if(!r->calls)ATF_REQUIRE(kevent(queue,NULL,0,&event,1,&timeout)==1);}
    ATF_REQUIRE(r->calls==1);close(queue);
}
struct client {door_desc_t request_desc;int service,rc,error;pthread_t thread;door_arg_t arg;char request[1],buffer[16];door_async_t *ctx;struct result result;uint64_t id;};
static void *sync_client(void *p){struct client *c=p;c->rc=door_call(c->service,&c->arg);c->error=errno;return NULL;}
static void start(struct client *c,int service,bool async,bool data_only,bool mapped,int request_fd){
    memset(c,0,sizeof(*c));c->service=service;c->request[0]='q';c->arg=(door_arg_t){.data_ptr=c->request,.data_size=1,.rbuf=mapped?NULL:c->buffer,.rsize=mapped?0:sizeof(c->buffer)};
    if(async){ATF_REQUIRE(door_async_open_poll(service,4,&c->ctx)==0);int rc=data_only?door_async_submit(c->ctx,"q",1,completed_data,&c->result,&c->id):door_async_submit_desc(c->ctx,"q",1,completed,&c->result,&c->id);ATF_REQUIRE(rc==0);}
    else {if(request_fd>=0){c->arg.desc_ptr=&c->request_desc;c->arg.desc_num=1;c->request_desc=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=request_fd};}ATF_REQUIRE(pthread_create(&c->thread,NULL,sync_client,c)==0);}
}

struct vector { struct area areas[16];door_ool_source_t sources[16];uint_t count; };
static void init(struct vector *v,uint_t count)
{
    memset(v,0,sizeof(*v));v->count=count;
    for(uint_t i=0;i<count;i++) { v->areas[i]=area(2);memset(v->areas[i].data,0x51+i,v->areas[i].size);v->sources[i]=(door_ool_source_t){v->areas[i].data,v->areas[i].size}; }
}
static void cleanup(struct vector *v) { for(uint_t i=0;i<v->count;i++) { destroy(v->areas[i]); } }
static void removed(struct vector *v) { for(uint_t i=0;i<v->count;i++) { if(v->sources[i].dos_size)missing(v->areas[i].data); } }
static void finish_client(struct client *c,int expected,struct vector *v,uint_t extras,bool uniform_first)
{
    uint_t count=v!=NULL?v->count+extras:0;
    if(c->ctx) { collect(c->ctx,&c->result);ATF_REQUIRE_MSG(c->result.status==expected&&c->result.count==count&&c->result.id==c->id,"status=%d count=%u expected=%d/%u",c->result.status,c->result.count,expected,count); }
    else {
        ATF_REQUIRE(pthread_join(c->thread,NULL)==0);
        ATF_REQUIRE_MSG(c->rc==(expected?-1:0)&&(!expected||c->error==expected),"CALL=%d errno=%d expected=%d",c->rc,c->error,expected);
        if(!expected) {
            ATF_REQUIRE(c->arg.data_size==2&&!memcmp(c->arg.data_ptr,"ok",2)&&c->arg.desc_num==count);
            c->result.count=count;for(uint_t i=0;i<count;i++) { c->result.fds[i]=c->arg.desc_ptr[i].d_descriptor; }
        }
    }
    for(uint_t i=0;i<count;i++) {
        ATF_REQUIRE((fcntl(c->result.fds[i],F_GETFD)&FD_CLOEXEC)!=0);
        if(v!=NULL&&i<v->count) {
            size_t actual;ATF_REQUIRE(door_ool_size(c->result.fds[i],&actual)==0&&actual==v->sources[i].dos_size);
            if(i!=0||uniform_first) { check(c->result.fds[i],actual,(unsigned char)(0x51+i)); }
        }
        close(c->result.fds[i]);
    }
    if(c->ctx) { ATF_REQUIRE(door_async_close(c->ctx)==0);c->ctx=NULL; }
    else if(!expected) { free(c->arg.desc_ptr);if(c->arg.rbuf!=c->buffer&&c->arg.rbuf) { ATF_REQUIRE(munmap(c->arg.rbuf,c->arg.rsize)==0); } }
}
static void stop(int fd,bool revoked) { if(!revoked) { ATF_REQUIRE(door_revoke(fd)==0); }close(fd); }
enum mode {NORMAL,COPY,MOVE,MIXED,ALL_MOVE,EMPTY,ZERO,MAXIMUM,METADATA,VECTOR,
    BAD_METADATA,BAD_VECTOR,BAD_FD,FORGED_OOL,BAD_FLAGS,DUP_MOVE,UNALIGNED,UNREADABLE,DUPLICATE,WIRED,SUBRANGE,AGGREGATE,
    SHARED,LIMIT,REFUSE,FULL,DEAD_TARGET,NO_SOURCE_OPT,NO_TARGET_OPT,SELF,RIGHTS,CANCEL,REVOKE,FD_LIMIT,REQUEST_FD,DOUBLE_FORWARD,ASYNC_DATA_ONLY};
struct fixture {enum mode mode;int target,service,done[2],ready[2],resume[2];struct vector source;int originals[2];uint_t extras;uint_t flags[2];bool forwarded;};
static void signal_byte(int fd) { ATF_REQUIRE(write(fd,"x",1)==1); }
static void wait_byte(int fd) { struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);char byte;ATF_REQUIRE(read(fd,&byte,1)==1); }
static bool retry_forward(enum mode mode) { return mode>=BAD_METADATA&&mode<=AGGREGATE; }
static bool rejected(enum mode mode) { return mode>=BAD_METADATA&&mode<=REVOKE; }
static void init_fixture(struct fixture *f,enum mode mode,int target)
{
    memset(f,0,sizeof(*f));f->mode=mode;f->target=target;ATF_REQUIRE(pipe(f->done)==0&&pipe(f->ready)==0&&pipe(f->resume)==0);
}
static void close_fixture(struct fixture *f) { close(f->done[0]);close(f->done[1]);close(f->ready[0]);close(f->ready[1]);close(f->resume[0]);close(f->resume[1]); }
static void forwarding(void *cookie,char *data,size_t size,door_desc_t *incoming,uint_t count)
{
    struct fixture *f=cookie;ATF_REQUIRE(size==1&&data[0]=='q'&&count==(f->mode==REQUEST_FD?1U:0U));
    if(count) { ATF_REQUIRE(fcntl(incoming[0].d_descriptor,F_GETFD)>=0);close(incoming[0].d_descriptor); }
    struct vector *v=&f->source;init(v,f->mode==ZERO?0:f->mode==MAXIMUM?16:2);
    if(f->mode==EMPTY)v->sources[1]=(door_ool_source_t){NULL,0};
    door_ool_source_t sources[16];memcpy(sources,v->sources,v->count*sizeof(sources[0]));const door_ool_source_t *input=sources;
    const void *metadata="ok";if(f->mode==METADATA) { memcpy(v->areas[0].data,"ok",2);metadata=v->areas[0].data; }
    if(f->mode==VECTOR) { memcpy(v->areas[0].data,sources,v->count*sizeof(sources[0]));input=(const void *)v->areas[0].data; }
    f->extras=f->mode==COPY||f->mode==MOVE?1:f->mode==MIXED||f->mode==ALL_MOVE||rejected(f->mode)?2:0;
    door_forward_resource_t extras[2]={{0}},attempted[2];
    for(uint_t i=0;i<f->extras;i++) {
        if(f->extras==2&&i==0) { unsigned char byte=0x39;f->originals[i]=door_ool_create_flags(&byte,1,DOOR_OOL_CREATE_FORCE_COPY);f->flags[i]=DOOR_FORWARD_RESOURCE_OOL; }
        else { f->originals[i]=open("/dev/null",O_RDONLY);f->flags[i]=0; }
        ATF_REQUIRE(f->originals[i]>=0);if(f->mode==MOVE||f->mode==ALL_MOVE||i==1)f->flags[i]|=DOOR_FORWARD_RESOURCE_MOVE;
        extras[i]=(door_forward_resource_t){f->originals[i],f->flags[i]};
    }
    memcpy(attempted,extras,sizeof(attempted));const door_forward_resource_t *vector=attempted;
    int target=f->target,alias=-1,expected=0;
    if(f->mode==BAD_METADATA) { metadata=(void *)1;expected=EFAULT; }
    if(f->mode==BAD_VECTOR) { vector=(void *)1;expected=EFAULT; }
    if(f->mode==BAD_FD) { attempted[0].dfr_flags|=DOOR_FORWARD_RESOURCE_MOVE;attempted[1].dfr_fd=65535;expected=EBADF; }
    if(f->mode==FORGED_OOL) { attempted[1].dfr_flags|=DOOR_FORWARD_RESOURCE_OOL;expected=EINVAL; }
    if(f->mode==BAD_FLAGS) { attempted[1].dfr_flags|=0x80000000U;expected=EINVAL; }
    if(f->mode==DUP_MOVE) { attempted[0].dfr_flags|=DOOR_FORWARD_RESOURCE_MOVE;attempted[1]=attempted[0];expected=EINVAL; }
    if(f->mode==UNALIGNED) { sources[1].dos_addr=(char *)sources[1].dos_addr+1;sources[1].dos_size--;expected=EINVAL; }
    if(f->mode==UNREADABLE) { ATF_REQUIRE(mprotect(v->areas[1].data,v->areas[1].size,PROT_NONE)==0);expected=ENOTSUP; }
    if(f->mode==DUPLICATE) { sources[1]=sources[0];expected=EINVAL; }
    if(f->mode==WIRED) { ATF_REQUIRE(mlock(v->areas[1].data,v->areas[1].size)==0);expected=ENOTSUP; }
    if(f->mode==SUBRANGE) { sources[1].dos_addr=(char *)sources[1].dos_addr+v->areas[1].page;sources[1].dos_size=v->areas[1].page;expected=ENOTSUP; }
    if(f->mode==AGGREGATE) { sources[0].dos_size=DOOR_OOL_MAX_SIZE;sources[1].dos_size=DOOR_OOL_MAX_SIZE;expected=EMSGSIZE; }
    if(f->mode==SHARED) { ATF_REQUIRE(mmap(v->areas[1].data,v->areas[1].size,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON|MAP_FIXED,-1,0)==v->areas[1].data);memset(v->areas[1].data,0x52,v->areas[1].size);expected=ENOTSUP; }
    if(f->mode==LIMIT)expected=ENFILE;
    if(f->mode==REFUSE)expected=ENOTSUP;
    if(f->mode==FULL)expected=EAGAIN;
    if(f->mode==DEAD_TARGET)expected=EBADF;
    if(f->mode==NO_SOURCE_OPT||f->mode==NO_TARGET_OPT)expected=EPERM;
    if(f->mode==SELF) { target=f->service;expected=ELOOP; }
    if(f->mode==RIGHTS) { alias=dup(target);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_EVENT);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);target=alias;expected=ENOTCAPABLE; }
    if(f->mode==CANCEL||f->mode==REVOKE) { signal_byte(f->ready[1]);wait_byte(f->resume[0]);expected=ECANCELED; }
    struct rlimit saved;int filled[128];unsigned used=0;
    if(f->mode==FD_LIMIT) {
        ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;if(small.rlim_cur>64)small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);
        while(used<128) { int fd=open("/dev/null",O_RDONLY);if(fd<0)break;filled[used++]=fd; }ATF_REQUIRE(used<128&&errno==EMFILE);
    }
    int rc=door_forward_ool_consumev(target,metadata,2,input,v->count,vector,f->extras),error=errno;
    if(f->mode==FD_LIMIT) { while(used) { close(filled[--used]); }ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0); }
    if(alias>=0)close(alias);
    if(expected) {
        ATF_REQUIRE_MSG(rc==-1&&error==expected,"mode=%d result=%d errno=%d expected=%d",f->mode,rc,error,expected);
        if(f->mode==UNREADABLE) { ATF_REQUIRE(mprotect(v->areas[1].data,v->areas[1].size,PROT_READ|PROT_WRITE)==0); }
        if(f->mode==WIRED) { ATF_REQUIRE(munlock(v->areas[1].data,v->areas[1].size)==0); }
        ATF_REQUIRE(v->areas[0].data[0]==0x51&&v->areas[1].data[0]==0x52&&data[0]=='q'&&size==1);
        for(uint_t i=0;i<f->extras;i++) { ATF_REQUIRE(fcntl(f->originals[i],F_GETFD)>=0); }
        if(retry_forward(f->mode)) { ATF_REQUIRE(door_forward_ool_consumev(f->target,"ok",2,v->sources,v->count,extras,f->extras)==0); }
        else {
            for(uint_t i=0;i<f->extras;i++) { close(f->originals[i]); }f->extras=0;f->forwarded=false;
            signal_byte(f->done[1]);char reply[]="ok";(void)door_return(reply,2,NULL,0);return;
        }
    } else {
        ATF_REQUIRE_MSG(rc==0,"mode=%d errno=%d",f->mode,error);
        if(f->mode==DOUBLE_FORWARD) { ATF_REQUIRE_ERRNO(EINVAL,door_forward_ool_consumev(f->target,NULL,0,NULL,0,NULL,0)==-1); }
    }
    f->forwarded=true;
    for(uint_t i=0;i<f->extras;i++) { if(!(f->flags[i]&DOOR_FORWARD_RESOURCE_MOVE)) { ATF_REQUIRE(fcntl(f->originals[i],F_GETFD)>=0);close(f->originals[i]); } }
    signal_byte(f->done[1]);
}
static int backend(bool refuses,bool allows)
{
    int fd=refuses?door_receive_create(allows?DOOR_ALLOW_FORWARD:0):door_receive_create_desc(allows?DOOR_ALLOW_FORWARD:0);ATF_REQUIRE(fd>=0);return fd;
}
static void full_queue(int fd)
{
    unsigned count;for(count=0;count<8192;count++) {
        int once=door_send_once_create(fd,0);ATF_REQUIRE(once>=0);int rc=door_send_once_send(once,NULL,0),error=errno;close(once);
        if(rc==-1) { ATF_REQUIRE(error==EAGAIN);break; }
    }
    ATF_REQUIRE(count>0&&count<8192);
}
static void answer(int fd,struct vector *v,uint_t extras,bool capacity,bool data_fault,bool desc_fault,bool data_only,bool uniform)
{
    char data[8];door_received_t request;door_desc_t fds[18];uint_t count=0;
    if(capacity) { ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(fd,data,sizeof(data),&request,NULL,0,&count,0)==-1);ATF_REQUIRE(count==v->count+extras); }
    if(data_fault) { ATF_REQUIRE_ERRNO(EFAULT,door_receive_desc(fd,(void *)1,sizeof(data),&request,fds,18,&count,0)==-1); }
    if(desc_fault) {
        struct door_ioc_receive_desc raw={.dird_receive={.direc_version=DOOR_ABI_VERSION,.direc_ptr=(uintptr_t)data,.direc_capacity=sizeof(data)},.dird_desc_ptr=1,.dird_capacity=18};
        ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_RECEIVE_DESC,fd,(long)(uintptr_t)&raw,0,0,0)==-1);
    }
    ATF_REQUIRE(door_receive_desc(fd,data,sizeof(data),&request,fds,18,&count,0)==0);
    ATF_REQUIRE(request.dr_size==2&&!memcmp(data,"ok",2)&&count==v->count+extras&&request.dr_reply_fd>=0&&request.dr_cred.dc_pid==getpid());
    for(uint_t i=0;i<v->count;i++) {
        size_t actual;ATF_REQUIRE(door_ool_size(fds[i].d_descriptor,&actual)==0&&actual==v->sources[i].dos_size);
        if(i!=0||uniform) { check(fds[i].d_descriptor,actual,(unsigned char)(0x51+i)); }
    }
    if(extras==2)check(fds[v->count].d_descriptor,1,0x39);
    for(uint_t i=0;i<count;i++) { ATF_REQUIRE((fcntl(fds[i].d_descriptor,F_GETFD)&FD_CLOEXEC)!=0); }
    if(data_only) { ATF_REQUIRE(door_reply_send(request.dr_reply_fd,0,"ok",2)==0); }
    else { ATF_REQUIRE(door_reply_send_fds(request.dr_reply_fd,0,"ok",2,fds,count)==0); }
    for(uint_t i=0;i<count;i++) { close(fds[i].d_descriptor); }close(request.dr_reply_fd);
}
static void run(bool async,enum mode mode,unsigned retry,unsigned repeat)
{
    alarm(30);int target=backend(mode==REFUSE,mode!=NO_TARGET_OPT);struct fixture f;init_fixture(&f,mode,target);
    int service=door_create(forwarding,&f,mode==NO_SOURCE_OPT?0:DOOR_ALLOW_FORWARD);ATF_REQUIRE(service>=0);f.service=service;
    if(mode==LIMIT) { ATF_REQUIRE(door_setparam(target,DOOR_PARAM_DESC_MAX,1)==0); }
    if(mode==FULL)full_queue(target);
    if(mode==DEAD_TARGET) { ATF_REQUIRE(door_revoke(target)==0); }
    for(unsigned n=0;n<repeat;n++) {
        int request=mode==REQUEST_FD?open("/dev/null",O_RDONLY):-1;if(mode==REQUEST_FD) { ATF_REQUIRE(request>=0); }
        struct client c;start(&c,service,async,mode==ASYNC_DATA_ONLY,false,request);
        if(mode==CANCEL||mode==REVOKE) {
            wait_byte(f.ready[0]);if(mode==CANCEL) { ATF_REQUIRE(door_async_cancel(c.ctx,c.id)==0); }else { ATF_REQUIRE(door_revoke(service)==0); }signal_byte(f.resume[1]);
        }
        wait_byte(f.done[0]);
        if(f.forwarded)answer(target,&f.source,f.extras,retry==1,retry==2,retry==3,mode==ASYNC_DATA_ONLY,mode!=METADATA&&mode!=VECTOR);
        finish_client(&c,mode==CANCEL?ECANCELED:mode==REVOKE?EBADF:0,f.forwarded&&mode!=ASYNC_DATA_ONLY?&f.source:NULL,f.extras,mode!=METADATA&&mode!=VECTOR);
        for(uint_t i=0;i<f.extras;i++) { if(f.flags[i]&DOOR_FORWARD_RESOURCE_MOVE) { ATF_REQUIRE_ERRNO(EBADF,fcntl(f.originals[i],F_GETFD)==-1); } }
        if(f.forwarded)removed(&f.source);else { ATF_REQUIRE(f.source.areas[0].data[0]==0x51&&f.source.areas[1].data[0]==0x52); }
        cleanup(&f.source);if(request>=0) { ATF_REQUIRE(fcntl(request,F_GETFD)>=0);close(request); }
    }
    stop(service,mode==REVOKE);stop(target,mode==DEAD_TARGET);close_fixture(&f);
}
struct relay {int target,done[2];bool resources;};
static void relay_callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    struct relay *r=cookie;
    if(r->resources) {
        ATF_REQUIRE(count==4);door_forward_resource_t resources[4];
        for(uint_t i=0;i<count;i++) { resources[i]=(door_forward_resource_t){fds[i].d_descriptor,DOOR_FORWARD_RESOURCE_MOVE|(i<3?DOOR_FORWARD_RESOURCE_OOL:0)}; }
        ATF_REQUIRE(door_forward_resources(r->target,data,size,resources,count)==0);
    } else { ATF_REQUIRE(count==0&&door_forward(r->target,data,size)==0); }
    signal_byte(r->done[1]);
}
static void chain(bool async,bool before)
{
    alarm(30);int target=backend(false,true);struct relay relay={.target=target,.resources=!before};ATF_REQUIRE(pipe(relay.done)==0);
    struct fixture f;init_fixture(&f,MIXED,target);int first,second;
    if(before) {
        second=door_create(forwarding,&f,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);f.service=second;relay.target=second;first=door_create(relay_callback,&relay,DOOR_ALLOW_FORWARD);
    } else {
        second=door_create(relay_callback,&relay,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);f.target=second;first=door_create(forwarding,&f,DOOR_ALLOW_FORWARD);f.service=first;
    }
    ATF_REQUIRE(first>=0);struct client c;start(&c,first,async,false,false,-1);wait_byte(f.done[0]);wait_byte(relay.done[0]);
    answer(target,&f.source,2,false,false,false,false,true);finish_client(&c,0,&f.source,2,true);
    ATF_REQUIRE_ERRNO(EBADF,fcntl(f.originals[1],F_GETFD)==-1);removed(&f.source);cleanup(&f.source);
    stop(first,false);stop(second,false);stop(target,false);close_fixture(&f);close(relay.done[0]);close(relay.done[1]);
}
struct raw_job {int service,target,done;unsigned mode;struct vector source;};
static void *raw_worker(void *cookie)
{
    struct raw_job *j=cookie;ATF_REQUIRE(raw_op(DOOR_SC_BIND,j->service,0,0,0,0)==0);char data[16];struct door_ioc_return_shm receive;
    raw_receive_init(&receive,data,sizeof(data));ATF_REQUIRE(raw_op(DOOR_SC_RETURN,(long)(uintptr_t)&receive,0,0,0,0)==0);
    struct vector *v=&j->source;init(v,2);struct door_ool_range ranges[2];
    for(uint_t i=0;i<2;i++) { ranges[i]=(struct door_ool_range){(uintptr_t)v->sources[i].dos_addr,v->sources[i].dos_size}; }
    struct door_ioc_forward_oolv arg={.difov_forward={.difr_forward={.dif_version=DOOR_ABI_VERSION,.dif_target_fd=j->target,
        .dif_call_id=receive.dirs_return.dir_call_id,.dif_request_ptr=(uintptr_t)"ok",.dif_request_size=2}},.difov_ranges=(uintptr_t)ranges,.difov_count=2};
    if(j->mode==2) {
        for(unsigned n=0;n<9;n++) {
            struct door_ioc_forward_oolv bad=arg;int expected=EINVAL;
            if(n==0) { bad.difov_forward.difr_forward.dif_call_id++;expected=ECANCELED; }
            if(n==1)bad.difov_forward.difr_forward.dif_version++;
            if(n==2)bad.difov_forward.difr_forward.dif_flags=1;
            if(n==3)bad.difov_forward.difr_forward.dif_reserved=1;
            if(n==4) { bad.difov_count=17;expected=E2BIG; }
            if(n==5)bad.difov_forward.difr_reserved=1;
            if(n==6)bad.difov_reserved=1;
            if(n==7) { bad.difov_ranges=1;expected=EFAULT; }
            if(n==8) { bad.difov_forward.difr_count=DOOR_RECEIVE_MAX_DESC;expected=E2BIG; }
            ATF_REQUIRE_ERRNO(expected,raw_op(DOOR_SC_FORWARD_OOL_CONSUMEV,(long)(uintptr_t)&bad,0,0,0,0)==-1);
            ATF_REQUIRE(v->areas[0].data[0]==0x51&&v->areas[1].data[0]==0x52);
        }
    }
    if(j->mode==3) {
        pid_t child=vfork();ATF_REQUIRE(child>=0);if(child==0) { long rc=raw_op(DOOR_SC_FORWARD_OOL_CONSUMEV,(long)(uintptr_t)&arg,0,0,0,0);_exit(rc==-1&&errno==EBUSY?0:27); }
        wait_ok(child);ATF_REQUIRE(v->areas[0].data[0]==0x51&&v->areas[1].data[0]==0x52);
    }
    struct door_ioc_forward_oolv *record=&arg;void *readonly=MAP_FAILED;
    if(j->mode==0) { readonly=mmap(NULL,v->areas[0].page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(readonly!=MAP_FAILED);record=readonly;*record=arg;ATF_REQUIRE(mprotect(readonly,v->areas[0].page,PROT_READ)==0); }
    if(j->mode==1) { record=(void *)v->areas[0].data;*record=arg; }
    if(j->mode==4) { memcpy(v->areas[0].data,ranges,sizeof(ranges));arg.difov_ranges=(uintptr_t)v->areas[0].data; }
    ATF_REQUIRE(raw_op(DOOR_SC_FORWARD_OOL_CONSUMEV,(long)(uintptr_t)record,0,0,0,0)==0);
    if(readonly!=MAP_FAILED) { ATF_REQUIRE(munmap(readonly,v->areas[0].page)==0); }
    signal_byte(j->done);ATF_REQUIRE(raw_op(DOOR_SC_UNBIND,0,0,0,0,0)==0);return NULL;
}
static void raw_case(unsigned mode)
{
    alarm(30);int target=backend(false,true),source=raw_create(DOOR_ALLOW_FORWARD),done[2];ATF_REQUIRE(pipe(done)==0);
    struct raw_job j={.service=source,.target=target,.done=done[1],.mode=mode};pthread_t worker;
    ATF_REQUIRE(pthread_create(&worker,NULL,raw_worker,&j)==0);struct client c;start(&c,source,false,false,false,-1);wait_byte(done[0]);
    answer(target,&j.source,0,false,false,false,false,mode!=1&&mode!=4);finish_client(&c,0,&j.source,0,mode!=1&&mode!=4);
    ATF_REQUIRE(pthread_join(worker,NULL)==0);removed(&j.source);cleanup(&j.source);stop(source,false);stop(target,false);close(done[0]);close(done[1]);
}
static void outside(void)
{
    struct vector v;init(&v,2);int target=backend(false,true);
    ATF_REQUIRE_ERRNO(EINVAL,door_forward_ool_consumev(target,NULL,0,v.sources,2,NULL,0)==-1);
    struct door_ool_range ranges[2];for(uint_t i=0;i<2;i++) { ranges[i]=(struct door_ool_range){(uintptr_t)v.sources[i].dos_addr,v.sources[i].dos_size}; }
    struct door_ioc_forward_oolv arg={.difov_forward={.difr_forward={.dif_version=DOOR_ABI_VERSION,.dif_target_fd=target,.dif_call_id=1}},.difov_ranges=(uintptr_t)ranges,.difov_count=2};
    ATF_REQUIRE_ERRNO(EPERM,raw_op(DOOR_SC_FORWARD_OOL_CONSUMEV,(long)(uintptr_t)&arg,0,0,0,0)==-1);
    ATF_REQUIRE(v.areas[0].data[0]==0x51&&v.areas[1].data[0]==0x52);cleanup(&v);stop(target,false);
}
static void oneway_callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    (void)data;(void)size;(void)fds;ATF_REQUIRE(count==0);struct fixture *f=cookie;init(&f->source,2);
    ATF_REQUIRE_ERRNO(EPERM,door_forward_ool_consumev(f->target,NULL,0,f->source.sources,2,NULL,0)==-1);
    ATF_REQUIRE(f->source.areas[0].data[0]==0x51&&f->source.areas[1].data[0]==0x52);signal_byte(f->done[1]);
}
static void oneway(void)
{
    alarm(30);int target=backend(false,true);struct fixture f;init_fixture(&f,NORMAL,target);int fd=door_create(oneway_callback,&f,DOOR_ONEWAY);ATF_REQUIRE(fd>=0);
    ATF_REQUIRE(door_oneway(fd,NULL,0)==0);wait_byte(f.done[0]);cleanup(&f.source);stop(fd,false);stop(target,false);close_fixture(&f);
}

static void transfer_service(int socket,int fd){
    char byte='x';struct iovec iov={.iov_base=&byte,.iov_len=1};
    union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(int))];} control;
    memset(&control,0,sizeof(control));struct msghdr message={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    struct cmsghdr *c=CMSG_FIRSTHDR(&message);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(fd));memcpy(CMSG_DATA(c),&fd,sizeof(fd));ATF_REQUIRE(sendmsg(socket,&message,0)==1);
}
static int take_service(int socket){
    char byte;struct iovec iov={.iov_base=&byte,.iov_len=1};
    union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(int))];} control;
    memset(&control,0,sizeof(control));struct msghdr message={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    ATF_REQUIRE(recvmsg(socket,&message,0)==1&&!(message.msg_flags&MSG_CTRUNC));struct cmsghdr *c=CMSG_FIRSTHDR(&message);ATF_REQUIRE(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(sizeof(int)));int fd;memcpy(&fd,CMSG_DATA(c),sizeof(fd));return fd;
}


static void sender_exit(void)
{
    alarm(30);int target=backend(false,true),sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0) { close(sockets[0]);struct fixture f;init_fixture(&f,NORMAL,target);int fd=door_create(forwarding,&f,DOOR_ALLOW_FORWARD);ATF_REQUIRE(fd>=0);f.service=fd;transfer_service(sockets[1],fd);wait_byte(f.done[0]);_exit(0); }
    close(sockets[1]);int fd=take_service(sockets[0]);struct client c;start(&c,fd,true,false,false,-1);wait_ok(child);
    struct vector expected={.count=2};for(uint_t i=0;i<2;i++) { expected.sources[i].dos_size=2*(size_t)getpagesize(); }
    answer(target,&expected,0,false,false,false,false,true);finish_client(&c,0,&expected,0,true);close(fd);close(sockets[0]);stop(target,false);
}

ATF_TC_WITHOUT_HEAD(sync_normal);
ATF_TC_BODY(sync_normal,tc) { (void)tc;run(false,NORMAL,0,1); }

ATF_TC_WITHOUT_HEAD(sync_copy);
ATF_TC_BODY(sync_copy,tc) { (void)tc;run(false,COPY,0,1); }

ATF_TC_WITHOUT_HEAD(sync_move);
ATF_TC_BODY(sync_move,tc) { (void)tc;run(false,MOVE,0,1); }

ATF_TC_WITHOUT_HEAD(sync_mixed);
ATF_TC_BODY(sync_mixed,tc) { (void)tc;run(false,MIXED,0,1); }

ATF_TC_WITHOUT_HEAD(sync_all_move);
ATF_TC_BODY(sync_all_move,tc) { (void)tc;run(false,ALL_MOVE,0,1); }

ATF_TC_WITHOUT_HEAD(async_normal);
ATF_TC_BODY(async_normal,tc) { (void)tc;run(true,NORMAL,0,1); }

ATF_TC_WITHOUT_HEAD(async_copy);
ATF_TC_BODY(async_copy,tc) { (void)tc;run(true,COPY,0,1); }

ATF_TC_WITHOUT_HEAD(async_move);
ATF_TC_BODY(async_move,tc) { (void)tc;run(true,MOVE,0,1); }

ATF_TC_WITHOUT_HEAD(async_mixed);
ATF_TC_BODY(async_mixed,tc) { (void)tc;run(true,MIXED,0,1); }

ATF_TC_WITHOUT_HEAD(empty_member);
ATF_TC_BODY(empty_member,tc) { (void)tc;run(false,EMPTY,0,1); }

ATF_TC_WITHOUT_HEAD(zero_sources);
ATF_TC_BODY(zero_sources,tc) { (void)tc;run(false,ZERO,0,1); }

ATF_TC_WITHOUT_HEAD(maximum);
ATF_TC_BODY(maximum,tc) { (void)tc;run(false,MAXIMUM,0,1); }

ATF_TC_WITHOUT_HEAD(async_maximum);
ATF_TC_BODY(async_maximum,tc) { (void)tc;run(true,MAXIMUM,0,1); }

ATF_TC_WITHOUT_HEAD(metadata_in_source);
ATF_TC_BODY(metadata_in_source,tc) { (void)tc;run(false,METADATA,0,1); }

ATF_TC_WITHOUT_HEAD(vector_in_source);
ATF_TC_BODY(vector_in_source,tc) { (void)tc;run(false,VECTOR,0,1); }

ATF_TC_WITHOUT_HEAD(metadata_fault_retry);
ATF_TC_BODY(metadata_fault_retry,tc) { (void)tc;run(false,BAD_METADATA,0,1); }

ATF_TC_WITHOUT_HEAD(resource_vector_fault_retry);
ATF_TC_BODY(resource_vector_fault_retry,tc) { (void)tc;run(false,BAD_VECTOR,0,1); }

ATF_TC_WITHOUT_HEAD(partial_capture_retry);
ATF_TC_BODY(partial_capture_retry,tc) { (void)tc;run(false,BAD_FD,0,1); }

ATF_TC_WITHOUT_HEAD(forged_ool_retry);
ATF_TC_BODY(forged_ool_retry,tc) { (void)tc;run(false,FORGED_OOL,0,1); }

ATF_TC_WITHOUT_HEAD(bad_flags_retry);
ATF_TC_BODY(bad_flags_retry,tc) { (void)tc;run(false,BAD_FLAGS,0,1); }

ATF_TC_WITHOUT_HEAD(duplicate_move_retry);
ATF_TC_BODY(duplicate_move_retry,tc) { (void)tc;run(false,DUP_MOVE,0,1); }

ATF_TC_WITHOUT_HEAD(unaligned_second_retry);
ATF_TC_BODY(unaligned_second_retry,tc) { (void)tc;run(false,UNALIGNED,0,1); }

ATF_TC_WITHOUT_HEAD(unreadable_second_retry);
ATF_TC_BODY(unreadable_second_retry,tc) { (void)tc;run(false,UNREADABLE,0,1); }

ATF_TC_WITHOUT_HEAD(duplicate_source_retry);
ATF_TC_BODY(duplicate_source_retry,tc) { (void)tc;run(false,DUPLICATE,0,1); }

ATF_TC_WITHOUT_HEAD(wired_second_retry);
ATF_TC_BODY(wired_second_retry,tc) { (void)tc;run(false,WIRED,0,1); }

ATF_TC_WITHOUT_HEAD(subrange_retry);
ATF_TC_BODY(subrange_retry,tc) { (void)tc;run(false,SUBRANGE,0,1); }

ATF_TC_WITHOUT_HEAD(aggregate_limit_retry);
ATF_TC_BODY(aggregate_limit_retry,tc) { (void)tc;run(false,AGGREGATE,0,1); }

ATF_TC_WITHOUT_HEAD(shared_preserves_sources);
ATF_TC_BODY(shared_preserves_sources,tc) { (void)tc;run(false,SHARED,0,1); }

ATF_TC_WITHOUT_HEAD(receiver_limit_fallback);
ATF_TC_BODY(receiver_limit_fallback,tc) { (void)tc;run(false,LIMIT,0,1); }

ATF_TC_WITHOUT_HEAD(receiver_refusal_fallback);
ATF_TC_BODY(receiver_refusal_fallback,tc) { (void)tc;run(false,REFUSE,0,1); }

ATF_TC_WITHOUT_HEAD(full_queue_fallback);
ATF_TC_BODY(full_queue_fallback,tc) { (void)tc;run(false,FULL,0,1); }

ATF_TC_WITHOUT_HEAD(dead_target_fallback);
ATF_TC_BODY(dead_target_fallback,tc) { (void)tc;run(false,DEAD_TARGET,0,1); }

ATF_TC_WITHOUT_HEAD(source_opt_in_required);
ATF_TC_BODY(source_opt_in_required,tc) { (void)tc;run(false,NO_SOURCE_OPT,0,1); }

ATF_TC_WITHOUT_HEAD(target_opt_in_required);
ATF_TC_BODY(target_opt_in_required,tc) { (void)tc;run(false,NO_TARGET_OPT,0,1); }

ATF_TC_WITHOUT_HEAD(self_forward_preserves);
ATF_TC_BODY(self_forward_preserves,tc) { (void)tc;run(false,SELF,0,1); }

ATF_TC_WITHOUT_HEAD(capsicum_preserves);
ATF_TC_BODY(capsicum_preserves,tc) { (void)tc;run(false,RIGHTS,0,1); }

ATF_TC_WITHOUT_HEAD(cancel_preserves_sources);
ATF_TC_BODY(cancel_preserves_sources,tc) { (void)tc;run(true,CANCEL,0,1); }

ATF_TC_WITHOUT_HEAD(revoke_preserves_sources);
ATF_TC_BODY(revoke_preserves_sources,tc) { (void)tc;run(true,REVOKE,0,1); }

ATF_TC_WITHOUT_HEAD(sender_fd_limit);
ATF_TC_BODY(sender_fd_limit,tc) { (void)tc;run(true,FD_LIMIT,0,1); }

ATF_TC_WITHOUT_HEAD(request_fd);
ATF_TC_BODY(request_fd,tc) { (void)tc;run(false,REQUEST_FD,0,1); }

ATF_TC_WITHOUT_HEAD(double_forward_rejected);
ATF_TC_BODY(double_forward_rejected,tc) { (void)tc;run(false,DOUBLE_FORWARD,0,1); }

ATF_TC_WITHOUT_HEAD(async_data_only_reply);
ATF_TC_BODY(async_data_only_reply,tc) { (void)tc;run(true,ASYNC_DATA_ONLY,0,1); }

ATF_TC_WITHOUT_HEAD(receive_capacity_retry);
ATF_TC_BODY(receive_capacity_retry,tc) { (void)tc;run(false,MIXED,1,1); }

ATF_TC_WITHOUT_HEAD(receive_data_fault_retry);
ATF_TC_BODY(receive_data_fault_retry,tc) { (void)tc;run(false,MIXED,2,1); }

ATF_TC_WITHOUT_HEAD(receive_descriptor_fault_retry);
ATF_TC_BODY(receive_descriptor_fault_retry,tc) { (void)tc;run(false,MIXED,3,1); }

ATF_TC_WITHOUT_HEAD(repeated_callbacks);
ATF_TC_BODY(repeated_callbacks,tc) { (void)tc;run(false,NORMAL,0,16); }

ATF_TC_WITHOUT_HEAD(async_repeated_callbacks);
ATF_TC_BODY(async_repeated_callbacks,tc) { (void)tc;run(true,NORMAL,0,16); }

ATF_TC_WITHOUT_HEAD(sync_forwarded_root);
ATF_TC_BODY(sync_forwarded_root,tc) { (void)tc;chain(false,true); }

ATF_TC_WITHOUT_HEAD(async_forwarded_root);
ATF_TC_BODY(async_forwarded_root,tc) { (void)tc;chain(true,true); }

ATF_TC_WITHOUT_HEAD(sync_existing_ool_relay);
ATF_TC_BODY(sync_existing_ool_relay,tc) { (void)tc;chain(false,false); }

ATF_TC_WITHOUT_HEAD(async_existing_ool_relay);
ATF_TC_BODY(async_existing_ool_relay,tc) { (void)tc;chain(true,false); }

ATF_TC_WITHOUT_HEAD(raw_readonly_record);
ATF_TC_BODY(raw_readonly_record,tc) { (void)tc;raw_case(0); }

ATF_TC_WITHOUT_HEAD(raw_record_in_source);
ATF_TC_BODY(raw_record_in_source,tc) { (void)tc;raw_case(1); }

ATF_TC_WITHOUT_HEAD(raw_validation_retry);
ATF_TC_BODY(raw_validation_retry,tc) { (void)tc;raw_case(2); }

ATF_TC_WITHOUT_HEAD(vfork_preserves);
ATF_TC_BODY(vfork_preserves,tc) { (void)tc;raw_case(3); }

ATF_TC_WITHOUT_HEAD(raw_vector_in_source);
ATF_TC_BODY(raw_vector_in_source,tc) { (void)tc;raw_case(4); }

ATF_TC_WITHOUT_HEAD(outside_callback);
ATF_TC_BODY(outside_callback,tc) { (void)tc;outside(); }

ATF_TC_WITHOUT_HEAD(oneway_preserves);
ATF_TC_BODY(oneway_preserves,tc) { (void)tc;oneway(); }

ATF_TC_WITHOUT_HEAD(sender_exit);
ATF_TC_BODY(sender_exit,tc) { (void)tc;sender_exit(); }

ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp,sync_normal);
    ATF_TP_ADD_TC(tp,sync_copy);
    ATF_TP_ADD_TC(tp,sync_move);
    ATF_TP_ADD_TC(tp,sync_mixed);
    ATF_TP_ADD_TC(tp,sync_all_move);
    ATF_TP_ADD_TC(tp,async_normal);
    ATF_TP_ADD_TC(tp,async_copy);
    ATF_TP_ADD_TC(tp,async_move);
    ATF_TP_ADD_TC(tp,async_mixed);
    ATF_TP_ADD_TC(tp,empty_member);
    ATF_TP_ADD_TC(tp,zero_sources);
    ATF_TP_ADD_TC(tp,maximum);
    ATF_TP_ADD_TC(tp,async_maximum);
    ATF_TP_ADD_TC(tp,metadata_in_source);
    ATF_TP_ADD_TC(tp,vector_in_source);
    ATF_TP_ADD_TC(tp,metadata_fault_retry);
    ATF_TP_ADD_TC(tp,resource_vector_fault_retry);
    ATF_TP_ADD_TC(tp,partial_capture_retry);
    ATF_TP_ADD_TC(tp,forged_ool_retry);
    ATF_TP_ADD_TC(tp,bad_flags_retry);
    ATF_TP_ADD_TC(tp,duplicate_move_retry);
    ATF_TP_ADD_TC(tp,unaligned_second_retry);
    ATF_TP_ADD_TC(tp,unreadable_second_retry);
    ATF_TP_ADD_TC(tp,duplicate_source_retry);
    ATF_TP_ADD_TC(tp,wired_second_retry);
    ATF_TP_ADD_TC(tp,subrange_retry);
    ATF_TP_ADD_TC(tp,aggregate_limit_retry);
    ATF_TP_ADD_TC(tp,shared_preserves_sources);
    ATF_TP_ADD_TC(tp,receiver_limit_fallback);
    ATF_TP_ADD_TC(tp,receiver_refusal_fallback);
    ATF_TP_ADD_TC(tp,full_queue_fallback);
    ATF_TP_ADD_TC(tp,dead_target_fallback);
    ATF_TP_ADD_TC(tp,source_opt_in_required);
    ATF_TP_ADD_TC(tp,target_opt_in_required);
    ATF_TP_ADD_TC(tp,self_forward_preserves);
    ATF_TP_ADD_TC(tp,capsicum_preserves);
    ATF_TP_ADD_TC(tp,cancel_preserves_sources);
    ATF_TP_ADD_TC(tp,revoke_preserves_sources);
    ATF_TP_ADD_TC(tp,sender_fd_limit);
    ATF_TP_ADD_TC(tp,request_fd);
    ATF_TP_ADD_TC(tp,double_forward_rejected);
    ATF_TP_ADD_TC(tp,async_data_only_reply);
    ATF_TP_ADD_TC(tp,receive_capacity_retry);
    ATF_TP_ADD_TC(tp,receive_data_fault_retry);
    ATF_TP_ADD_TC(tp,receive_descriptor_fault_retry);
    ATF_TP_ADD_TC(tp,repeated_callbacks);
    ATF_TP_ADD_TC(tp,async_repeated_callbacks);
    ATF_TP_ADD_TC(tp,sync_forwarded_root);
    ATF_TP_ADD_TC(tp,async_forwarded_root);
    ATF_TP_ADD_TC(tp,sync_existing_ool_relay);
    ATF_TP_ADD_TC(tp,async_existing_ool_relay);
    ATF_TP_ADD_TC(tp,raw_readonly_record);
    ATF_TP_ADD_TC(tp,raw_record_in_source);
    ATF_TP_ADD_TC(tp,raw_validation_retry);
    ATF_TP_ADD_TC(tp,vfork_preserves);
    ATF_TP_ADD_TC(tp,raw_vector_in_source);
    ATF_TP_ADD_TC(tp,outside_callback);
    ATF_TP_ADD_TC(tp,oneway_preserves);
    ATF_TP_ADD_TC(tp,sender_exit);
    return atf_no_error();
}
