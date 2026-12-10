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
static int return_vector(struct vector *v,const door_desc_t *fds,uint_t count)
{
    return door_return_ool_consumev("ok",2,v->sources,v->count,fds,count);
}
enum mode {NORMAL,COPY,MOVE,MIXED,EMPTY,ZERO,MAXIMUM,METADATA,VECTOR,BAD_DATA,BAD_FD,
    UNALIGNED,UNREADABLE,SHARED,LIMIT,REFUSE,ASYNC_DATA_ONLY,CANCEL,REVOKE,FD_LIMIT,
    REQUEST_FD,BAD_DATA_REQUEST,DOUBLE_RETURN,DUPLICATE,WIRED,SUBRANGE,AGGREGATE,ZERO_DATA_ONLY};
struct fixture {enum mode mode;int service,done[2],ready[2],resume[2];struct vector source;int originals[2];uint_t extras;};
static void signal_byte(int fd) { ATF_REQUIRE(write(fd,"x",1)==1); }
static void wait_byte(int fd) { struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);char byte;ATF_REQUIRE(read(fd,&byte,1)==1); }
static void init_fixture(struct fixture *f,enum mode mode)
{
    memset(f,0,sizeof(*f));f->mode=mode;ATF_REQUIRE(pipe(f->done)==0&&pipe(f->ready)==0&&pipe(f->resume)==0);
}
static void close_fixture(struct fixture *f) { close(f->done[0]);close(f->done[1]);close(f->ready[0]);close(f->ready[1]);close(f->resume[0]);close(f->resume[1]); }
static void callback(void *cookie,char *data,size_t size,door_desc_t *request,uint_t count)
{
    struct fixture *f=cookie;ATF_REQUIRE(size==1&&data[0]=='q');
    bool has_request=f->mode==REQUEST_FD||f->mode==BAD_DATA_REQUEST;
    ATF_REQUIRE(count==(has_request?1U:0U));int request_fd=count?request[0].d_descriptor:-1;
    if(count) { ATF_REQUIRE(fcntl(request_fd,F_GETFD)>=0);if(f->mode!=BAD_DATA_REQUEST)close(request_fd); }
    struct vector *v=&f->source;init(v,f->mode==MAXIMUM?16:f->mode==ZERO||f->mode==ZERO_DATA_ONLY?0:2);
    if(f->mode==EMPTY)v->sources[1]=(door_ool_source_t){NULL,0};
    door_ool_source_t attempt[16];memcpy(attempt,v->sources,v->count*sizeof(attempt[0]));const void *meta="ok";
    if(f->mode==METADATA) { memcpy(v->areas[0].data,"ok",2);meta=v->areas[0].data; }
    const door_ool_source_t *input=attempt;
    if(f->mode==VECTOR) { memcpy(v->areas[0].data,attempt,v->count*sizeof(attempt[0]));input=(const void *)v->areas[0].data; }
    f->extras=f->mode==COPY||f->mode==MOVE?1:f->mode==MIXED?2:0;door_desc_t extras[2];
    for(uint_t i=0;i<f->extras;i++) {
        f->originals[i]=open("/dev/null",O_RDONLY);ATF_REQUIRE(f->originals[i]>=0);
        extras[i]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|((f->mode==MOVE||i==1)?DOOR_RELEASE:0),.d_descriptor=f->originals[i]};
    }
    uint_t extra_count=f->extras;int expected=0,bad_source=-1;
    if(f->mode==BAD_DATA||f->mode==BAD_DATA_REQUEST) { meta=(void *)1;expected=EFAULT; }
    if(f->mode==BAD_FD) {
        bad_source=open("/dev/null",O_RDONLY);ATF_REQUIRE(bad_source>=0);
        extras[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=bad_source};extras[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=65535};extra_count=2;expected=EBADF;
    }
    if(f->mode==UNALIGNED) { attempt[1].dos_addr=(char *)attempt[1].dos_addr+1;attempt[1].dos_size--;expected=EINVAL; }
    if(f->mode==UNREADABLE) { ATF_REQUIRE(mprotect(v->areas[1].data,v->areas[1].size,PROT_NONE)==0);expected=ENOTSUP; }
    if(f->mode==SHARED) { ATF_REQUIRE(mmap(v->areas[1].data,v->areas[1].size,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON|MAP_FIXED,-1,0)==v->areas[1].data);memset(v->areas[1].data,0x52,v->areas[1].size);expected=ENOTSUP; }
    if(f->mode==LIMIT)expected=ENFILE;
    if(f->mode==REFUSE||f->mode==ASYNC_DATA_ONLY)expected=ENOTSUP;
    if(f->mode==CANCEL||f->mode==REVOKE)expected=ECANCELED;
    if(f->mode==DUPLICATE) { attempt[1]=attempt[0];expected=EINVAL; }
    if(f->mode==WIRED) { ATF_REQUIRE(mlock(v->areas[1].data,v->areas[1].size)==0);expected=ENOTSUP; }
    if(f->mode==SUBRANGE) { attempt[1].dos_addr=(char *)attempt[1].dos_addr+v->areas[1].page;attempt[1].dos_size=v->areas[1].page;expected=ENOTSUP; }
    if(f->mode==AGGREGATE) { attempt[0].dos_size=DOOR_OOL_MAX_SIZE;attempt[1].dos_size=DOOR_OOL_MAX_SIZE;expected=EMSGSIZE; }
    signal_byte(f->ready[1]);
    if(f->mode==CANCEL||f->mode==REVOKE)wait_byte(f->resume[0]);
    struct rlimit saved;int filled[128];unsigned used=0;
    if(f->mode==FD_LIMIT) {
        ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;if(small.rlim_cur>64)small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);
        while(used<128) { int fd=open("/dev/null",O_RDONLY);if(fd<0)break;filled[used++]=fd; }ATF_REQUIRE(used<128&&errno==EMFILE);
    }
    int rc=door_return_ool_consumev(meta,2,input,v->count,extras,extra_count);
    if(f->mode==FD_LIMIT) { while(used) { close(filled[--used]); }ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0); }
    if(expected) {
        ATF_REQUIRE_MSG(rc==-1&&errno==expected,"mode=%d result=%d errno=%d expected=%d",f->mode,rc,errno,expected);
        if(f->mode==UNREADABLE) { ATF_REQUIRE(mprotect(v->areas[1].data,v->areas[1].size,PROT_READ|PROT_WRITE)==0); }
        if(f->mode==WIRED) { ATF_REQUIRE(munlock(v->areas[1].data,v->areas[1].size)==0); }
        ATF_REQUIRE(v->areas[0].data[0]==0x51&&v->areas[1].data[0]==0x52);
        if(bad_source>=0) { ATF_REQUIRE(fcntl(bad_source,F_GETFD)>=0);close(bad_source); }
        if(f->mode==BAD_DATA_REQUEST) { ATF_REQUIRE(fcntl(request_fd,F_GETFD)>=0&&size==1&&data[0]=='q');close(request_fd); }
        if(f->mode==BAD_DATA||f->mode==BAD_DATA_REQUEST||f->mode==BAD_FD||f->mode==UNALIGNED||f->mode==UNREADABLE||f->mode==DUPLICATE||f->mode==WIRED||f->mode==SUBRANGE||f->mode==AGGREGATE) {
            ATF_REQUIRE(return_vector(v,NULL,0)==0);
        } else { char reply[]="ok";(void)door_return(reply,2,NULL,0); }
    } else {
        ATF_REQUIRE_MSG(rc==0,"mode=%d errno=%d",f->mode,errno);
        if(f->mode==DOUBLE_RETURN) {
            char reply[]="bad";ATF_REQUIRE_ERRNO(EINVAL,door_return(reply,3,NULL,0)==-1);
            ATF_REQUIRE_ERRNO(EINVAL,door_return_ool_consumev(NULL,0,NULL,0,NULL,0)==-1);
        }
    }
    for(uint_t i=0;i<f->extras;i++) { if((extras[i].d_attributes&DOOR_RELEASE)==0) { ATF_REQUIRE(fcntl(f->originals[i],F_GETFD)>=0);close(f->originals[i]); } }
    signal_byte(f->done[1]);
}
static bool plain_fallback(enum mode mode)
{
    return mode==SHARED||mode==LIMIT||mode==REFUSE||mode==ASYNC_DATA_ONLY||mode==CANCEL||mode==REVOKE;
}
static void run(bool async,enum mode mode,bool mapped,unsigned repetitions)
{
    alarm(30);struct fixture f;init_fixture(&f,mode);int fd=door_create(callback,&f,mode==REFUSE?DOOR_REFUSE_DESC:0);ATF_REQUIRE(fd>=0);f.service=fd;
    if(mode==LIMIT) { ATF_REQUIRE(door_setparam(fd,DOOR_PARAM_DESC_MAX,1)==0); }
    for(unsigned i=0;i<repetitions;i++) {
        int request=mode==REQUEST_FD||mode==BAD_DATA_REQUEST?open("/dev/null",O_RDONLY):-1;
        if(mode==REQUEST_FD||mode==BAD_DATA_REQUEST) { ATF_REQUIRE(request>=0); }
        struct client c;start(&c,fd,async,mode==ASYNC_DATA_ONLY||mode==ZERO_DATA_ONLY,mapped,request);wait_byte(f.ready[0]);
        if(mode==CANCEL||mode==REVOKE) {
            if(mode==CANCEL) { ATF_REQUIRE(door_async_cancel(c.ctx,c.id)==0); }else { ATF_REQUIRE(door_revoke(fd)==0); }
            signal_byte(f.resume[1]);
        }
        if(mode==FD_LIMIT)wait_byte(f.done[0]);
        int expected=mode==CANCEL?ECANCELED:mode==REVOKE?EBADF:0;
        finish_client(&c,expected,plain_fallback(mode)?NULL:&f.source,f.extras,mode!=METADATA&&mode!=VECTOR);
        if(plain_fallback(mode)&&mode!=CANCEL&&mode!=REVOKE) { ATF_REQUIRE(door_revoke(fd)==0); }
        if(mode!=FD_LIMIT)wait_byte(f.done[0]);
        for(uint_t n=0;n<f.extras;n++) { if(mode==MOVE||n==1) { ATF_REQUIRE_ERRNO(EBADF,fcntl(f.originals[n],F_GETFD)==-1); } }
        if(plain_fallback(mode)) { ATF_REQUIRE(f.source.areas[0].data[0]==0x51&&f.source.areas[1].data[0]==0x52); }
        else removed(&f.source);
        cleanup(&f.source);
        if(request>=0) { ATF_REQUIRE(fcntl(request,F_GETFD)>=0);close(request); }
    }
    stop(fd,plain_fallback(mode)&&mode!=CANCEL);close_fixture(&f);
}
static void relay(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    (void)fds;ATF_REQUIRE(count==0&&door_forward(*(int *)cookie,data,size)==0);
}
static void chain(bool async)
{
    alarm(30);struct fixture f;init_fixture(&f,MIXED);int backend=door_create(callback,&f,DOOR_ALLOW_FORWARD);ATF_REQUIRE(backend>=0);f.service=backend;
    int second=door_create(relay,&backend,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);int first=door_create(relay,&second,DOOR_ALLOW_FORWARD);ATF_REQUIRE(first>=0);
    struct client c;start(&c,first,async,false,false,-1);wait_byte(f.ready[0]);finish_client(&c,0,&f.source,2,true);wait_byte(f.done[0]);
    ATF_REQUIRE_ERRNO(EBADF,fcntl(f.originals[1],F_GETFD)==-1);removed(&f.source);cleanup(&f.source);stop(first,false);stop(second,false);stop(backend,false);close_fixture(&f);
}
struct raw_job {int fd;unsigned mode;struct vector source;};
static void *raw_worker(void *cookie)
{
    struct raw_job *j=cookie;ATF_REQUIRE(raw_op(DOOR_SC_BIND,j->fd,0,0,0,0)==0);char data[16];struct door_ioc_return_shm receive;
    raw_receive_init(&receive,data,sizeof(data));ATF_REQUIRE(raw_op(DOOR_SC_RETURN,(long)(uintptr_t)&receive,0,0,0,0)==0);
    struct vector *v=&j->source;init(v,2);struct door_ool_range ranges[2];
    for(uint_t i=0;i<2;i++) { ranges[i]=(struct door_ool_range){(uintptr_t)v->sources[i].dos_addr,v->sources[i].dos_size}; }
    struct door_ioc_return_oolv arg={.dirtv_call_id=receive.dirs_return.dir_call_id,
        .dirtv_reply={.dirov_reply={.dirsd_reply={.dirs_version=DOOR_ABI_VERSION,.dirs_ptr=(uintptr_t)"ok",.dirs_size=2}},.dirov_ranges=(uintptr_t)ranges,.dirov_count=2}};
    if(j->mode==2) {
        for(unsigned n=0;n<9;n++) {
            struct door_ioc_return_oolv bad=arg;int expected=EINVAL;
            if(n==0)bad.dirtv_call_id++;
            if(n==1)bad.dirtv_reply.dirov_reply.dirsd_reply.dirs_version++;
            if(n==2)bad.dirtv_reply.dirov_reply.dirsd_reply.dirs_flags=1;
            if(n==3)bad.dirtv_reply.dirov_reply.dirsd_reply.dirs_status=1;
            if(n==4) { bad.dirtv_reply.dirov_count=17;expected=E2BIG; }
            if(n==5)bad.dirtv_reply.dirov_reply.dirsd_reserved=1;
            if(n==6)bad.dirtv_reply.dirov_reserved=1;
            if(n==7) { bad.dirtv_reply.dirov_ranges=1;expected=EFAULT; }
            if(n==8) { bad.dirtv_reply.dirov_reply.dirsd_count=DOOR_RECEIVE_MAX_DESC;expected=E2BIG; }
            ATF_REQUIRE_ERRNO(expected,raw_op(DOOR_SC_RETURN_OOL_CONSUMEV,(long)(uintptr_t)&bad,0,0,0,0)==-1);
            ATF_REQUIRE(v->areas[0].data[0]==0x51&&v->areas[1].data[0]==0x52);
        }
    }
    if(j->mode==3) {
        pid_t child=vfork();ATF_REQUIRE(child>=0);
        if(child==0) { int rc=raw_op(DOOR_SC_RETURN_OOL_CONSUMEV,(long)(uintptr_t)&arg,0,0,0,0);_exit(rc==-1&&errno==EBUSY?0:23); }
        wait_ok(child);ATF_REQUIRE(v->areas[0].data[0]==0x51&&v->areas[1].data[0]==0x52);
    }
    struct door_ioc_return_oolv *record=&arg;void *readonly=MAP_FAILED;
    if(j->mode==0) { readonly=mmap(NULL,v->areas[0].page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(readonly!=MAP_FAILED);record=readonly;*record=arg;ATF_REQUIRE(mprotect(readonly,v->areas[0].page,PROT_READ)==0); }
    if(j->mode==1) { record=(void *)v->areas[0].data;*record=arg; }
    if(j->mode==4) { memcpy(v->areas[0].data,ranges,sizeof(ranges));arg.dirtv_reply.dirov_ranges=(uintptr_t)v->areas[0].data; }
    ATF_REQUIRE(raw_op(DOOR_SC_RETURN_OOL_CONSUMEV,(long)(uintptr_t)record,0,0,0,0)==0);
    if(readonly!=MAP_FAILED) { ATF_REQUIRE(munmap(readonly,v->areas[0].page)==0); }
    ATF_REQUIRE(raw_op(DOOR_SC_UNBIND,0,0,0,0,0)==0);return NULL;
}
static void raw_case(unsigned mode)
{
    alarm(30);int fd=raw_create(0);struct raw_job j={.fd=fd,.mode=mode};pthread_t worker;
    ATF_REQUIRE(pthread_create(&worker,NULL,raw_worker,&j)==0);struct client c;start(&c,fd,false,false,false,-1);
    /* Client must finish before source guards are destroyed. Join the raw
     * worker first so its vector metadata is fully published to this thread. */
    ATF_REQUIRE(pthread_join(worker,NULL)==0);finish_client(&c,0,&j.source,0,mode!=1&&mode!=4);
    removed(&j.source);cleanup(&j.source);stop(fd,false);
}
static void transfer_service(int socket,int fd)
{
    char byte='x';struct iovec iov={.iov_base=&byte,.iov_len=1};union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(int))];} control;
    memset(&control,0,sizeof(control));struct msghdr message={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    struct cmsghdr *c=CMSG_FIRSTHDR(&message);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));memcpy(CMSG_DATA(c),&fd,sizeof(fd));ATF_REQUIRE(sendmsg(socket,&message,0)==1);
}
static int take_service(int socket)
{
    char byte;struct iovec iov={.iov_base=&byte,.iov_len=1};union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(int))];} control;
    memset(&control,0,sizeof(control));struct msghdr message={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    ATF_REQUIRE(recvmsg(socket,&message,0)==1&&!(message.msg_flags&MSG_CTRUNC));struct cmsghdr *c=CMSG_FIRSTHDR(&message);
    ATF_REQUIRE(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(sizeof(int)));int fd;memcpy(&fd,CMSG_DATA(c),sizeof(fd));return fd;
}
static void sender_exit(void)
{
    alarm(30);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0) { close(sockets[0]);struct fixture f;init_fixture(&f,NORMAL);int fd=door_create(callback,&f,0);ATF_REQUIRE(fd>=0);transfer_service(sockets[1],fd);wait_byte(f.done[0]);_exit(0); }
    close(sockets[1]);int fd=take_service(sockets[0]);struct client c;start(&c,fd,true,false,false,-1);wait_ok(child);
    struct vector expected={.count=2};for(uint_t i=0;i<2;i++) { expected.sources[i].dos_size=2*(size_t)getpagesize(); }
    finish_client(&c,0,&expected,0,true);close(fd);close(sockets[0]);
}
static void outside(void)
{
    struct vector v;init(&v,2);ATF_REQUIRE_ERRNO(EINVAL,return_vector(&v,NULL,0)==-1);
    struct door_ool_range ranges[2];for(uint_t i=0;i<2;i++) { ranges[i]=(struct door_ool_range){(uintptr_t)v.sources[i].dos_addr,v.sources[i].dos_size}; }
    struct door_ioc_return_oolv arg={.dirtv_call_id=1,.dirtv_reply={.dirov_reply={.dirsd_reply={.dirs_version=DOOR_ABI_VERSION}},.dirov_ranges=(uintptr_t)ranges,.dirov_count=2}};
    ATF_REQUIRE_ERRNO(EPERM,raw_op(DOOR_SC_RETURN_OOL_CONSUMEV,(long)(uintptr_t)&arg,0,0,0,0)==-1);
    ATF_REQUIRE(v.areas[0].data[0]==0x51&&v.areas[1].data[0]==0x52);cleanup(&v);
}

static void oneway_callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    (void)data;(void)size;(void)fds;ATF_REQUIRE(count==0);struct fixture *f=cookie;init(&f->source,2);
    ATF_REQUIRE_ERRNO(ENOTSUP,door_return_ool_consumev(NULL,0,f->source.sources,2,NULL,0)==-1);
    ATF_REQUIRE(f->source.areas[0].data[0]==0x51&&f->source.areas[1].data[0]==0x52);signal_byte(f->done[1]);
}
ATF_TC_WITHOUT_HEAD(oneway_preserves);
ATF_TC_BODY(oneway_preserves,tc)
{
    (void)tc;alarm(30);struct fixture f;init_fixture(&f,NORMAL);int fd=door_create(oneway_callback,&f,DOOR_ONEWAY);ATF_REQUIRE(fd>=0);
    ATF_REQUIRE(door_oneway(fd,NULL,0)==0);wait_byte(f.done[0]);cleanup(&f.source);stop(fd,false);close_fixture(&f);
}

ATF_TC_WITHOUT_HEAD(sync_normal);
ATF_TC_BODY(sync_normal,tc) { (void)tc;run(false,NORMAL,false,1); }

ATF_TC_WITHOUT_HEAD(sync_copy);
ATF_TC_BODY(sync_copy,tc) { (void)tc;run(false,COPY,false,1); }

ATF_TC_WITHOUT_HEAD(sync_move);
ATF_TC_BODY(sync_move,tc) { (void)tc;run(false,MOVE,false,1); }

ATF_TC_WITHOUT_HEAD(sync_mixed);
ATF_TC_BODY(sync_mixed,tc) { (void)tc;run(false,MIXED,false,1); }

ATF_TC_WITHOUT_HEAD(async_normal);
ATF_TC_BODY(async_normal,tc) { (void)tc;run(true,NORMAL,false,1); }

ATF_TC_WITHOUT_HEAD(async_copy);
ATF_TC_BODY(async_copy,tc) { (void)tc;run(true,COPY,false,1); }

ATF_TC_WITHOUT_HEAD(async_move);
ATF_TC_BODY(async_move,tc) { (void)tc;run(true,MOVE,false,1); }

ATF_TC_WITHOUT_HEAD(async_mixed);
ATF_TC_BODY(async_mixed,tc) { (void)tc;run(true,MIXED,false,1); }

ATF_TC_WITHOUT_HEAD(mapped_reply);
ATF_TC_BODY(mapped_reply,tc) { (void)tc;run(false,NORMAL,true,1); }

ATF_TC_WITHOUT_HEAD(empty_member);
ATF_TC_BODY(empty_member,tc) { (void)tc;run(false,EMPTY,false,1); }

ATF_TC_WITHOUT_HEAD(zero_sources);
ATF_TC_BODY(zero_sources,tc) { (void)tc;run(false,ZERO,false,1); }

ATF_TC_WITHOUT_HEAD(maximum);
ATF_TC_BODY(maximum,tc) { (void)tc;run(false,MAXIMUM,false,1); }

ATF_TC_WITHOUT_HEAD(async_maximum);
ATF_TC_BODY(async_maximum,tc) { (void)tc;run(true,MAXIMUM,false,1); }

ATF_TC_WITHOUT_HEAD(metadata_in_source);
ATF_TC_BODY(metadata_in_source,tc) { (void)tc;run(false,METADATA,false,1); }

ATF_TC_WITHOUT_HEAD(vector_in_source);
ATF_TC_BODY(vector_in_source,tc) { (void)tc;run(false,VECTOR,false,1); }

ATF_TC_WITHOUT_HEAD(metadata_fault_retry);
ATF_TC_BODY(metadata_fault_retry,tc) { (void)tc;run(false,BAD_DATA,false,1); }

ATF_TC_WITHOUT_HEAD(partial_fd_capture_retry);
ATF_TC_BODY(partial_fd_capture_retry,tc) { (void)tc;run(false,BAD_FD,false,1); }

ATF_TC_WITHOUT_HEAD(unaligned_second_retry);
ATF_TC_BODY(unaligned_second_retry,tc) { (void)tc;run(false,UNALIGNED,false,1); }

ATF_TC_WITHOUT_HEAD(unreadable_second_retry);
ATF_TC_BODY(unreadable_second_retry,tc) { (void)tc;run(false,UNREADABLE,false,1); }

ATF_TC_WITHOUT_HEAD(shared_fallback);
ATF_TC_BODY(shared_fallback,tc) { (void)tc;run(false,SHARED,false,1); }

ATF_TC_WITHOUT_HEAD(reply_limit_fallback);
ATF_TC_BODY(reply_limit_fallback,tc) { (void)tc;run(false,LIMIT,false,1); }

ATF_TC_WITHOUT_HEAD(refuse_desc_fallback);
ATF_TC_BODY(refuse_desc_fallback,tc) { (void)tc;run(false,REFUSE,false,1); }

ATF_TC_WITHOUT_HEAD(async_data_only_fallback);
ATF_TC_BODY(async_data_only_fallback,tc) { (void)tc;run(true,ASYNC_DATA_ONLY,false,1); }

ATF_TC_WITHOUT_HEAD(cancel_preserves_sources);
ATF_TC_BODY(cancel_preserves_sources,tc) { (void)tc;run(true,CANCEL,false,1); }

ATF_TC_WITHOUT_HEAD(revoke_preserves_sources);
ATF_TC_BODY(revoke_preserves_sources,tc) { (void)tc;run(true,REVOKE,false,1); }

ATF_TC_WITHOUT_HEAD(sender_fd_limit);
ATF_TC_BODY(sender_fd_limit,tc) { (void)tc;run(true,FD_LIMIT,false,1); }

ATF_TC_WITHOUT_HEAD(request_fd);
ATF_TC_BODY(request_fd,tc) { (void)tc;run(false,REQUEST_FD,false,1); }

ATF_TC_WITHOUT_HEAD(request_fd_retry);
ATF_TC_BODY(request_fd_retry,tc) { (void)tc;run(false,BAD_DATA_REQUEST,false,1); }

ATF_TC_WITHOUT_HEAD(double_return_rejected);
ATF_TC_BODY(double_return_rejected,tc) { (void)tc;run(false,DOUBLE_RETURN,false,1); }

ATF_TC_WITHOUT_HEAD(duplicate_source_retry);
ATF_TC_BODY(duplicate_source_retry,tc) { (void)tc;run(false,DUPLICATE,false,1); }

ATF_TC_WITHOUT_HEAD(wired_second_retry);
ATF_TC_BODY(wired_second_retry,tc) { (void)tc;run(false,WIRED,false,1); }

ATF_TC_WITHOUT_HEAD(subrange_retry);
ATF_TC_BODY(subrange_retry,tc) { (void)tc;run(false,SUBRANGE,false,1); }

ATF_TC_WITHOUT_HEAD(aggregate_limit_retry);
ATF_TC_BODY(aggregate_limit_retry,tc) { (void)tc;run(false,AGGREGATE,false,1); }

ATF_TC_WITHOUT_HEAD(zero_async_data_only);
ATF_TC_BODY(zero_async_data_only,tc) { (void)tc;run(true,ZERO_DATA_ONLY,false,1); }

ATF_TC_WITHOUT_HEAD(repeated_callbacks);
ATF_TC_BODY(repeated_callbacks,tc) { (void)tc;run(false,NORMAL,false,16); }

ATF_TC_WITHOUT_HEAD(async_repeated_callbacks);
ATF_TC_BODY(async_repeated_callbacks,tc) { (void)tc;run(true,NORMAL,false,16); }

ATF_TC_WITHOUT_HEAD(sync_forward_chain);
ATF_TC_BODY(sync_forward_chain,tc) { (void)tc;chain(false); }

ATF_TC_WITHOUT_HEAD(async_forward_chain);
ATF_TC_BODY(async_forward_chain,tc) { (void)tc;chain(true); }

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

ATF_TC_WITHOUT_HEAD(sender_exit);
ATF_TC_BODY(sender_exit,tc) { (void)tc;sender_exit(); }

ATF_TC_WITHOUT_HEAD(outside_callback);
ATF_TC_BODY(outside_callback,tc) { (void)tc;outside(); }

ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp,sync_normal);
    ATF_TP_ADD_TC(tp,sync_copy);
    ATF_TP_ADD_TC(tp,sync_move);
    ATF_TP_ADD_TC(tp,sync_mixed);
    ATF_TP_ADD_TC(tp,async_normal);
    ATF_TP_ADD_TC(tp,async_copy);
    ATF_TP_ADD_TC(tp,async_move);
    ATF_TP_ADD_TC(tp,async_mixed);
    ATF_TP_ADD_TC(tp,mapped_reply);
    ATF_TP_ADD_TC(tp,empty_member);
    ATF_TP_ADD_TC(tp,zero_sources);
    ATF_TP_ADD_TC(tp,maximum);
    ATF_TP_ADD_TC(tp,async_maximum);
    ATF_TP_ADD_TC(tp,metadata_in_source);
    ATF_TP_ADD_TC(tp,vector_in_source);
    ATF_TP_ADD_TC(tp,metadata_fault_retry);
    ATF_TP_ADD_TC(tp,partial_fd_capture_retry);
    ATF_TP_ADD_TC(tp,unaligned_second_retry);
    ATF_TP_ADD_TC(tp,unreadable_second_retry);
    ATF_TP_ADD_TC(tp,shared_fallback);
    ATF_TP_ADD_TC(tp,reply_limit_fallback);
    ATF_TP_ADD_TC(tp,refuse_desc_fallback);
    ATF_TP_ADD_TC(tp,async_data_only_fallback);
    ATF_TP_ADD_TC(tp,cancel_preserves_sources);
    ATF_TP_ADD_TC(tp,revoke_preserves_sources);
    ATF_TP_ADD_TC(tp,sender_fd_limit);
    ATF_TP_ADD_TC(tp,request_fd);
    ATF_TP_ADD_TC(tp,request_fd_retry);
    ATF_TP_ADD_TC(tp,double_return_rejected);
    ATF_TP_ADD_TC(tp,duplicate_source_retry);
    ATF_TP_ADD_TC(tp,wired_second_retry);
    ATF_TP_ADD_TC(tp,subrange_retry);
    ATF_TP_ADD_TC(tp,aggregate_limit_retry);
    ATF_TP_ADD_TC(tp,zero_async_data_only);
    ATF_TP_ADD_TC(tp,repeated_callbacks);
    ATF_TP_ADD_TC(tp,async_repeated_callbacks);
    ATF_TP_ADD_TC(tp,sync_forward_chain);
    ATF_TP_ADD_TC(tp,async_forward_chain);
    ATF_TP_ADD_TC(tp,raw_readonly_record);
    ATF_TP_ADD_TC(tp,raw_record_in_source);
    ATF_TP_ADD_TC(tp,raw_validation_retry);
    ATF_TP_ADD_TC(tp,vfork_preserves);
    ATF_TP_ADD_TC(tp,raw_vector_in_source);
    ATF_TP_ADD_TC(tp,sender_exit);
    ATF_TP_ADD_TC(tp,outside_callback);
    ATF_TP_ADD_TC(tp,oneway_preserves);
    return atf_no_error();
}
