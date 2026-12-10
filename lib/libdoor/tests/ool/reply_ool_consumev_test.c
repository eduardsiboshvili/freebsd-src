/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/resource.h>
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
struct client {int service,rc,error;pthread_t thread;door_arg_t arg;char request[1],buffer[16];door_async_t *ctx;struct result result;uint64_t id;};
static void *sync_client(void *p){struct client *c=p;c->rc=door_call(c->service,&c->arg);c->error=errno;return NULL;}
static void start(struct client *c,int service,bool async,bool data_only,bool mapped){
    memset(c,0,sizeof(*c));c->service=service;c->request[0]='q';c->arg=(door_arg_t){.data_ptr=c->request,.data_size=1,.rbuf=mapped?NULL:c->buffer,.rsize=mapped?0:sizeof(c->buffer)};
    if(async){ATF_REQUIRE(door_async_open_poll(service,4,&c->ctx)==0);int rc=data_only?door_async_submit(c->ctx,"q",1,completed_data,&c->result,&c->id):door_async_submit_desc(c->ctx,"q",1,completed,&c->result,&c->id);ATF_REQUIRE(rc==0);}
    else ATF_REQUIRE(pthread_create(&c->thread,NULL,sync_client,c)==0);
}
static int endpoint(bool refuses){alarm(30);int fd=refuses?door_receive_create(0):door_receive_create_desc(DOOR_ALLOW_FORWARD);ATF_REQUIRE(fd>=0);return fd;}
static int receive_reply(int fd){char data[8];door_received_t r;ATF_REQUIRE(door_receive(fd,data,sizeof(data),&r,0)==0);ATF_REQUIRE(r.dr_size==1&&data[0]=='q'&&r.dr_reply_fd>=0);return r.dr_reply_fd;}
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
static int send_vector(int cap,struct vector *v,const door_desc_t *fds,uint_t count)
{
    return door_reply_send_ool_consumev(cap,"ok",2,v->sources,v->count,fds,count);
}
enum mode {NORMAL,COPY,MOVE,MIXED,REVOKE,MAPPED,EMPTY,ZERO,MAXIMUM,METADATA,VECTOR};
static void happy(bool async,enum mode mode)
{
    int fd=endpoint(false);struct client c;start(&c,fd,async,false,mode==MAPPED);int cap=receive_reply(fd);
    struct vector v;init(&v,mode==ZERO?0:mode==MAXIMUM?16:2);
    if(mode==EMPTY)v.sources[1]=(door_ool_source_t){NULL,0};
    door_desc_t extra[2];int originals[2]={-1,-1};uint_t count=mode==COPY||mode==MOVE?1:mode==MIXED?2:0;
    for(uint_t i=0;i<count;i++) {
        originals[i]=open("/dev/null",O_RDONLY);ATF_REQUIRE(originals[i]>=0);
        extra[i]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|((mode==MOVE||i==1)?DOOR_RELEASE:0),.d_descriptor=originals[i]};
    }
    if(mode==REVOKE) { ATF_REQUIRE(door_revoke(fd)==0); }
    int rc;
    if(mode==METADATA) { memcpy(v.areas[0].data,"ok",2);rc=door_reply_send_ool_consumev(cap,v.areas[0].data,2,v.sources,2,NULL,0); }
    else if(mode==VECTOR) { memcpy(v.areas[0].data,v.sources,2*sizeof(v.sources[0]));rc=door_reply_send_ool_consumev(cap,"ok",2,(const void *)v.areas[0].data,2,NULL,0); }
    else rc=send_vector(cap,&v,extra,count);
    ATF_REQUIRE_MSG(rc==0,"reply=%d errno=%d",rc,errno);
    for(uint_t i=0;i<count;i++) { if((extra[i].d_attributes&DOOR_RELEASE)==0) { ATF_REQUIRE(fcntl(originals[i],F_GETFD)>=0);close(originals[i]); } }
    close(cap);finish_client(&c,0,&v,count,mode!=METADATA&&mode!=VECTOR);
    /* Reply installation can reuse MOVE source numbers in a shared FD table.
     * Drain imported FDs before checking that no original remains open. */
    for(uint_t i=0;i<count;i++) { if((extra[i].d_attributes&DOOR_RELEASE)!=0) { ATF_REQUIRE_ERRNO(EBADF,fcntl(originals[i],F_GETFD)==-1); } }
    removed(&v);cleanup(&v);stop(fd,mode==REVOKE);
}
static void rejected(unsigned mode)
{
    int fd=endpoint(mode==5);if(mode==4) { ATF_REQUIRE(door_setparam(fd,DOOR_PARAM_DESC_MAX,1)==0); }
    struct client c;start(&c,fd,mode==6,mode==6,false);int cap=receive_reply(fd),attempted=cap,alias=-1;
    struct vector v;init(&v,2);door_desc_t extras[2];int payload=-1,expected=EFAULT;
    if(mode==1) {
        payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);
        extras[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=payload};
        extras[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=65535};expected=EBADF;
    }
    if(mode==2) { v.sources[1].dos_addr=(char *)v.sources[1].dos_addr+1;v.sources[1].dos_size--;expected=EINVAL; }
    if(mode==3) { ATF_REQUIRE(mprotect(v.areas[1].data,v.areas[1].size,PROT_NONE)==0);expected=ENOTSUP; }
    if(mode==4)expected=EMSGSIZE;
    if(mode==5||mode==6)expected=ENOTSUP;
    if(mode==7) { alias=dup(cap);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_EVENT);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);attempted=alias;expected=ENOTCAPABLE; }
    if(mode==8) { v.sources[1]=v.sources[0];expected=EINVAL; }
    if(mode==9) { ATF_REQUIRE(mlock(v.areas[1].data,v.areas[1].size)==0);expected=ENOTSUP; }
    if(mode==10) { v.sources[1].dos_addr=(char *)v.sources[1].dos_addr+v.areas[1].page;v.sources[1].dos_size=v.areas[1].page;expected=ENOTSUP; }
    if(mode==11) { v.sources[0].dos_size=DOOR_OOL_MAX_SIZE;v.sources[1].dos_size=DOOR_OOL_MAX_SIZE;expected=EMSGSIZE; }
    int rc=mode==0?door_reply_send_ool_consumev(cap,(void *)1,2,v.sources,2,NULL,0):send_vector(attempted,&v,extras,mode==1?2:0);
    ATF_REQUIRE_MSG(rc==-1&&errno==expected,"mode=%u reply=%d errno=%d expected=%d",mode,rc,errno,expected);
    if(mode==3) { ATF_REQUIRE(mprotect(v.areas[1].data,v.areas[1].size,PROT_READ|PROT_WRITE)==0); }
    if(mode==9) { ATF_REQUIRE(munlock(v.areas[1].data,v.areas[1].size)==0); }
    ATF_REQUIRE(v.areas[0].data[0]==0x51&&v.areas[1].data[0]==0x52);
    if(payload>=0) { ATF_REQUIRE(fcntl(payload,F_GETFD)>=0);close(payload); }if(alias>=0)close(alias);
    for(uint_t i=0;i<2;i++) { v.sources[i]=(door_ool_source_t){v.areas[i].data,v.areas[i].size}; }
    if(mode==4||mode==5||mode==6) { ATF_REQUIRE(door_reply_send(cap,0,"ok",2)==0);close(cap);finish_client(&c,0,NULL,0,false); }
    else { ATF_REQUIRE(send_vector(cap,&v,NULL,0)==0);close(cap);finish_client(&c,0,&v,0,true);removed(&v); }
    cleanup(&v);stop(fd,false);
}
static void terminal(unsigned mode)
{
    int fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);struct vector v;init(&v,2);
    int payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);door_desc_t extra={.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=payload};
    if(mode==0) { ATF_REQUIRE(door_async_cancel(c.ctx,c.id)==0); }
    if(mode==1) { ATF_REQUIRE(door_async_close(c.ctx)==0);c.ctx=NULL; }
    if(mode==2) { ATF_REQUIRE(send_vector(cap,&v,NULL,0)==0);ATF_REQUIRE(door_async_close(c.ctx)==0);c.ctx=NULL;removed(&v); }
    else {
        ATF_REQUIRE_ERRNO(EALREADY,send_vector(cap,&v,&extra,1)==-1);
        ATF_REQUIRE(v.areas[0].data[0]==0x51&&v.areas[1].data[0]==0x52&&fcntl(payload,F_GETFD)>=0);
    }
    close(payload);close(cap);
    if(mode==0)finish_client(&c,ECANCELED,NULL,0,false);
    else { ATF_REQUIRE(c.result.calls==1&&c.result.status==ECANCELED); }
    cleanup(&v);stop(fd,false);
}
static void fd_limit(void)
{
    int fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);struct vector v;init(&v,2);
    struct rlimit saved,limit;int files[128],used=0;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);limit=saved;if(limit.rlim_cur>64)limit.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limit)==0);
    while(used<128) { int n=open("/dev/null",O_RDONLY);if(n<0)break;files[used++]=n; }ATF_REQUIRE(used<128&&errno==EMFILE);
    int rc=send_vector(cap,&v,NULL,0),error=errno;while(used) { close(files[--used]); }ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);
    ATF_REQUIRE_MSG(rc==0,"reply errno=%d",error);close(cap);finish_client(&c,0,&v,0,true);removed(&v);cleanup(&v);stop(fd,false);
}
static void sender_exit(void)
{
    int fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0) { struct vector v;init(&v,2);if(send_vector(cap,&v,NULL,0)!=0)_exit(51);removed(&v);cleanup(&v);close(cap);_exit(0); }
    wait_ok(child);close(cap);struct vector expected={.count=2};for(uint_t i=0;i<2;i++) { expected.sources[i].dos_size=2*(size_t)getpagesize(); }
    finish_client(&c,0,&expected,0,true);stop(fd,false);
}
struct send_job {int cap,error;long rc;struct vector source;};
static void *reply_thread(void *p) { struct send_job *j=p;j->rc=send_vector(j->cap,&j->source,NULL,0);j->error=errno;return NULL; }
static void alias_race(void)
{
    int fd=endpoint(false);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd),alias=dup(cap);ATF_REQUIRE(alias>=0);struct send_job jobs[2]={{.cap=cap},{.cap=alias}};pthread_t threads[2];
    for(unsigned i=0;i<2;i++) { init(&jobs[i].source,2);ATF_REQUIRE(pthread_create(&threads[i],NULL,reply_thread,&jobs[i])==0); }
    for(unsigned i=0;i<2;i++) { ATF_REQUIRE(pthread_join(threads[i],NULL)==0); }
    ATF_REQUIRE_MSG((jobs[0].rc==0)!=(jobs[1].rc==0),"first=%ld/%d second=%ld/%d",jobs[0].rc,jobs[0].error,jobs[1].rc,jobs[1].error);
    close(alias);close(cap);finish_client(&c,0,&jobs[0].source,0,true);
    for(unsigned i=0;i<2;i++) {
        if(jobs[i].rc==0) { removed(&jobs[i].source); }
        else { ATF_REQUIRE(jobs[i].rc==-1&&(jobs[i].error==EBUSY||jobs[i].error==EALREADY)&&jobs[i].source.areas[0].data[0]==0x51&&jobs[i].source.areas[1].data[0]==0x52); }
        cleanup(&jobs[i].source);
    }
    stop(fd,false);
}
static void relay(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    (void)fds;if(count!=0||door_forward(*(int *)cookie,data,size)!=0)_exit(61);
}
static void forward_case(bool async)
{
    int backend=endpoint(false),second=door_create(relay,&backend,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);
    int first=door_create(relay,&second,DOOR_ALLOW_FORWARD);ATF_REQUIRE(first>=0);struct client c;start(&c,first,async,false,false);
    int cap=receive_reply(backend);struct vector v;init(&v,2);ATF_REQUIRE(send_vector(cap,&v,NULL,0)==0);close(cap);
    finish_client(&c,0,&v,0,true);removed(&v);cleanup(&v);stop(first,false);stop(second,false);stop(backend,false);
}
struct exported {int pipefd;struct vector *source;};
static void exported_reply(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    (void)data;(void)fds;struct exported *r=cookie;if(size!=1||count!=0)_exit(71);
    int cap=door_reply_export();if(cap<0||send_vector(cap,r->source,NULL,0)!=0)_exit(72);close(cap);
    /* The client may map reply OOL into consumed VA holes. Main drains those
     * views before destroying the sender's remaining guard reservations. */
    if(write(r->pipefd,"x",1)!=1)_exit(73);
}
static void exported_case(void)
{
    alarm(30);int pipefd[2];ATF_REQUIRE(pipe(pipefd)==0);struct vector v;init(&v,2);struct exported exported={pipefd[1],&v};
    int fd=door_create(exported_reply,&exported,DOOR_ALLOW_DEFER);ATF_REQUIRE(fd>=0);struct client c;start(&c,fd,false,false,false);
    finish_client(&c,0,&v,0,true);struct pollfd event={.fd=pipefd[0],.events=POLLIN};ATF_REQUIRE(poll(&event,1,10000)==1);
    char byte;ATF_REQUIRE(read(pipefd[0],&byte,1)==1);removed(&v);cleanup(&v);stop(fd,false);close(pipefd[0]);close(pipefd[1]);
}
static struct door_ioc_reply_oolv raw_record(struct vector *v,struct door_ool_range *ranges)
{
    for(uint_t i=0;i<v->count;i++) { ranges[i]=(struct door_ool_range){(uintptr_t)v->sources[i].dos_addr,v->sources[i].dos_size}; }
    return (struct door_ioc_reply_oolv){.dirov_reply={.dirsd_reply={.dirs_version=DOOR_ABI_VERSION,.dirs_ptr=(uintptr_t)"ok",.dirs_size=2}},.dirov_ranges=(uintptr_t)ranges,.dirov_count=v->count};
}
static void raw_case(unsigned mode)
{
    int fd=endpoint(false);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd);struct vector v;init(&v,2);struct door_ool_range ranges[2];
    struct door_ioc_reply_oolv *arg=mode==1?(void *)v.areas[0].data:mmap(NULL,v.areas[0].page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(arg!=MAP_FAILED);
    *arg=raw_record(&v,ranges);
    if(mode==0) { ATF_REQUIRE(mprotect(arg,v.areas[0].page,PROT_READ)==0); }
    if(mode==2) { memcpy(v.areas[0].data,ranges,sizeof(ranges));arg->dirov_ranges=(uintptr_t)v.areas[0].data; }
    ATF_REQUIRE(raw_op(DOOR_SC_REPLY_OOL_CONSUMEV,cap,(long)(uintptr_t)arg,0,0,0)==0);close(cap);
    finish_client(&c,0,&v,0,mode==0);removed(&v);
    if(mode!=1) { ATF_REQUIRE(munmap(arg,v.areas[0].page)==0); }cleanup(&v);stop(fd,false);
}
static void raw_validation(void)
{
    int fd=endpoint(false);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd);struct vector v;init(&v,2);struct door_ool_range ranges[2];struct door_ioc_reply_oolv original=raw_record(&v,ranges);
    for(unsigned mode=0;mode<8;mode++) {
        struct door_ioc_reply_oolv arg=original;int expected=EINVAL;
        if(mode==0)arg.dirov_reply.dirsd_reply.dirs_version++;
        if(mode==1)arg.dirov_reply.dirsd_reply.dirs_flags=1;
        if(mode==2)arg.dirov_reply.dirsd_reply.dirs_status=1;
        if(mode==3)arg.dirov_reply.dirsd_reserved=1;
        if(mode==4)arg.dirov_reserved=1;
        if(mode==5) { arg.dirov_count=17;expected=E2BIG; }
        if(mode==6) { arg.dirov_ranges=1;expected=EFAULT; }
        if(mode==7) { arg.dirov_reply.dirsd_count=DOOR_RECEIVE_MAX_DESC;expected=E2BIG; }
        ATF_REQUIRE_ERRNO(expected,raw_op(DOOR_SC_REPLY_OOL_CONSUMEV,cap,(long)(uintptr_t)&arg,0,0,0)==-1);
        ATF_REQUIRE(v.areas[0].data[0]==0x51&&v.areas[1].data[0]==0x52);
    }
    ATF_REQUIRE(send_vector(cap,&v,NULL,0)==0);close(cap);finish_client(&c,0,&v,0,true);removed(&v);cleanup(&v);stop(fd,false);
}
static void vfork_case(void)
{
    int fd=endpoint(false);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd);struct vector v;init(&v,2);struct door_ool_range ranges[2];struct door_ioc_reply_oolv arg=raw_record(&v,ranges);
    pid_t child=vfork();if(child==0) { long rc=raw_op(DOOR_SC_REPLY_OOL_CONSUMEV,cap,(long)(uintptr_t)&arg,0,0,0);_exit(rc==-1&&errno==EBUSY?0:81); }
    ATF_REQUIRE(child>0);wait_ok(child);ATF_REQUIRE(v.areas[0].data[0]==0x51&&v.areas[1].data[0]==0x52);
    ATF_REQUIRE(send_vector(cap,&v,NULL,0)==0);close(cap);finish_client(&c,0,&v,0,true);removed(&v);cleanup(&v);stop(fd,false);
}
static void retained_retry(void)
{
    int fd=endpoint(false),completion=(int)raw_op(DOOR_SC_CREATE,DOOR_ONEWAY|DOOR_PRIVATE|DOOR_NO_DEPLETION_CB,0,DOOR_CREATE_F_COMPLETION,0,0);ATF_REQUIRE(completion>=0);
    struct door_ioc_async_call request={.diac_version=DOOR_ABI_VERSION,.diac_flags=DOOR_ASYNC_F_REPLY_DESC,.diac_call_id=77,.diac_request_ptr=(uintptr_t)"q",.diac_request_size=1,.diac_completion_fd=completion};
    ATF_REQUIRE(raw_op(DOOR_SC_ASYNC_CALL,fd,(long)(uintptr_t)&request,0,0,0)==0);int cap=receive_reply(fd);struct vector v;init(&v,2);
    int payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);door_desc_t extra={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=payload};
    ATF_REQUIRE(send_vector(cap,&v,&extra,1)==0);close(cap);removed(&v);
    unsigned char bytes[sizeof(struct door_async_completion)+2];int queue=kqueue();ATF_REQUIRE(queue>=0);struct kevent event;struct timespec timeout={10,0};
    EV_SET(&event,completion,EVFILT_READ,EV_ADD|EV_CLEAR,0,0,NULL);ATF_REQUIRE(kevent(queue,&event,1,NULL,0,NULL)==0);ATF_REQUIRE(kevent(queue,NULL,0,&event,1,&timeout)==1);
    ATF_REQUIRE(read(completion,bytes,sizeof(bytes))==(ssize_t)sizeof(bytes));struct door_async_completion result;memcpy(&result,bytes,sizeof(result));
    ATF_REQUIRE(result.dac_call_id==77&&result.dac_status==0&&result.dac_data_size==2&&!memcmp(bytes+sizeof(result),"ok",2));
    struct door_kdesc received[3];struct door_ioc_async_recv_desc collect={.diard_version=DOOR_ABI_VERSION,.diard_call_id=77,.diard_desc_ptr=(uintptr_t)received,.diard_capacity=1,.diard_completion_fd=completion};
    ATF_REQUIRE_ERRNO(EMSGSIZE,raw_op(DOOR_SC_ASYNC_RECV_DESC,fd,(long)(uintptr_t)&collect,0,0,0)==-1);collect.diard_capacity=3;collect.diard_desc_ptr=1;
    ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_ASYNC_RECV_DESC,fd,(long)(uintptr_t)&collect,0,0,0)==-1);collect.diard_desc_ptr=(uintptr_t)received;
    ATF_REQUIRE(raw_op(DOOR_SC_ASYNC_RECV_DESC,fd,(long)(uintptr_t)&collect,0,0,0)==3);
    for(uint_t i=0;i<2;i++) { check(received[i].dd_fd,v.areas[i].size,(unsigned char)(0x51+i));close(received[i].dd_fd); }close(received[2].dd_fd);
    ATF_REQUIRE(fcntl(payload,F_GETFD)>=0);close(payload);ATF_REQUIRE_ERRNO(EAGAIN,read(completion,bytes,sizeof(bytes))==-1);
    close(queue);cleanup(&v);stop(fd,false);ATF_REQUIRE(door_revoke(completion)==0);close(completion);
}
static void zero_data_only(void)
{
    int fd=endpoint(true);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd);struct vector v;init(&v,0);
    ATF_REQUIRE(send_vector(cap,&v,NULL,0)==0);close(cap);finish_client(&c,0,&v,0,true);stop(fd,false);
}
static void validation(void)
{
    struct vector v;init(&v,2);
    ATF_REQUIRE_ERRNO(EINVAL,send_vector(-1,&v,NULL,0)==-1);
    ATF_REQUIRE_ERRNO(E2BIG,door_reply_send_ool_consumev(4,"ok",2,v.sources,17,NULL,0)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_reply_send_ool_consumev(4,"ok",2,NULL,2,NULL,0)==-1);
    ATF_REQUIRE(v.areas[0].data[0]==0x51&&v.areas[1].data[0]==0x52);cleanup(&v);
}

ATF_TC_WITHOUT_HEAD(sync_normal);
ATF_TC_BODY(sync_normal,tc) { (void)tc;happy(false,NORMAL); }

ATF_TC_WITHOUT_HEAD(sync_copy);
ATF_TC_BODY(sync_copy,tc) { (void)tc;happy(false,COPY); }

ATF_TC_WITHOUT_HEAD(sync_move);
ATF_TC_BODY(sync_move,tc) { (void)tc;happy(false,MOVE); }

ATF_TC_WITHOUT_HEAD(sync_mixed);
ATF_TC_BODY(sync_mixed,tc) { (void)tc;happy(false,MIXED); }

ATF_TC_WITHOUT_HEAD(sync_mapped_reply);
ATF_TC_BODY(sync_mapped_reply,tc) { (void)tc;happy(false,MAPPED); }

ATF_TC_WITHOUT_HEAD(async_normal);
ATF_TC_BODY(async_normal,tc) { (void)tc;happy(true,NORMAL); }

ATF_TC_WITHOUT_HEAD(async_copy);
ATF_TC_BODY(async_copy,tc) { (void)tc;happy(true,COPY); }

ATF_TC_WITHOUT_HEAD(async_move);
ATF_TC_BODY(async_move,tc) { (void)tc;happy(true,MOVE); }

ATF_TC_WITHOUT_HEAD(async_mixed);
ATF_TC_BODY(async_mixed,tc) { (void)tc;happy(true,MIXED); }

ATF_TC_WITHOUT_HEAD(revoke_preserves_reply);
ATF_TC_BODY(revoke_preserves_reply,tc) { (void)tc;happy(true,REVOKE); }

ATF_TC_WITHOUT_HEAD(empty_member);
ATF_TC_BODY(empty_member,tc) { (void)tc;happy(false,EMPTY); }

ATF_TC_WITHOUT_HEAD(zero_sources);
ATF_TC_BODY(zero_sources,tc) { (void)tc;happy(false,ZERO); }

ATF_TC_WITHOUT_HEAD(maximum);
ATF_TC_BODY(maximum,tc) { (void)tc;happy(false,MAXIMUM); }

ATF_TC_WITHOUT_HEAD(async_maximum);
ATF_TC_BODY(async_maximum,tc) { (void)tc;happy(true,MAXIMUM); }

ATF_TC_WITHOUT_HEAD(metadata_in_source);
ATF_TC_BODY(metadata_in_source,tc) { (void)tc;happy(false,METADATA); }

ATF_TC_WITHOUT_HEAD(vector_in_source);
ATF_TC_BODY(vector_in_source,tc) { (void)tc;happy(false,VECTOR); }

ATF_TC_WITHOUT_HEAD(metadata_fault_retry);
ATF_TC_BODY(metadata_fault_retry,tc) { (void)tc;rejected(0); }

ATF_TC_WITHOUT_HEAD(partial_fd_capture_retry);
ATF_TC_BODY(partial_fd_capture_retry,tc) { (void)tc;rejected(1); }

ATF_TC_WITHOUT_HEAD(unaligned_second_retry);
ATF_TC_BODY(unaligned_second_retry,tc) { (void)tc;rejected(2); }

ATF_TC_WITHOUT_HEAD(unreadable_second_retry);
ATF_TC_BODY(unreadable_second_retry,tc) { (void)tc;rejected(3); }

ATF_TC_WITHOUT_HEAD(original_reply_limit);
ATF_TC_BODY(original_reply_limit,tc) { (void)tc;rejected(4); }

ATF_TC_WITHOUT_HEAD(data_only_rejected);
ATF_TC_BODY(data_only_rejected,tc) { (void)tc;rejected(5); }

ATF_TC_WITHOUT_HEAD(async_data_only_rejected);
ATF_TC_BODY(async_data_only_rejected,tc) { (void)tc;rejected(6); }

ATF_TC_WITHOUT_HEAD(capsicum_preserves);
ATF_TC_BODY(capsicum_preserves,tc) { (void)tc;rejected(7); }

ATF_TC_WITHOUT_HEAD(duplicate_source_retry);
ATF_TC_BODY(duplicate_source_retry,tc) { (void)tc;rejected(8); }

ATF_TC_WITHOUT_HEAD(wired_second_retry);
ATF_TC_BODY(wired_second_retry,tc) { (void)tc;rejected(9); }

ATF_TC_WITHOUT_HEAD(subrange_retry);
ATF_TC_BODY(subrange_retry,tc) { (void)tc;rejected(10); }

ATF_TC_WITHOUT_HEAD(aggregate_limit_retry);
ATF_TC_BODY(aggregate_limit_retry,tc) { (void)tc;rejected(11); }

ATF_TC_WITHOUT_HEAD(cancel_preserves_sources);
ATF_TC_BODY(cancel_preserves_sources,tc) { (void)tc;terminal(0); }

ATF_TC_WITHOUT_HEAD(completion_close_preserves);
ATF_TC_BODY(completion_close_preserves,tc) { (void)tc;terminal(1); }

ATF_TC_WITHOUT_HEAD(completion_close_discards);
ATF_TC_BODY(completion_close_discards,tc) { (void)tc;terminal(2); }

ATF_TC_WITHOUT_HEAD(sender_fd_limit);
ATF_TC_BODY(sender_fd_limit,tc) { (void)tc;fd_limit(); }

ATF_TC_WITHOUT_HEAD(sender_exit);
ATF_TC_BODY(sender_exit,tc) { (void)tc;sender_exit(); }

ATF_TC_WITHOUT_HEAD(alias_single_winner);
ATF_TC_BODY(alias_single_winner,tc) { (void)tc;alias_race(); }

ATF_TC_WITHOUT_HEAD(sync_forward_chain);
ATF_TC_BODY(sync_forward_chain,tc) { (void)tc;forward_case(false); }

ATF_TC_WITHOUT_HEAD(async_forward_chain);
ATF_TC_BODY(async_forward_chain,tc) { (void)tc;forward_case(true); }

ATF_TC_WITHOUT_HEAD(exported_callback);
ATF_TC_BODY(exported_callback,tc) { (void)tc;exported_case(); }

ATF_TC_WITHOUT_HEAD(raw_readonly_record);
ATF_TC_BODY(raw_readonly_record,tc) { (void)tc;raw_case(0); }

ATF_TC_WITHOUT_HEAD(raw_record_in_source);
ATF_TC_BODY(raw_record_in_source,tc) { (void)tc;raw_case(1); }

ATF_TC_WITHOUT_HEAD(raw_vector_in_source);
ATF_TC_BODY(raw_vector_in_source,tc) { (void)tc;raw_case(2); }

ATF_TC_WITHOUT_HEAD(raw_validation_retry);
ATF_TC_BODY(raw_validation_retry,tc) { (void)tc;raw_validation(); }

ATF_TC_WITHOUT_HEAD(vfork_preserves);
ATF_TC_BODY(vfork_preserves,tc) { (void)tc;vfork_case(); }

ATF_TC_WITHOUT_HEAD(async_retained_retry);
ATF_TC_BODY(async_retained_retry,tc) { (void)tc;retained_retry(); }

ATF_TC_WITHOUT_HEAD(zero_data_only);
ATF_TC_BODY(zero_data_only,tc) { (void)tc;zero_data_only(); }

ATF_TC_WITHOUT_HEAD(public_validation);
ATF_TC_BODY(public_validation,tc) { (void)tc;validation(); }

ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp,sync_normal);
    ATF_TP_ADD_TC(tp,sync_copy);
    ATF_TP_ADD_TC(tp,sync_move);
    ATF_TP_ADD_TC(tp,sync_mixed);
    ATF_TP_ADD_TC(tp,sync_mapped_reply);
    ATF_TP_ADD_TC(tp,async_normal);
    ATF_TP_ADD_TC(tp,async_copy);
    ATF_TP_ADD_TC(tp,async_move);
    ATF_TP_ADD_TC(tp,async_mixed);
    ATF_TP_ADD_TC(tp,revoke_preserves_reply);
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
    ATF_TP_ADD_TC(tp,original_reply_limit);
    ATF_TP_ADD_TC(tp,data_only_rejected);
    ATF_TP_ADD_TC(tp,async_data_only_rejected);
    ATF_TP_ADD_TC(tp,capsicum_preserves);
    ATF_TP_ADD_TC(tp,duplicate_source_retry);
    ATF_TP_ADD_TC(tp,wired_second_retry);
    ATF_TP_ADD_TC(tp,subrange_retry);
    ATF_TP_ADD_TC(tp,aggregate_limit_retry);
    ATF_TP_ADD_TC(tp,cancel_preserves_sources);
    ATF_TP_ADD_TC(tp,completion_close_preserves);
    ATF_TP_ADD_TC(tp,completion_close_discards);
    ATF_TP_ADD_TC(tp,sender_fd_limit);
    ATF_TP_ADD_TC(tp,sender_exit);
    ATF_TP_ADD_TC(tp,alias_single_winner);
    ATF_TP_ADD_TC(tp,sync_forward_chain);
    ATF_TP_ADD_TC(tp,async_forward_chain);
    ATF_TP_ADD_TC(tp,exported_callback);
    ATF_TP_ADD_TC(tp,raw_readonly_record);
    ATF_TP_ADD_TC(tp,raw_record_in_source);
    ATF_TP_ADD_TC(tp,raw_vector_in_source);
    ATF_TP_ADD_TC(tp,raw_validation_retry);
    ATF_TP_ADD_TC(tp,vfork_preserves);
    ATF_TP_ADD_TC(tp,async_retained_retry);
    ATF_TP_ADD_TC(tp,zero_data_only);
    ATF_TP_ADD_TC(tp,public_validation);
    return atf_no_error();
}
