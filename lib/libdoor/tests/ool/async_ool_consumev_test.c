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



struct result {unsigned calls;int status;uint64_t id;uint_t descriptors;};
static void completed(uint64_t id,int status,const void *data,size_t size,door_desc_t *fds,uint_t count,void *cookie) {
    struct result *r=cookie;ATF_REQUIRE(id!=0);if(status==0)ATF_REQUIRE(size==2&&!memcmp(data,"ok",2));
    for(uint_t n=0;n<count;n++){ATF_REQUIRE(fcntl(fds[n].d_descriptor,F_GETFD)>=0);close(fds[n].d_descriptor);}
    r->calls++;r->status=status;r->id=id;r->descriptors=count;
}
static void collect(door_async_t *ctx,struct result *r) {
    while(r->calls==0){int n=door_async_dispatch(ctx,16);ATF_REQUIRE_MSG(n>=0,"dispatch errno=%d",errno);if(r->calls)break;
        struct pollfd p={.fd=door_async_poll_fd(ctx),.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);}
    ATF_REQUIRE(r->calls==1);
}
static int service(void){alarm(30);int fd=door_receive_create_desc(DOOR_ALLOW_FORWARD);ATF_REQUIRE(fd>=0);return fd;}
static door_async_t *context(int fd,size_t limit){door_async_t *ctx;ATF_REQUIRE(door_async_open_poll(fd,limit,&ctx)==0);return ctx;}
static void finish(int fd,door_async_t *ctx,bool revoked){if(ctx)ATF_REQUIRE(door_async_close(ctx)==0);if(!revoked)ATF_REQUIRE(door_revoke(fd)==0);close(fd);}
struct vector { struct area areas[16];door_ool_source_t sources[16];uint_t count; };
static void init(struct vector *v,uint_t count)
{
    memset(v,0,sizeof(*v));v->count=count;
    for(uint_t i=0;i<count;i++) { v->areas[i]=area(2);memset(v->areas[i].data,0x51+i,v->areas[i].size);v->sources[i]=(door_ool_source_t){v->areas[i].data,v->areas[i].size}; }
}
static void cleanup(struct vector *v) { for(uint_t i=0;i<v->count;i++) { destroy(v->areas[i]); } }
static void removed(struct vector *v) { for(uint_t i=0;i<v->count;i++) { if(v->sources[i].dos_size)missing(v->areas[i].data); } }
static int submit(door_async_t *ctx,struct vector *v,const door_desc_t *fds,uint_t count,struct result *result,uint64_t *id)
{
    return door_async_submit_ool_consumev(ctx,"meta",4,v->sources,v->count,fds,count,completed,result,id);
}
enum scenario { NORMAL,COPY,MOVE,CAPACITY,DATA_FAULT,FD_FAULT,CANCEL_PENDING,CANCEL_ACTIVE,
    REVOKE_PENDING,LAST_REPLY,AFTER_REVOKE,REPLY_FD,CLOSE_COMPLETION,MAXIMUM,ZERO,EMPTY,METADATA,VECTOR };
static void exercise(enum scenario mode)
{
    int fd=service(),payload=-1;door_async_t *ctx=context(fd,4);struct vector v;init(&v,mode==MAXIMUM?16:mode==ZERO?0:2);
    struct result result={0};uint64_t id=0;door_desc_t extra;
    if(mode==COPY||mode==MOVE) { payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);extra=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|(mode==MOVE?DOOR_RELEASE:0),.d_descriptor=payload}; }
    if(mode==EMPTY)v.sources[1]=(door_ool_source_t){NULL,0};
    int rc;
    if(mode==METADATA) { memcpy(v.areas[0].data,"meta",4);rc=door_async_submit_ool_consumev(ctx,v.areas[0].data,4,v.sources,v.count,NULL,0,completed,&result,&id); }
    else if(mode==VECTOR) { memcpy(v.areas[0].data,v.sources,2*sizeof(v.sources[0]));rc=door_async_submit_ool_consumev(ctx,"meta",4,(const void *)v.areas[0].data,2,NULL,0,completed,&result,&id); }
    else rc=submit(ctx,&v,payload>=0?&extra:NULL,payload>=0?1:0,&result,&id);
    ATF_REQUIRE_MSG(rc==0&&id!=0,"submit=%d errno=%d",rc,errno);removed(&v);
    if(mode==MOVE) { ATF_REQUIRE_ERRNO(EBADF,fcntl(payload,F_GETFD)==-1); }
    if(mode==CANCEL_PENDING||mode==REVOKE_PENDING||mode==CLOSE_COMPLETION) {
        if(mode==CANCEL_PENDING) { ATF_REQUIRE(door_async_cancel(ctx,id)==0); }
        else if(mode==REVOKE_PENDING) { ATF_REQUIRE(door_revoke(fd)==0); }
        else { ATF_REQUIRE(door_async_close(ctx)==0);ctx=NULL; }
        if(ctx)collect(ctx,&result);
        ATF_REQUIRE(result.calls==1&&result.status==(mode==REVOKE_PENDING?EBADF:ECANCELED));
        cleanup(&v);finish(fd,ctx,mode==REVOKE_PENDING);return;
    }
    char data[16];door_received_t request;door_desc_t fds[17];uint_t count;
    if(mode==CAPACITY) { ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(fd,data,sizeof(data),&request,NULL,0,&count,0)==-1);ATF_REQUIRE(count==2); }
    if(mode==DATA_FAULT) { ATF_REQUIRE_ERRNO(EFAULT,door_receive_desc(fd,(void *)1,sizeof(data),&request,fds,17,&count,0)==-1); }
    if(mode==FD_FAULT) {
        struct door_ioc_receive_desc raw={.dird_receive={.direc_version=DOOR_ABI_VERSION,.direc_ptr=(uintptr_t)data,.direc_capacity=sizeof(data)},.dird_desc_ptr=1,.dird_capacity=17};
        ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_RECEIVE_DESC,fd,(long)(uintptr_t)&raw,0,0,0)==-1);
    }
    ATF_REQUIRE(door_receive_desc(fd,data,sizeof(data),&request,fds,17,&count,0)==0);
    ATF_REQUIRE(count==v.count+(payload>=0)&&request.dr_reply_fd>=0&&request.dr_size==4&&!memcmp(data,"meta",4));
    for(uint_t i=0;i<v.count;i++) {
        if((mode==METADATA||mode==VECTOR)&&i==0) {
            door_ool_t view;ATF_REQUIRE(door_ool_map(fds[i].d_descriptor,&view)==0);
            if(mode==METADATA) { ATF_REQUIRE(!memcmp(view.dol_addr,"meta",4)); }
            else { ATF_REQUIRE(!memcmp(view.dol_addr,v.sources,2*sizeof(v.sources[0]))); }
            ATF_REQUIRE(door_ool_release(&view)==0);
        } else { check(fds[i].d_descriptor,v.sources[i].dos_size,(unsigned char)(0x51+i)); }
    }
    for(uint_t i=0;i<count;i++) { close(fds[i].d_descriptor); }
    if(mode==CANCEL_ACTIVE) { ATF_REQUIRE(door_async_cancel(ctx,id)==0); }
    if(mode==AFTER_REVOKE) { ATF_REQUIRE(door_revoke(fd)==0); }
    if(mode==REPLY_FD) {
        int reply=open("/dev/null",O_RDONLY);ATF_REQUIRE(reply>=0);door_desc_t desc={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=reply};
        ATF_REQUIRE(door_reply_send_fds(request.dr_reply_fd,0,"ok",2,&desc,1)==0);close(reply);
    } else if(mode!=LAST_REPLY&&mode!=CANCEL_ACTIVE) { ATF_REQUIRE(door_reply_send(request.dr_reply_fd,0,"ok",2)==0); }
    close(request.dr_reply_fd);collect(ctx,&result);ATF_REQUIRE(result.id==id);
    ATF_REQUIRE(result.status==(mode==CANCEL_ACTIVE?ECANCELED:mode==LAST_REPLY?ECONNRESET:0));
    ATF_REQUIRE(result.descriptors==(mode==REPLY_FD?1U:0U));
    if(mode==COPY) { ATF_REQUIRE(fcntl(payload,F_GETFD)>=0);close(payload); }
    cleanup(&v);finish(fd,ctx,mode==AFTER_REVOKE);
}
static void rejected(unsigned mode)
{
    int fd=service(),expected=EINVAL,payload=-1;door_async_t *ctx=context(fd,1);struct vector v;init(&v,2);
    struct result result={0};uint64_t id=99;door_desc_t fds[2];
    if(mode==0) { ATF_REQUIRE(door_setparam(fd,DOOR_PARAM_DESC_MAX,1)==0);expected=ENFILE; }
    if(mode==1)expected=EFAULT;
    if(mode==2) {
        payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);fds[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=payload};
        fds[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=65535};expected=EBADF;
    }
    if(mode==3) { ATF_REQUIRE(mprotect(v.areas[1].data,v.areas[1].size,PROT_NONE)==0);expected=ENOTSUP; }
    if(mode==4) { ATF_REQUIRE(door_revoke(fd)==0);expected=EBADF; }
    if(mode==5) { v.sources[1].dos_addr=(char *)v.sources[1].dos_addr+1;v.sources[1].dos_size--; }
    if(mode==6)v.sources[1]=v.sources[0];
    if(mode==7) { ATF_REQUIRE(mlock(v.areas[1].data,v.areas[1].size)==0);expected=ENOTSUP; }
    if(mode==8) { v.sources[1].dos_addr=(char *)v.sources[1].dos_addr+v.areas[1].page;v.sources[1].dos_size=v.areas[1].page;expected=ENOTSUP; }
    if(mode==9) { v.sources[0].dos_size=DOOR_OOL_MAX_SIZE;v.sources[1].dos_size=DOOR_OOL_MAX_SIZE;expected=EMSGSIZE; }
    int rc=mode==1?door_async_submit_ool_consumev(ctx,(void *)1,4,v.sources,2,NULL,0,completed,&result,&id):submit(ctx,&v,mode==2?fds:NULL,mode==2?2:0,&result,&id);
    ATF_REQUIRE_MSG(rc==-1&&errno==expected&&id==0,"mode=%u result=%d errno=%d expected=%d id=%ju",mode,rc,errno,expected,(uintmax_t)id);
    if(mode==3) { ATF_REQUIRE(mprotect(v.areas[1].data,v.areas[1].size,PROT_READ|PROT_WRITE)==0); }
    if(mode==7) { ATF_REQUIRE(munlock(v.areas[1].data,v.areas[1].size)==0); }
    ATF_REQUIRE(v.areas[0].data[0]==0x51&&v.areas[1].data[0]==0x52&&result.calls==0);
    if(payload>=0) { ATF_REQUIRE(fcntl(payload,F_GETFD)>=0);close(payload); }
    if(mode==0) { ATF_REQUIRE(door_setparam(fd,DOOR_PARAM_DESC_MAX,16)==0);ATF_REQUIRE(submit(ctx,&v,NULL,0,&result,&id)==0);removed(&v);ATF_REQUIRE(door_async_cancel(ctx,id)==0);collect(ctx,&result);ATF_REQUIRE(result.status==ECANCELED); }
    cleanup(&v);finish(fd,ctx,mode==4);
}
static void callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    bool forwarded=*(const bool *)cookie;
    if(count!=2||size!=4||memcmp(data,"meta",4))_exit(41);
    for(uint_t i=0;i<2;i++) {
        int flags=fcntl(fds[i].d_descriptor,F_GETFD);door_ool_t view;
        if(flags<0||((flags&FD_CLOEXEC)!=0)!=forwarded)_exit(42);
        if(door_ool_map(fds[i].d_descriptor,&view)!=0||view.dol_size!=2*(size_t)getpagesize())_exit(43);
        if(((const unsigned char *)view.dol_addr)[0]!=0x51+i||((const unsigned char *)view.dol_addr)[view.dol_size-1]!=0x51+i)_exit(44);
        if(door_ool_release(&view)!=0)_exit(45);
        close(fds[i].d_descriptor);
    }
    char reply[]="ok";(void)door_return(reply,2,NULL,0);
}
static void relay(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    int target=*(int *)cookie;if(count!=2)_exit(51);door_forward_resource_t resources[2];
    for(uint_t i=0;i<2;i++) { resources[i]=(door_forward_resource_t){fds[i].d_descriptor,DOOR_FORWARD_RESOURCE_OOL}; }
    if(door_forward_resources(target,data,size,resources,2)!=0)_exit(52);
    for(uint_t i=0;i<2;i++) { close(fds[i].d_descriptor); }
}
static void callback_case(bool forward)
{
    alarm(30);int backend=door_create(callback,&forward,DOOR_ALLOW_FORWARD);ATF_REQUIRE(backend>=0);int first=backend,second=-1;
    if(forward) { second=door_create(relay,&backend,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);first=door_create(relay,&second,DOOR_ALLOW_FORWARD);ATF_REQUIRE(first>=0); }
    door_async_t *ctx=context(first,4);struct vector v;init(&v,2);struct result result={0};uint64_t id=99;
    ATF_REQUIRE(submit(ctx,&v,NULL,0,&result,&id)==0);collect(ctx,&result);ATF_REQUIRE(result.status==0&&result.id==id);
    cleanup(&v);finish(first,ctx,false);
    if(forward) { ATF_REQUIRE(door_revoke(second)==0);close(second);ATF_REQUIRE(door_revoke(backend)==0);close(backend); }
}
static void limit_case(bool queue)
{
    int fd=service();door_async_t *ctx=context(fd,1);struct vector a,b;init(&a,2);init(&b,2);struct result first={0},second={0};uint64_t id=0,id2=99;
    if(queue) {
        unsigned queued=0;
        for(;;) { int cap=door_send_once_create(fd,0);ATF_REQUIRE(cap>=0);int rc=door_send_once_send(cap,NULL,0),error=errno;close(cap);if(rc==-1) { ATF_REQUIRE(error==EAGAIN);break; }ATF_REQUIRE(++queued<=8192); }
    } else { ATF_REQUIRE(submit(ctx,&a,NULL,0,&first,&id)==0);removed(&a); }
    ATF_REQUIRE_ERRNO(EAGAIN,submit(ctx,&b,NULL,0,&second,&id2)==-1);
    ATF_REQUIRE(!id2&&!second.calls&&b.areas[0].data[0]==0x51&&b.areas[1].data[0]==0x52);
    if(!queue) { ATF_REQUIRE(door_async_cancel(ctx,id)==0);collect(ctx,&first); }
    cleanup(&a);cleanup(&b);finish(fd,ctx,false);
}
static void fd_limit(void)
{
    int fd=service();door_async_t *ctx=context(fd,4);struct vector v;init(&v,2);struct result result={0};uint64_t id;
    struct rlimit saved,limit;int files[128],used=0;
    ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);limit=saved;if(limit.rlim_cur>64)limit.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limit)==0);
    while(used<128) { int n=open("/dev/null",O_RDONLY);if(n<0)break;files[used++]=n; }ATF_REQUIRE(used<128&&errno==EMFILE);
    int rc=submit(ctx,&v,NULL,0,&result,&id),error=errno;
    while(used) { close(files[--used]); }ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);
    ATF_REQUIRE_MSG(rc==0,"submit errno=%d",error);removed(&v);ATF_REQUIRE(door_async_cancel(ctx,id)==0);collect(ctx,&result);ATF_REQUIRE(result.status==ECANCELED);
    cleanup(&v);finish(fd,ctx,false);
}
static void cross_process(void)
{
    int fd=service();pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0) {
        door_async_t *ctx=context(fd,4);struct vector v;init(&v,2);struct result result={0};uint64_t id;
        ATF_REQUIRE(submit(ctx,&v,NULL,0,&result,&id)==0);removed(&v);collect(ctx,&result);ATF_REQUIRE(result.status==0&&result.id==id);
        cleanup(&v);ATF_REQUIRE(door_async_close(ctx)==0);_exit(0);
    }
    door_received_t request;door_desc_t fds[2];uint_t count;char data[16];
    ATF_REQUIRE(door_receive_desc(fd,data,sizeof(data),&request,fds,2,&count,0)==0&&count==2&&request.dr_cred.dc_pid==child);
    for(uint_t i=0;i<2;i++) { check(fds[i].d_descriptor,2*(size_t)getpagesize(),(unsigned char)(0x51+i));close(fds[i].d_descriptor); }
    ATF_REQUIRE(door_reply_send(request.dr_reply_fd,0,"ok",2)==0);close(request.dr_reply_fd);wait_ok(child);finish(fd,NULL,false);
}
static void validation(void)
{
    struct vector v;init(&v,2);struct result result={0};uint64_t id=99;
    ATF_REQUIRE_ERRNO(EINVAL,submit(NULL,&v,NULL,0,&result,&id)==-1);ATF_REQUIRE(id==0);
    uint64_t *inside=(void *)v.areas[1].data;
    ATF_REQUIRE_ERRNO(EINVAL,submit(NULL,&v,NULL,0,&result,inside)==-1);
    ATF_REQUIRE_ERRNO(E2BIG,door_async_submit_ool_consumev(NULL,"meta",4,v.sources,17,NULL,0,completed,&result,&id)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_async_submit_ool_consumev(NULL,"meta",4,NULL,2,NULL,0,completed,&result,&id)==-1);
    ATF_REQUIRE(v.areas[0].data[0]==0x51&&v.areas[1].data[0]==0x52);cleanup(&v);
}
struct callback_result {pthread_mutex_t mutex;pthread_cond_t wake;struct result result;};
static void completed_worker(uint64_t id,int status,const void *data,size_t size,door_desc_t *fds,uint_t count,void *cookie)
{
    struct callback_result *r=cookie;ATF_REQUIRE(pthread_mutex_lock(&r->mutex)==0);completed(id,status,data,size,fds,count,&r->result);
    ATF_REQUIRE(pthread_cond_signal(&r->wake)==0);ATF_REQUIRE(pthread_mutex_unlock(&r->mutex)==0);
}
static void worker_mode(void)
{
    alarm(30);bool forward=false;int fd=door_create(callback,&forward,0);ATF_REQUIRE(fd>=0);door_async_t *ctx;
    ATF_REQUIRE(door_async_open(fd,4,&ctx)==0);struct vector v;init(&v,2);
    struct callback_result r={.mutex=PTHREAD_MUTEX_INITIALIZER,.wake=PTHREAD_COND_INITIALIZER};uint64_t id;
    ATF_REQUIRE(door_async_submit_ool_consumev(ctx,"meta",4,v.sources,2,NULL,0,completed_worker,&r,&id)==0);
    ATF_REQUIRE(pthread_mutex_lock(&r.mutex)==0);
    while(!r.result.calls) { ATF_REQUIRE(pthread_cond_wait(&r.wake,&r.mutex)==0); }
    ATF_REQUIRE(r.result.calls==1&&r.result.status==0&&r.result.id==id);ATF_REQUIRE(pthread_mutex_unlock(&r.mutex)==0);
    ATF_REQUIRE(door_async_close(ctx)==0);ATF_REQUIRE(pthread_cond_destroy(&r.wake)==0);ATF_REQUIRE(pthread_mutex_destroy(&r.mutex)==0);
    cleanup(&v);finish(fd,NULL,false);
}

static int raw_completion(void){
    int fd=(int)raw_op(DOOR_SC_CREATE,DOOR_ONEWAY|DOOR_PRIVATE|DOOR_NO_DEPLETION_CB,
        0,DOOR_CREATE_F_COMPLETION,0,0);
    ATF_REQUIRE_MSG(fd>=0,"completion create errno=%d",errno);return fd;
}
static void raw_completion_close(int fd){ATF_REQUIRE(door_revoke(fd)==0);close(fd);}
static void raw_collect(int fd,uint64_t id,int status){
    struct kevent event;struct timespec timeout={10,0},now={0,0};
    int queue=kqueue();ATF_REQUIRE(queue>=0);
    /* Completion endpoints expose queue readiness through EVFILT_READ.
     * Their generic poll operation does not report pending-queue state. */
    EV_SET(&event,fd,EVFILT_READ,EV_ADD,0,0,NULL);
    ATF_REQUIRE(kevent(queue,&event,1,NULL,0,NULL)==0);
    ATF_REQUIRE(kevent(queue,NULL,0,&event,1,&timeout)==1);
    ATF_REQUIRE(event.ident==(uintptr_t)fd&&event.filter==EVFILT_READ&&
        (event.flags&(EV_ERROR|EV_EOF))==0);
    struct door_async_completion result;ssize_t n=read(fd,&result,sizeof(result));
    ATF_REQUIRE_MSG(n==(ssize_t)sizeof(result),"completion read=%zd errno=%d",n,errno);
    ATF_REQUIRE(result.dac_version==DOOR_ABI_VERSION&&result.dac_call_id==id&&result.dac_status==status&&result.dac_data_size==0);
    /* The next read releases the held event and also detects a duplicate. */
    ATF_REQUIRE_ERRNO(EAGAIN,read(fd,&result,sizeof(result))==-1);
    ATF_REQUIRE(kevent(queue,NULL,0,&event,1,&now)==0);
    ATF_REQUIRE(close(queue)==0);
}

static struct door_ioc_async_call_oolv raw_record(struct vector *v,int completion,uint64_t id,struct door_ool_range *ranges)
{
    for(uint_t i=0;i<v->count;i++) { ranges[i]=(struct door_ool_range){(uintptr_t)v->sources[i].dos_addr,v->sources[i].dos_size}; }
    return (struct door_ioc_async_call_oolv){.diacov_message={.diacd_call={.diac_version=DOOR_ABI_VERSION,.diac_call_id=id,.diac_completion_fd=completion}},.diacov_ranges=(uintptr_t)ranges,.diacov_count=v->count};
}
static long raw_submit_ool(int fd,struct door_ioc_async_call_oolv *arg)
{
    return raw_op(DOOR_SC_ASYNC_CALL_OOL_CONSUMEV,fd,(long)(uintptr_t)arg,0,0,0);
}
static void raw_case(unsigned mode)
{
    int fd=service(),completion=raw_completion();struct vector v;init(&v,2);struct door_ool_range ranges[2];
    struct door_ioc_async_call_oolv *arg=mode==1?(void *)v.areas[0].data:mmap(NULL,v.areas[0].page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
    ATF_REQUIRE(arg!=MAP_FAILED);*arg=raw_record(&v,completion,77,ranges);
    if(mode==2) { memcpy(v.areas[0].data,ranges,sizeof(ranges));arg->diacov_ranges=(uintptr_t)v.areas[0].data; }
    if(mode==0) { ATF_REQUIRE(mprotect(arg,v.areas[0].page,PROT_READ)==0); }
    long rc=raw_submit_ool(fd,arg);ATF_REQUIRE_MSG(rc==0,"raw submit=%ld errno=%d",rc,errno);removed(&v);
    door_received_t request;door_desc_t fds[2];uint_t count;
    ATF_REQUIRE(door_receive_desc(fd,NULL,0,&request,fds,2,&count,0)==0&&count==2);
    for(uint_t i=0;i<2;i++) { size_t size;ATF_REQUIRE(door_ool_size(fds[i].d_descriptor,&size)==0&&size==v.areas[i].size);close(fds[i].d_descriptor); }
    close(request.dr_reply_fd);raw_collect(completion,77,ECONNRESET);
    if(mode!=1) { ATF_REQUIRE(munmap(arg,v.areas[0].page)==0); }
    cleanup(&v);finish(fd,NULL,false);raw_completion_close(completion);
}
struct raw_job { int fd,error;long result;struct door_ioc_async_call_oolv arg; };
static void *raw_thread(void *p) { struct raw_job *j=p;j->result=raw_submit_ool(j->fd,&j->arg);j->error=errno;return NULL; }
static void duplicate(bool race)
{
    int fd=service(),completion=raw_completion();struct vector v[2];init(&v[0],2);init(&v[1],2);struct door_ool_range ranges[2][2];struct raw_job jobs[2];pthread_t threads[2];
    for(unsigned i=0;i<2;i++) { jobs[i]=(struct raw_job){.fd=fd,.arg=raw_record(&v[i],completion,77,ranges[i])}; }
    if(race) {
        for(unsigned i=0;i<2;i++) { ATF_REQUIRE(pthread_create(&threads[i],NULL,raw_thread,&jobs[i])==0); }
        for(unsigned i=0;i<2;i++) { ATF_REQUIRE(pthread_join(threads[i],NULL)==0); }
    } else { raw_thread(&jobs[0]);raw_thread(&jobs[1]); }
    ATF_REQUIRE_MSG((jobs[0].result==0)!=(jobs[1].result==0),"first=%ld/%d second=%ld/%d",jobs[0].result,jobs[0].error,jobs[1].result,jobs[1].error);
    for(unsigned i=0;i<2;i++) {
        if(jobs[i].result==0) { removed(&v[i]); }
        else { ATF_REQUIRE(jobs[i].result==-1&&jobs[i].error==EEXIST&&v[i].areas[0].data[0]==0x51&&v[i].areas[1].data[0]==0x52); }
        cleanup(&v[i]);
    }
    ATF_REQUIRE(door_revoke(fd)==0);raw_collect(completion,77,EBADF);finish(fd,NULL,true);raw_completion_close(completion);
}
static void raw_validation(void)
{
    int fd=service(),completion=raw_completion();struct vector v;init(&v,2);struct door_ool_range ranges[2];struct door_ioc_async_call_oolv arg=raw_record(&v,completion,77,ranges);
    arg.diacov_reserved=1;ATF_REQUIRE_ERRNO(EINVAL,raw_submit_ool(fd,&arg)==-1);arg.diacov_reserved=0;
    arg.diacov_count=17;ATF_REQUIRE_ERRNO(E2BIG,raw_submit_ool(fd,&arg)==-1);arg.diacov_count=2;
    arg.diacov_ranges=1;ATF_REQUIRE_ERRNO(EFAULT,raw_submit_ool(fd,&arg)==-1);arg.diacov_ranges=(uintptr_t)ranges;
    ATF_REQUIRE(v.areas[0].data[0]==0x51&&v.areas[1].data[0]==0x52);
    ATF_REQUIRE(raw_submit_ool(fd,&arg)==0);removed(&v);ATF_REQUIRE(door_revoke(fd)==0);raw_collect(completion,77,EBADF);
    cleanup(&v);finish(fd,NULL,true);raw_completion_close(completion);
}
static void vfork_case(void)
{
    int fd=service(),completion=raw_completion();struct vector v;init(&v,2);struct door_ool_range ranges[2];struct door_ioc_async_call_oolv arg=raw_record(&v,completion,77,ranges);
    pid_t child=vfork();if(child==0) { long rc=raw_submit_ool(fd,&arg);_exit(rc==-1&&errno==EBUSY?0:61); }
    ATF_REQUIRE(child>0);wait_ok(child);ATF_REQUIRE(v.areas[0].data[0]==0x51&&v.areas[1].data[0]==0x52);
    cleanup(&v);finish(fd,NULL,false);raw_completion_close(completion);
}

ATF_TC_WITHOUT_HEAD(manual_success);
ATF_TC_BODY(manual_success,tc) { (void)tc;exercise(NORMAL); }

ATF_TC_WITHOUT_HEAD(extra_copy);
ATF_TC_BODY(extra_copy,tc) { (void)tc;exercise(COPY); }

ATF_TC_WITHOUT_HEAD(extra_move);
ATF_TC_BODY(extra_move,tc) { (void)tc;exercise(MOVE); }

ATF_TC_WITHOUT_HEAD(receive_capacity_retry);
ATF_TC_BODY(receive_capacity_retry,tc) { (void)tc;exercise(CAPACITY); }

ATF_TC_WITHOUT_HEAD(receive_data_fault_retry);
ATF_TC_BODY(receive_data_fault_retry,tc) { (void)tc;exercise(DATA_FAULT); }

ATF_TC_WITHOUT_HEAD(receive_descriptor_fault_retry);
ATF_TC_BODY(receive_descriptor_fault_retry,tc) { (void)tc;exercise(FD_FAULT); }

ATF_TC_WITHOUT_HEAD(cancel_pending);
ATF_TC_BODY(cancel_pending,tc) { (void)tc;exercise(CANCEL_PENDING); }

ATF_TC_WITHOUT_HEAD(cancel_after_receive);
ATF_TC_BODY(cancel_after_receive,tc) { (void)tc;exercise(CANCEL_ACTIVE); }

ATF_TC_WITHOUT_HEAD(revoke_pending);
ATF_TC_BODY(revoke_pending,tc) { (void)tc;exercise(REVOKE_PENDING); }

ATF_TC_WITHOUT_HEAD(last_reply_close);
ATF_TC_BODY(last_reply_close,tc) { (void)tc;exercise(LAST_REPLY); }

ATF_TC_WITHOUT_HEAD(reply_after_revoke);
ATF_TC_BODY(reply_after_revoke,tc) { (void)tc;exercise(AFTER_REVOKE); }

ATF_TC_WITHOUT_HEAD(resource_reply);
ATF_TC_BODY(resource_reply,tc) { (void)tc;exercise(REPLY_FD); }

ATF_TC_WITHOUT_HEAD(close_completion);
ATF_TC_BODY(close_completion,tc) { (void)tc;exercise(CLOSE_COMPLETION); }

ATF_TC_WITHOUT_HEAD(maximum);
ATF_TC_BODY(maximum,tc) { (void)tc;exercise(MAXIMUM); }

ATF_TC_WITHOUT_HEAD(zero_sources);
ATF_TC_BODY(zero_sources,tc) { (void)tc;exercise(ZERO); }

ATF_TC_WITHOUT_HEAD(empty_member);
ATF_TC_BODY(empty_member,tc) { (void)tc;exercise(EMPTY); }

ATF_TC_WITHOUT_HEAD(metadata_in_source);
ATF_TC_BODY(metadata_in_source,tc) { (void)tc;exercise(METADATA); }

ATF_TC_WITHOUT_HEAD(vector_in_source);
ATF_TC_BODY(vector_in_source,tc) { (void)tc;exercise(VECTOR); }

ATF_TC_WITHOUT_HEAD(limit_retry);
ATF_TC_BODY(limit_retry,tc) { (void)tc;rejected(0); }

ATF_TC_WITHOUT_HEAD(metadata_fault);
ATF_TC_BODY(metadata_fault,tc) { (void)tc;rejected(1); }

ATF_TC_WITHOUT_HEAD(partial_fd_capture);
ATF_TC_BODY(partial_fd_capture,tc) { (void)tc;rejected(2); }

ATF_TC_WITHOUT_HEAD(ineligible_second);
ATF_TC_BODY(ineligible_second,tc) { (void)tc;rejected(3); }

ATF_TC_WITHOUT_HEAD(dead_endpoint);
ATF_TC_BODY(dead_endpoint,tc) { (void)tc;rejected(4); }

ATF_TC_WITHOUT_HEAD(unaligned_second);
ATF_TC_BODY(unaligned_second,tc) { (void)tc;rejected(5); }

ATF_TC_WITHOUT_HEAD(duplicate_source);
ATF_TC_BODY(duplicate_source,tc) { (void)tc;rejected(6); }

ATF_TC_WITHOUT_HEAD(wired_second);
ATF_TC_BODY(wired_second,tc) { (void)tc;rejected(7); }

ATF_TC_WITHOUT_HEAD(subrange_rejected);
ATF_TC_BODY(subrange_rejected,tc) { (void)tc;rejected(8); }

ATF_TC_WITHOUT_HEAD(aggregate_limit);
ATF_TC_BODY(aggregate_limit,tc) { (void)tc;rejected(9); }

ATF_TC_WITHOUT_HEAD(callback_success);
ATF_TC_BODY(callback_success,tc) { (void)tc;callback_case(false); }

ATF_TC_WITHOUT_HEAD(forward_chain);
ATF_TC_BODY(forward_chain,tc) { (void)tc;callback_case(true); }

ATF_TC_WITHOUT_HEAD(context_limit);
ATF_TC_BODY(context_limit,tc) { (void)tc;limit_case(false); }

ATF_TC_WITHOUT_HEAD(full_queue);
ATF_TC_BODY(full_queue,tc) { (void)tc;limit_case(true); }

ATF_TC_WITHOUT_HEAD(sender_fd_limit);
ATF_TC_BODY(sender_fd_limit,tc) { (void)tc;fd_limit(); }

ATF_TC_WITHOUT_HEAD(cross_process);
ATF_TC_BODY(cross_process,tc) { (void)tc;cross_process(); }

ATF_TC_WITHOUT_HEAD(public_validation);
ATF_TC_BODY(public_validation,tc) { (void)tc;validation(); }

ATF_TC_WITHOUT_HEAD(callback_mode);
ATF_TC_BODY(callback_mode,tc) { (void)tc;worker_mode(); }

ATF_TC_WITHOUT_HEAD(raw_readonly_record);
ATF_TC_BODY(raw_readonly_record,tc) { (void)tc;raw_case(0); }

ATF_TC_WITHOUT_HEAD(raw_record_in_source);
ATF_TC_BODY(raw_record_in_source,tc) { (void)tc;raw_case(1); }

ATF_TC_WITHOUT_HEAD(raw_vector_in_source);
ATF_TC_BODY(raw_vector_in_source,tc) { (void)tc;raw_case(2); }

ATF_TC_WITHOUT_HEAD(raw_duplicate_id);
ATF_TC_BODY(raw_duplicate_id,tc) { (void)tc;duplicate(false); }

ATF_TC_WITHOUT_HEAD(raw_duplicate_race);
ATF_TC_BODY(raw_duplicate_race,tc) { (void)tc;duplicate(true); }

ATF_TC_WITHOUT_HEAD(raw_validation_retry);
ATF_TC_BODY(raw_validation_retry,tc) { (void)tc;raw_validation(); }

ATF_TC_WITHOUT_HEAD(vfork_preserves);
ATF_TC_BODY(vfork_preserves,tc) { (void)tc;vfork_case(); }

ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp,manual_success);
    ATF_TP_ADD_TC(tp,extra_copy);
    ATF_TP_ADD_TC(tp,extra_move);
    ATF_TP_ADD_TC(tp,receive_capacity_retry);
    ATF_TP_ADD_TC(tp,receive_data_fault_retry);
    ATF_TP_ADD_TC(tp,receive_descriptor_fault_retry);
    ATF_TP_ADD_TC(tp,cancel_pending);
    ATF_TP_ADD_TC(tp,cancel_after_receive);
    ATF_TP_ADD_TC(tp,revoke_pending);
    ATF_TP_ADD_TC(tp,last_reply_close);
    ATF_TP_ADD_TC(tp,reply_after_revoke);
    ATF_TP_ADD_TC(tp,resource_reply);
    ATF_TP_ADD_TC(tp,close_completion);
    ATF_TP_ADD_TC(tp,maximum);
    ATF_TP_ADD_TC(tp,zero_sources);
    ATF_TP_ADD_TC(tp,empty_member);
    ATF_TP_ADD_TC(tp,metadata_in_source);
    ATF_TP_ADD_TC(tp,vector_in_source);
    ATF_TP_ADD_TC(tp,limit_retry);
    ATF_TP_ADD_TC(tp,metadata_fault);
    ATF_TP_ADD_TC(tp,partial_fd_capture);
    ATF_TP_ADD_TC(tp,ineligible_second);
    ATF_TP_ADD_TC(tp,dead_endpoint);
    ATF_TP_ADD_TC(tp,unaligned_second);
    ATF_TP_ADD_TC(tp,duplicate_source);
    ATF_TP_ADD_TC(tp,wired_second);
    ATF_TP_ADD_TC(tp,subrange_rejected);
    ATF_TP_ADD_TC(tp,aggregate_limit);
    ATF_TP_ADD_TC(tp,callback_success);
    ATF_TP_ADD_TC(tp,forward_chain);
    ATF_TP_ADD_TC(tp,context_limit);
    ATF_TP_ADD_TC(tp,full_queue);
    ATF_TP_ADD_TC(tp,sender_fd_limit);
    ATF_TP_ADD_TC(tp,cross_process);
    ATF_TP_ADD_TC(tp,public_validation);
    ATF_TP_ADD_TC(tp,callback_mode);
    ATF_TP_ADD_TC(tp,raw_readonly_record);
    ATF_TP_ADD_TC(tp,raw_record_in_source);
    ATF_TP_ADD_TC(tp,raw_vector_in_source);
    ATF_TP_ADD_TC(tp,raw_duplicate_id);
    ATF_TP_ADD_TC(tp,raw_duplicate_race);
    ATF_TP_ADD_TC(tp,raw_validation_retry);
    ATF_TP_ADD_TC(tp,vfork_preserves);
    return atf_no_error();
}
