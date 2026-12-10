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
    pid_t child = fork(); int status;
    ATF_REQUIRE(child >= 0);
    if (child == 0) {
        struct rlimit limit = {0, 0};
        if (setrlimit(RLIMIT_CORE, &limit) != 0) _exit(21);
        volatile unsigned char byte = *(volatile unsigned char *)address;
        (void)byte; _exit(0);
    }
    ATF_REQUIRE(waitpid(child, &status, 0) == child);
    ATF_REQUIRE_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV,
        "source range remains readable: status=%d", status);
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
static int submit(door_async_t *ctx,struct area a,const door_desc_t *fds,uint_t count,struct result *r,uint64_t *id){return door_async_submit_ool_consume(ctx,"meta",4,a.data,a.size,fds,count,completed,r,id);}
enum scenario {NORMAL,COPY,MOVE,CAPACITY,DATA_FAULT,CANCEL_PENDING,CANCEL_ACTIVE,REVOKE_PENDING,LAST_REPLY,AFTER_REVOKE,REPLY_FD,CLOSE_COMPLETION};
static void exercise(enum scenario mode){
    int fd=service(),payload=-1;door_async_t *ctx=context(fd,4);struct area a=area(2);struct result result={0};uint64_t id=0;door_desc_t extra;
    if(mode==COPY||mode==MOVE){payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);extra=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|(mode==MOVE?DOOR_RELEASE:0),.d_descriptor=payload};}
    ATF_REQUIRE(submit(ctx,a,payload>=0?&extra:NULL,payload>=0?1:0,&result,&id)==0&&id!=0);missing(a.data);
    if(mode==MOVE)ATF_REQUIRE_ERRNO(EBADF,fcntl(payload,F_GETFD)==-1);
    if(mode==CANCEL_PENDING||mode==REVOKE_PENDING||mode==CLOSE_COMPLETION){
        if(mode==CANCEL_PENDING)ATF_REQUIRE(door_async_cancel(ctx,id)==0);
        else if(mode==REVOKE_PENDING)ATF_REQUIRE(door_revoke(fd)==0);
        else {ATF_REQUIRE(door_async_close(ctx)==0);ctx=NULL;}
        if(ctx)collect(ctx,&result);
        ATF_REQUIRE(result.calls==1&&result.status==(mode==REVOKE_PENDING?EBADF:ECANCELED));
        destroy(a);finish(fd,ctx,mode==REVOKE_PENDING);return;
    }
    char data[16];door_received_t request;door_desc_t received[2];uint_t count;
    if(mode==CAPACITY){ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(fd,data,sizeof(data),&request,NULL,0,&count,0)==-1);ATF_REQUIRE(count==1);}
    if(mode==DATA_FAULT)ATF_REQUIRE_ERRNO(EFAULT,door_receive_desc(fd,(void *)1,sizeof(data),&request,received,2,&count,0)==-1);
    ATF_REQUIRE(door_receive_desc(fd,data,sizeof(data),&request,received,2,&count,0)==0);
    ATF_REQUIRE(count==(payload>=0?2U:1U)&&request.dr_reply_fd>=0&&request.dr_size==4&&!memcmp(data,"meta",4));check(received[0].d_descriptor,a.size,0x73);close(received[0].d_descriptor);
    if(count==2)close(received[1].d_descriptor);
    if(mode==CANCEL_ACTIVE)ATF_REQUIRE(door_async_cancel(ctx,id)==0);
    if(mode==AFTER_REVOKE)ATF_REQUIRE(door_revoke(fd)==0);
    if(mode==REPLY_FD){int reply=open("/dev/null",O_RDONLY);ATF_REQUIRE(reply>=0);door_desc_t desc={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=reply};ATF_REQUIRE(door_reply_send_fds(request.dr_reply_fd,0,"ok",2,&desc,1)==0);close(reply);}
    else if(mode!=LAST_REPLY&&mode!=CANCEL_ACTIVE)ATF_REQUIRE(door_reply_send(request.dr_reply_fd,0,"ok",2)==0);
    close(request.dr_reply_fd);collect(ctx,&result);ATF_REQUIRE(result.id==id);
    ATF_REQUIRE(result.status==(mode==CANCEL_ACTIVE?ECANCELED:mode==LAST_REPLY?ECONNRESET:0));ATF_REQUIRE(result.descriptors==(mode==REPLY_FD?1U:0U));
    if(mode==COPY){ATF_REQUIRE(fcntl(payload,F_GETFD)>=0);close(payload);}destroy(a);finish(fd,ctx,mode==AFTER_REVOKE);
}
#define CASE(name,value) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;exercise(value);}
CASE(manual_success,NORMAL)
CASE(extra_copy,COPY)
CASE(extra_move,MOVE)
CASE(receive_capacity_retry,CAPACITY)
CASE(receive_data_fault_retry,DATA_FAULT)
CASE(cancel_pending,CANCEL_PENDING)
CASE(cancel_after_receive,CANCEL_ACTIVE)
CASE(revoke_pending,REVOKE_PENDING)
CASE(last_reply_close,LAST_REPLY)
CASE(reply_after_revoke,AFTER_REVOKE)
CASE(resource_reply,REPLY_FD)
CASE(close_completion,CLOSE_COMPLETION)
static void callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){
    size_t expected=*(size_t *)cookie;door_ool_t view;
    if(count!=1||size!=4||memcmp(data,"meta",4)||door_ool_map(fds[0].d_descriptor,&view)!=0||view.dol_size!=expected)_exit(41);
    if(expected&&((const unsigned char *)view.dol_addr)[expected-1]!=0x73)_exit(42);
    if(door_ool_release(&view)!=0)_exit(43);
    close(fds[0].d_descriptor);char reply[]="ok";(void)door_return(reply,2,NULL,0);
}
static void async_relay(void *,char *,size_t,door_desc_t *,uint_t);
static void callback_case(bool empty,bool forward){
    alarm(30);struct area a=area(2);if(empty)a.size=0;size_t expected=a.size;
    int backend=door_create(callback,&expected,DOOR_ALLOW_FORWARD);ATF_REQUIRE(backend>=0);int first=backend,second=-1;
    if(forward){second=door_create(async_relay,&backend,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);first=door_create(async_relay,&second,DOOR_ALLOW_FORWARD);ATF_REQUIRE(first>=0);}
    door_async_t *ctx=context(first,4);struct result result={0};uint64_t id;
    ATF_REQUIRE(submit(ctx,a,NULL,0,&result,&id)==0);if(empty)ATF_REQUIRE(a.data[0]==0x73);else missing(a.data);
    collect(ctx,&result);ATF_REQUIRE(result.status==0&&result.id==id);a.size=2*a.page;destroy(a);finish(first,ctx,false);
    if(forward){ATF_REQUIRE(door_revoke(second)==0);close(second);ATF_REQUIRE(door_revoke(backend)==0);close(backend);}
}
static void async_relay(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){
    int target=*(int *)cookie;if(count!=1)_exit(51);door_forward_resource_t resource={fds[0].d_descriptor,DOOR_FORWARD_RESOURCE_OOL};
    if(door_forward_resources(target,data,size,&resource,1)!=0)_exit(52);
    close(fds[0].d_descriptor);
}
ATF_TC_WITHOUT_HEAD(callback_success);ATF_TC_BODY(callback_success,tc){(void)tc;callback_case(false,false);}
ATF_TC_WITHOUT_HEAD(empty_ool);ATF_TC_BODY(empty_ool,tc){(void)tc;callback_case(true,false);}
ATF_TC_WITHOUT_HEAD(forward_chain);ATF_TC_BODY(forward_chain,tc){(void)tc;callback_case(false,true);}
static void rejected(unsigned mode){
    int fd=service();door_async_t *ctx=context(fd,1);struct area a=area(2);struct result result={0};uint64_t id=99;int expected=EINVAL,payload=-1;door_desc_t fds[2];
    if(mode==0){ATF_REQUIRE(door_setparam(fd,DOOR_PARAM_DESC_MAX,0)==0);expected=ENFILE;}
    if(mode==1)expected=EFAULT;
    if(mode==2){payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);fds[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=payload};fds[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=65535};expected=EBADF;}
    if(mode==3){ATF_REQUIRE(mprotect(a.data,a.size,PROT_NONE)==0);expected=ENOTSUP;}
    if(mode==4){ATF_REQUIRE(door_revoke(fd)==0);expected=EBADF;}
    int rc=mode==1?door_async_submit_ool_consume(ctx,(void *)1,4,a.data,a.size,NULL,0,completed,&result,&id):submit(ctx,a,mode==2?fds:NULL,mode==2?2:0,&result,&id);
    ATF_REQUIRE_MSG(rc==-1&&errno==expected&&id==0,"result=%d errno=%d expected=%d id=%ju",rc,errno,expected,(uintmax_t)id);
    if(mode==3)ATF_REQUIRE(mprotect(a.data,a.size,PROT_READ|PROT_WRITE)==0);
    ATF_REQUIRE(a.data[0]==0x73&&result.calls==0);if(payload>=0){ATF_REQUIRE(fcntl(payload,F_GETFD)>=0);close(payload);}
    if(mode==0){ATF_REQUIRE(door_setparam(fd,DOOR_PARAM_DESC_MAX,16)==0);ATF_REQUIRE(submit(ctx,a,NULL,0,&result,&id)==0);missing(a.data);ATF_REQUIRE(door_async_cancel(ctx,id)==0);collect(ctx,&result);ATF_REQUIRE(result.status==ECANCELED);}
    destroy(a);finish(fd,ctx,mode==4);
}
#define REJECT(name,value) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;rejected(value);}
REJECT(limit_retry,0)
REJECT(metadata_fault,1)
REJECT(partial_fd_capture,2)
REJECT(ineligible_source,3)
REJECT(dead_endpoint,4)
ATF_TC_WITHOUT_HEAD(context_limit);ATF_TC_BODY(context_limit,tc){
    (void)tc;int fd=service();door_async_t *ctx=context(fd,1);struct area a=area(2),b=area(2);struct result first={0},second={0};uint64_t id,id2=99;
    ATF_REQUIRE(submit(ctx,a,NULL,0,&first,&id)==0);ATF_REQUIRE_ERRNO(EAGAIN,submit(ctx,b,NULL,0,&second,&id2)==-1);ATF_REQUIRE(id2==0&&b.data[0]==0x73&&!second.calls);
    ATF_REQUIRE(door_async_cancel(ctx,id)==0);collect(ctx,&first);destroy(a);destroy(b);finish(fd,ctx,false);
}
ATF_TC_WITHOUT_HEAD(queue_full);ATF_TC_BODY(queue_full,tc){
    (void)tc;int fd=service();door_async_t *ctx=context(fd,4);unsigned queued=0;
    for(;;){int cap=door_send_once_create(fd,0);ATF_REQUIRE(cap>=0);int rc=door_send_once_send(cap,NULL,0),error=errno;close(cap);if(rc==-1){ATF_REQUIRE(error==EAGAIN);break;}ATF_REQUIRE(++queued<=8192);}
    struct area a=area(2);struct result result={0};uint64_t id=99;ATF_REQUIRE_ERRNO(EAGAIN,submit(ctx,a,NULL,0,&result,&id)==-1);ATF_REQUIRE(!id&&a.data[0]==0x73&&!result.calls);destroy(a);finish(fd,ctx,false);
}
ATF_TC_WITHOUT_HEAD(sender_fd_limit);ATF_TC_BODY(sender_fd_limit,tc){
    (void)tc;int fd=service();door_async_t *ctx=context(fd,4);struct area a=area(2);struct result result={0};uint64_t id;struct rlimit saved,limit;int files[128],used=0;
    ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);limit=saved;if(limit.rlim_cur>64)limit.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limit)==0);
    while(used<128){int n=open("/dev/null",O_RDONLY);if(n<0)break;files[used++]=n;}ATF_REQUIRE(used<128&&errno==EMFILE);
    int rc=submit(ctx,a,NULL,0,&result,&id),error=errno;while(used)close(files[--used]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);
    ATF_REQUIRE_MSG(rc==0,"submit errno=%d",error);(void)error;missing(a.data);ATF_REQUIRE(door_async_cancel(ctx,id)==0);collect(ctx,&result);ATF_REQUIRE(result.status==ECANCELED);destroy(a);finish(fd,ctx,false);
}
ATF_TC_WITHOUT_HEAD(cross_process);ATF_TC_BODY(cross_process,tc){
    (void)tc;int fd=service();pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){door_async_t *ctx=context(fd,4);struct area a=area(2);struct result result={0};uint64_t id;ATF_REQUIRE(submit(ctx,a,NULL,0,&result,&id)==0);missing(a.data);collect(ctx,&result);ATF_REQUIRE(result.status==0&&result.id==id);destroy(a);ATF_REQUIRE(door_async_close(ctx)==0);_exit(0);}
    door_received_t request;door_desc_t received;uint_t count;char data[16];ATF_REQUIRE(door_receive_desc(fd,data,sizeof(data),&request,&received,1,&count,0)==0);ATF_REQUIRE(request.dr_cred.dc_pid==child&&count==1);check(received.d_descriptor,2*(size_t)getpagesize(),0x73);close(received.d_descriptor);ATF_REQUIRE(door_reply_send(request.dr_reply_fd,0,"ok",2)==0);close(request.dr_reply_fd);wait_ok(child);finish(fd,NULL,false);
}
ATF_TC_WITHOUT_HEAD(large_metadata_in_source);ATF_TC_BODY(large_metadata_in_source,tc){
    (void)tc;int fd=service();door_async_t *ctx=context(fd,4);struct area a=area(4);struct result result={0};uint64_t id;
    ATF_REQUIRE(door_async_submit_ool_consume(ctx,a.data,2*a.page,a.data,a.size,NULL,0,completed,&result,&id)==0);missing(a.data);char *data=malloc(2*a.page);ATF_REQUIRE(data!=NULL);
    door_received_t request;door_desc_t received;uint_t count;ATF_REQUIRE(door_receive_desc(fd,data,2*a.page,&request,&received,1,&count,0)==0);ATF_REQUIRE(request.dr_size==2*a.page&&count==1);
    for(size_t n=0;n<2*a.page;n++)ATF_REQUIRE((unsigned char)data[n]==0x73);
    check(received.d_descriptor,a.size,0x73);close(received.d_descriptor);ATF_REQUIRE(door_reply_send(request.dr_reply_fd,0,"ok",2)==0);close(request.dr_reply_fd);collect(ctx,&result);ATF_REQUIRE(result.status==0);free(data);destroy(a);finish(fd,ctx,false);
}

/* Native raw tests own their completion endpoint. door_async_reply_fd is a
 * legacy wire-protocol accessor and deliberately rejects native contexts. */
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

static struct door_ioc_async_call_ool raw_record(struct area a,int completion,uint64_t id){
    return (struct door_ioc_async_call_ool){.diaco_message={.diacd_call={.diac_version=DOOR_ABI_VERSION,.diac_call_id=id,.diac_completion_fd=completion}},.diaco_source=(uintptr_t)a.data,.diaco_size=a.size};
}
static long raw_submit_ool(int fd,struct door_ioc_async_call_ool *arg){return (long)__syscall((quad_t)SYS_door,DOOR_SC_ASYNC_CALL_OOL_CONSUME,(long)fd,(long)(uintptr_t)arg,0,0,0);}
static void raw_submit_ok(int fd,struct door_ioc_async_call_ool *arg){
    long rc=raw_submit_ool(fd,arg);int error=errno;
    ATF_REQUIRE_MSG(rc==0,"raw submit result=%ld errno=%d (%s)",rc,error,strerror(error));(void)error;
}
static void raw_case(bool inside){
    int fd=service(),completion=raw_completion();struct area a=area(2);struct door_ioc_async_call_ool *arg=inside?(void *)a.data:mmap(NULL,a.page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(arg!=MAP_FAILED);*arg=raw_record(a,completion,77);
    if(!inside)ATF_REQUIRE(mprotect(arg,a.page,PROT_READ)==0);
    raw_submit_ok(fd,arg);missing(a.data);door_received_t request;door_desc_t received;uint_t count;ATF_REQUIRE(door_receive_desc(fd,NULL,0,&request,&received,1,&count,0)==0);size_t size;ATF_REQUIRE(door_ool_size(received.d_descriptor,&size)==0&&size==a.size);close(received.d_descriptor);close(request.dr_reply_fd);
    raw_collect(completion,77,ECONNRESET);
    if(!inside)ATF_REQUIRE(munmap(arg,a.page)==0);
    destroy(a);finish(fd,NULL,false);raw_completion_close(completion);
}
ATF_TC_WITHOUT_HEAD(raw_readonly_record);ATF_TC_BODY(raw_readonly_record,tc){(void)tc;raw_case(false);}
ATF_TC_WITHOUT_HEAD(raw_record_in_source);ATF_TC_BODY(raw_record_in_source,tc){(void)tc;raw_case(true);}
ATF_TC_WITHOUT_HEAD(raw_duplicate_id);ATF_TC_BODY(raw_duplicate_id,tc){
    (void)tc;int fd=service(),completion=raw_completion();struct area a=area(2),b=area(2);struct door_ioc_async_call_ool first=raw_record(a,completion,77),second=raw_record(b,completion,77);
    raw_submit_ok(fd,&first);ATF_REQUIRE_ERRNO(EEXIST,raw_submit_ool(fd,&second)==-1);missing(a.data);ATF_REQUIRE(b.data[0]==0x73);destroy(a);destroy(b);
    ATF_REQUIRE(door_revoke(fd)==0);raw_collect(completion,77,EBADF);finish(fd,NULL,true);raw_completion_close(completion);
}
struct raw_job {int fd,error;long result;struct door_ioc_async_call_ool arg;};
static void *raw_thread(void *p){struct raw_job *j=p;j->result=raw_submit_ool(j->fd,&j->arg);j->error=errno;return NULL;}
ATF_TC_WITHOUT_HEAD(raw_duplicate_race);ATF_TC_BODY(raw_duplicate_race,tc){
    (void)tc;int fd=service(),completion=raw_completion();struct area a[2]={area(2),area(2)};struct raw_job jobs[2];pthread_t threads[2];
    for(unsigned n=0;n<2;n++){jobs[n]=(struct raw_job){.fd=fd,.arg=raw_record(a[n],completion,77)};ATF_REQUIRE(pthread_create(&threads[n],NULL,raw_thread,&jobs[n])==0);}
    for(unsigned n=0;n<2;n++)ATF_REQUIRE(pthread_join(threads[n],NULL)==0);
    ATF_REQUIRE_MSG((jobs[0].result==0)!=(jobs[1].result==0),"first result=%ld errno=%d; second result=%ld errno=%d",jobs[0].result,jobs[0].error,jobs[1].result,jobs[1].error);
    for(unsigned n=0;n<2;n++){if(jobs[n].result==0)missing(a[n].data);else ATF_REQUIRE(jobs[n].result==-1&&jobs[n].error==EEXIST&&a[n].data[0]==0x73);destroy(a[n]);}
    ATF_REQUIRE(door_revoke(fd)==0);raw_collect(completion,77,EBADF);finish(fd,NULL,true);raw_completion_close(completion);
}
ATF_TC_WITHOUT_HEAD(vfork_preserves);ATF_TC_BODY(vfork_preserves,tc){
    (void)tc;int fd=service(),completion=raw_completion();struct area a=area(2);struct door_ioc_async_call_ool arg=raw_record(a,completion,77);
    pid_t child=vfork();if(child==0){long rc=raw_submit_ool(fd,&arg);_exit(rc==-1&&errno==EBUSY?0:61);}ATF_REQUIRE(child>0);wait_ok(child);ATF_REQUIRE(a.data[0]==0x73);destroy(a);finish(fd,NULL,false);raw_completion_close(completion);
}
ATF_TC_WITHOUT_HEAD(public_validation);ATF_TC_BODY(public_validation,tc){
    (void)tc;struct area a=area(2);struct result result={0};uint64_t id=99;
    ATF_REQUIRE_ERRNO(EINVAL,submit(NULL,a,NULL,0,&result,&id)==-1);ATF_REQUIRE(id==0&&a.data[0]==0x73);
    uint64_t *inside=(void *)a.data;ATF_REQUIRE_ERRNO(EINVAL,submit(NULL,a,NULL,0,&result,inside)==-1);ATF_REQUIRE(a.data[0]==0x73);
    destroy(a);
}

struct callback_result {pthread_mutex_t mutex;pthread_cond_t wake;struct result result;};
static void completed_worker(uint64_t id,int status,const void *data,size_t size,door_desc_t *fds,uint_t count,void *cookie){
    struct callback_result *r=cookie;ATF_REQUIRE(pthread_mutex_lock(&r->mutex)==0);completed(id,status,data,size,fds,count,&r->result);ATF_REQUIRE(pthread_cond_signal(&r->wake)==0);ATF_REQUIRE(pthread_mutex_unlock(&r->mutex)==0);
}
ATF_TC_WITHOUT_HEAD(callback_mode);ATF_TC_BODY(callback_mode,tc){
    (void)tc;alarm(30);struct area a=area(2);size_t size=a.size;int fd=door_create(callback,&size,0);ATF_REQUIRE(fd>=0);
    door_async_t *ctx;ATF_REQUIRE(door_async_open(fd,4,&ctx)==0);struct callback_result r={.mutex=PTHREAD_MUTEX_INITIALIZER,.wake=PTHREAD_COND_INITIALIZER};uint64_t id;
    ATF_REQUIRE(door_async_submit_ool_consume(ctx,"meta",4,a.data,a.size,NULL,0,completed_worker,&r,&id)==0);missing(a.data);
    ATF_REQUIRE(pthread_mutex_lock(&r.mutex)==0);while(!r.result.calls)ATF_REQUIRE(pthread_cond_wait(&r.wake,&r.mutex)==0);
    ATF_REQUIRE(r.result.calls==1&&r.result.status==0&&r.result.id==id);ATF_REQUIRE(pthread_mutex_unlock(&r.mutex)==0);
    ATF_REQUIRE(door_async_close(ctx)==0);ATF_REQUIRE(pthread_cond_destroy(&r.wake)==0);ATF_REQUIRE(pthread_mutex_destroy(&r.mutex)==0);destroy(a);finish(fd,NULL,false);
}

ATF_TP_ADD_TCS(tp) {
    ATF_TP_ADD_TC(tp, manual_success);
    ATF_TP_ADD_TC(tp, extra_copy);
    ATF_TP_ADD_TC(tp, extra_move);
    ATF_TP_ADD_TC(tp, receive_capacity_retry);
    ATF_TP_ADD_TC(tp, receive_data_fault_retry);
    ATF_TP_ADD_TC(tp, cancel_pending);
    ATF_TP_ADD_TC(tp, cancel_after_receive);
    ATF_TP_ADD_TC(tp, revoke_pending);
    ATF_TP_ADD_TC(tp, last_reply_close);
    ATF_TP_ADD_TC(tp, reply_after_revoke);
    ATF_TP_ADD_TC(tp, resource_reply);
    ATF_TP_ADD_TC(tp, close_completion);
    ATF_TP_ADD_TC(tp, callback_success);
    ATF_TP_ADD_TC(tp, empty_ool);
    ATF_TP_ADD_TC(tp, forward_chain);
    ATF_TP_ADD_TC(tp, limit_retry);
    ATF_TP_ADD_TC(tp, metadata_fault);
    ATF_TP_ADD_TC(tp, partial_fd_capture);
    ATF_TP_ADD_TC(tp, ineligible_source);
    ATF_TP_ADD_TC(tp, dead_endpoint);
    ATF_TP_ADD_TC(tp, context_limit);
    ATF_TP_ADD_TC(tp, queue_full);
    ATF_TP_ADD_TC(tp, sender_fd_limit);
    ATF_TP_ADD_TC(tp, cross_process);
    ATF_TP_ADD_TC(tp, large_metadata_in_source);
    ATF_TP_ADD_TC(tp, raw_readonly_record);
    ATF_TP_ADD_TC(tp, raw_record_in_source);
    ATF_TP_ADD_TC(tp, raw_duplicate_id);
    ATF_TP_ADD_TC(tp, raw_duplicate_race);
    ATF_TP_ADD_TC(tp, vfork_preserves);
    ATF_TP_ADD_TC(tp, public_validation);
    ATF_TP_ADD_TC(tp, callback_mode);
    return atf_no_error();
}
