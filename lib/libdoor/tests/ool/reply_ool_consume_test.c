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




struct result {unsigned calls,count;int status,fds[4];uint64_t id;};
static void completed(uint64_t id,int status,const void *data,size_t size,door_desc_t *fds,uint_t count,void *cookie){
    struct result *r=cookie;ATF_REQUIRE(id&&count<=4&&++r->calls==1);r->id=id;r->status=status;r->count=count;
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
static void finish_client(struct client *c,int expected,unsigned count,size_t size,bool uniform){
    if(c->ctx){collect(c->ctx,&c->result);ATF_REQUIRE(c->result.status==expected&&c->result.count==count&&c->result.id==c->id);}
    else {ATF_REQUIRE(pthread_join(c->thread,NULL)==0);ATF_REQUIRE_MSG(c->rc==(expected?-1:0)&&(!expected||c->error==expected),"CALL result=%d errno=%d expected=%d",c->rc,c->error,expected);if(!expected){ATF_REQUIRE(c->arg.data_size==2&&!memcmp(c->arg.data_ptr,"ok",2)&&c->arg.desc_num==count);c->result.count=count;for(unsigned n=0;n<count;n++)c->result.fds[n]=c->arg.desc_ptr[n].d_descriptor;}}
    for(unsigned n=0;n<count;n++){ATF_REQUIRE((fcntl(c->result.fds[n],F_GETFD)&FD_CLOEXEC)!=0);if(n==0){size_t actual;ATF_REQUIRE(door_ool_size(c->result.fds[n],&actual)==0&&actual==size);if(uniform)check(c->result.fds[n],size,0x73);}close(c->result.fds[n]);}
    if(c->ctx){ATF_REQUIRE(door_async_close(c->ctx)==0);c->ctx=NULL;}
    else if(!expected){free(c->arg.desc_ptr);if(c->arg.rbuf!=c->buffer&&c->arg.rbuf)ATF_REQUIRE(munmap(c->arg.rbuf,c->arg.rsize)==0);}
}
static void stop(int fd,bool revoked){if(!revoked)ATF_REQUIRE(door_revoke(fd)==0);close(fd);}
static int send_area(int cap,struct area a,const door_desc_t *fds,uint_t count){return door_reply_send_ool_consume(cap,"ok",2,a.data,a.size,fds,count);}
enum mode {NORMAL,COPY,MOVE,MIXED,REVOKE,MAPPED,EMPTY,SUBRANGE};
static void happy(bool async,enum mode mode){
    int fd=endpoint(false);struct client c;start(&c,fd,async,false,mode==MAPPED);int cap=receive_reply(fd);struct area a=area(mode==SUBRANGE?4:2),sent=a;
    if(mode==EMPTY)sent.size=0;
    if(mode==SUBRANGE){sent.data+=a.page;sent.size=2*a.page;}
    door_desc_t extra[2];int originals[2]={-1,-1};unsigned count=mode==COPY||mode==MOVE?1:mode==MIXED?2:0;
    for(unsigned n=0;n<count;n++){originals[n]=open("/dev/null",O_RDONLY);ATF_REQUIRE(originals[n]>=0);extra[n]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|((mode==MOVE||n==1)?DOOR_RELEASE:0),.d_descriptor=originals[n]};}
    if(mode==REVOKE)ATF_REQUIRE(door_revoke(fd)==0);
    ATF_REQUIRE_MSG(send_area(cap,sent,extra,count)==0,"reply errno=%d",errno);
    for(unsigned n=0;n<count;n++){if((extra[n].d_attributes&DOOR_RELEASE)==0){ATF_REQUIRE(fcntl(originals[n],F_GETFD)>=0);close(originals[n]);}}
    close(cap);finish_client(&c,0,count+1,sent.size,true);
    /* Sync caller and sender share a descriptor table. Reply installation may
     * reuse a moved source number before send returns, including for OOL zero.
     * Check after joining the caller and closing every imported reply FD: a
     * leaked original remains open, while a correctly reused number is closed.
     * Do not close a moved source by its old number before draining the reply. */
    for(unsigned n=0;n<count;n++)if((extra[n].d_attributes&DOOR_RELEASE)!=0)
        ATF_REQUIRE_ERRNO(EBADF,fcntl(originals[n],F_GETFD)==-1);
    if(sent.size)missing(sent.data);else ATF_REQUIRE(a.data[0]==0x73);
    if(mode==SUBRANGE)ATF_REQUIRE(a.data[0]==0x73&&a.data[3*a.page]==0x73);
    destroy(a);stop(fd,mode==REVOKE);
}
#define HAPPY(name,async,value) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;happy(async,value);}
HAPPY(sync_copy,false,COPY)
HAPPY(sync_move,false,MOVE)
HAPPY(sync_mixed,false,MIXED)
HAPPY(sync_mapped_reply,false,MAPPED)
HAPPY(async_copy,true,COPY)
HAPPY(async_move,true,MOVE)
HAPPY(async_mixed,true,MIXED)
HAPPY(revoke_preserves_reply,true,REVOKE)
HAPPY(empty_ool,false,EMPTY)
HAPPY(subrange,false,SUBRANGE)
enum rejection {BAD_DATA,BAD_FD,UNALIGNED,UNREADABLE,LIMIT,DATA_ONLY,ASYNC_DATA_ONLY,RIGHTS};
static void rejected(enum rejection mode){
    int fd=endpoint(mode==DATA_ONLY);if(mode==LIMIT)ATF_REQUIRE(door_setparam(fd,DOOR_PARAM_DESC_MAX,0)==0);
    struct client c;start(&c,fd,mode==ASYNC_DATA_ONLY,mode==ASYNC_DATA_ONLY,false);int cap=receive_reply(fd);struct area a=area(2);int attempted=cap,alias=-1;door_desc_t extra[2];int payload=-1;int expected=EFAULT;
    if(mode==BAD_FD){payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);extra[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=payload};extra[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=65535};expected=EBADF;}
    if(mode==UNALIGNED)expected=EINVAL;
    if(mode==UNREADABLE){ATF_REQUIRE(mprotect(a.data,a.size,PROT_NONE)==0);expected=ENOTSUP;}
    if(mode==LIMIT)expected=EMSGSIZE;
    if(mode==DATA_ONLY||mode==ASYNC_DATA_ONLY)expected=ENOTSUP;
    if(mode==RIGHTS){alias=dup(cap);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_EVENT);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);attempted=alias;expected=ENOTCAPABLE;}
    int rc=mode==BAD_DATA?door_reply_send_ool_consume(cap,(void *)1,2,a.data,a.size,NULL,0):mode==UNALIGNED?door_reply_send_ool_consume(cap,"ok",2,a.data+1,a.size-1,NULL,0):send_area(attempted,a,extra,mode==BAD_FD?2:0);
    ATF_REQUIRE_MSG(rc==-1&&errno==expected,"result=%d errno=%d expected=%d",rc,errno,expected);
    if(mode==UNREADABLE)ATF_REQUIRE(mprotect(a.data,a.size,PROT_READ|PROT_WRITE)==0);
    ATF_REQUIRE(a.data[0]==0x73);if(payload>=0){ATF_REQUIRE(fcntl(payload,F_GETFD)>=0);close(payload);}if(alias>=0)close(alias);
    if(mode==LIMIT||mode==DATA_ONLY||mode==ASYNC_DATA_ONLY){ATF_REQUIRE(door_reply_send(cap,0,"ok",2)==0);close(cap);finish_client(&c,0,0,0,false);ATF_REQUIRE(a.data[0]==0x73);}
    else {ATF_REQUIRE(send_area(cap,a,NULL,0)==0);close(cap);finish_client(&c,0,1,a.size,true);missing(a.data);}
    destroy(a);stop(fd,false);
}
#define REJECT(name,value) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;rejected(value);}
REJECT(metadata_fault_retry,BAD_DATA)
REJECT(partial_fd_capture_retry,BAD_FD)
REJECT(unaligned_retry,UNALIGNED)
REJECT(unreadable_retry,UNREADABLE)
REJECT(original_reply_limit,LIMIT)
REJECT(data_only_rejected,DATA_ONLY)
REJECT(async_data_only_rejected,ASYNC_DATA_ONLY)
REJECT(capsicum_preserves,RIGHTS)
ATF_TC_WITHOUT_HEAD(cancel_preserves_sources);ATF_TC_BODY(cancel_preserves_sources,tc){
    (void)tc;int fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);struct area a=area(2);int payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);door_desc_t desc={.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=payload};
    ATF_REQUIRE(door_async_cancel(c.ctx,c.id)==0);ATF_REQUIRE_ERRNO(EALREADY,send_area(cap,a,&desc,1)==-1);ATF_REQUIRE(a.data[0]==0x73&&fcntl(payload,F_GETFD)>=0);close(payload);close(cap);finish_client(&c,ECANCELED,0,0,false);destroy(a);stop(fd,false);
}
ATF_TC_WITHOUT_HEAD(completion_close_preserves);ATF_TC_BODY(completion_close_preserves,tc){
    (void)tc;int fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);struct area a=area(2);ATF_REQUIRE(door_async_close(c.ctx)==0);c.ctx=NULL;
    ATF_REQUIRE_ERRNO(EALREADY,send_area(cap,a,NULL,0)==-1);ATF_REQUIRE(a.data[0]==0x73&&c.result.calls==1&&c.result.status==ECANCELED);close(cap);destroy(a);stop(fd,false);
}
ATF_TC_WITHOUT_HEAD(completion_close_discards);ATF_TC_BODY(completion_close_discards,tc){
    (void)tc;int fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);struct area a=area(2);ATF_REQUIRE(send_area(cap,a,NULL,0)==0);close(cap);ATF_REQUIRE(door_async_close(c.ctx)==0);c.ctx=NULL;
    ATF_REQUIRE(c.result.calls==1&&c.result.status==ECANCELED);missing(a.data);destroy(a);stop(fd,false);
}
ATF_TC_WITHOUT_HEAD(sender_fd_limit);ATF_TC_BODY(sender_fd_limit,tc){
    (void)tc;int fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);struct area a=area(2);struct rlimit saved,limit;int files[128],used=0;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);limit=saved;if(limit.rlim_cur>64)limit.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limit)==0);
    while(used<128){int n=open("/dev/null",O_RDONLY);if(n<0)break;files[used++]=n;}ATF_REQUIRE(used<128&&errno==EMFILE);int rc=send_area(cap,a,NULL,0),error=errno;
    while(used)close(files[--used]);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);ATF_REQUIRE_MSG(rc==0,"reply errno=%d",error);(void)error;close(cap);finish_client(&c,0,1,a.size,true);missing(a.data);destroy(a);stop(fd,false);
}
ATF_TC_WITHOUT_HEAD(sender_exit);ATF_TC_BODY(sender_exit,tc){
    (void)tc;int fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){struct area a=area(2);if(send_area(cap,a,NULL,0)!=0)_exit(51);missing(a.data);destroy(a);close(cap);_exit(0);}wait_ok(child);close(cap);finish_client(&c,0,1,2*(size_t)getpagesize(),true);stop(fd,false);
}
struct send_job {int cap,error;long rc;struct area source;};
static void *reply_thread(void *p){struct send_job *j=p;j->rc=send_area(j->cap,j->source,NULL,0);j->error=errno;return NULL;}
ATF_TC_WITHOUT_HEAD(alias_single_winner);ATF_TC_BODY(alias_single_winner,tc){
    (void)tc;int fd=endpoint(false);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd),alias=dup(cap);ATF_REQUIRE(alias>=0);struct send_job jobs[2]={{.cap=cap,.source=area(2)},{.cap=alias,.source=area(2)}};pthread_t threads[2];
    for(unsigned n=0;n<2;n++)ATF_REQUIRE(pthread_create(&threads[n],NULL,reply_thread,&jobs[n])==0);
    for(unsigned n=0;n<2;n++)ATF_REQUIRE(pthread_join(threads[n],NULL)==0);
    ATF_REQUIRE_MSG((jobs[0].rc==0)!=(jobs[1].rc==0),"first=%ld errno=%d second=%ld errno=%d",jobs[0].rc,jobs[0].error,jobs[1].rc,jobs[1].error);close(alias);close(cap);finish_client(&c,0,1,2*(size_t)getpagesize(),true);
    for(unsigned n=0;n<2;n++){if(jobs[n].rc==0)missing(jobs[n].source.data);else ATF_REQUIRE(jobs[n].rc==-1&&(jobs[n].error==EBUSY||jobs[n].error==EALREADY)&&jobs[n].source.data[0]==0x73);destroy(jobs[n].source);}stop(fd,false);
}
static void relay(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){
    (void)fds;if(count!=0||door_forward(*(int *)cookie,data,size)!=0)_exit(61);
}
static void forward_case(bool async){
    int backend=endpoint(false);int second=door_create(relay,&backend,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);int first=door_create(relay,&second,DOOR_ALLOW_FORWARD);ATF_REQUIRE(first>=0);struct client c;start(&c,first,async,false,false);int cap=receive_reply(backend);struct area a=area(2);ATF_REQUIRE(send_area(cap,a,NULL,0)==0);close(cap);finish_client(&c,0,1,a.size,true);missing(a.data);destroy(a);stop(first,false);stop(second,false);stop(backend,false);
}
ATF_TC_WITHOUT_HEAD(sync_forward_chain);ATF_TC_BODY(sync_forward_chain,tc){(void)tc;forward_case(false);}
ATF_TC_WITHOUT_HEAD(async_forward_chain);ATF_TC_BODY(async_forward_chain,tc){(void)tc;forward_case(true);}
struct exported {int pipefd;};
static void exported_reply(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){
    (void)data;(void)fds;if(size!=1||count!=0)_exit(71);struct area a=area(2);int cap=door_reply_export();if(cap<0||send_area(cap,a,NULL,0)!=0)_exit(72);close(cap);missing(a.data);destroy(a);struct exported *r=cookie;if(write(r->pipefd,"x",1)!=1)_exit(73);
}
ATF_TC_WITHOUT_HEAD(exported_callback);ATF_TC_BODY(exported_callback,tc){
    (void)tc;alarm(30);int pipefd[2];ATF_REQUIRE(pipe(pipefd)==0);struct exported exported={.pipefd=pipefd[1]};int fd=door_create(exported_reply,&exported,DOOR_ALLOW_DEFER);ATF_REQUIRE(fd>=0);struct client c;start(&c,fd,false,false,false);finish_client(&c,0,1,2*(size_t)getpagesize(),true);struct pollfd event={.fd=pipefd[0],.events=POLLIN};ATF_REQUIRE(poll(&event,1,10000)==1);char byte;ATF_REQUIRE(read(pipefd[0],&byte,1)==1);stop(fd,false);close(pipefd[0]);close(pipefd[1]);
}
static void raw_case(bool inside){
    int fd=endpoint(false);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd);struct area a=area(2);struct door_ioc_reply_ool *arg=inside?(void *)a.data:mmap(NULL,a.page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(arg!=MAP_FAILED);
    *arg=(struct door_ioc_reply_ool){.diroo_reply={.dirsd_reply={.dirs_version=DOOR_ABI_VERSION,.dirs_ptr=(uintptr_t)"ok",.dirs_size=2}},.diroo_source=(uintptr_t)a.data,.diroo_size=a.size};
    if(!inside)ATF_REQUIRE(mprotect(arg,a.page,PROT_READ)==0);
    ATF_REQUIRE(raw_op(DOOR_SC_REPLY_OOL_CONSUME,cap,(long)(uintptr_t)arg,0,0,0)==0);close(cap);finish_client(&c,0,1,a.size,!inside);missing(a.data);
    if(!inside)ATF_REQUIRE(munmap(arg,a.page)==0);
    destroy(a);stop(fd,false);
}
ATF_TC_WITHOUT_HEAD(raw_readonly_record);ATF_TC_BODY(raw_readonly_record,tc){(void)tc;raw_case(false);}
ATF_TC_WITHOUT_HEAD(raw_record_in_source);ATF_TC_BODY(raw_record_in_source,tc){(void)tc;raw_case(true);}
ATF_TC_WITHOUT_HEAD(vfork_preserves);ATF_TC_BODY(vfork_preserves,tc){
    (void)tc;int fd=endpoint(false);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd);struct area a=area(2);struct door_ioc_reply_ool arg={.diroo_reply={.dirsd_reply={.dirs_version=DOOR_ABI_VERSION}},.diroo_source=(uintptr_t)a.data,.diroo_size=a.size};
    pid_t child=vfork();if(child==0){long rc=raw_op(DOOR_SC_REPLY_OOL_CONSUME,cap,(long)(uintptr_t)&arg,0,0,0);_exit(rc==-1&&errno==EBUSY?0:81);}ATF_REQUIRE(child>0);wait_ok(child);ATF_REQUIRE(a.data[0]==0x73);ATF_REQUIRE(send_area(cap,a,NULL,0)==0);close(cap);finish_client(&c,0,1,a.size,true);missing(a.data);destroy(a);stop(fd,false);
}
ATF_TC_WITHOUT_HEAD(async_retained_retry);ATF_TC_BODY(async_retained_retry,tc){
    (void)tc;int fd=endpoint(false),completion=(int)raw_op(DOOR_SC_CREATE,DOOR_ONEWAY|DOOR_PRIVATE|DOOR_NO_DEPLETION_CB,0,DOOR_CREATE_F_COMPLETION,0,0);ATF_REQUIRE(completion>=0);
    struct door_ioc_async_call request={.diac_version=DOOR_ABI_VERSION,.diac_flags=DOOR_ASYNC_F_REPLY_DESC,.diac_call_id=77,.diac_request_ptr=(uintptr_t)"q",.diac_request_size=1,.diac_completion_fd=completion};
    ATF_REQUIRE(raw_op(DOOR_SC_ASYNC_CALL,fd,(long)(uintptr_t)&request,0,0,0)==0);int cap=receive_reply(fd);struct area a=area(2);int payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);door_desc_t desc={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=payload};ATF_REQUIRE(send_area(cap,a,&desc,1)==0);close(cap);
    int queue=kqueue();ATF_REQUIRE(queue>=0);struct kevent event;EV_SET(&event,completion,EVFILT_READ,EV_ADD,0,0,NULL);ATF_REQUIRE(kevent(queue,&event,1,NULL,0,NULL)==0);struct timespec timeout={10,0};ATF_REQUIRE(kevent(queue,NULL,0,&event,1,&timeout)==1);
    unsigned char bytes[sizeof(struct door_async_completion)+2];ATF_REQUIRE(read(completion,bytes,sizeof(bytes))==(ssize_t)sizeof(bytes));struct door_async_completion result;memcpy(&result,bytes,sizeof(result));ATF_REQUIRE(result.dac_call_id==77&&result.dac_status==0&&result.dac_data_size==2&&!memcmp(bytes+sizeof(result),"ok",2));
    struct door_kdesc received[2];struct door_ioc_async_recv_desc collect={.diard_version=DOOR_ABI_VERSION,.diard_call_id=77,.diard_desc_ptr=(uintptr_t)received,.diard_capacity=1,.diard_completion_fd=completion};
    ATF_REQUIRE_ERRNO(EMSGSIZE,raw_op(DOOR_SC_ASYNC_RECV_DESC,fd,(long)(uintptr_t)&collect,0,0,0)==-1);collect.diard_capacity=2;collect.diard_desc_ptr=1;
    ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_ASYNC_RECV_DESC,fd,(long)(uintptr_t)&collect,0,0,0)==-1);collect.diard_desc_ptr=(uintptr_t)received;
    ATF_REQUIRE(raw_op(DOOR_SC_ASYNC_RECV_DESC,fd,(long)(uintptr_t)&collect,0,0,0)==2);check(received[0].dd_fd,a.size,0x73);close(received[0].dd_fd);close(received[1].dd_fd);ATF_REQUIRE(fcntl(payload,F_GETFD)>=0);close(payload);
    ATF_REQUIRE_ERRNO(EAGAIN,read(completion,bytes,sizeof(bytes))==-1);close(queue);missing(a.data);destroy(a);stop(fd,false);ATF_REQUIRE(door_revoke(completion)==0);close(completion);
}
ATF_TC_WITHOUT_HEAD(public_validation);ATF_TC_BODY(public_validation,tc){
    (void)tc;struct area a=area(2);ATF_REQUIRE_ERRNO(EINVAL,send_area(-1,a,NULL,0)==-1);ATF_REQUIRE(a.data[0]==0x73);destroy(a);
}

ATF_TC_WITHOUT_HEAD(private_view_version);ATF_TC_BODY(private_view_version,tc){
    (void)tc;int fd=endpoint(false);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd);struct area a=area(2);
    int base=door_ool_create_flags(a.data,a.size,DOOR_OOL_CREATE_REQUIRE_COW);ATF_REQUIRE(base>=0);door_ool_private_t view;ATF_REQUIRE(door_ool_map_private(base,&view)==0);memset(view.dop_addr,0x19,view.dop_size);
    ATF_REQUIRE(door_reply_send_ool_consume(cap,"ok",2,view.dop_addr,view.dop_size,NULL,0)==0);close(cap);ATF_REQUIRE(pthread_join(c.thread,NULL)==0&&c.rc==0&&c.arg.desc_num==1);
    check(c.arg.desc_ptr[0].d_descriptor,view.dop_size,0x19);close(c.arg.desc_ptr[0].d_descriptor);free(c.arg.desc_ptr);missing(view.dop_addr);close(view.dop_fd);check(base,a.size,0x73);close(base);destroy(a);stop(fd,false);
}
ATF_TC_WITHOUT_HEAD(raw_validation);ATF_TC_BODY(raw_validation,tc){
    (void)tc;int fd=endpoint(false);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd);struct area a=area(2);
    struct door_ioc_reply_ool original={.diroo_reply={.dirsd_reply={.dirs_version=DOOR_ABI_VERSION}},.diroo_source=(uintptr_t)a.data,.diroo_size=a.size};
    for(unsigned mode=0;mode<5;mode++){struct door_ioc_reply_ool arg=original;
        if(mode==0)arg.diroo_reply.dirsd_reply.dirs_version++;
        if(mode==1)arg.diroo_reply.dirsd_reply.dirs_flags=1;
        if(mode==2)arg.diroo_reply.dirsd_reply.dirs_status=1;
        if(mode==3)arg.diroo_reply.dirsd_reserved=1;
        if(mode==4)arg.diroo_reply.dirsd_count=DOOR_RECEIVE_MAX_DESC;
        ATF_REQUIRE_ERRNO(mode==4?E2BIG:EINVAL,raw_op(DOOR_SC_REPLY_OOL_CONSUME,cap,(long)(uintptr_t)&arg,0,0,0)==-1);ATF_REQUIRE(a.data[0]==0x73);
    }
    ATF_REQUIRE(send_area(cap,a,NULL,0)==0);close(cap);finish_client(&c,0,1,a.size,true);missing(a.data);destroy(a);stop(fd,false);
}

ATF_TP_ADD_TCS(tp) {
    ATF_TP_ADD_TC(tp, sync_copy);
    ATF_TP_ADD_TC(tp, sync_move);
    ATF_TP_ADD_TC(tp, sync_mixed);
    ATF_TP_ADD_TC(tp, sync_mapped_reply);
    ATF_TP_ADD_TC(tp, async_copy);
    ATF_TP_ADD_TC(tp, async_move);
    ATF_TP_ADD_TC(tp, async_mixed);
    ATF_TP_ADD_TC(tp, revoke_preserves_reply);
    ATF_TP_ADD_TC(tp, empty_ool);
    ATF_TP_ADD_TC(tp, subrange);
    ATF_TP_ADD_TC(tp, metadata_fault_retry);
    ATF_TP_ADD_TC(tp, partial_fd_capture_retry);
    ATF_TP_ADD_TC(tp, unaligned_retry);
    ATF_TP_ADD_TC(tp, unreadable_retry);
    ATF_TP_ADD_TC(tp, original_reply_limit);
    ATF_TP_ADD_TC(tp, data_only_rejected);
    ATF_TP_ADD_TC(tp, async_data_only_rejected);
    ATF_TP_ADD_TC(tp, capsicum_preserves);
    ATF_TP_ADD_TC(tp, cancel_preserves_sources);
    ATF_TP_ADD_TC(tp, completion_close_preserves);
    ATF_TP_ADD_TC(tp, completion_close_discards);
    ATF_TP_ADD_TC(tp, sender_fd_limit);
    ATF_TP_ADD_TC(tp, sender_exit);
    ATF_TP_ADD_TC(tp, alias_single_winner);
    ATF_TP_ADD_TC(tp, sync_forward_chain);
    ATF_TP_ADD_TC(tp, async_forward_chain);
    ATF_TP_ADD_TC(tp, exported_callback);
    ATF_TP_ADD_TC(tp, raw_readonly_record);
    ATF_TP_ADD_TC(tp, raw_record_in_source);
    ATF_TP_ADD_TC(tp, vfork_preserves);
    ATF_TP_ADD_TC(tp, async_retained_retry);
    ATF_TP_ADD_TC(tp, public_validation);
    ATF_TP_ADD_TC(tp, private_view_version);
    ATF_TP_ADD_TC(tp, raw_validation);
    return atf_no_error();
}
