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
struct client {door_desc_t request_desc;int service,rc,error;pthread_t thread;door_arg_t arg;char request[1],buffer[16];door_async_t *ctx;struct result result;uint64_t id;};
static void *sync_client(void *p){struct client *c=p;c->rc=door_call(c->service,&c->arg);c->error=errno;return NULL;}
static void start(struct client *c,int service,bool async,bool data_only,bool mapped,int request_fd){
    memset(c,0,sizeof(*c));c->service=service;c->request[0]='q';c->arg=(door_arg_t){.data_ptr=c->request,.data_size=1,.rbuf=mapped?NULL:c->buffer,.rsize=mapped?0:sizeof(c->buffer)};
    if(async){ATF_REQUIRE(door_async_open_poll(service,4,&c->ctx)==0);int rc=data_only?door_async_submit(c->ctx,"q",1,completed_data,&c->result,&c->id):door_async_submit_desc(c->ctx,"q",1,completed,&c->result,&c->id);ATF_REQUIRE(rc==0);}
    else {if(request_fd>=0){c->arg.desc_ptr=&c->request_desc;c->arg.desc_num=1;c->request_desc=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=request_fd};}ATF_REQUIRE(pthread_create(&c->thread,NULL,sync_client,c)==0);}
}
static void finish_client(struct client *c,int expected,unsigned count,size_t size,bool uniform){
    if(c->ctx){collect(c->ctx,&c->result);ATF_REQUIRE(c->result.status==expected&&c->result.count==count&&c->result.id==c->id);}
    else {ATF_REQUIRE(pthread_join(c->thread,NULL)==0);ATF_REQUIRE_MSG(c->rc==(expected?-1:0)&&(!expected||c->error==expected),"CALL result=%d errno=%d expected=%d",c->rc,c->error,expected);if(!expected){ATF_REQUIRE(c->arg.data_size==2&&!memcmp(c->arg.data_ptr,"ok",2)&&c->arg.desc_num==count);c->result.count=count;for(unsigned n=0;n<count;n++)c->result.fds[n]=c->arg.desc_ptr[n].d_descriptor;}}
    for(unsigned n=0;n<count;n++){ATF_REQUIRE((fcntl(c->result.fds[n],F_GETFD)&FD_CLOEXEC)!=0);if(n==0){size_t actual;ATF_REQUIRE(door_ool_size(c->result.fds[n],&actual)==0&&actual==size);if(uniform)check(c->result.fds[n],size,0x73);}close(c->result.fds[n]);}
    if(c->ctx){ATF_REQUIRE(door_async_close(c->ctx)==0);c->ctx=NULL;}
    else if(!expected){free(c->arg.desc_ptr);if(c->arg.rbuf!=c->buffer&&c->arg.rbuf)ATF_REQUIRE(munmap(c->arg.rbuf,c->arg.rsize)==0);}
}
static void stop(int fd,bool revoked){if(!revoked)ATF_REQUIRE(door_revoke(fd)==0);close(fd);}

enum mode { NORMAL, COPY, MOVE, MIXED, EMPTY, SUBRANGE, BAD_DATA, BAD_FD,
    UNALIGNED, UNREADABLE, SHARED, LIMIT, REFUSE, ASYNC_DATA_ONLY,
    PRIVATE_VIEW, CANCEL, REVOKE, FD_LIMIT, REQUEST_FD, DOUBLE_RETURN };
struct fixture {enum mode mode;int service,done[2],ready[2],resume[2];struct area source;void *consumed;
    int originals[2];unsigned extras;};
static void signal_byte(int fd){ATF_REQUIRE(write(fd,"x",1)==1);}
static void wait_byte(int fd){struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);char b;ATF_REQUIRE(read(fd,&b,1)==1);}
static void callback(void *cookie,char *data,size_t size,door_desc_t *request,uint_t count)
{
    struct fixture *f=cookie;ATF_REQUIRE(size==1&&data[0]=='q');
    ATF_REQUIRE(count==(f->mode==REQUEST_FD?1U:0U));
    if(count){ATF_REQUIRE(fcntl(request[0].d_descriptor,F_GETFD)>=0);close(request[0].d_descriptor);}
    struct area a=area(f->mode==SUBRANGE?4:2);f->source=a;
    void *source=a.data;size_t bytes=a.size;int base=-1;door_ool_private_t view;
    if(f->mode==EMPTY)bytes=0;
    if(f->mode==SUBRANGE){source=a.data+a.page;bytes=2*a.page;}
    if(f->mode==PRIVATE_VIEW){memset(a.data,0x19,a.size);base=door_ool_create_flags(a.data,a.size,DOOR_OOL_CREATE_REQUIRE_COW);ATF_REQUIRE(base>=0);ATF_REQUIRE(door_ool_map_private(base,&view)==0);memset(view.dop_addr,0x73,view.dop_size);source=view.dop_addr;bytes=view.dop_size;}
    f->consumed=source;
    door_desc_t extra[2];unsigned extras=f->mode==COPY||f->mode==MOVE?1:f->mode==MIXED?2:0;f->extras=extras;
    for(unsigned n=0;n<extras;n++){f->originals[n]=open("/dev/null",O_RDONLY);ATF_REQUIRE(f->originals[n]>=0);extra[n]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|((f->mode==MOVE||n==1)?DOOR_RELEASE:0),.d_descriptor=f->originals[n]};}
    int expected=0,rc;void *attempt=source;size_t length=bytes;const void *meta="ok";
    if(f->mode==BAD_DATA){meta=(void *)1;expected=EFAULT;}
    if(f->mode==UNALIGNED){attempt=a.data+1;length=a.size-1;expected=EINVAL;}
    if(f->mode==UNREADABLE){ATF_REQUIRE(mprotect(a.data,a.size,PROT_NONE)==0);expected=ENOTSUP;}
    if(f->mode==SHARED){ATF_REQUIRE(mmap(a.data,a.size,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON|MAP_FIXED,-1,0)==a.data);memset(a.data,0x73,a.size);expected=ENOTSUP;}
    int bad_source=-1;
    if(f->mode==BAD_FD){bad_source=open("/dev/null",O_RDONLY);ATF_REQUIRE(bad_source>=0);extra[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=bad_source};extra[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=65535};extras=2;expected=EBADF;}
    if(f->mode==LIMIT)expected=ENFILE;
    if(f->mode==REFUSE||f->mode==ASYNC_DATA_ONLY)expected=ENOTSUP;
    if(f->mode==CANCEL||f->mode==REVOKE){signal_byte(f->ready[1]);wait_byte(f->resume[0]);expected=ECANCELED;}
    struct rlimit old_limit;int filled[128];unsigned used=0;
    if(f->mode==FD_LIMIT){ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&old_limit)==0);struct rlimit small=old_limit;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);while(used<128){int fd=open("/dev/null",O_RDONLY);if(fd<0)break;filled[used++]=fd;}ATF_REQUIRE(errno==EMFILE);}
    rc=door_return_ool_consume(meta,2,attempt,length,extra,extras);
    if(f->mode==FD_LIMIT){while(used)close(filled[--used]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&old_limit)==0);}
    if(expected){ATF_REQUIRE_MSG(rc==-1&&errno==expected,"mode=%d result=%d errno=%d expected=%d",f->mode,rc,errno,expected);
        if(f->mode==UNREADABLE)ATF_REQUIRE(mprotect(a.data,a.size,PROT_READ|PROT_WRITE)==0);
        ATF_REQUIRE(a.data[0]==0x73);if(bad_source>=0){ATF_REQUIRE(fcntl(bad_source,F_GETFD)>=0);close(bad_source);}
        if(f->mode==BAD_DATA||f->mode==BAD_FD||f->mode==UNALIGNED||f->mode==UNREADABLE){ATF_REQUIRE(door_return_ool_consume("ok",2,source,bytes,NULL,0)==0);}
        else {char reply[]="ok"; (void)door_return(reply,2,NULL,0);}
    } else {ATF_REQUIRE_MSG(rc==0,"mode=%d errno=%d",f->mode,errno);if(f->mode==DOUBLE_RETURN){char reply[]="bad";ATF_REQUIRE_ERRNO(EINVAL,door_return(reply,3,NULL,0)==-1);ATF_REQUIRE_ERRNO(EINVAL,door_return_ool_consume(NULL,0,NULL,0,NULL,0)==-1);}}
    if(base>=0){close(view.dop_fd);check(base,a.size,0x19);close(base);}
    for(unsigned n=0;n<f->extras;n++)if((extra[n].d_attributes&DOOR_RELEASE)==0){ATF_REQUIRE(fcntl(f->originals[n],F_GETFD)>=0);close(f->originals[n]);}
    signal_byte(f->done[1]);
}
static void init_fixture(struct fixture *f,enum mode mode){memset(f,0,sizeof(*f));f->mode=mode;ATF_REQUIRE(pipe(f->done)==0&&pipe(f->ready)==0&&pipe(f->resume)==0);}
static void close_fixture(struct fixture *f){close(f->done[0]);close(f->done[1]);close(f->ready[0]);close(f->ready[1]);close(f->resume[0]);close(f->resume[1]);}
static void run(bool async,enum mode mode,bool mapped,unsigned repetitions)
{
    alarm(30);struct fixture f;init_fixture(&f,mode);int fd=door_create(callback,&f,mode==REFUSE?DOOR_REFUSE_DESC:0);ATF_REQUIRE(fd>=0);f.service=fd;
    if(mode==LIMIT)ATF_REQUIRE(door_setparam(fd,DOOR_PARAM_DESC_MAX,0)==0);
    for(unsigned iteration=0;iteration<repetitions;iteration++){
        int request=mode==REQUEST_FD?open("/dev/null",O_RDONLY):-1;if(mode==REQUEST_FD)ATF_REQUIRE(request>=0);
        struct client c;start(&c,fd,async,mode==ASYNC_DATA_ONLY,mapped,request);
        if(mode==CANCEL||mode==REVOKE){wait_byte(f.ready[0]);if(mode==CANCEL)ATF_REQUIRE(door_async_cancel(c.ctx,c.id)==0);else ATF_REQUIRE(door_revoke(fd)==0);signal_byte(f.resume[1]);}
        bool rejected=mode==SHARED||mode==LIMIT||mode==REFUSE||mode==ASYNC_DATA_ONLY||mode==CANCEL||mode==REVOKE;
        unsigned resources=rejected?0:1+(mode==COPY||mode==MOVE?1:mode==MIXED?2:0);
        int expected=mode==CANCEL?ECANCELED:mode==REVOKE?EBADF:0;
        if(mode==FD_LIMIT)wait_byte(f.done[0]);
        finish_client(&c,expected,resources,mode==EMPTY?0:2*(size_t)getpagesize(),!rejected);
        if(rejected&&mode!=CANCEL&&mode!=REVOKE)ATF_REQUIRE(door_revoke(fd)==0);
        if(mode!=FD_LIMIT)wait_byte(f.done[0]);
        for(unsigned n=0;n<f.extras;n++)if(mode==MOVE||n==1)ATF_REQUIRE_ERRNO(EBADF,fcntl(f.originals[n],F_GETFD)==-1);
        if(rejected||mode==EMPTY)ATF_REQUIRE(f.source.data[0]==0x73);else if(mode==SUBRANGE){missing(f.source.data+f.source.page);ATF_REQUIRE(f.source.data[0]==0x73&&f.source.data[3*f.source.page]==0x73);}else if(mode==PRIVATE_VIEW){missing(f.consumed);ATF_REQUIRE(f.source.data[0]==0x19);}else missing(f.source.data);
        destroy(f.source);if(request>=0){ATF_REQUIRE(fcntl(request,F_GETFD)>=0);close(request);}
    }
    stop(fd,mode==REVOKE||mode==SHARED||mode==LIMIT||mode==REFUSE||mode==ASYNC_DATA_ONLY);close_fixture(&f);
}
#define CASE(name,async,mode,mapped,n) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;run(async,mode,mapped,n);}
CASE(sync_copy,false,COPY,false,1)
CASE(sync_move,false,MOVE,false,1)
CASE(sync_mixed,false,MIXED,false,1)
CASE(async_copy,true,COPY,false,1)
CASE(async_move,true,MOVE,false,1)
CASE(async_mixed,true,MIXED,false,1)
CASE(mapped_reply,false,NORMAL,true,1)
CASE(empty_ool,false,EMPTY,false,1)
CASE(subrange,false,SUBRANGE,false,1)
CASE(metadata_fault_retry,false,BAD_DATA,false,1)
CASE(partial_fd_capture_retry,false,BAD_FD,false,1)
CASE(unaligned_retry,false,UNALIGNED,false,1)
CASE(unreadable_retry,false,UNREADABLE,false,1)
CASE(shared_fallback,false,SHARED,false,1)
CASE(reply_limit_fallback,false,LIMIT,false,1)
CASE(refuse_desc_fallback,false,REFUSE,false,1)
CASE(async_data_only_fallback,true,ASYNC_DATA_ONLY,false,1)
CASE(private_view_version,false,PRIVATE_VIEW,false,1)
CASE(cancel_preserves_source,true,CANCEL,false,1)
CASE(revoke_preserves_source,true,REVOKE,false,1)
CASE(sender_fd_limit,true,FD_LIMIT,false,1)
CASE(request_fd,false,REQUEST_FD,false,1)
CASE(repeated_callbacks,false,NORMAL,false,16)
CASE(async_repeated_callbacks,true,NORMAL,false,16)
CASE(double_return_rejected,false,DOUBLE_RETURN,false,1)
static void relay(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){(void)fds;ATF_REQUIRE(count==0&&door_forward(*(int *)cookie,data,size)==0);}
static void chain(bool async){
    alarm(30);struct fixture f;init_fixture(&f,MIXED);int backend=door_create(callback,&f,DOOR_ALLOW_FORWARD);ATF_REQUIRE(backend>=0);f.service=backend;
    int second=door_create(relay,&backend,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);int first=door_create(relay,&second,DOOR_ALLOW_FORWARD);ATF_REQUIRE(first>=0);
    struct client c;start(&c,first,async,false,false,-1);finish_client(&c,0,3,2*(size_t)getpagesize(),true);wait_byte(f.done[0]);ATF_REQUIRE_ERRNO(EBADF,fcntl(f.originals[1],F_GETFD)==-1);missing(f.source.data);destroy(f.source);stop(first,false);stop(second,false);stop(backend,false);close_fixture(&f);
}
ATF_TC_WITHOUT_HEAD(sync_forward_chain);ATF_TC_BODY(sync_forward_chain,tc){(void)tc;chain(false);}
ATF_TC_WITHOUT_HEAD(async_forward_chain);ATF_TC_BODY(async_forward_chain,tc){(void)tc;chain(true);}
struct raw_job {int fd;unsigned mode;struct area source;};
static void *raw_worker(void *cookie){
    struct raw_job *j=cookie;ATF_REQUIRE(raw_op(DOOR_SC_BIND,j->fd,0,0,0,0)==0);char data[16];struct door_ioc_return_shm receive;
    raw_receive_init(&receive,data,sizeof(data));ATF_REQUIRE(raw_op(DOOR_SC_RETURN,(long)(uintptr_t)&receive,0,0,0,0)==0);
    struct area a=area(2);j->source=a;struct door_ioc_return_ool arg={.dirt_call_id=receive.dirs_return.dir_call_id,.dirt_reply={.diroo_reply={.dirsd_reply={.dirs_version=DOOR_ABI_VERSION,.dirs_ptr=(uintptr_t)"ok",.dirs_size=2}},.diroo_source=(uintptr_t)a.data,.diroo_size=a.size}};
    if(j->mode==2){for(unsigned n=0;n<6;n++){struct door_ioc_return_ool bad=arg;if(n==0)bad.dirt_call_id++;if(n==1)bad.dirt_reply.diroo_reply.dirsd_reply.dirs_version++;if(n==2)bad.dirt_reply.diroo_reply.dirsd_reply.dirs_flags=1;if(n==3)bad.dirt_reply.diroo_reply.dirsd_reply.dirs_status=1;if(n==4)bad.dirt_reply.diroo_reply.dirsd_count=DOOR_RECEIVE_MAX_DESC;if(n==5)bad.dirt_reply.diroo_reply.dirsd_reserved=1;ATF_REQUIRE_ERRNO(n==4?E2BIG:EINVAL,raw_op(DOOR_SC_RETURN_OOL_CONSUME,(long)(uintptr_t)&bad,0,0,0,0)==-1);ATF_REQUIRE(a.data[0]==0x73);}}
    if(j->mode==3){pid_t child=vfork();ATF_REQUIRE(child>=0);if(child==0){int rc=raw_op(DOOR_SC_RETURN_OOL_CONSUME,(long)(uintptr_t)&arg,0,0,0,0);_exit(rc==-1&&errno==EBUSY?0:23);}wait_ok(child);ATF_REQUIRE(a.data[0]==0x73);}
    struct door_ioc_return_ool *record=&arg;void *readonly=MAP_FAILED;
    if(j->mode==0){readonly=mmap(NULL,a.page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(readonly!=MAP_FAILED);record=readonly;*record=arg;ATF_REQUIRE(mprotect(readonly,a.page,PROT_READ)==0);}
    if(j->mode==1){record=(void *)a.data;*record=arg;}
    ATF_REQUIRE(raw_op(DOOR_SC_RETURN_OOL_CONSUME,(long)(uintptr_t)record,0,0,0,0)==0);
    if(readonly!=MAP_FAILED)ATF_REQUIRE(munmap(readonly,a.page)==0);
    ATF_REQUIRE(raw_op(DOOR_SC_UNBIND,0,0,0,0,0)==0);return NULL;
}
static void raw_case(unsigned mode){alarm(30);int fd=raw_create(0);struct raw_job j={.fd=fd,.mode=mode};pthread_t worker;ATF_REQUIRE(pthread_create(&worker,NULL,raw_worker,&j)==0);struct client c;start(&c,fd,false,false,false,-1);finish_client(&c,0,1,2*(size_t)getpagesize(),mode!=1);ATF_REQUIRE(pthread_join(worker,NULL)==0);missing(j.source.data);destroy(j.source);stop(fd,false);}
ATF_TC_WITHOUT_HEAD(raw_readonly_record);ATF_TC_BODY(raw_readonly_record,tc){(void)tc;raw_case(0);}
ATF_TC_WITHOUT_HEAD(raw_record_in_source);ATF_TC_BODY(raw_record_in_source,tc){(void)tc;raw_case(1);}
ATF_TC_WITHOUT_HEAD(raw_validation_retry);ATF_TC_BODY(raw_validation_retry,tc){(void)tc;raw_case(2);}
ATF_TC_WITHOUT_HEAD(vfork_preserves);ATF_TC_BODY(vfork_preserves,tc){(void)tc;raw_case(3);}
ATF_TC_WITHOUT_HEAD(outside_callback);ATF_TC_BODY(outside_callback,tc){(void)tc;struct area a=area(2);ATF_REQUIRE_ERRNO(EINVAL,door_return_ool_consume("ok",2,a.data,a.size,NULL,0)==-1);ATF_REQUIRE(a.data[0]==0x73);struct door_ioc_return_ool arg={.dirt_call_id=1,.dirt_reply={.diroo_reply={.dirsd_reply={.dirs_version=DOOR_ABI_VERSION}}}};ATF_REQUIRE_ERRNO(EPERM,raw_op(DOOR_SC_RETURN_OOL_CONSUME,(long)(uintptr_t)&arg,0,0,0,0)==-1);destroy(a);}

static void oneway_callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){
    (void)data;(void)size;(void)fds;ATF_REQUIRE(count==0);struct fixture *f=cookie;f->source=area(2);
    ATF_REQUIRE_ERRNO(ENOTSUP,door_return_ool_consume(NULL,0,f->source.data,f->source.size,NULL,0)==-1);
    ATF_REQUIRE(f->source.data[0]==0x73);signal_byte(f->done[1]);
}
ATF_TC_WITHOUT_HEAD(oneway_preserves);ATF_TC_BODY(oneway_preserves,tc){
    (void)tc;alarm(30);struct fixture f;init_fixture(&f,NORMAL);int fd=door_create(oneway_callback,&f,DOOR_ONEWAY);ATF_REQUIRE(fd>=0);
    ATF_REQUIRE(door_oneway(fd,NULL,0)==0);wait_byte(f.done[0]);ATF_REQUIRE(f.source.data[0]==0x73);destroy(f.source);stop(fd,false);close_fixture(&f);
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
ATF_TC_WITHOUT_HEAD(sender_exit);ATF_TC_BODY(sender_exit,tc){
    (void)tc;alarm(30);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){close(sockets[0]);struct fixture f;init_fixture(&f,NORMAL);int fd=door_create(callback,&f,0);ATF_REQUIRE(fd>=0);transfer_service(sockets[1],fd);wait_byte(f.done[0]);_exit(0);}
    close(sockets[1]);int fd=take_service(sockets[0]);struct client c;start(&c,fd,true,false,false,-1);wait_ok(child);finish_client(&c,0,1,2*(size_t)getpagesize(),true);close(fd);close(sockets[0]);
}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp, sender_exit);
    ATF_TP_ADD_TC(tp, oneway_preserves);
    ATF_TP_ADD_TC(tp, sync_copy);
    ATF_TP_ADD_TC(tp, sync_move);
    ATF_TP_ADD_TC(tp, sync_mixed);
    ATF_TP_ADD_TC(tp, async_copy);
    ATF_TP_ADD_TC(tp, async_move);
    ATF_TP_ADD_TC(tp, async_mixed);
    ATF_TP_ADD_TC(tp, mapped_reply);
    ATF_TP_ADD_TC(tp, empty_ool);
    ATF_TP_ADD_TC(tp, subrange);
    ATF_TP_ADD_TC(tp, metadata_fault_retry);
    ATF_TP_ADD_TC(tp, partial_fd_capture_retry);
    ATF_TP_ADD_TC(tp, unaligned_retry);
    ATF_TP_ADD_TC(tp, unreadable_retry);
    ATF_TP_ADD_TC(tp, shared_fallback);
    ATF_TP_ADD_TC(tp, reply_limit_fallback);
    ATF_TP_ADD_TC(tp, refuse_desc_fallback);
    ATF_TP_ADD_TC(tp, async_data_only_fallback);
    ATF_TP_ADD_TC(tp, private_view_version);
    ATF_TP_ADD_TC(tp, cancel_preserves_source);
    ATF_TP_ADD_TC(tp, revoke_preserves_source);
    ATF_TP_ADD_TC(tp, sender_fd_limit);
    ATF_TP_ADD_TC(tp, request_fd);
    ATF_TP_ADD_TC(tp, repeated_callbacks);
    ATF_TP_ADD_TC(tp, async_repeated_callbacks);
    ATF_TP_ADD_TC(tp, double_return_rejected);
    ATF_TP_ADD_TC(tp, sync_forward_chain);
    ATF_TP_ADD_TC(tp, async_forward_chain);
    ATF_TP_ADD_TC(tp, raw_readonly_record);
    ATF_TP_ADD_TC(tp, raw_record_in_source);
    ATF_TP_ADD_TC(tp, raw_validation_retry);
    ATF_TP_ADD_TC(tp, vfork_preserves);
    ATF_TP_ADD_TC(tp, outside_callback);
    return atf_no_error();
}
