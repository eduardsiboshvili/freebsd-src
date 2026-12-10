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

enum mode { NORMAL,COPY,MOVE,MIXED,ALL_MOVE,EMPTY,SUBRANGE,PRIVATE_VIEW,
    BAD_METADATA,BAD_VECTOR,BAD_FD,FORGED_OOL,BAD_FLAGS,DUP_MOVE,
    UNALIGNED,UNREADABLE,SHARED,LIMIT,REFUSE,FULL,DEAD_TARGET,
    NO_SOURCE_OPT,NO_TARGET_OPT,SELF,RIGHTS,CANCEL,REVOKE,FD_LIMIT,
    REQUEST_FD,DOUBLE_FORWARD,ASYNC_DATA_ONLY,METADATA_IN_SOURCE,LARGE };
struct fixture {enum mode mode;int target,service,done[2],ready[2],resume[2];
    struct area source;void *consumed;size_t bytes;int originals[2];unsigned extras;
    unsigned flags[2];atomic_uint oneway_calls;};
static void signal_byte(int fd){ATF_REQUIRE(write(fd,"x",1)==1);}
static void wait_byte(int fd){struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);char byte;ATF_REQUIRE(read(fd,&byte,1)==1);}
static bool rejected(enum mode m){return m>=BAD_METADATA&&m<=REVOKE;}
static bool retry_forward(enum mode m){return m>=BAD_METADATA&&m<=UNREADABLE;}
static void init_fixture(struct fixture *f,enum mode mode,int target){memset(f,0,sizeof(*f));f->mode=mode;f->target=target;ATF_REQUIRE(pipe(f->done)==0&&pipe(f->ready)==0&&pipe(f->resume)==0);}
static void close_fixture(struct fixture *f){close(f->done[0]);close(f->done[1]);close(f->ready[0]);close(f->ready[1]);close(f->resume[0]);close(f->resume[1]);}
static void forwarding(void *cookie,char *data,size_t size,door_desc_t *incoming,uint_t count)
{
    struct fixture *f=cookie;ATF_REQUIRE(size==1&&data[0]=='q'&&count==(f->mode==REQUEST_FD?1U:0U));
    if(count){ATF_REQUIRE(fcntl(incoming[0].d_descriptor,F_GETFD)>=0);close(incoming[0].d_descriptor);}
    struct area a=area(f->mode==SUBRANGE?4:f->mode==LARGE?256:2);f->source=a;void *source=a.data;size_t bytes=a.size;
    if(f->mode==EMPTY)bytes=0;
    if(f->mode==SUBRANGE){source=a.data+a.page;bytes=2*a.page;}
    int base=-1;door_ool_private_t view;
    if(f->mode==PRIVATE_VIEW){memset(a.data,0x19,a.size);base=door_ool_create_flags(a.data,a.size,DOOR_OOL_CREATE_REQUIRE_COW);ATF_REQUIRE(base>=0);ATF_REQUIRE(door_ool_map_private(base,&view)==0);memset(view.dop_addr,0x73,view.dop_size);source=view.dop_addr;bytes=view.dop_size;}
    f->consumed=source;f->bytes=bytes;
    f->extras=f->mode==COPY||f->mode==MOVE?1:f->mode==MIXED||f->mode==ALL_MOVE||rejected(f->mode)?2:0;
    door_forward_resource_t extras[2]={{0}};
    for(unsigned n=0;n<f->extras;n++){
        if(f->extras==2&&n==0){unsigned char byte=0x39;f->originals[n]=door_ool_create_flags(&byte,1,DOOR_OOL_CREATE_FORCE_COPY);f->flags[n]=DOOR_FORWARD_RESOURCE_OOL;}
        else {f->originals[n]=open("/dev/null",O_RDONLY);f->flags[n]=0;}
        ATF_REQUIRE(f->originals[n]>=0);if(f->mode==MOVE||f->mode==ALL_MOVE||n==1)f->flags[n]|=DOOR_FORWARD_RESOURCE_MOVE;
        extras[n]=(door_forward_resource_t){f->originals[n],f->flags[n]};
    }
    door_forward_resource_t attempted[2];memcpy(attempted,extras,sizeof(attempted));
    const door_forward_resource_t *vector=attempted;const void *metadata="ok";void *address=source;size_t length=bytes;int target=f->target,alias=-1,expected=0;
    if(f->mode==METADATA_IN_SOURCE){memcpy(a.data,"ok",2);metadata=a.data;}
    if(f->mode==BAD_METADATA){metadata=(void *)1;expected=EFAULT;}
    if(f->mode==BAD_VECTOR){vector=(void *)1;expected=EFAULT;}
    if(f->mode==BAD_FD){attempted[0].dfr_flags|=DOOR_FORWARD_RESOURCE_MOVE;attempted[1].dfr_fd=65535;expected=EBADF;}
    if(f->mode==FORGED_OOL){attempted[1].dfr_flags|=DOOR_FORWARD_RESOURCE_OOL;expected=EINVAL;}
    if(f->mode==BAD_FLAGS){attempted[1].dfr_flags|=0x80000000U;expected=EINVAL;}
    if(f->mode==DUP_MOVE){attempted[0].dfr_flags|=DOOR_FORWARD_RESOURCE_MOVE;attempted[1]=attempted[0];expected=EINVAL;}
    if(f->mode==UNALIGNED){address=a.data+1;length=a.size-1;expected=EINVAL;}
    if(f->mode==UNREADABLE){ATF_REQUIRE(mprotect(a.data,a.size,PROT_NONE)==0);expected=ENOTSUP;}
    if(f->mode==SHARED){ATF_REQUIRE(mmap(a.data,a.size,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON|MAP_FIXED,-1,0)==a.data);memset(a.data,0x73,a.size);expected=ENOTSUP;}
    if(f->mode==LIMIT)expected=ENFILE;
    if(f->mode==REFUSE)expected=ENOTSUP;
    if(f->mode==FULL)expected=EAGAIN;
    if(f->mode==DEAD_TARGET)expected=EBADF;
    if(f->mode==NO_SOURCE_OPT||f->mode==NO_TARGET_OPT)expected=EPERM;
    if(f->mode==SELF){target=f->service;expected=ELOOP;}
    if(f->mode==RIGHTS){alias=dup(target);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_EVENT);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);target=alias;expected=ENOTCAPABLE;}
    if(f->mode==CANCEL||f->mode==REVOKE){signal_byte(f->ready[1]);wait_byte(f->resume[0]);expected=ECANCELED;}
    struct rlimit saved;int filled[128];unsigned used=0;
    if(f->mode==FD_LIMIT){ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);while(used<128){int fd=open("/dev/null",O_RDONLY);if(fd<0)break;filled[used++]=fd;}ATF_REQUIRE(used<128&&errno==EMFILE);}
    int rc=door_forward_ool_consume(target,metadata,2,address,length,vector,f->extras),error=errno;
    if(f->mode==FD_LIMIT){while(used)close(filled[--used]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);}
    if(alias>=0)close(alias);
    if(expected){ATF_REQUIRE_MSG(rc==-1&&error==expected,"mode=%d result=%d errno=%d expected=%d",f->mode,rc,error,expected);
        if(f->mode==UNREADABLE)ATF_REQUIRE(mprotect(a.data,a.size,PROT_READ|PROT_WRITE)==0);
        ATF_REQUIRE(a.data[0]==0x73);for(unsigned n=0;n<f->extras;n++)ATF_REQUIRE(fcntl(f->originals[n],F_GETFD)>=0);
        if(retry_forward(f->mode))ATF_REQUIRE(door_forward_ool_consume(f->target,"ok",2,source,bytes,extras,f->extras)==0);
        else {for(unsigned n=0;n<f->extras;n++)close(f->originals[n]);f->extras=0;
            if(f->mode==SHARED||f->mode==CANCEL||f->mode==REVOKE){signal_byte(f->done[1]);char reply[]="ok";(void)door_return(reply,2,NULL,0);return;}
            ATF_REQUIRE(door_return_ool_consume("ok",2,source,bytes,NULL,0)==0);
        }
    } else {ATF_REQUIRE_MSG(rc==0,"mode=%d errno=%d",f->mode,error);
        if(f->mode==DOUBLE_FORWARD)ATF_REQUIRE_ERRNO(EINVAL,door_forward_ool_consume(f->target,NULL,0,NULL,0,NULL,0)==-1);
    }
    if(base>=0){close(view.dop_fd);check(base,a.size,0x19);close(base);}
    for(unsigned n=0;n<f->extras;n++)if(!(f->flags[n]&DOOR_FORWARD_RESOURCE_MOVE)){ATF_REQUIRE(fcntl(f->originals[n],F_GETFD)>=0);close(f->originals[n]);}
    signal_byte(f->done[1]);
}
static int backend(bool refuses,bool allows){int fd=refuses?door_receive_create(allows?DOOR_ALLOW_FORWARD:0):door_receive_create_desc(allows?DOOR_ALLOW_FORWARD:0);ATF_REQUIRE(fd>=0);return fd;}
static void full_queue(int fd){
    unsigned count;for(count=0;count<8192;count++){int once=door_send_once_create(fd,0);ATF_REQUIRE(once>=0);int rc=door_send_once_send(once,NULL,0),error=errno;close(once);if(rc==-1){ATF_REQUIRE(error==EAGAIN);break;}}
    ATF_REQUIRE(count>0&&count<8192);
}
static void answer(int fd,size_t bytes,unsigned extras,bool retry,bool data_only,bool uniform){
    char data[8];door_received_t request;door_desc_t fds[4];uint_t count=0;
    if(retry)ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(fd,data,sizeof(data),&request,fds,0,&count,0)==-1);
    ATF_REQUIRE(door_receive_desc(fd,data,sizeof(data),&request,fds,4,&count,0)==0);
    ATF_REQUIRE(request.dr_size==2&&!memcmp(data,"ok",2)&&count==extras+1&&request.dr_reply_fd>=0&&request.dr_cred.dc_pid==getpid());
    size_t actual;ATF_REQUIRE(door_ool_size(fds[0].d_descriptor,&actual)==0&&actual==bytes);if(uniform)check(fds[0].d_descriptor,bytes,0x73);
    if(extras==2)check(fds[1].d_descriptor,1,0x39);
    for(unsigned n=0;n<count;n++)ATF_REQUIRE((fcntl(fds[n].d_descriptor,F_GETFD)&FD_CLOEXEC)!=0);
    if(data_only)ATF_REQUIRE(door_reply_send(request.dr_reply_fd,0,"ok",2)==0);
    else ATF_REQUIRE(door_reply_send_fds(request.dr_reply_fd,0,"ok",2,fds,count)==0);
    for(unsigned n=0;n<count;n++)close(fds[n].d_descriptor);
    close(request.dr_reply_fd);
}
static void run(bool async,enum mode mode,bool capacity,unsigned repeat){
    alarm(30);int target=backend(mode==REFUSE,mode!=NO_TARGET_OPT);struct fixture f;init_fixture(&f,mode,target);
    int service=door_create(forwarding,&f,mode==NO_SOURCE_OPT?0:DOOR_ALLOW_FORWARD);ATF_REQUIRE(service>=0);f.service=service;
    if(mode==LIMIT)ATF_REQUIRE(door_setparam(target,DOOR_PARAM_DESC_MAX,0)==0);
    if(mode==FULL)full_queue(target);
    if(mode==DEAD_TARGET)ATF_REQUIRE(door_revoke(target)==0);
    for(unsigned n=0;n<repeat;n++){
        int request=mode==REQUEST_FD?open("/dev/null",O_RDONLY):-1;if(mode==REQUEST_FD)ATF_REQUIRE(request>=0);
        struct client c;start(&c,service,async,mode==ASYNC_DATA_ONLY,false,request);
        if(mode==CANCEL||mode==REVOKE){wait_byte(f.ready[0]);if(mode==CANCEL)ATF_REQUIRE(door_async_cancel(c.ctx,c.id)==0);else ATF_REQUIRE(door_revoke(service)==0);signal_byte(f.resume[1]);}
        wait_byte(f.done[0]);bool forwarded=!rejected(mode)||retry_forward(mode);unsigned resources=mode==SHARED||mode==CANCEL||mode==REVOKE||mode==ASYNC_DATA_ONLY?0:1+f.extras;
        if(forwarded)answer(target,f.bytes,f.extras,capacity,mode==ASYNC_DATA_ONLY,mode!=METADATA_IN_SOURCE);
        finish_client(&c,mode==CANCEL?ECANCELED:mode==REVOKE?EBADF:0,resources,f.bytes,resources!=0&&mode!=METADATA_IN_SOURCE);
        for(unsigned j=0;j<f.extras;j++)if(f.flags[j]&DOOR_FORWARD_RESOURCE_MOVE)ATF_REQUIRE_ERRNO(EBADF,fcntl(f.originals[j],F_GETFD)==-1);
        if(mode==SHARED||mode==CANCEL||mode==REVOKE||mode==EMPTY)ATF_REQUIRE(f.source.data[0]==0x73);
        else if(mode==SUBRANGE){missing(f.consumed);ATF_REQUIRE(f.source.data[0]==0x73&&f.source.data[3*f.source.page]==0x73);}
        else if(mode==PRIVATE_VIEW){missing(f.consumed);ATF_REQUIRE(f.source.data[0]==0x19);}
        else missing(f.source.data);
        destroy(f.source);if(request>=0)close(request);
    }
    stop(service,mode==REVOKE);stop(target,mode==DEAD_TARGET);close_fixture(&f);
}
#define CASE(name,async,mode,capacity,n) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;run(async,mode,capacity,n);}
CASE(metadata_in_source,false,METADATA_IN_SOURCE,false,1)
CASE(large_source,false,LARGE,false,1)
CASE(sync_copy,false,COPY,false,1)
CASE(sync_move,false,MOVE,false,1)
CASE(sync_mixed,false,MIXED,false,1)
CASE(sync_all_move,false,ALL_MOVE,false,1)
CASE(async_copy,true,COPY,false,1)
CASE(async_move,true,MOVE,false,1)
CASE(async_mixed,true,MIXED,false,1)
CASE(empty_ool,false,EMPTY,false,1)
CASE(subrange,false,SUBRANGE,false,1)
CASE(private_view_version,false,PRIVATE_VIEW,false,1)
CASE(metadata_fault_retry,false,BAD_METADATA,false,1)
CASE(vector_fault_retry,false,BAD_VECTOR,false,1)
CASE(partial_capture_retry,false,BAD_FD,false,1)
CASE(forged_ool_retry,false,FORGED_OOL,false,1)
CASE(bad_flags_retry,false,BAD_FLAGS,false,1)
CASE(duplicate_move_retry,false,DUP_MOVE,false,1)
CASE(unaligned_retry,false,UNALIGNED,false,1)
CASE(unreadable_retry,false,UNREADABLE,false,1)
CASE(shared_preserves_source,false,SHARED,false,1)
CASE(receiver_limit_fallback,false,LIMIT,false,1)
CASE(receiver_refusal_fallback,false,REFUSE,false,1)
CASE(full_queue_fallback,false,FULL,false,1)
CASE(dead_target_fallback,false,DEAD_TARGET,false,1)
CASE(source_opt_in_required,false,NO_SOURCE_OPT,false,1)
CASE(target_opt_in_required,false,NO_TARGET_OPT,false,1)
CASE(self_forward_preserves,false,SELF,false,1)
CASE(capsicum_preserves,false,RIGHTS,false,1)
CASE(cancel_preserves_source,true,CANCEL,false,1)
CASE(revoke_preserves_source,true,REVOKE,false,1)
CASE(sender_fd_limit,true,FD_LIMIT,false,1)
CASE(request_fd,false,REQUEST_FD,false,1)
CASE(double_forward_rejected,false,DOUBLE_FORWARD,false,1)
CASE(async_data_only_reply,true,ASYNC_DATA_ONLY,false,1)
CASE(receive_capacity_retry,false,MIXED,true,1)
CASE(repeated_callbacks,false,NORMAL,false,16)
CASE(async_repeated_callbacks,true,NORMAL,false,16)
struct relay {int target,done[2];bool resources;};
static void relay_callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){
    struct relay *r=cookie;if(r->resources){door_forward_resource_t resources[4];ATF_REQUIRE(count<=4);for(unsigned n=0;n<count;n++)resources[n]=(door_forward_resource_t){fds[n].d_descriptor,DOOR_FORWARD_RESOURCE_MOVE|((n<=1)?DOOR_FORWARD_RESOURCE_OOL:0)};ATF_REQUIRE(door_forward_resources(r->target,data,size,resources,count)==0);}
    else ATF_REQUIRE(count==0&&door_forward(r->target,data,size)==0);
    signal_byte(r->done[1]);
}
static void chain(bool async,bool before){
    alarm(30);int target=backend(false,true);struct relay relay={.target=target,.resources=!before};ATF_REQUIRE(pipe(relay.done)==0);struct fixture f;init_fixture(&f,MIXED,target);
    int first,second;if(before){second=door_create(forwarding,&f,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);f.service=second;relay.target=second;first=door_create(relay_callback,&relay,DOOR_ALLOW_FORWARD);}
    else {second=door_create(relay_callback,&relay,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);f.target=second;first=door_create(forwarding,&f,DOOR_ALLOW_FORWARD);f.service=first;}
    ATF_REQUIRE(first>=0);struct client c;start(&c,first,async,false,false,-1);wait_byte(f.done[0]);wait_byte(relay.done[0]);answer(target,f.bytes,2,false,false,true);finish_client(&c,0,3,f.bytes,true);ATF_REQUIRE_ERRNO(EBADF,fcntl(f.originals[1],F_GETFD)==-1);missing(f.source.data);destroy(f.source);stop(first,false);stop(second,false);stop(target,false);close(relay.done[0]);close(relay.done[1]);close_fixture(&f);
}
ATF_TC_WITHOUT_HEAD(sync_existing_continuation);ATF_TC_BODY(sync_existing_continuation,tc){(void)tc;chain(false,true);}
ATF_TC_WITHOUT_HEAD(async_existing_continuation);ATF_TC_BODY(async_existing_continuation,tc){(void)tc;chain(true,true);}
ATF_TC_WITHOUT_HEAD(sync_forward_again);ATF_TC_BODY(sync_forward_again,tc){(void)tc;chain(false,false);}
ATF_TC_WITHOUT_HEAD(async_forward_again);ATF_TC_BODY(async_forward_again,tc){(void)tc;chain(true,false);}
struct raw_job {int service,target,done;unsigned mode;struct area source;};
static void *raw_worker(void *cookie){
    struct raw_job *j=cookie;ATF_REQUIRE(raw_op(DOOR_SC_BIND,j->service,0,0,0,0)==0);char data[8];struct door_ioc_return_shm receive;raw_receive_init(&receive,data,sizeof(data));ATF_REQUIRE(raw_op(DOOR_SC_RETURN,(long)(uintptr_t)&receive,0,0,0,0)==0);
    struct area a=area(2);j->source=a;struct door_ioc_forward_ool arg={.difo_forward={.difr_forward={.dif_version=DOOR_ABI_VERSION,.dif_target_fd=j->target,.dif_call_id=receive.dirs_return.dir_call_id,.dif_request_ptr=(uintptr_t)"ok",.dif_request_size=2}},.difo_source=(uintptr_t)a.data,.difo_size=a.size};
    if(j->mode==2)for(unsigned n=0;n<6;n++){struct door_ioc_forward_ool bad=arg;if(n==0)bad.difo_forward.difr_forward.dif_call_id++;if(n==1)bad.difo_forward.difr_forward.dif_version++;if(n==2)bad.difo_forward.difr_forward.dif_flags=DOOR_FORWARD_F_OOL;if(n==3)bad.difo_forward.difr_reserved=1;if(n==4)bad.difo_forward.difr_count=DOOR_RECEIVE_MAX_DESC;if(n==5)bad.difo_forward.difr_forward.dif_reserved=1;ATF_REQUIRE_ERRNO(n==0?ECANCELED:n==4?E2BIG:EINVAL,raw_op(DOOR_SC_FORWARD_OOL_CONSUME,(long)(uintptr_t)&bad,0,0,0,0)==-1);ATF_REQUIRE(a.data[0]==0x73);}
    if(j->mode==3){pid_t child=vfork();ATF_REQUIRE(child>=0);if(child==0){int rc=raw_op(DOOR_SC_FORWARD_OOL_CONSUME,(long)(uintptr_t)&arg,0,0,0,0);_exit(rc==-1&&errno==EBUSY?0:27);}wait_ok(child);ATF_REQUIRE(a.data[0]==0x73);}
    struct door_ioc_forward_ool *record=&arg;void *readonly=MAP_FAILED;
    if(j->mode==0){readonly=mmap(NULL,a.page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(readonly!=MAP_FAILED);record=readonly;*record=arg;ATF_REQUIRE(mprotect(readonly,a.page,PROT_READ)==0);}
    if(j->mode==1){record=(void *)a.data;*record=arg;}
    ATF_REQUIRE(raw_op(DOOR_SC_FORWARD_OOL_CONSUME,(long)(uintptr_t)record,0,0,0,0)==0);if(readonly!=MAP_FAILED)ATF_REQUIRE(munmap(readonly,a.page)==0);signal_byte(j->done);ATF_REQUIRE(raw_op(DOOR_SC_UNBIND,0,0,0,0,0)==0);return NULL;
}
static void raw_case(unsigned mode){alarm(30);int target=backend(false,true),source=raw_create(DOOR_ALLOW_FORWARD),done[2];ATF_REQUIRE(pipe(done)==0);struct raw_job j={.service=source,.target=target,.done=done[1],.mode=mode};pthread_t worker;ATF_REQUIRE(pthread_create(&worker,NULL,raw_worker,&j)==0);struct client c;start(&c,source,false,false,false,-1);wait_byte(done[0]);answer(target,2*(size_t)getpagesize(),0,false,false,mode!=1);finish_client(&c,0,1,2*(size_t)getpagesize(),mode!=1);ATF_REQUIRE(pthread_join(worker,NULL)==0);missing(j.source.data);destroy(j.source);stop(source,false);stop(target,false);close(done[0]);close(done[1]);}
ATF_TC_WITHOUT_HEAD(raw_readonly_record);ATF_TC_BODY(raw_readonly_record,tc){(void)tc;raw_case(0);}
ATF_TC_WITHOUT_HEAD(raw_record_in_source);ATF_TC_BODY(raw_record_in_source,tc){(void)tc;raw_case(1);}
ATF_TC_WITHOUT_HEAD(raw_validation_retry);ATF_TC_BODY(raw_validation_retry,tc){(void)tc;raw_case(2);}
ATF_TC_WITHOUT_HEAD(vfork_preserves);ATF_TC_BODY(vfork_preserves,tc){(void)tc;raw_case(3);}
ATF_TC_WITHOUT_HEAD(outside_callback);ATF_TC_BODY(outside_callback,tc){
    (void)tc;struct area a=area(2);int target=backend(false,true);
    ATF_REQUIRE_ERRNO(EINVAL,door_forward_ool_consume(target,NULL,0,a.data,a.size,NULL,0)==-1);
    struct door_ioc_forward_ool record={.difo_forward={.difr_forward={.dif_version=DOOR_ABI_VERSION,.dif_target_fd=target,.dif_call_id=1}},.difo_source=(uintptr_t)a.data,.difo_size=a.size};
    ATF_REQUIRE_ERRNO(EPERM,raw_op(DOOR_SC_FORWARD_OOL_CONSUME,(long)(uintptr_t)&record,0,0,0,0)==-1);
    ATF_REQUIRE(a.data[0]==0x73);destroy(a);stop(target,false);
}
static void oneway_callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    (void)fds;
    struct fixture *f=cookie;
    unsigned call=atomic_fetch_add_explicit(&f->oneway_calls,1,memory_order_relaxed);
    ATF_REQUIRE_MSG(call==0,"ONEWAY invoked callback %u times for one request",call+1);
    ATF_REQUIRE(count==0&&size<=1&&(size==0||data[0]=='q'));
    door_info_t info;
    int rc=door_info(DOOR_QUERY,&info),error=errno;
    ATF_REQUIRE_MSG(rc==0&&(info.di_attributes&DOOR_ONEWAY)!=0&&
        (info.di_attributes&DOOR_ALLOW_FORWARD)==0,
        "ONEWAY callback query: result=%d errno=%d",rc,error);
    /* Probe the same live binding without using libdoor's TLS call ID.
     * There is exactly one request on each fresh endpoint, hence ID 1. */
    struct door_ioc_cred raw_cred={.dicr_version=DOOR_ABI_VERSION,
        .dicr_call_id=1};
    int raw_rc=(int)raw_op(DOOR_SC_CRED,(long)(uintptr_t)&raw_cred,0,0,0,0);
    int raw_error=raw_rc==-1?errno:0;
    struct door_ioc_info snapshot={.di_version=DOOR_ABI_VERSION};
    int info_rc=(int)raw_op(DOOR_SC_INFO,f->service,
        (long)(uintptr_t)&snapshot,0,0,0);
    int info_error=info_rc==-1?errno:0;
    door_cred_t cred;
    rc=door_cred(&cred);error=rc==-1?errno:0;
    ATF_REQUIRE_MSG(rc==0&&cred.dc_pid==getpid()&&raw_rc==0&&
        raw_cred.dicr_cred.dc_pid==getpid()&&info_rc==0&&
        snapshot.di_active_calls==1&&snapshot.di_server_threads==1,
        "ONEWAY context bytes=%zu public=%d/%d raw_id1=%d/%d "
        "raw_pid=%d self=%d info=%d/%d active=%u pending=%u workers=%u attrs=%#x",
        size,rc,error,raw_rc,raw_error,(int)raw_cred.dicr_cred.dc_pid,
        (int)getpid(),info_rc,info_error,snapshot.di_active_calls,
        snapshot.di_pending_calls,snapshot.di_server_threads,snapshot.di_attributes);
    f->source=area(2);
    rc=door_forward_ool_consume(f->target,NULL,0,f->source.data,
        f->source.size,NULL,0);error=errno;
    ATF_REQUIRE_MSG(rc==-1&&error==EPERM,
        "ONEWAY public forward: result=%d errno=%d expected=%d",rc,error,EPERM);
    /* Each fresh endpoint has exactly one request, with kernel ID 1.
     * Exercise the kernel policy as well as the public early rejection. */
    struct door_ioc_forward_ool record={
        .difo_forward={.difr_forward={.dif_version=DOOR_ABI_VERSION,
            .dif_target_fd=f->target,.dif_call_id=1}},
        .difo_source=(uintptr_t)f->source.data,.difo_size=f->source.size};
    rc=(int)raw_op(DOOR_SC_FORWARD_OOL_CONSUME,
        (long)(uintptr_t)&record,0,0,0,0);error=errno;
    ATF_REQUIRE_MSG(rc==-1&&error==EPERM,
        "ONEWAY raw forward: result=%d errno=%d expected=%d",rc,error,EPERM);
    ATF_REQUIRE(f->source.data[0]==0x73);
    signal_byte(f->done[1]);
}
struct oneway_worker { pthread_t thread; unsigned created; };
static int
create_oneway_worker(door_info_t *info,void *(*start)(void *),void *arg,
    void *cookie)
{
    struct oneway_worker *worker=cookie;
    ATF_REQUIRE(info!=NULL&&(info->di_attributes&DOOR_PRIVATE)!=0);
    /* This fixture owns one joinable worker; depletion is disabled. */
    ATF_REQUIRE(worker->created==0);
    int error=pthread_create(&worker->thread,NULL,start,arg);
    if(error!=0){errno=error;return -1;}
    worker->created++;
    return 1;
}
static void
oneway_case(bool payload)
{
    alarm(30);
    for(unsigned iteration=0;iteration<16;iteration++){
        int target=backend(false,true);
        struct fixture f;
        struct oneway_worker worker={0};
        init_fixture(&f,NORMAL,target);
        atomic_init(&f.oneway_calls,0);
        int service=door_xcreate(oneway_callback,&f,
            DOOR_ONEWAY|DOOR_NO_DEPLETION_CB,create_oneway_worker,NULL,
            &worker,1);
        ATF_REQUIRE_MSG(service>=0,"xcreate errno=%d",errno);
        ATF_REQUIRE(worker.created==1);
        f.service=service;
        ATF_REQUIRE(door_oneway(service,payload?"q":NULL,payload?1:0)==0);
        wait_byte(f.done[0]);
        /* done reports the assertions, not callback/thread termination.
         * Revoke wakes RETURN, then join includes all worker cleanup before
         * fixture memory/FDs are released or ATF writes its final result. */
        ATF_REQUIRE(door_revoke(service)==0);
        ATF_REQUIRE(pthread_join(worker.thread,NULL)==0);
        ATF_REQUIRE(atomic_load_explicit(&f.oneway_calls,memory_order_relaxed)==1);
        ATF_REQUIRE(f.source.data[0]==0x73);
        destroy(f.source);
        close(service);
        stop(target,false);
        close_fixture(&f);
    }
}

ATF_TC_WITHOUT_HEAD(oneway_preserves);
ATF_TC_BODY(oneway_preserves,tc){(void)tc;oneway_case(false);}
ATF_TC_WITHOUT_HEAD(oneway_nonempty_preserves);
ATF_TC_BODY(oneway_nonempty_preserves,tc){(void)tc;oneway_case(true);}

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
    (void)tc;alarm(30);int target=backend(false,true),sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){close(sockets[0]);struct fixture f;init_fixture(&f,NORMAL,target);int fd=door_create(forwarding,&f,DOOR_ALLOW_FORWARD);ATF_REQUIRE(fd>=0);f.service=fd;transfer_service(sockets[1],fd);wait_byte(f.done[0]);_exit(0);}
    close(sockets[1]);int source=take_service(sockets[0]);struct client c;start(&c,source,true,false,false,-1);wait_ok(child);answer(target,2*(size_t)getpagesize(),0,false,false,true);finish_client(&c,0,1,2*(size_t)getpagesize(),true);close(source);close(sockets[0]);stop(target,false);
}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp, metadata_in_source);
    ATF_TP_ADD_TC(tp, large_source);
    ATF_TP_ADD_TC(tp, oneway_preserves);
    ATF_TP_ADD_TC(tp, oneway_nonempty_preserves);
    ATF_TP_ADD_TC(tp, sync_copy);
    ATF_TP_ADD_TC(tp, sync_move);
    ATF_TP_ADD_TC(tp, sync_mixed);
    ATF_TP_ADD_TC(tp, sync_all_move);
    ATF_TP_ADD_TC(tp, async_copy);
    ATF_TP_ADD_TC(tp, async_move);
    ATF_TP_ADD_TC(tp, async_mixed);
    ATF_TP_ADD_TC(tp, empty_ool);
    ATF_TP_ADD_TC(tp, subrange);
    ATF_TP_ADD_TC(tp, private_view_version);
    ATF_TP_ADD_TC(tp, metadata_fault_retry);
    ATF_TP_ADD_TC(tp, vector_fault_retry);
    ATF_TP_ADD_TC(tp, partial_capture_retry);
    ATF_TP_ADD_TC(tp, forged_ool_retry);
    ATF_TP_ADD_TC(tp, bad_flags_retry);
    ATF_TP_ADD_TC(tp, duplicate_move_retry);
    ATF_TP_ADD_TC(tp, unaligned_retry);
    ATF_TP_ADD_TC(tp, unreadable_retry);
    ATF_TP_ADD_TC(tp, shared_preserves_source);
    ATF_TP_ADD_TC(tp, receiver_limit_fallback);
    ATF_TP_ADD_TC(tp, receiver_refusal_fallback);
    ATF_TP_ADD_TC(tp, full_queue_fallback);
    ATF_TP_ADD_TC(tp, dead_target_fallback);
    ATF_TP_ADD_TC(tp, source_opt_in_required);
    ATF_TP_ADD_TC(tp, target_opt_in_required);
    ATF_TP_ADD_TC(tp, self_forward_preserves);
    ATF_TP_ADD_TC(tp, capsicum_preserves);
    ATF_TP_ADD_TC(tp, cancel_preserves_source);
    ATF_TP_ADD_TC(tp, revoke_preserves_source);
    ATF_TP_ADD_TC(tp, sender_fd_limit);
    ATF_TP_ADD_TC(tp, request_fd);
    ATF_TP_ADD_TC(tp, double_forward_rejected);
    ATF_TP_ADD_TC(tp, async_data_only_reply);
    ATF_TP_ADD_TC(tp, receive_capacity_retry);
    ATF_TP_ADD_TC(tp, repeated_callbacks);
    ATF_TP_ADD_TC(tp, async_repeated_callbacks);
    ATF_TP_ADD_TC(tp, sync_existing_continuation);
    ATF_TP_ADD_TC(tp, async_existing_continuation);
    ATF_TP_ADD_TC(tp, sync_forward_again);
    ATF_TP_ADD_TC(tp, async_forward_again);
    ATF_TP_ADD_TC(tp, raw_readonly_record);
    ATF_TP_ADD_TC(tp, raw_record_in_source);
    ATF_TP_ADD_TC(tp, raw_validation_retry);
    ATF_TP_ADD_TC(tp, vfork_preserves);
    ATF_TP_ADD_TC(tp, outside_callback);
    ATF_TP_ADD_TC(tp, sender_exit);
    return atf_no_error();
}
