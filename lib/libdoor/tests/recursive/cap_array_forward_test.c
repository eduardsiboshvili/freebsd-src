/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <pthread.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void echo(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){(void)cookie;(void)fds;(void)count;(void)door_return(data,size,NULL,0);}
static int source(void){alarm(30);int s=door_create(echo,NULL,0);ATF_REQUIRE(s>=0);/* Complete one CALL so the managed worker is bound and its dup FD is closed before FD-limit fixtures. */char q='q',reply[8];door_arg_t a={.data_ptr=&q,.data_size=1,.rbuf=reply,.rsize=sizeof(reply)};ATF_REQUIRE(door_call(s,&a)==0&&a.data_size==1);return s;}

static void stop(int fd,bool revoked){if(!revoked)ATF_REQUIRE(door_revoke(fd)==0);close(fd);}
static int client(int fd){int c=door_client_export(fd,0);ATF_REQUIRE(c>=0);return c;}
static int once(int fd){int c=door_send_once_create(fd,0);ATF_REQUIRE(c>=0);return c;}
static uint64_t issued(int fd){uint64_t n;ATF_REQUIRE(door_client_issuance(fd,&n)==0);return n;}
static void closed(int fd){ATF_REQUIRE_ERRNO(EBADF,fcntl(fd,F_GETFD)==-1);}
static void check_call(int fd){char q='q',reply[8];door_arg_t arg={.data_ptr=&q,.data_size=1,.rbuf=reply,.rsize=sizeof(reply)};int rc=door_call(fd,&arg),error=errno;ATF_REQUIRE_MSG(rc==0&&arg.data_size==1&&arg.data_ptr[0]=='q',"CALL result=%d errno=%d",rc,error);}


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
    else {if(request_fd>=0){c->request_desc=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=request_fd};c->arg.desc_ptr=&c->request_desc;c->arg.desc_num=1;}ATF_REQUIRE(pthread_create(&c->thread,NULL,sync_client,c)==0);}
}
static void finish_client(struct client *c,int expected,const door_cap_array_entry_t *entries,unsigned count,bool array)
{
    if(c->ctx){collect(c->ctx,&c->result);ATF_REQUIRE(c->result.status==expected&&c->result.count==(array?1U:0U)&&c->result.id==c->id);}
    else {ATF_REQUIRE(pthread_join(c->thread,NULL)==0);ATF_REQUIRE_MSG(c->rc==(expected?-1:0)&&(!expected||c->error==expected),"CALL result=%d errno=%d expected=%d",c->rc,c->error,expected);
        if(!expected){ATF_REQUIRE(c->arg.data_size==2&&!memcmp(c->arg.data_ptr,"ok",2)&&c->arg.desc_num==(array?1U:0U));c->result.count=c->arg.desc_num;if(array)c->result.fds[0]=c->arg.desc_ptr[0].d_descriptor;}}
    if(array){int fd=c->result.fds[0];uint_t actual;ATF_REQUIRE((fcntl(fd,F_GETFD)&FD_CLOEXEC)!=0&&door_cap_array_count(fd,&actual)==0&&actual==count);
        door_cap_array_entry_t *out=count?calloc(count,sizeof(*out)):NULL;ATF_REQUIRE(!count||out!=NULL);ATF_REQUIRE(door_cap_array_unpack(fd,out,count,&actual)==0&&actual==count);
        for(unsigned i=0;i<count;i++){ATF_REQUIRE(out[i].dca_disposition==entries[i].dca_disposition&&(fcntl(out[i].dca_fd,F_GETFD)&FD_CLOEXEC));if(out[i].dca_disposition!=DOOR_CAP_MOVE_SEND_ONCE&&entries[i].dca_fd!=c->service)check_call(out[i].dca_fd);
        close(out[i].dca_fd);}free(out);close(fd);}
    if(c->ctx){ATF_REQUIRE(door_async_close(c->ctx)==0);c->ctx=NULL;}
    else if(!expected){free(c->arg.desc_ptr);if(c->arg.rbuf!=c->buffer&&c->arg.rbuf)ATF_REQUIRE(munmap(c->arg.rbuf,c->arg.rsize)==0);}
}

enum mode { MIXED,COPY_ONLY,MOVE_ONLY,EMPTY,DUP_MAKE,MULTI,SELF,TARGET_MAKE,BAD_DATA,BAD_TABLE,BAD_FD,BAD_DISPOSITION,DUP_MOVE,RIGHTS,LIMIT,REFUSE,FULL,DEAD,CANCEL,REVOKE,COMPLETION_CLOSE,FD_LIMIT,REQUEST_FD,DOUBLE,NO_ALLOW,NO_PASS,TARGET_RIGHTS,CAPACITY,DATA_FAULT,RESOURCE_REPLY,MAXIMUM,POST_REVOKE,COMPLETION_CLOSE_EMPTY };
struct fixture {enum mode mode;int service,source,other,move,target;int done[2],ready[2],resume[2];door_cap_array_entry_t entries[DOOR_CAP_ARRAY_MAX];unsigned count;uint64_t before,other_before;};
static void signal_byte(int fd){ATF_REQUIRE(write(fd,"x",1)==1);}
static void wait_byte(int fd){struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);char b;ATF_REQUIRE(read(fd,&b,1)==1);}
static unsigned fill(int fd){unsigned n;for(n=0;n<8192;n++){int c=once(fd);int rc=door_send_once_send(c,NULL,0),error=errno;close(c);if(rc==-1){ATF_REQUIRE(error==EAGAIN);break;}}ATF_REQUIRE(n>0&&n<8192);return n;}
static void drain(int fd,unsigned n){for(unsigned i=0;i<n;i++){door_received_t request;ATF_REQUIRE(door_receive(fd,NULL,0,&request,0)==0&&request.dr_reply_fd==-1);}}
static void callback(void *cookie,char *data,size_t size,door_desc_t *request,uint_t count)
{
    struct fixture *f=cookie;ATF_REQUIRE(size==1&&data[0]=='q'&&count==(f->mode==REQUEST_FD?1U:0U));
    if(count)close(request[0].d_descriptor);
    f->entries[0]=(door_cap_array_entry_t){f->mode==SELF?f->service:f->mode==TARGET_MAKE?f->target:f->source,DOOR_CAP_MAKE_SEND};
    f->entries[1]=(door_cap_array_entry_t){f->move,DOOR_CAP_MOVE_SEND};f->entries[2]=(door_cap_array_entry_t){f->other,DOOR_CAP_MAKE_SEND};
    f->count=(f->mode==EMPTY||f->mode==COMPLETION_CLOSE_EMPTY)?0:f->mode==MULTI?3:2;
    if(f->mode==COPY_ONLY){f->entries[0]=(door_cap_array_entry_t){f->move,DOOR_CAP_COPY_SEND};f->count=1;}
    if(f->mode==MOVE_ONLY){f->entries[0]=f->entries[1];f->count=1;}
    if(f->mode==DUP_MAKE)f->entries[1]=f->entries[0];
    if(f->mode==MAXIMUM){f->count=DOOR_CAP_ARRAY_MAX;for(unsigned i=0;i<f->count;i++)f->entries[i]=(door_cap_array_entry_t){f->move,DOOR_CAP_COPY_SEND};}
    door_cap_array_entry_t attempt[DOOR_CAP_ARRAY_MAX];memcpy(attempt,f->entries,sizeof(attempt));const door_cap_array_entry_t *entries=f->count?attempt:NULL;const void *meta="q";int expected=0,alias=-1,to=f->target;
    if(f->mode==BAD_DATA){meta=(void *)1;expected=EFAULT;}
    if(f->mode==BAD_TABLE){entries=(void *)1;expected=EFAULT;}
    if(f->mode==BAD_FD){attempt[1].dca_fd=65535;expected=EBADF;}
    if(f->mode==BAD_DISPOSITION){attempt[1].dca_disposition=99;expected=EINVAL;}
    if(f->mode==DUP_MOVE){attempt[0]=attempt[1];expected=EINVAL;}
    if(f->mode==RIGHTS){alias=dup(f->source);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_DOOR_CALL);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);attempt[0].dca_fd=alias;expected=ENOTCAPABLE;}
    if(f->mode==TARGET_RIGHTS){alias=dup(to);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_FSTAT);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);to=alias;expected=ENOTCAPABLE;}
    if(f->mode==LIMIT)expected=ENFILE;
    if(f->mode==REFUSE)expected=ENOTSUP;
    if(f->mode==FULL)expected=EAGAIN;
    if(f->mode==DEAD)expected=EBADF;
    if(f->mode==NO_ALLOW)expected=EPERM;
    if(f->mode==NO_PASS)expected=EOPNOTSUPP;
    if(f->mode==CANCEL||f->mode==REVOKE||(f->mode==COMPLETION_CLOSE||f->mode==COMPLETION_CLOSE_EMPTY)){signal_byte(f->ready[1]);wait_byte(f->resume[0]);expected=ECANCELED;}
    struct rlimit saved;int files[128];unsigned used=0;
    if(f->mode==FD_LIMIT){ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);while(used<128){int fd=open("/dev/null",O_RDONLY);if(fd<0)break;files[used++]=fd;}ATF_REQUIRE(used<128&&errno==EMFILE);}
    int rc=door_forward_cap_array(to,meta,1,entries,f->count),error=errno;
    if(f->mode==FD_LIMIT){while(used)close(files[--used]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);}
    if(alias>=0)close(alias);
    if(expected){ATF_REQUIRE_MSG(rc==-1&&(error==expected||(f->mode==REVOKE&&error==EBADF)),"mode=%d result=%d errno=%d expected=%d",f->mode,rc,error,expected);ATF_REQUIRE(issued(f->source)==f->before&&issued(f->other)==f->other_before&&fcntl(f->move,F_GETFD)>=0);
        bool fallback=f->mode==LIMIT||f->mode==REFUSE||f->mode==FULL||f->mode==DEAD||f->mode==CANCEL||f->mode==REVOKE||(f->mode==COMPLETION_CLOSE||f->mode==COMPLETION_CLOSE_EMPTY)||f->mode==NO_ALLOW||f->mode==NO_PASS;
        if(fallback){signal_byte(f->done[1]);char response[]="ok";(void)door_return(response,2,NULL,0);return;}
        ATF_REQUIRE_MSG(door_forward_cap_array(f->target,"q",1,f->entries,f->count)==0,"retry errno=%d",errno);
    }else ATF_REQUIRE_MSG(rc==0,"mode=%d errno=%d",f->mode,error);
    if(f->mode==DOUBLE){char response[]="bad";ATF_REQUIRE_ERRNO(EINVAL,door_return(response,3,NULL,0)==-1);ATF_REQUIRE_ERRNO(EINVAL,door_forward_cap_array(f->target,NULL,0,NULL,0)==-1);}
    signal_byte(f->done[1]);
}
static int receive_array(int fd,unsigned count,bool capacity,bool fault,int *reply)
{
    char data[8];door_received_t request;door_desc_t desc;uint_t n;
    if(capacity){ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(fd,data,sizeof(data),&request,&desc,0,&n,0)==-1);ATF_REQUIRE(n==1);}
    if(fault)ATF_REQUIRE_ERRNO(EFAULT,door_receive_desc(fd,(void *)1,sizeof(data),&request,&desc,1,&n,0)==-1);
    ATF_REQUIRE(door_receive_desc(fd,data,sizeof(data),&request,&desc,1,&n,0)==0&&n==1&&request.dr_reply_fd>=0&&request.dr_cred.dc_pid==getpid()&&request.dr_size==1&&data[0]=='q');
    *reply=request.dr_reply_fd;uint_t actual;ATF_REQUIRE((fcntl(desc.d_descriptor,F_GETFD)&FD_CLOEXEC)&&door_cap_array_count(desc.d_descriptor,&actual)==0&&actual==count);return desc.d_descriptor;
}
static void inspect_array(int fd,const struct fixture *f)
{
    door_cap_array_entry_t out[DOOR_CAP_ARRAY_MAX];uint_t n;
    ATF_REQUIRE(door_cap_array_unpack(fd,f->count?out:NULL,f->count,&n)==0&&n==f->count);
    for(unsigned i=0;i<n;i++){ATF_REQUIRE(out[i].dca_disposition==f->entries[i].dca_disposition&&(fcntl(out[i].dca_fd,F_GETFD)&FD_CLOEXEC));
        if(f->mode!=SELF&&f->mode!=TARGET_MAKE)check_call(out[i].dca_fd);
        close(out[i].dca_fd);}
}
static void init_fixture(struct fixture *f,enum mode mode){memset(f,0,sizeof(*f));f->mode=mode;f->source=source();f->other=source();ATF_REQUIRE(pipe(f->done)==0&&pipe(f->ready)==0&&pipe(f->resume)==0);}
static void close_fixture(struct fixture *f){close(f->done[0]);close(f->done[1]);close(f->ready[0]);close(f->ready[1]);close(f->resume[0]);close(f->resume[1]);stop(f->source,false);stop(f->other,false);}
static void run(bool async,enum mode mode,bool data_only,unsigned repetitions)
{
    alarm(30);struct fixture f;init_fixture(&f,mode);
    f.target=mode==REFUSE?door_receive_create(DOOR_ALLOW_FORWARD):door_receive_create_desc(mode==NO_ALLOW?0:DOOR_ALLOW_FORWARD);ATF_REQUIRE(f.target>=0);
    bool dead=mode==DEAD;if(dead)ATF_REQUIRE(door_revoke(f.target)==0);
    if(mode==LIMIT)ATF_REQUIRE(door_setparam(f.target,DOOR_PARAM_DESC_MAX,0)==0);
    unsigned queued=mode==FULL?fill(f.target):0;
    int fd=door_create(callback,&f,DOOR_ALLOW_FORWARD);ATF_REQUIRE(fd>=0);f.service=fd;
    bool fallback=mode==LIMIT||mode==REFUSE||mode==FULL||mode==DEAD||mode==CANCEL||mode==REVOKE||(mode==COMPLETION_CLOSE||mode==COMPLETION_CLOSE_EMPTY)||mode==NO_ALLOW||mode==NO_PASS,revoked=false;
    for(unsigned iteration=0;iteration<repetitions;iteration++){
        f.move=mode==NO_PASS?door_client_export(f.other,DOOR_CLIENT_NO_PASS):client(f.other);ATF_REQUIRE(f.move>=0);f.before=issued(f.source);f.other_before=issued(f.other);uint64_t self_before=issued(fd),target_before=mode==TARGET_MAKE?issued(f.target):0;
        int request=mode==REQUEST_FD?open("/dev/null",O_RDONLY):-1;if(mode==REQUEST_FD)ATF_REQUIRE(request>=0);
        struct client c;start(&c,fd,async,data_only,false,request);
        if(mode==CANCEL||mode==REVOKE||(mode==COMPLETION_CLOSE||mode==COMPLETION_CLOSE_EMPTY)){wait_byte(f.ready[0]);if(mode==CANCEL)ATF_REQUIRE(door_async_cancel(c.ctx,c.id)==0);else if(mode==REVOKE){ATF_REQUIRE(door_revoke(fd)==0);revoked=true;}else{ATF_REQUIRE(door_async_close(c.ctx)==0);c.ctx=NULL;}signal_byte(f.resume[1]);}
        wait_byte(f.done[0]);
        if(mode==POST_REVOKE){ATF_REQUIRE(door_revoke(fd)==0);revoked=true;}
        if(!fallback){int reply,array=receive_array(f.target,f.count,mode==CAPACITY,mode==DATA_FAULT,&reply);inspect_array(array,&f);close(array);
            if(mode==RESOURCE_REPLY){door_desc_t desc={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=f.source};ATF_REQUIRE(door_reply_send_fds(reply,0,"ok",2,&desc,1)==0);close(reply);
                /* This branch returns one ordinary endpoint, not an array. */
                if(c.ctx){collect(c.ctx,&c.result);ATF_REQUIRE(c.result.status==0&&c.result.count==1);check_call(c.result.fds[0]);close(c.result.fds[0]);ATF_REQUIRE(door_async_close(c.ctx)==0);c.ctx=NULL;}
                else{ATF_REQUIRE(pthread_join(c.thread,NULL)==0&&c.rc==0&&c.arg.desc_num==1);check_call(c.arg.desc_ptr[0].d_descriptor);close(c.arg.desc_ptr[0].d_descriptor);free(c.arg.desc_ptr);}
            }else{ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);close(reply);finish_client(&c,0,NULL,0,false);}
        }else if((mode==COMPLETION_CLOSE||mode==COMPLETION_CLOSE_EMPTY))ATF_REQUIRE(c.result.calls==1&&c.result.status==ECANCELED);
        else finish_client(&c,mode==CANCEL?ECANCELED:mode==REVOKE?EBADF:0,NULL,0,false);
        bool moved=!fallback&&mode!=EMPTY&&mode!=COPY_ONLY&&mode!=DUP_MAKE&&mode!=MAXIMUM;
        if(moved)closed(f.move);else close(f.move);
        unsigned makes=fallback||mode==EMPTY||mode==COPY_ONLY||mode==MOVE_ONLY||mode==SELF||mode==TARGET_MAKE||mode==MAXIMUM?0:mode==DUP_MAKE?2:1;
        ATF_REQUIRE(issued(f.source)==f.before+makes&&issued(f.other)==f.other_before+(mode==MULTI));
        if(mode==SELF)ATF_REQUIRE(issued(fd)==self_before+1);
        if(mode==TARGET_MAKE)ATF_REQUIRE(issued(f.target)==target_before+1);
        if(request>=0){ATF_REQUIRE(fcntl(request,F_GETFD)>=0);close(request);}
    }
    if(queued)drain(f.target,queued);
    stop(fd,revoked);stop(f.target,dead);close_fixture(&f);
}
#define CASE(name,async,mode,data_only,n) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;run(async,mode,data_only,n);}
CASE(sync_mixed,false,MIXED,false,1)
CASE(async_mixed,true,MIXED,false,1)
CASE(sync_copy,false,COPY_ONLY,false,1)
CASE(sync_move,false,MOVE_ONLY,false,1)
CASE(async_copy,true,COPY_ONLY,false,1)
CASE(async_move,true,MOVE_ONLY,false,1)
CASE(empty,false,EMPTY,false,1)
CASE(async_empty,true,EMPTY,false,1)
CASE(completion_close_empty_preserves,true,COMPLETION_CLOSE_EMPTY,false,1)
CASE(duplicate_make,false,DUP_MAKE,false,1)
CASE(multiple_sources,false,MULTI,false,1)
CASE(make_bound_endpoint,false,SELF,false,1)
CASE(make_target_endpoint,false,TARGET_MAKE,false,1)
CASE(metadata_fault_retry,false,BAD_DATA,false,1)
CASE(vector_fault_retry,false,BAD_TABLE,false,1)
CASE(partial_capture_retry,false,BAD_FD,false,1)
CASE(bad_disposition_retry,false,BAD_DISPOSITION,false,1)
CASE(duplicate_move_retry,false,DUP_MOVE,false,1)
CASE(capsicum_source_retry,false,RIGHTS,false,1)
CASE(capsicum_target_retry,false,TARGET_RIGHTS,false,1)
CASE(target_limit_preserves,false,LIMIT,false,1)
CASE(target_refuses_descriptors,false,REFUSE,false,1)
CASE(full_queue_preserves,false,FULL,false,1)
CASE(dead_target_preserves,false,DEAD,false,1)
CASE(cancel_preserves,true,CANCEL,false,1)
CASE(revoke_preserves,true,REVOKE,false,1)
CASE(completion_close_preserves,true,COMPLETION_CLOSE,false,1)
CASE(sender_fd_limit,true,FD_LIMIT,false,1)
CASE(request_fd,false,REQUEST_FD,false,1)
CASE(double_forward_rejected,false,DOUBLE,false,1)
CASE(missing_allow_forward,false,NO_ALLOW,false,1)
CASE(no_pass_preserves,false,NO_PASS,false,1)
CASE(receive_capacity_retry,false,CAPACITY,false,1)
CASE(receive_fault_retry,false,DATA_FAULT,false,1)
CASE(sync_resource_reply,false,RESOURCE_REPLY,false,1)
CASE(async_resource_reply,true,RESOURCE_REPLY,false,1)
CASE(maximum,false,MAXIMUM,false,1)
CASE(async_data_only,true,MIXED,true,1)
CASE(repeated_callbacks,false,MIXED,false,16)
CASE(async_repeated_callbacks,true,MIXED,false,16)
CASE(sync_revoke_after_commit,false,POST_REVOKE,false,1)
CASE(async_revoke_after_commit,true,POST_REVOKE,false,1)

static void relay(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    int target=*(int *)cookie;
    if(count==0)ATF_REQUIRE(door_forward(target,data,size)==0);
    else{ATF_REQUIRE(count==1);door_forward_resource_t resource={fds[0].d_descriptor,DOOR_FORWARD_RESOURCE_CAP_ARRAY|DOOR_FORWARD_RESOURCE_MOVE};ATF_REQUIRE(door_forward_resources(target,data,size,&resource,1)==0);}
}
static void chain(bool async)
{
    alarm(30);struct fixture f;init_fixture(&f,MIXED);int backend=door_receive_create_desc(DOOR_ALLOW_FORWARD);ATF_REQUIRE(backend>=0);
    int last=door_create(relay,&backend,DOOR_ALLOW_FORWARD);ATF_REQUIRE(last>=0);f.target=last;f.move=client(f.other);f.before=issued(f.source);f.other_before=issued(f.other);
    int middle=door_create(callback,&f,DOOR_ALLOW_FORWARD);ATF_REQUIRE(middle>=0);f.service=middle;int first=door_create(relay,&middle,DOOR_ALLOW_FORWARD);ATF_REQUIRE(first>=0);
    struct client c;start(&c,first,async,false,false,-1);wait_byte(f.done[0]);int reply,array=receive_array(backend,2,false,false,&reply);inspect_array(array,&f);close(array);
    ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);close(reply);finish_client(&c,0,NULL,0,false);closed(f.move);ATF_REQUIRE(issued(f.source)==f.before+1);
    stop(first,false);stop(middle,false);stop(last,false);stop(backend,false);close_fixture(&f);
}
ATF_TC_WITHOUT_HEAD(sync_chain);ATF_TC_BODY(sync_chain,tc){(void)tc;chain(false);}
ATF_TC_WITHOUT_HEAD(async_chain);ATF_TC_BODY(async_chain,tc){(void)tc;chain(true);}
struct raw_job {int fd,target,source,move;unsigned mode;};
static void *raw_worker(void *cookie)
{
    struct raw_job *j=cookie;ATF_REQUIRE(raw_op(DOOR_SC_BIND,j->fd,0,0,0,0)==0);char data[16];struct door_ioc_return_shm receive;raw_receive_init(&receive,data,sizeof(data));ATF_REQUIRE(raw_op(DOOR_SC_RETURN,(long)(uintptr_t)&receive,0,0,0,0)==0);
    door_cap_array_entry_t entries[2]={{j->source,DOOR_CAP_MAKE_SEND},{j->move,DOOR_CAP_MOVE_SEND}};
    struct door_ioc_forward_cap_array arg={.difca_forward={.dif_version=DOOR_ABI_VERSION,.dif_target_fd=j->target,.dif_call_id=receive.dirs_return.dir_call_id,.dif_request_ptr=(uintptr_t)"q",.dif_request_size=1},.difca_entries=(uintptr_t)entries,.difca_count=2};
    uint64_t before=issued(j->source);
    if(j->mode==1){for(unsigned i=0;i<8;i++){struct door_ioc_forward_cap_array bad=arg;int expected=EINVAL;
        if(i==0){bad.difca_forward.dif_call_id++;expected=ECANCELED;}
        if(i==1)bad.difca_forward.dif_version++;
        if(i==2)bad.difca_forward.dif_flags=1;
        if(i==3)bad.difca_reserved=1;
        if(i==4){bad.difca_count=DOOR_CAP_ARRAY_MAX+1;expected=E2BIG;}
        if(i==5){bad.difca_entries=1;expected=EFAULT;}
        if(i==6)bad.difca_entries=0;
        if(i==7)bad.difca_forward.dif_reserved=1;
        ATF_REQUIRE_ERRNO(expected,raw_op(DOOR_SC_FORWARD_CAP_ARRAY,(long)(uintptr_t)&bad,0,0,0,0)==-1);ATF_REQUIRE(issued(j->source)==before&&fcntl(j->move,F_GETFD)>=0);}}
    struct door_ioc_forward_cap_array *record=&arg;void *readonly=MAP_FAILED;size_t page=(size_t)getpagesize();
    if(j->mode==0){readonly=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(readonly!=MAP_FAILED);record=readonly;*record=arg;ATF_REQUIRE(mprotect(readonly,page,PROT_READ)==0);}
    ATF_REQUIRE(raw_op(DOOR_SC_FORWARD_CAP_ARRAY,(long)(uintptr_t)record,0,0,0,0)==0);
    if(readonly!=MAP_FAILED)ATF_REQUIRE(munmap(readonly,page)==0);
    ATF_REQUIRE(raw_op(DOOR_SC_UNBIND,0,0,0,0,0)==0);return NULL;
}
static void raw_case(unsigned mode)
{
    alarm(30);struct fixture f;init_fixture(&f,MIXED);f.target=door_receive_create_desc(DOOR_ALLOW_FORWARD);ATF_REQUIRE(f.target>=0);f.move=client(f.other);
    int fd=raw_create(DOOR_ALLOW_FORWARD);struct raw_job j={.fd=fd,.target=f.target,.source=f.source,.move=f.move,.mode=mode};pthread_t worker;ATF_REQUIRE(pthread_create(&worker,NULL,raw_worker,&j)==0);struct client c;start(&c,fd,false,false,false,-1);
    ATF_REQUIRE(pthread_join(worker,NULL)==0);f.entries[0]=(door_cap_array_entry_t){f.source,DOOR_CAP_MAKE_SEND};f.entries[1]=(door_cap_array_entry_t){f.move,DOOR_CAP_MOVE_SEND};f.count=2;
    int reply,array=receive_array(f.target,2,false,false,&reply);inspect_array(array,&f);close(array);ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);close(reply);finish_client(&c,0,NULL,0,false);closed(f.move);stop(fd,false);stop(f.target,false);close_fixture(&f);
}
ATF_TC_WITHOUT_HEAD(raw_readonly);ATF_TC_BODY(raw_readonly,tc){(void)tc;raw_case(0);}
ATF_TC_WITHOUT_HEAD(raw_validation_retry);ATF_TC_BODY(raw_validation_retry,tc){(void)tc;raw_case(1);}
ATF_TC_WITHOUT_HEAD(outside_callback);ATF_TC_BODY(outside_callback,tc)
{
    (void)tc;int fd=door_receive_create_desc(DOOR_ALLOW_FORWARD);ATF_REQUIRE(fd>=0);ATF_REQUIRE_ERRNO(EINVAL,door_forward_cap_array(fd,NULL,0,NULL,0)==-1);
    struct door_ioc_forward_cap_array arg={.difca_forward={.dif_version=DOOR_ABI_VERSION,.dif_target_fd=fd,.dif_call_id=1}};
    ATF_REQUIRE_ERRNO(EPERM,raw_op(DOOR_SC_FORWARD_CAP_ARRAY,(long)(uintptr_t)&arg,0,0,0,0)==-1);stop(fd,false);
}
static void oneway_callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    (void)fds;struct fixture *f=cookie;ATF_REQUIRE(size==1&&data[0]=='q'&&count==0);door_cap_array_entry_t entries[2]={{f->source,DOOR_CAP_MAKE_SEND},{f->move,DOOR_CAP_MOVE_SEND}};
    ATF_REQUIRE_ERRNO(ENOTSUP,door_forward_cap_array(f->target,NULL,0,entries,2)==-1);ATF_REQUIRE(issued(f->source)==f->before&&fcntl(f->move,F_GETFD)>=0);signal_byte(f->done[1]);
}
ATF_TC_WITHOUT_HEAD(oneway_preserves);ATF_TC_BODY(oneway_preserves,tc)
{
    (void)tc;alarm(30);struct fixture f;init_fixture(&f,MIXED);f.target=door_receive_create_desc(DOOR_ALLOW_FORWARD);ATF_REQUIRE(f.target>=0);f.move=client(f.other);f.before=issued(f.source);int fd=door_create(oneway_callback,&f,DOOR_ONEWAY);ATF_REQUIRE(fd>=0);ATF_REQUIRE(door_oneway(fd,"q",1)==0);wait_byte(f.done[0]);close(f.move);stop(fd,false);stop(f.target,false);close_fixture(&f);
}
static void budget_callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    (void)data;(void)fds;struct fixture *f=cookie;ATF_REQUIRE(size==1&&count==0);door_cap_array_entry_t entry={f->move,DOOR_CAP_MOVE_SEND_ONCE};ATF_REQUIRE(door_forward_cap_array(f->target,"q",1,&entry,1)==0);signal_byte(f->done[1]);
}
ATF_TC_WITHOUT_HEAD(send_once_budget);ATF_TC_BODY(send_once_budget,tc)
{
    (void)tc;alarm(30);struct fixture f;init_fixture(&f,MIXED);f.target=door_receive_create_desc(DOOR_ALLOW_FORWARD);int receiver=door_receive_create(0);ATF_REQUIRE(f.target>=0&&receiver>=0);f.move=once(receiver);int alias=dup(f.move);ATF_REQUIRE(alias>=0);int fd=door_create(budget_callback,&f,DOOR_ALLOW_FORWARD);ATF_REQUIRE(fd>=0);struct client c;start(&c,fd,true,false,false,-1);wait_byte(f.done[0]);closed(f.move);
    int reply,array=receive_array(f.target,1,false,false,&reply);door_cap_array_entry_t out;uint_t n;ATF_REQUIRE(door_cap_array_unpack(array,&out,1,&n)==0&&n==1&&out.dca_disposition==DOOR_CAP_MOVE_SEND_ONCE);ATF_REQUIRE(door_send_once_send(out.dca_fd,"q",1)==0);ATF_REQUIRE_ERRNO(EALREADY,door_send_once_send(alias,"q",1)==-1);
    char data[8];door_received_t request;ATF_REQUIRE(door_receive(receiver,data,sizeof(data),&request,0)==0&&request.dr_reply_fd==-1);close(out.dca_fd);close(array);close(alias);ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);close(reply);finish_client(&c,0,NULL,0,false);stop(fd,false);stop(receiver,false);stop(f.target,false);close_fixture(&f);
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

ATF_TC_WITHOUT_HEAD(relay_exit);ATF_TC_BODY(relay_exit,tc)
{
    (void)tc;alarm(30);int backend=door_receive_create_desc(DOOR_ALLOW_FORWARD);ATF_REQUIRE(backend>=0);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){close(sockets[0]);struct fixture f;init_fixture(&f,MIXED);f.target=backend;f.move=client(f.other);f.before=issued(f.source);f.other_before=issued(f.other);
        int fd=door_create(callback,&f,DOOR_ALLOW_FORWARD);ATF_REQUIRE(fd>=0);f.service=fd;transfer_service(sockets[1],fd);wait_byte(f.done[0]);_exit(0);}
    close(sockets[1]);int fd=take_service(sockets[0]);struct client c;start(&c,fd,true,false,false,-1);int status;ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    int reply,array=receive_array(backend,2,false,false,&reply);door_cap_array_entry_t out[2];uint_t count;ATF_REQUIRE(door_cap_array_unpack(array,out,2,&count)==0&&count==2);
    for(unsigned i=0;i<count;i++){char data[8];door_arg_t a={.rbuf=data,.rsize=sizeof(data)};ATF_REQUIRE_ERRNO(EBADF,door_call(out[i].dca_fd,&a)==-1);close(out[i].dca_fd);}
    close(array);ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);close(reply);finish_client(&c,0,NULL,0,false);close(fd);close(sockets[0]);stop(backend,false);
}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,sync_mixed);
    ATF_TP_ADD_TC(tp,async_mixed);
    ATF_TP_ADD_TC(tp,sync_copy);
    ATF_TP_ADD_TC(tp,sync_move);
    ATF_TP_ADD_TC(tp,async_copy);
    ATF_TP_ADD_TC(tp,async_move);
    ATF_TP_ADD_TC(tp,empty);
    ATF_TP_ADD_TC(tp,async_empty);
    ATF_TP_ADD_TC(tp,completion_close_empty_preserves);
    ATF_TP_ADD_TC(tp,duplicate_make);
    ATF_TP_ADD_TC(tp,multiple_sources);
    ATF_TP_ADD_TC(tp,make_bound_endpoint);
    ATF_TP_ADD_TC(tp,make_target_endpoint);
    ATF_TP_ADD_TC(tp,metadata_fault_retry);
    ATF_TP_ADD_TC(tp,vector_fault_retry);
    ATF_TP_ADD_TC(tp,partial_capture_retry);
    ATF_TP_ADD_TC(tp,bad_disposition_retry);
    ATF_TP_ADD_TC(tp,duplicate_move_retry);
    ATF_TP_ADD_TC(tp,capsicum_source_retry);
    ATF_TP_ADD_TC(tp,capsicum_target_retry);
    ATF_TP_ADD_TC(tp,target_limit_preserves);
    ATF_TP_ADD_TC(tp,target_refuses_descriptors);
    ATF_TP_ADD_TC(tp,full_queue_preserves);
    ATF_TP_ADD_TC(tp,dead_target_preserves);
    ATF_TP_ADD_TC(tp,cancel_preserves);
    ATF_TP_ADD_TC(tp,revoke_preserves);
    ATF_TP_ADD_TC(tp,completion_close_preserves);
    ATF_TP_ADD_TC(tp,sender_fd_limit);
    ATF_TP_ADD_TC(tp,request_fd);
    ATF_TP_ADD_TC(tp,double_forward_rejected);
    ATF_TP_ADD_TC(tp,missing_allow_forward);
    ATF_TP_ADD_TC(tp,no_pass_preserves);
    ATF_TP_ADD_TC(tp,receive_capacity_retry);
    ATF_TP_ADD_TC(tp,receive_fault_retry);
    ATF_TP_ADD_TC(tp,sync_resource_reply);
    ATF_TP_ADD_TC(tp,async_resource_reply);
    ATF_TP_ADD_TC(tp,maximum);
    ATF_TP_ADD_TC(tp,async_data_only);
    ATF_TP_ADD_TC(tp,repeated_callbacks);
    ATF_TP_ADD_TC(tp,async_repeated_callbacks);
    ATF_TP_ADD_TC(tp,sync_revoke_after_commit);
    ATF_TP_ADD_TC(tp,async_revoke_after_commit);
    ATF_TP_ADD_TC(tp,sync_chain);
    ATF_TP_ADD_TC(tp,async_chain);
    ATF_TP_ADD_TC(tp,raw_readonly);
    ATF_TP_ADD_TC(tp,raw_validation_retry);
    ATF_TP_ADD_TC(tp,outside_callback);
    ATF_TP_ADD_TC(tp,oneway_preserves);
    ATF_TP_ADD_TC(tp,send_once_budget);
    ATF_TP_ADD_TC(tp,relay_exit);
    return atf_no_error();
}
