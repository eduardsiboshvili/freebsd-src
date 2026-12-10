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
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void echo(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){(void)cookie;(void)fds;(void)count;(void)door_return(data,size,NULL,0);}
static int source(void){alarm(30);int s=door_create(echo,NULL,0);ATF_REQUIRE(s>=0);/* Complete one CALL so the managed worker is bound and its dup FD is closed before FD-limit fixtures. */char q='q',reply[8];door_arg_t a={.data_ptr=&q,.data_size=1,.rbuf=reply,.rsize=sizeof(reply)};ATF_REQUIRE(door_call(s,&a)==0&&a.data_size==1);return s;}
static int target(bool refuse){int s=refuse?door_receive_create(0):door_receive_create_desc(0);ATF_REQUIRE(s>=0);return s;}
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
struct client {int service,rc,error;pthread_t thread;door_arg_t arg;char request[1],buffer[16];door_async_t *ctx;struct result result;uint64_t id;};
static void *sync_client(void *p){struct client *c=p;c->rc=door_call(c->service,&c->arg);c->error=errno;return NULL;}
static void start(struct client *c,int service,bool async,bool data_only,bool mapped){
    memset(c,0,sizeof(*c));c->service=service;c->request[0]='q';c->arg=(door_arg_t){.data_ptr=c->request,.data_size=1,.rbuf=mapped?NULL:c->buffer,.rsize=mapped?0:sizeof(c->buffer)};
    if(async){ATF_REQUIRE(door_async_open_poll(service,4,&c->ctx)==0);int rc=data_only?door_async_submit(c->ctx,"q",1,completed_data,&c->result,&c->id):door_async_submit_desc(c->ctx,"q",1,completed,&c->result,&c->id);ATF_REQUIRE(rc==0);}
    else ATF_REQUIRE(pthread_create(&c->thread,NULL,sync_client,c)==0);
}
static int endpoint(bool refuses){alarm(30);int fd=refuses?door_receive_create(0):door_receive_create_desc(DOOR_ALLOW_FORWARD);ATF_REQUIRE(fd>=0);return fd;}
static int receive_reply(int fd){char data[8];door_received_t r;ATF_REQUIRE(door_receive(fd,data,sizeof(data),&r,0)==0);ATF_REQUIRE(r.dr_size==1&&data[0]=='q'&&r.dr_reply_fd>=0);return r.dr_reply_fd;}
static void finish_client(struct client *c,int expected,const door_cap_array_entry_t *entries,unsigned count,bool array)
{
    if(c->ctx){collect(c->ctx,&c->result);ATF_REQUIRE(c->result.status==expected&&c->result.count==(array?1U:0U)&&c->result.id==c->id);}
    else {ATF_REQUIRE(pthread_join(c->thread,NULL)==0);ATF_REQUIRE_MSG(c->rc==(expected?-1:0)&&(!expected||c->error==expected),"CALL result=%d errno=%d expected=%d",c->rc,c->error,expected);
        if(!expected){ATF_REQUIRE(c->arg.data_size==2&&!memcmp(c->arg.data_ptr,"ok",2)&&c->arg.desc_num==(array?1U:0U));c->result.count=c->arg.desc_num;if(array)c->result.fds[0]=c->arg.desc_ptr[0].d_descriptor;}}
    if(array){int fd=c->result.fds[0];uint_t actual;ATF_REQUIRE((fcntl(fd,F_GETFD)&FD_CLOEXEC)!=0&&door_cap_array_count(fd,&actual)==0&&actual==count);
        door_cap_array_entry_t *out=count?calloc(count,sizeof(*out)):NULL;ATF_REQUIRE(!count||out!=NULL);ATF_REQUIRE(door_cap_array_unpack(fd,out,count,&actual)==0&&actual==count);
        for(unsigned i=0;i<count;i++){ATF_REQUIRE(out[i].dca_disposition==entries[i].dca_disposition&&(fcntl(out[i].dca_fd,F_GETFD)&FD_CLOEXEC));if(out[i].dca_disposition!=DOOR_CAP_MOVE_SEND_ONCE)check_call(out[i].dca_fd);close(out[i].dca_fd);}free(out);close(fd);}
    if(c->ctx){ATF_REQUIRE(door_async_close(c->ctx)==0);c->ctx=NULL;}
    else if(!expected){free(c->arg.desc_ptr);if(c->arg.rbuf!=c->buffer&&c->arg.rbuf)ATF_REQUIRE(munmap(c->arg.rbuf,c->arg.rsize)==0);}
}
static int send_array(int cap,const door_cap_array_entry_t *entries,unsigned count){return door_reply_send_cap_array(cap,"ok",2,entries,count);}
enum mode {MIXED,COPY_ONLY,MOVE_ONLY,EMPTY,MAPPED,REVOKE};
static void happy(bool async,enum mode mode)
{
    int s=source(),move=client(s),fd=endpoint(false);uint64_t before=issued(s);struct client c;start(&c,fd,async,false,mode==MAPPED);int cap=receive_reply(fd);
    door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};unsigned count=mode==EMPTY?0:2;
    if(mode==COPY_ONLY){count=1;entries[0]=(door_cap_array_entry_t){move,DOOR_CAP_COPY_SEND};}
    if(mode==MOVE_ONLY){count=1;entries[0]=entries[1];}
    if(mode==REVOKE)ATF_REQUIRE(door_revoke(fd)==0);
    ATF_REQUIRE_MSG(send_array(cap,count?entries:NULL,count)==0,"reply errno=%d",errno);close(cap);
    ATF_REQUIRE(issued(s)==before+(mode==MIXED||mode==MAPPED||mode==REVOKE));finish_client(&c,0,entries,count,true);
    /* Receiver FD installation can reuse the moved slot in this same process. */
    if(mode!=EMPTY&&mode!=COPY_ONLY)closed(move);else close(move);
    stop(fd,mode==REVOKE);stop(s,false);
}
#define HAPPY(name,async,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;happy(async,mode);}
HAPPY(sync_mixed,false,MIXED)
HAPPY(async_mixed,true,MIXED)
HAPPY(sync_copy,false,COPY_ONLY)
HAPPY(sync_move,false,MOVE_ONLY)
HAPPY(async_copy,true,COPY_ONLY)
HAPPY(async_move,true,MOVE_ONLY)
HAPPY(empty,false,EMPTY)
HAPPY(mapped_reply,false,MAPPED)
HAPPY(revoke_preserves_reply,true,REVOKE)
enum rejection {BAD_DATA,BAD_TABLE,BAD_FD,BAD_DISPOSITION,DESC_LIMIT,MIN_LIMIT,MAX_LIMIT,DATA_ONLY,ASYNC_DATA_ONLY,WRITE_RIGHT,MAKE_RIGHT};
static void rejected(enum rejection mode)
{
    int s=source(),move=client(s),fd=endpoint(mode==DATA_ONLY);uint64_t before=issued(s);struct client c;
    if(mode==DESC_LIMIT)ATF_REQUIRE(door_setparam(fd,DOOR_PARAM_DESC_MAX,0)==0);
    if(mode==MIN_LIMIT)ATF_REQUIRE(door_setparam(fd,DOOR_PARAM_DATA_MIN,1)==0);
    if(mode==MAX_LIMIT)ATF_REQUIRE(door_setparam(fd,DOOR_PARAM_DATA_MAX,1)==0);
    start(&c,fd,mode==ASYNC_DATA_ONLY,mode==ASYNC_DATA_ONLY,false);int cap=receive_reply(fd),attempted=cap,alias=-1;
    door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};
    const door_cap_array_entry_t *table=entries;const void *data="ok";size_t size=2;int expected=EINVAL;
    if(mode==BAD_DATA){data=(void *)1;expected=EFAULT;}
    if(mode==BAD_TABLE){table=(void *)1;expected=EFAULT;}
    if(mode==BAD_FD){entries[1].dca_fd=65535;expected=EBADF;}
    if(mode==BAD_DISPOSITION){entries[1].dca_disposition=99;expected=EINVAL;}
    if(mode==DESC_LIMIT||mode==MIN_LIMIT||mode==MAX_LIMIT)expected=EMSGSIZE;
    if(mode==MIN_LIMIT){data=NULL;size=0;}
    if(mode==DATA_ONLY||mode==ASYNC_DATA_ONLY)expected=ENOTSUP;
    if(mode==WRITE_RIGHT||mode==MAKE_RIGHT){alias=dup(mode==WRITE_RIGHT?cap:s);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,mode==WRITE_RIGHT?CAP_EVENT:CAP_DOOR_CALL);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);if(mode==WRITE_RIGHT)attempted=alias;else entries[0].dca_fd=alias;expected=ENOTCAPABLE;}
    int rc=door_reply_send_cap_array(attempted,data,size,table,2),error=errno;
    ATF_REQUIRE_MSG(rc==-1&&error==expected,"mode=%d reply=%d errno=%d expected=%d",mode,rc,error,expected);ATF_REQUIRE(fcntl(move,F_GETFD)>=0&&issued(s)==before);
    if(alias>=0)close(alias);
    if(mode==DESC_LIMIT||mode==DATA_ONLY||mode==ASYNC_DATA_ONLY||mode==MAX_LIMIT){int status=mode==MAX_LIMIT?EINVAL:0;ATF_REQUIRE(door_reply_send(cap,status,status?NULL:"ok",status?0:2)==0);close(cap);finish_client(&c,status,NULL,0,false);close(move);}
    else {entries[0]=(door_cap_array_entry_t){s,DOOR_CAP_MAKE_SEND};entries[1]=(door_cap_array_entry_t){move,DOOR_CAP_MOVE_SEND};ATF_REQUIRE(send_array(cap,entries,2)==0);close(cap);finish_client(&c,0,entries,2,true);closed(move);ATF_REQUIRE(issued(s)==before+1);}
    stop(fd,false);stop(s,false);
}
#define REJECT(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;rejected(mode);}
REJECT(metadata_fault_retry,BAD_DATA)
REJECT(vector_fault_retry,BAD_TABLE)
REJECT(partial_capture_retry,BAD_FD)
REJECT(bad_disposition,BAD_DISPOSITION)
REJECT(original_reply_limit,DESC_LIMIT)
REJECT(minimum_reply_limit,MIN_LIMIT)
REJECT(maximum_reply_limit,MAX_LIMIT)
REJECT(data_only_rejected,DATA_ONLY)
REJECT(async_data_only_rejected,ASYNC_DATA_ONLY)
REJECT(reply_capsicum,WRITE_RIGHT)
REJECT(make_capsicum,MAKE_RIGHT)
ATF_TC_WITHOUT_HEAD(cancel_preserves);ATF_TC_BODY(cancel_preserves,tc)
{
    (void)tc;int s=source(),move=client(s),fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);uint64_t before=issued(s);door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};
    ATF_REQUIRE(door_async_cancel(c.ctx,c.id)==0);ATF_REQUIRE_ERRNO(EALREADY,send_array(cap,entries,2)==-1);ATF_REQUIRE(issued(s)==before&&fcntl(move,F_GETFD)>=0);close(move);close(cap);finish_client(&c,ECANCELED,NULL,0,false);stop(fd,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(completion_close_preserves);ATF_TC_BODY(completion_close_preserves,tc)
{
    (void)tc;int s=source(),move=client(s),fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);uint64_t before=issued(s);door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};
    ATF_REQUIRE(door_async_close(c.ctx)==0);c.ctx=NULL;ATF_REQUIRE_ERRNO(EALREADY,send_array(cap,entries,2)==-1);ATF_REQUIRE(issued(s)==before&&fcntl(move,F_GETFD)>=0&&c.result.calls==1&&c.result.status==ECANCELED);close(move);close(cap);stop(fd,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(completion_close_discards);ATF_TC_BODY(completion_close_discards,tc)
{
    (void)tc;int s=source(),move=client(s),fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);uint64_t before=issued(s);door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};
    ATF_REQUIRE(send_array(cap,entries,2)==0);closed(move);close(cap);ATF_REQUIRE(door_async_close(c.ctx)==0);c.ctx=NULL;ATF_REQUIRE(c.result.calls==1&&c.result.status==ECANCELED&&issued(s)==before+1);stop(fd,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(sender_fd_limit);ATF_TC_BODY(sender_fd_limit,tc)
{
    (void)tc;int s=source(),fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);door_cap_array_entry_t entry={s,DOOR_CAP_MAKE_SEND};
    struct rlimit saved,limit;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);limit=saved;limit.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limit)==0);int files[128],used=0;
    while(used<128){int n=open("/dev/null",O_RDONLY);if(n<0)break;files[used++]=n;}ATF_REQUIRE(used<128&&errno==EMFILE);int rc=send_array(cap,&entry,1),error=errno;
    while(used)close(files[--used]);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);ATF_REQUIRE_MSG(rc==0,"reply errno=%d",error);close(cap);finish_client(&c,0,&entry,1,true);stop(fd,false);stop(s,false);
}
struct send_job {atomic_bool *go;int cap,rc,error;door_cap_array_entry_t entries[2];};
static void *sender(void *cookie){struct send_job *j=cookie;while(!atomic_load_explicit(j->go,memory_order_acquire))sched_yield();j->rc=send_array(j->cap,j->entries,2);j->error=errno;return NULL;}
ATF_TC_WITHOUT_HEAD(alias_single_winner);ATF_TC_BODY(alias_single_winner,tc)
{
    (void)tc;int s=source(),moves[2]={client(s),client(s)},fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd),alias=dup(cap);ATF_REQUIRE(alias>=0);uint64_t before=issued(s);atomic_bool go;atomic_init(&go,false);
    struct send_job jobs[2];pthread_t threads[2];for(unsigned i=0;i<2;i++){jobs[i]=(struct send_job){.go=&go,.cap=i?alias:cap,.entries={{s,DOOR_CAP_MAKE_SEND},{moves[i],DOOR_CAP_MOVE_SEND}}};ATF_REQUIRE(pthread_create(&threads[i],NULL,sender,&jobs[i])==0);}
    atomic_store_explicit(&go,true,memory_order_release);for(unsigned i=0;i<2;i++)ATF_REQUIRE(pthread_join(threads[i],NULL)==0);ATF_REQUIRE((jobs[0].rc==0)!=(jobs[1].rc==0));unsigned win=jobs[0].rc==0?0:1,lose=1-win;
    ATF_REQUIRE(jobs[lose].rc==-1&&jobs[lose].error==EALREADY&&issued(s)==before+1&&fcntl(moves[lose],F_GETFD)>=0);closed(moves[win]);close(alias);close(cap);finish_client(&c,0,jobs[win].entries,2,true);close(moves[lose]);stop(fd,false);stop(s,false);
}
static void relay(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){(void)fds;if(count||door_forward(*(int *)cookie,data,size)!=0)_exit(61);}
static void forward_case(bool async)
{
    int s=source(),move=client(s),backend=endpoint(false),second=door_create(relay,&backend,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);int first=door_create(relay,&second,DOOR_ALLOW_FORWARD);ATF_REQUIRE(first>=0);
    struct client c;start(&c,first,async,false,false);int cap=receive_reply(backend);door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};uint64_t before=issued(s);
    ATF_REQUIRE(send_array(cap,entries,2)==0);close(cap);finish_client(&c,0,entries,2,true);closed(move);ATF_REQUIRE(issued(s)==before+1);stop(first,false);stop(second,false);stop(backend,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(sync_forward_chain);ATF_TC_BODY(sync_forward_chain,tc){(void)tc;forward_case(false);}
ATF_TC_WITHOUT_HEAD(async_forward_chain);ATF_TC_BODY(async_forward_chain,tc){(void)tc;forward_case(true);}
struct exported {int source,move,pipefd;};
static void exported_reply(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    (void)data;(void)fds;struct exported *e=cookie;if(size!=1||count)_exit(71);int cap=door_reply_export();door_cap_array_entry_t entries[2]={{e->source,DOOR_CAP_MAKE_SEND},{e->move,DOOR_CAP_MOVE_SEND}};
    if(cap<0||send_array(cap,entries,2)!=0)_exit(72);
    close(cap);if(write(e->pipefd,"x",1)!=1)_exit(73);
}
ATF_TC_WITHOUT_HEAD(exported_callback);ATF_TC_BODY(exported_callback,tc)
{
    (void)tc;int s=source(),move=client(s),pipefd[2];ATF_REQUIRE(pipe(pipefd)==0);struct exported e={.source=s,.move=move,.pipefd=pipefd[1]};int fd=door_create(exported_reply,&e,DOOR_ALLOW_DEFER);ATF_REQUIRE(fd>=0);struct client c;start(&c,fd,false,false,false);
    door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};finish_client(&c,0,entries,2,true);struct pollfd p={.fd=pipefd[0],.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);char byte;ATF_REQUIRE(read(pipefd[0],&byte,1)==1);closed(move);stop(fd,false);stop(s,false);close(pipefd[0]);close(pipefd[1]);
}
ATF_TC_WITHOUT_HEAD(raw_readonly);ATF_TC_BODY(raw_readonly,tc)
{
    (void)tc;int s=source(),fd=endpoint(false);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd);door_cap_array_entry_t entry={s,DOOR_CAP_MAKE_SEND};size_t page=(size_t)getpagesize();struct door_ioc_reply_cap_array *arg=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(arg!=MAP_FAILED);
    *arg=(struct door_ioc_reply_cap_array){.dirca_version=DOOR_ABI_VERSION,.dirca_data=(uintptr_t)"ok",.dirca_size=2,.dirca_entries=(uintptr_t)&entry,.dirca_count=1};ATF_REQUIRE(mprotect(arg,page,PROT_READ)==0);
    ATF_REQUIRE(raw_op(DOOR_SC_REPLY_CAP_ARRAY,cap,(long)(uintptr_t)arg,0,0,0)==0);close(cap);finish_client(&c,0,&entry,1,true);ATF_REQUIRE(munmap(arg,page)==0);stop(fd,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(raw_validation);ATF_TC_BODY(raw_validation,tc)
{
    (void)tc;int s=source(),move=client(s),fd=endpoint(false);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd);uint64_t before=issued(s);door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};
    for(unsigned i=0;i<7;i++){struct door_ioc_reply_cap_array a={.dirca_version=DOOR_ABI_VERSION,.dirca_entries=(uintptr_t)entries,.dirca_count=2};int expected=EINVAL;
        if(i==0)a.dirca_version++;
        if(i==1)a.dirca_flags=1;
        if(i==2)a.dirca_reserved=1;
        if(i==3)a.dirca_entries=0;
        if(i==4){a.dirca_count=DOOR_CAP_ARRAY_MAX+1;expected=E2BIG;}
        if(i==5){a.dirca_entries=1;expected=EFAULT;}
        if(i==6){a.dirca_size=DOOR_FORWARD_DATA_MAX+1;expected=EMSGSIZE;a.dirca_data=(uintptr_t)"ok";}
        ATF_REQUIRE_ERRNO(expected,raw_op(DOOR_SC_REPLY_CAP_ARRAY,cap,(long)(uintptr_t)&a,0,0,0)==-1);ATF_REQUIRE(issued(s)==before&&fcntl(move,F_GETFD)>=0);}
    ATF_REQUIRE(send_array(cap,entries,2)==0);close(cap);finish_client(&c,0,entries,2,true);closed(move);stop(fd,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(async_retained_retry);ATF_TC_BODY(async_retained_retry,tc)
{
    (void)tc;int s=source(),move=client(s),fd=endpoint(false),completion=(int)raw_op(DOOR_SC_CREATE,DOOR_ONEWAY|DOOR_PRIVATE|DOOR_NO_DEPLETION_CB,0,DOOR_CREATE_F_COMPLETION,0,0);ATF_REQUIRE(completion>=0);uint64_t before=issued(s);
    struct door_ioc_async_call request={.diac_version=DOOR_ABI_VERSION,.diac_flags=DOOR_ASYNC_F_REPLY_DESC,.diac_call_id=77,.diac_request_ptr=(uintptr_t)"q",.diac_request_size=1,.diac_completion_fd=completion};
    ATF_REQUIRE(raw_op(DOOR_SC_ASYNC_CALL,fd,(long)(uintptr_t)&request,0,0,0)==0);int cap=receive_reply(fd);door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};ATF_REQUIRE(send_array(cap,entries,2)==0);closed(move);close(cap);
    int queue=kqueue();ATF_REQUIRE(queue>=0);struct kevent event;EV_SET(&event,completion,EVFILT_READ,EV_ADD,0,0,NULL);ATF_REQUIRE(kevent(queue,&event,1,NULL,0,NULL)==0);struct timespec timeout={10,0};ATF_REQUIRE(kevent(queue,NULL,0,&event,1,&timeout)==1);
    unsigned char bytes[sizeof(struct door_async_completion)+2];ATF_REQUIRE(read(completion,bytes,sizeof(bytes))==(ssize_t)sizeof(bytes));struct door_async_completion result;memcpy(&result,bytes,sizeof(result));ATF_REQUIRE(result.dac_call_id==77&&result.dac_status==0&&result.dac_data_size==2);
    struct door_kdesc received;struct door_ioc_async_recv_desc take={.diard_version=DOOR_ABI_VERSION,.diard_call_id=77,.diard_desc_ptr=1,.diard_capacity=1,.diard_completion_fd=completion};
    ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_ASYNC_RECV_DESC,fd,(long)(uintptr_t)&take,0,0,0)==-1);take.diard_desc_ptr=(uintptr_t)&received;
    struct rlimit saved,limit;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);limit=saved;limit.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limit)==0);int files[128],used=0;
    while(used<128){int n=open("/dev/null",O_RDONLY);if(n<0)break;files[used++]=n;}ATF_REQUIRE(used<128&&errno==EMFILE);ATF_REQUIRE_ERRNO(EMFILE,raw_op(DOOR_SC_ASYNC_RECV_DESC,fd,(long)(uintptr_t)&take,0,0,0)==-1);
    while(used)close(files[--used]);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);ATF_REQUIRE(raw_op(DOOR_SC_ASYNC_RECV_DESC,fd,(long)(uintptr_t)&take,0,0,0)==1);
    door_cap_array_entry_t out[2];uint_t n;ATF_REQUIRE(door_cap_array_unpack(received.dd_fd,out,2,&n)==0&&n==2&&issued(s)==before+1);for(unsigned i=0;i<2;i++){check_call(out[i].dca_fd);close(out[i].dca_fd);}close(received.dd_fd);
    ATF_REQUIRE_ERRNO(EAGAIN,read(completion,bytes,sizeof(bytes))==-1);close(queue);stop(completion,false);stop(fd,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(sender_exit);ATF_TC_BODY(sender_exit,tc)
{
    (void)tc;int fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){int s=source();door_cap_array_entry_t entry={s,DOOR_CAP_MAKE_SEND};int rc=send_array(cap,&entry,1);close(cap);_exit(rc==0?0:1);}
    int status;ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);close(cap);collect(c.ctx,&c.result);ATF_REQUIRE(c.result.status==0&&c.result.count==1);
    door_cap_array_entry_t out;uint_t n;ATF_REQUIRE(door_cap_array_unpack(c.result.fds[0],&out,1,&n)==0&&n==1);char buffer[8];door_arg_t arg={.rbuf=buffer,.rsize=sizeof(buffer)};ATF_REQUIRE_ERRNO(EBADF,door_call(out.dca_fd,&arg)==-1);
    close(out.dca_fd);close(c.result.fds[0]);ATF_REQUIRE(door_async_close(c.ctx)==0);stop(fd,false);
}
ATF_TC_WITHOUT_HEAD(nonowner_preserves);ATF_TC_BODY(nonowner_preserves,tc)
{
    (void)tc;int s=source(),move=client(s),fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);uint64_t before=issued(s);door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){int rc=send_array(cap,entries,2),error=errno;_exit(rc==-1&&error==EPERM&&fcntl(move,F_GETFD)>=0?0:1);}
    int status;ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);ATF_REQUIRE(issued(s)==before&&fcntl(move,F_GETFD)>=0);ATF_REQUIRE(send_array(cap,entries,2)==0);close(cap);finish_client(&c,0,entries,2,true);closed(move);stop(fd,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(send_once_budget);ATF_TC_BODY(send_once_budget,tc)
{
    (void)tc;int s=target(false),once_fd=once(s),alias=dup(once_fd),fd=endpoint(false);ATF_REQUIRE(alias>=0);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);door_cap_array_entry_t entry={once_fd,DOOR_CAP_MOVE_SEND_ONCE};ATF_REQUIRE(send_array(cap,&entry,1)==0);closed(once_fd);close(cap);collect(c.ctx,&c.result);ATF_REQUIRE(c.result.status==0&&c.result.count==1);
    door_cap_array_entry_t out;uint_t n;ATF_REQUIRE(door_cap_array_unpack(c.result.fds[0],&out,1,&n)==0&&n==1&&out.dca_disposition==DOOR_CAP_MOVE_SEND_ONCE);ATF_REQUIRE(door_send_once_send(out.dca_fd,"q",1)==0);ATF_REQUIRE_ERRNO(EALREADY,door_send_once_send(alias,"q",1)==-1);
    char data[8];door_received_t request;ATF_REQUIRE(door_receive(s,data,sizeof(data),&request,0)==0&&request.dr_reply_fd==-1&&request.dr_size==1);close(out.dca_fd);close(c.result.fds[0]);close(alias);ATF_REQUIRE(door_async_close(c.ctx)==0);stop(fd,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(maximum);ATF_TC_BODY(maximum,tc)
{
    (void)tc;int s=source(),fd=endpoint(false);struct client c;start(&c,fd,true,false,false);int cap=receive_reply(fd);uint64_t before=issued(s);door_cap_array_entry_t *entries=calloc(DOOR_CAP_ARRAY_MAX,sizeof(*entries));ATF_REQUIRE(entries!=NULL);
    for(unsigned i=0;i<DOOR_CAP_ARRAY_MAX;i++)entries[i]=(door_cap_array_entry_t){s,DOOR_CAP_MAKE_SEND};
    ATF_REQUIRE(send_array(cap,entries,DOOR_CAP_ARRAY_MAX)==0);close(cap);collect(c.ctx,&c.result);ATF_REQUIRE(c.result.status==0&&c.result.count==1&&issued(s)==before+DOOR_CAP_ARRAY_MAX);uint_t n;ATF_REQUIRE(door_cap_array_count(c.result.fds[0],&n)==0&&n==DOOR_CAP_ARRAY_MAX);
    close(c.result.fds[0]);free(entries);ATF_REQUIRE(door_async_close(c.ctx)==0);stop(fd,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(empty_metadata);ATF_TC_BODY(empty_metadata,tc)
{
    (void)tc;int fd=endpoint(false);struct client c;start(&c,fd,false,false,false);int cap=receive_reply(fd);ATF_REQUIRE(door_reply_send_cap_array(cap,NULL,0,NULL,0)==0);close(cap);
    ATF_REQUIRE(pthread_join(c.thread,NULL)==0&&c.rc==0&&c.arg.data_size==0&&c.arg.desc_num==1);uint_t count;ATF_REQUIRE(door_cap_array_count(c.arg.desc_ptr[0].d_descriptor,&count)==0&&count==0);close(c.arg.desc_ptr[0].d_descriptor);free(c.arg.desc_ptr);stop(fd,false);
}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,sync_mixed);
    ATF_TP_ADD_TC(tp,async_mixed);
    ATF_TP_ADD_TC(tp,sync_copy);
    ATF_TP_ADD_TC(tp,sync_move);
    ATF_TP_ADD_TC(tp,async_copy);
    ATF_TP_ADD_TC(tp,async_move);
    ATF_TP_ADD_TC(tp,empty);
    ATF_TP_ADD_TC(tp,mapped_reply);
    ATF_TP_ADD_TC(tp,revoke_preserves_reply);
    ATF_TP_ADD_TC(tp,metadata_fault_retry);
    ATF_TP_ADD_TC(tp,vector_fault_retry);
    ATF_TP_ADD_TC(tp,partial_capture_retry);
    ATF_TP_ADD_TC(tp,bad_disposition);
    ATF_TP_ADD_TC(tp,original_reply_limit);
    ATF_TP_ADD_TC(tp,minimum_reply_limit);
    ATF_TP_ADD_TC(tp,maximum_reply_limit);
    ATF_TP_ADD_TC(tp,data_only_rejected);
    ATF_TP_ADD_TC(tp,async_data_only_rejected);
    ATF_TP_ADD_TC(tp,reply_capsicum);
    ATF_TP_ADD_TC(tp,make_capsicum);
    ATF_TP_ADD_TC(tp,cancel_preserves);
    ATF_TP_ADD_TC(tp,completion_close_preserves);
    ATF_TP_ADD_TC(tp,completion_close_discards);
    ATF_TP_ADD_TC(tp,sender_fd_limit);
    ATF_TP_ADD_TC(tp,alias_single_winner);
    ATF_TP_ADD_TC(tp,sync_forward_chain);
    ATF_TP_ADD_TC(tp,async_forward_chain);
    ATF_TP_ADD_TC(tp,exported_callback);
    ATF_TP_ADD_TC(tp,raw_readonly);
    ATF_TP_ADD_TC(tp,raw_validation);
    ATF_TP_ADD_TC(tp,async_retained_retry);
    ATF_TP_ADD_TC(tp,sender_exit);
    ATF_TP_ADD_TC(tp,nonowner_preserves);
    ATF_TP_ADD_TC(tp,send_once_budget);
    ATF_TP_ADD_TC(tp,maximum);
    ATF_TP_ADD_TC(tp,empty_metadata);
    return atf_no_error();
}
