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
static unsigned fill(int fd){unsigned n;for(n=0;n<8192;n++){int c=once(fd);int rc=door_send_once_send(c,NULL,0),error=errno;close(c);if(rc==-1){ATF_REQUIRE(error==EAGAIN);break;}}ATF_REQUIRE(n>0&&n<8192);return n;}
static void drain(int fd,unsigned n){for(unsigned i=0;i<n;i++){door_received_t r;ATF_REQUIRE(door_receive(fd,NULL,0,&r,0)==0&&r.dr_size==0&&r.dr_reply_fd==-1);}}


struct result {unsigned calls;int status;uint64_t id;uint_t descriptors;};
static void completed(uint64_t id,int status,const void *data,size_t size,door_desc_t *fds,uint_t count,void *cookie)
{
    struct result *r=cookie;ATF_REQUIRE(id!=0);
    if(status==0)ATF_REQUIRE(size==2&&!memcmp(data,"ok",2));
    for(uint_t i=0;i<count;i++){ATF_REQUIRE(fcntl(fds[i].d_descriptor,F_GETFD)>=0);close(fds[i].d_descriptor);}
    r->calls++;r->status=status;r->id=id;r->descriptors=count;
}
static door_async_t *context(int fd,size_t limit){door_async_t *ctx;ATF_REQUIRE(door_async_open_poll(fd,limit,&ctx)==0);return ctx;}
static void collect(door_async_t *ctx,struct result *r,int status)
{
    int queue=kqueue();ATF_REQUIRE(queue>=0);struct kevent event;
    EV_SET(&event,door_async_poll_fd(ctx),EVFILT_READ,EV_ADD,0,0,NULL);
    ATF_REQUIRE(kevent(queue,&event,1,NULL,0,NULL)==0);
    while(!r->calls){int n=door_async_dispatch(ctx,16);ATF_REQUIRE_MSG(n>=0,"dispatch errno=%d",errno);
        if(!r->calls){struct timespec timeout={10,0};ATF_REQUIRE(kevent(queue,NULL,0,&event,1,&timeout)==1);}}
    ATF_REQUIRE(r->calls==1&&r->status==status);ATF_REQUIRE(door_async_dispatch(ctx,16)==0);close(queue);
}
static void no_completion(door_async_t *ctx,struct result *r){ATF_REQUIRE(door_async_dispatch(ctx,16)==0&&r->calls==0);}

static int receive_array(int fd,unsigned count,bool capacity,bool fault,int *reply)
{
    char data[8];door_received_t request;door_desc_t desc;uint_t n;
    if(capacity){ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(fd,data,sizeof(data),&request,&desc,0,&n,0)==-1);ATF_REQUIRE(n==1);}
    if(fault)ATF_REQUIRE_ERRNO(EFAULT,door_receive_desc(fd,(void *)1,sizeof(data),&request,&desc,1,&n,0)==-1);
    ATF_REQUIRE(door_receive_desc(fd,data,sizeof(data),&request,&desc,1,&n,0)==0&&n==1&&request.dr_reply_fd>=0&&request.dr_size==1&&data[0]=='q');
    *reply=request.dr_reply_fd;uint_t actual;ATF_REQUIRE(door_cap_array_count(desc.d_descriptor,&actual)==0&&actual==count);return desc.d_descriptor;
}
static void contents(int a,const door_cap_array_entry_t *entries,unsigned count)
{
    door_cap_array_entry_t out[3];uint_t n;ATF_REQUIRE(door_cap_array_unpack(a,count?out:NULL,count,&n)==0&&n==count);
    for(unsigned i=0;i<n;i++){ATF_REQUIRE(out[i].dca_disposition==entries[i].dca_disposition);check_call(out[i].dca_fd);close(out[i].dca_fd);}
}
enum mode {NORMAL,COPY_ONLY,MOVE_ONLY,EMPTY,DUP_MAKE,MULTI,CAPACITY,DATA_FAULT,
    CANCEL_PENDING,CANCEL_ACTIVE,REVOKE_PENDING,AFTER_REVOKE,LAST_REPLY,RESOURCE_REPLY,
    CLOSE_COMPLETION,FULL,LIMIT,REFUSE,DEAD,BAD_DATA,BAD_TABLE,BAD_FD,BAD_DISPOSITION,RIGHTS};
static void exercise(enum mode mode)
{
    int s=source(),other=source(),t=target(mode==REFUSE),move=client(s),expected=0;
    door_async_t *ctx=context(t,4);struct result result={0};uint64_t id=99,before=issued(s),other_before=issued(other);
    door_cap_array_entry_t entries[3]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND},{other,DOOR_CAP_MAKE_SEND}};
    unsigned count=mode==EMPTY?0:mode==MULTI?3:2,queued=0;
    const door_cap_array_entry_t *table=count?entries:NULL;const void *data="q";
    if(mode==COPY_ONLY){entries[0]=entries[1];entries[0].dca_disposition=DOOR_CAP_COPY_SEND;count=1;}
    if(mode==MOVE_ONLY){entries[0]=entries[1];count=1;}
    if(mode==DUP_MAKE)entries[1]=entries[0];
    if(mode==FULL){queued=fill(t);expected=EAGAIN;}
    if(mode==LIMIT){ATF_REQUIRE(door_setparam(t,DOOR_PARAM_DESC_MAX,0)==0);expected=ENFILE;}
    if(mode==REFUSE)expected=ENOTSUP;
    if(mode==DEAD){ATF_REQUIRE(door_revoke(t)==0);expected=EBADF;}
    if(mode==BAD_DATA){data=(void *)1;expected=EFAULT;}
    if(mode==BAD_TABLE){table=(void *)1;expected=EFAULT;}
    if(mode==BAD_FD){entries[1].dca_fd=65535;expected=EBADF;}
    if(mode==BAD_DISPOSITION){entries[1].dca_disposition=99;expected=EINVAL;}
    int alias=-1;
    if(mode==RIGHTS){alias=dup(s);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_DOOR_CALL);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);entries[0].dca_fd=alias;expected=ENOTCAPABLE;}
    int rc=door_async_submit_cap_array(ctx,data,1,table,count,completed,&result,&id),error=errno;
    if(expected){
        ATF_REQUIRE_MSG(rc==-1&&error==expected&&id==0,"mode=%d submit=%d errno=%d expected=%d id=%ju",mode,rc,error,expected,(uintmax_t)id);
        ATF_REQUIRE(fcntl(move,F_GETFD)>=0&&issued(s)==before&&issued(other)==other_before);no_completion(ctx,&result);
        if(mode!=FULL)goto cleanup;
        drain(t,queued);ATF_REQUIRE(door_async_submit_cap_array(ctx,"q",1,entries,2,completed,&result,&id)==0&&id!=0);
    }else ATF_REQUIRE_MSG(rc==0&&id!=0,"mode=%d submit=%d errno=%d id=%ju",mode,rc,error,(uintmax_t)id);
    bool moved=mode!=EMPTY&&mode!=COPY_ONLY&&mode!=DUP_MAKE;
    if(moved){closed(move);move=-1;}
    unsigned makes=mode==EMPTY||mode==COPY_ONLY||mode==MOVE_ONLY?0:mode==DUP_MAKE?2:1;
    ATF_REQUIRE(issued(s)==before+makes&&issued(other)==other_before+(mode==MULTI));
    if(mode==CANCEL_PENDING||mode==REVOKE_PENDING||mode==CLOSE_COMPLETION){
        if(mode==REVOKE_PENDING)ATF_REQUIRE(door_revoke(t)==0);
        else if(mode==CLOSE_COMPLETION){ATF_REQUIRE(door_async_close(ctx)==0);ctx=NULL;}
        else ATF_REQUIRE(door_async_cancel(ctx,id)==0);
        if(ctx)collect(ctx,&result,mode==REVOKE_PENDING?EBADF:ECANCELED);
        else ATF_REQUIRE(result.calls==1&&result.status==ECANCELED);
        goto cleanup;
    }
    int reply,a=receive_array(t,count,mode==CAPACITY,mode==DATA_FAULT,&reply);contents(a,entries,count);close(a);
    if(mode==CANCEL_ACTIVE){ATF_REQUIRE(door_async_cancel(ctx,id)==0);}
    else if(mode==LAST_REPLY){close(reply);reply=-1;}
    else {
        if(mode==AFTER_REVOKE)ATF_REQUIRE(door_revoke(t)==0);
        if(mode==RESOURCE_REPLY){door_desc_t desc={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=s};ATF_REQUIRE(door_reply_send_fds(reply,0,"ok",2,&desc,1)==0);}
        else ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);
    }
    if(reply>=0)close(reply);
    collect(ctx,&result,mode==CANCEL_ACTIVE?ECANCELED:mode==LAST_REPLY?ECONNRESET:0);
    ATF_REQUIRE(result.id==id&&result.descriptors==(mode==RESOURCE_REPLY?1U:0U));
cleanup:
    if(ctx)ATF_REQUIRE(door_async_close(ctx)==0);
    if(alias>=0)close(alias);
    if(move>=0)close(move);
    stop(t,mode==DEAD||mode==REVOKE_PENDING||mode==AFTER_REVOKE);stop(s,false);stop(other,false);
}

static void array_server(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    (void)cookie;ATF_REQUIRE(count==1&&size==1&&data[0]=='q');
    door_cap_array_entry_t out[2];uint_t n;ATF_REQUIRE(door_cap_array_unpack(fds[0].d_descriptor,out,2,&n)==0&&n==2);
    for(unsigned i=0;i<n;i++)close(out[i].dca_fd);
    close(fds[0].d_descriptor);char response[2]={'o','k'};(void)door_return(response,2,NULL,0);
}
static void relay(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    int *next=cookie;ATF_REQUIRE(count==1);door_forward_resource_t resource={fds[0].d_descriptor,DOOR_FORWARD_RESOURCE_CAP_ARRAY|DOOR_FORWARD_RESOURCE_MOVE};
    ATF_REQUIRE(door_forward_resources(*next,data,size,&resource,1)==0);
}
static void callback_chain(unsigned hops)
{
    int s=source(),move=client(s),backend=door_create(array_server,NULL,DOOR_ALLOW_FORWARD),one=-1,two=-1;ATF_REQUIRE(backend>=0);int fd=backend;
    if(hops){one=door_create(relay,&backend,DOOR_ALLOW_FORWARD);ATF_REQUIRE(one>=0);fd=one;}
    if(hops==2){two=door_create(relay,&one,DOOR_ALLOW_FORWARD);ATF_REQUIRE(two>=0);fd=two;}
    door_async_t *ctx=context(fd,4);door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};
    uint64_t before=issued(s),id;struct result result={0};ATF_REQUIRE(door_async_submit_cap_array(ctx,"q",1,entries,2,completed,&result,&id)==0&&id!=0);
    collect(ctx,&result,0);ATF_REQUIRE(result.id==id&&issued(s)==before+1);closed(move);ATF_REQUIRE(door_async_close(ctx)==0);
    if(two>=0)stop(two,false);
    if(one>=0)stop(one,false);
    stop(backend,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(callback_success);ATF_TC_BODY(callback_success,tc){(void)tc;callback_chain(0);}
ATF_TC_WITHOUT_HEAD(forward_chain);ATF_TC_BODY(forward_chain,tc){(void)tc;callback_chain(1);}
ATF_TC_WITHOUT_HEAD(two_relays);ATF_TC_BODY(two_relays,tc){(void)tc;callback_chain(2);}
ATF_TC_WITHOUT_HEAD(context_limit);ATF_TC_BODY(context_limit,tc)
{
    (void)tc;int s=source(),t=target(false),move=client(s);door_async_t *ctx=context(t,1);struct result first={0},second={0};uint64_t id=0,rejected=99,before=issued(s);
    door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};
    ATF_REQUIRE(door_async_submit_cap_array(ctx,"q",1,NULL,0,completed,&first,&id)==0);
    ATF_REQUIRE_ERRNO(EAGAIN,door_async_submit_cap_array(ctx,"q",1,entries,2,completed,&second,&rejected)==-1);
    ATF_REQUIRE(rejected==0&&issued(s)==before&&fcntl(move,F_GETFD)>=0&&second.calls==0);
    int reply,a=receive_array(t,0,false,false,&reply);close(a);ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);close(reply);collect(ctx,&first,0);
    ATF_REQUIRE(door_async_submit_cap_array(ctx,"q",1,entries,2,completed,&second,&rejected)==0&&rejected!=0);closed(move);
    a=receive_array(t,2,false,false,&reply);contents(a,entries,2);close(a);ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);close(reply);collect(ctx,&second,0);
    ATF_REQUIRE(issued(s)==before+1);ATF_REQUIRE(door_async_close(ctx)==0);stop(t,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(sender_fd_limit);ATF_TC_BODY(sender_fd_limit,tc)
{
    (void)tc;int s=source(),t=target(false);door_async_t *ctx=context(t,2);door_cap_array_entry_t entry={s,DOOR_CAP_MAKE_SEND};struct result result={0};uint64_t id;
    struct rlimit saved,small;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);
    int fds[128];unsigned n=0;while(n<128){int fd=open("/dev/null",O_RDONLY);if(fd<0)break;fds[n++]=fd;}ATF_REQUIRE(n<128&&errno==EMFILE);
    ATF_REQUIRE(door_async_submit_cap_array(ctx,"q",1,&entry,1,completed,&result,&id)==0&&id!=0);
    while(n)close(fds[--n]);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);
    int reply,a=receive_array(t,1,false,false,&reply);contents(a,&entry,1);close(a);ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);close(reply);collect(ctx,&result,0);
    ATF_REQUIRE(door_async_close(ctx)==0);stop(t,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(nonowner_make);ATF_TC_BODY(nonowner_make,tc)
{
    (void)tc;int s=source(),t=target(false),move=client(s);uint64_t before=issued(s);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){door_async_t *ctx=context(t,2);door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};struct result result={0};uint64_t id=99;
        int rc=door_async_submit_cap_array(ctx,"q",1,entries,2,completed,&result,&id),error=errno;
        int valid=rc==-1&&error==EPERM&&id==0&&fcntl(move,F_GETFD)>=0&&door_async_dispatch(ctx,16)==0&&result.calls==0;ATF_REQUIRE(door_async_close(ctx)==0);_exit(valid?0:1);}
    int status;ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);ATF_REQUIRE(issued(s)==before&&fcntl(move,F_GETFD)>=0);
    close(move);stop(t,false);stop(s,false);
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

static struct door_ioc_async_call_cap_array record(int completion,uint64_t id,const door_cap_array_entry_t *entries,unsigned count)
{
    return (struct door_ioc_async_call_cap_array){.diaca_call={.diac_version=DOOR_ABI_VERSION,.diac_call_id=id,.diac_completion_fd=completion,.diac_request_ptr=(uintptr_t)"q",.diac_request_size=1},.diaca_entries=(uintptr_t)entries,.diaca_count=count};
}
static long raw_array_submit(int fd,struct door_ioc_async_call_cap_array *arg){return raw_op(DOOR_SC_ASYNC_CALL_CAP_ARRAY,fd,(long)(uintptr_t)arg,0,0,0);}
static void raw_finish(int t,int completion,uint64_t id,const door_cap_array_entry_t *entries,unsigned count)
{
    int reply,a=receive_array(t,count,false,false,&reply);contents(a,entries,count);close(a);close(reply);raw_collect(completion,id,ECONNRESET);
}
ATF_TC_WITHOUT_HEAD(raw_readonly);ATF_TC_BODY(raw_readonly,tc)
{
    (void)tc;int s=source(),t=target(false),c=raw_completion(),move=client(s);door_cap_array_entry_t entries[2]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND}};
    size_t page=(size_t)getpagesize();struct door_ioc_async_call_cap_array *arg=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(arg!=MAP_FAILED);
    *arg=record(c,99,entries,2);ATF_REQUIRE(mprotect(arg,page,PROT_READ)==0);ATF_REQUIRE(raw_array_submit(t,arg)==0);closed(move);raw_finish(t,c,99,entries,2);
    ATF_REQUIRE(munmap(arg,page)==0);raw_completion_close(c);stop(t,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(raw_duplicate_id);ATF_TC_BODY(raw_duplicate_id,tc)
{
    (void)tc;int s=source(),t=target(false),c=raw_completion(),first=client(s),second=client(s);uint64_t before=issued(s);
    door_cap_array_entry_t a[2]={{s,DOOR_CAP_MAKE_SEND},{first,DOOR_CAP_MOVE_SEND}},b[2]={{s,DOOR_CAP_MAKE_SEND},{second,DOOR_CAP_MOVE_SEND}};
    struct door_ioc_async_call_cap_array one=record(c,99,a,2),two=record(c,99,b,2);
    ATF_REQUIRE(raw_array_submit(t,&one)==0);closed(first);ATF_REQUIRE_ERRNO(EEXIST,raw_array_submit(t,&two)==-1);ATF_REQUIRE(issued(s)==before+1&&fcntl(second,F_GETFD)>=0);
    raw_finish(t,c,99,a,2);two.diaca_call.diac_call_id=100;ATF_REQUIRE(raw_array_submit(t,&two)==0);closed(second);raw_finish(t,c,100,b,2);ATF_REQUIRE(issued(s)==before+2);
    raw_completion_close(c);stop(t,false);stop(s,false);
}
struct race_job {atomic_bool *go;int fd,result,error;struct door_ioc_async_call_cap_array arg;};
static void *racer(void *cookie){struct race_job *j=cookie;while(!atomic_load_explicit(j->go,memory_order_acquire))sched_yield();j->result=(int)raw_array_submit(j->fd,&j->arg);j->error=errno;return NULL;}
ATF_TC_WITHOUT_HEAD(raw_duplicate_race);ATF_TC_BODY(raw_duplicate_race,tc)
{
    (void)tc;int s=source(),t=target(false),c=raw_completion(),moves[2]={client(s),client(s)};uint64_t before=issued(s);
    door_cap_array_entry_t entries[2][2]={{{s,DOOR_CAP_MAKE_SEND},{moves[0],DOOR_CAP_MOVE_SEND}},{{s,DOOR_CAP_MAKE_SEND},{moves[1],DOOR_CAP_MOVE_SEND}}};
    atomic_bool go;atomic_init(&go,false);struct race_job jobs[2];pthread_t threads[2];
    for(unsigned i=0;i<2;i++){jobs[i]=(struct race_job){.go=&go,.fd=t,.arg=record(c,99,entries[i],2)};ATF_REQUIRE(pthread_create(&threads[i],NULL,racer,&jobs[i])==0);}
    atomic_store_explicit(&go,true,memory_order_release);for(unsigned i=0;i<2;i++)ATF_REQUIRE(pthread_join(threads[i],NULL)==0);
    ATF_REQUIRE((jobs[0].result==0)!=(jobs[1].result==0));unsigned win=jobs[0].result==0?0:1,lose=1-win;
    ATF_REQUIRE(jobs[lose].result==-1&&jobs[lose].error==EEXIST&&issued(s)==before+1&&fcntl(moves[lose],F_GETFD)>=0);closed(moves[win]);
    raw_finish(t,c,99,entries[win],2);close(moves[lose]);raw_completion_close(c);stop(t,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(raw_validation);ATF_TC_BODY(raw_validation,tc)
{
    (void)tc;int s=source(),t=target(false),c=raw_completion();door_cap_array_entry_t entry={s,DOOR_CAP_MAKE_SEND};uint64_t before=issued(s);
    for(unsigned i=0;i<8;i++){
        struct door_ioc_async_call_cap_array a=record(c,99,&entry,1);int expected=EINVAL;
        if(i==0)a.diaca_reserved=1;
        if(i==1)a.diaca_call.diac_flags=0xff;
        if(i==2)a.diaca_call.diac_call_id=0;
        if(i==3)a.diaca_entries=0;
        if(i==4){a.diaca_count=DOOR_CAP_ARRAY_MAX+1;expected=E2BIG;}
        if(i==5){a.diaca_entries=1;expected=EFAULT;}
        if(i==6){a.diaca_call.diac_completion_fd=-1;expected=EBADF;}
        if(i==7){a.diaca_call.diac_completion_fd=t;expected=EINVAL;}
        ATF_REQUIRE_ERRNO(expected,raw_array_submit(t,&a)==-1);ATF_REQUIRE(issued(s)==before);
    }
    raw_completion_close(c);stop(t,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(send_once_budget);ATF_TC_BODY(send_once_budget,tc)
{
    (void)tc;int s=target(false),t=target(false),cap=once(s),alias=dup(cap);ATF_REQUIRE(alias>=0);door_async_t *ctx=context(t,2);
    door_cap_array_entry_t entry={cap,DOOR_CAP_MOVE_SEND_ONCE};uint64_t id;struct result result={0};
    ATF_REQUIRE(door_async_submit_cap_array(ctx,"q",1,&entry,1,completed,&result,&id)==0);closed(cap);
    int reply,a=receive_array(t,1,false,false,&reply);door_cap_array_entry_t out;uint_t n;ATF_REQUIRE(door_cap_array_unpack(a,&out,1,&n)==0&&n==1&&out.dca_disposition==DOOR_CAP_MOVE_SEND_ONCE);
    ATF_REQUIRE(door_send_once_send(out.dca_fd,"q",1)==0);ATF_REQUIRE_ERRNO(EALREADY,door_send_once_send(alias,"q",1)==-1);
    char data[4];door_received_t request;ATF_REQUIRE(door_receive(s,data,sizeof(data),&request,0)==0&&request.dr_reply_fd==-1&&request.dr_size==1&&data[0]=='q');
    close(out.dca_fd);close(a);close(alias);ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);close(reply);collect(ctx,&result,0);ATF_REQUIRE(door_async_close(ctx)==0);stop(t,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(creator_exit);ATF_TC_BODY(creator_exit,tc)
{
    (void)tc;alarm(30);int t=target(false),pipefd[2],ack[2];ATF_REQUIRE(pipe(pipefd)==0&&pipe(ack)==0);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){close(pipefd[0]);int s=source(),completion=raw_completion();door_cap_array_entry_t entry={s,DOOR_CAP_MAKE_SEND};struct door_ioc_async_call_cap_array arg=record(completion,99,&entry,1);
        int rc=(int)raw_array_submit(t,&arg);char byte=rc==0?'Y':'N';if(write(pipefd[1],&byte,1)!=1)_exit(2);close(ack[1]);if(read(ack[0],&byte,1)!=1)_exit(3);_exit(rc==0?0:1);}
    close(pipefd[1]);char byte;ATF_REQUIRE(read(pipefd[0],&byte,1)==1&&byte=='Y');close(pipefd[0]);
    int reply,a=receive_array(t,1,false,false,&reply);close(ack[0]);ATF_REQUIRE(write(ack[1],"x",1)==1);close(ack[1]);int status;ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    door_cap_array_entry_t out;uint_t n;ATF_REQUIRE(door_cap_array_unpack(a,&out,1,&n)==0&&n==1);char reply_data[4];door_arg_t arg={.rbuf=reply_data,.rsize=sizeof(reply_data)};
    ATF_REQUIRE_ERRNO(EBADF,door_call(out.dca_fd,&arg)==-1);close(out.dca_fd);close(a);close(reply);stop(t,false);
}

ATF_TC_WITHOUT_HEAD(manual_mixed);ATF_TC_BODY(manual_mixed,tc){(void)tc;exercise(NORMAL);}
ATF_TC_WITHOUT_HEAD(copy_only);ATF_TC_BODY(copy_only,tc){(void)tc;exercise(COPY_ONLY);}
ATF_TC_WITHOUT_HEAD(move_only);ATF_TC_BODY(move_only,tc){(void)tc;exercise(MOVE_ONLY);}
ATF_TC_WITHOUT_HEAD(empty);ATF_TC_BODY(empty,tc){(void)tc;exercise(EMPTY);}
ATF_TC_WITHOUT_HEAD(duplicate_make);ATF_TC_BODY(duplicate_make,tc){(void)tc;exercise(DUP_MAKE);}
ATF_TC_WITHOUT_HEAD(multiple_sources);ATF_TC_BODY(multiple_sources,tc){(void)tc;exercise(MULTI);}
ATF_TC_WITHOUT_HEAD(receive_capacity_retry);ATF_TC_BODY(receive_capacity_retry,tc){(void)tc;exercise(CAPACITY);}
ATF_TC_WITHOUT_HEAD(receive_fault_retry);ATF_TC_BODY(receive_fault_retry,tc){(void)tc;exercise(DATA_FAULT);}
ATF_TC_WITHOUT_HEAD(cancel_pending);ATF_TC_BODY(cancel_pending,tc){(void)tc;exercise(CANCEL_PENDING);}
ATF_TC_WITHOUT_HEAD(cancel_after_receive);ATF_TC_BODY(cancel_after_receive,tc){(void)tc;exercise(CANCEL_ACTIVE);}
ATF_TC_WITHOUT_HEAD(revoke_pending);ATF_TC_BODY(revoke_pending,tc){(void)tc;exercise(REVOKE_PENDING);}
ATF_TC_WITHOUT_HEAD(reply_after_revoke);ATF_TC_BODY(reply_after_revoke,tc){(void)tc;exercise(AFTER_REVOKE);}
ATF_TC_WITHOUT_HEAD(last_reply_close);ATF_TC_BODY(last_reply_close,tc){(void)tc;exercise(LAST_REPLY);}
ATF_TC_WITHOUT_HEAD(resource_reply);ATF_TC_BODY(resource_reply,tc){(void)tc;exercise(RESOURCE_REPLY);}
ATF_TC_WITHOUT_HEAD(close_completion);ATF_TC_BODY(close_completion,tc){(void)tc;exercise(CLOSE_COMPLETION);}
ATF_TC_WITHOUT_HEAD(full_queue_retry);ATF_TC_BODY(full_queue_retry,tc){(void)tc;exercise(FULL);}
ATF_TC_WITHOUT_HEAD(descriptor_limit);ATF_TC_BODY(descriptor_limit,tc){(void)tc;exercise(LIMIT);}
ATF_TC_WITHOUT_HEAD(refuse_preserves);ATF_TC_BODY(refuse_preserves,tc){(void)tc;exercise(REFUSE);}
ATF_TC_WITHOUT_HEAD(dead_endpoint);ATF_TC_BODY(dead_endpoint,tc){(void)tc;exercise(DEAD);}
ATF_TC_WITHOUT_HEAD(metadata_fault);ATF_TC_BODY(metadata_fault,tc){(void)tc;exercise(BAD_DATA);}
ATF_TC_WITHOUT_HEAD(vector_fault);ATF_TC_BODY(vector_fault,tc){(void)tc;exercise(BAD_TABLE);}
ATF_TC_WITHOUT_HEAD(partial_capture);ATF_TC_BODY(partial_capture,tc){(void)tc;exercise(BAD_FD);}
ATF_TC_WITHOUT_HEAD(bad_disposition);ATF_TC_BODY(bad_disposition,tc){(void)tc;exercise(BAD_DISPOSITION);}
ATF_TC_WITHOUT_HEAD(capsicum_source);ATF_TC_BODY(capsicum_source,tc){(void)tc;exercise(RIGHTS);}
ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,manual_mixed);
    ATF_TP_ADD_TC(tp,copy_only);
    ATF_TP_ADD_TC(tp,move_only);
    ATF_TP_ADD_TC(tp,empty);
    ATF_TP_ADD_TC(tp,duplicate_make);
    ATF_TP_ADD_TC(tp,multiple_sources);
    ATF_TP_ADD_TC(tp,receive_capacity_retry);
    ATF_TP_ADD_TC(tp,receive_fault_retry);
    ATF_TP_ADD_TC(tp,cancel_pending);
    ATF_TP_ADD_TC(tp,cancel_after_receive);
    ATF_TP_ADD_TC(tp,revoke_pending);
    ATF_TP_ADD_TC(tp,reply_after_revoke);
    ATF_TP_ADD_TC(tp,last_reply_close);
    ATF_TP_ADD_TC(tp,resource_reply);
    ATF_TP_ADD_TC(tp,close_completion);
    ATF_TP_ADD_TC(tp,full_queue_retry);
    ATF_TP_ADD_TC(tp,descriptor_limit);
    ATF_TP_ADD_TC(tp,refuse_preserves);
    ATF_TP_ADD_TC(tp,dead_endpoint);
    ATF_TP_ADD_TC(tp,metadata_fault);
    ATF_TP_ADD_TC(tp,vector_fault);
    ATF_TP_ADD_TC(tp,partial_capture);
    ATF_TP_ADD_TC(tp,bad_disposition);
    ATF_TP_ADD_TC(tp,capsicum_source);
    ATF_TP_ADD_TC(tp,callback_success);
    ATF_TP_ADD_TC(tp,forward_chain);
    ATF_TP_ADD_TC(tp,two_relays);
    ATF_TP_ADD_TC(tp,context_limit);
    ATF_TP_ADD_TC(tp,sender_fd_limit);
    ATF_TP_ADD_TC(tp,nonowner_make);
    ATF_TP_ADD_TC(tp,raw_readonly);
    ATF_TP_ADD_TC(tp,raw_duplicate_id);
    ATF_TP_ADD_TC(tp,raw_duplicate_race);
    ATF_TP_ADD_TC(tp,raw_validation);
    ATF_TP_ADD_TC(tp,send_once_budget);
    ATF_TP_ADD_TC(tp,creator_exit);
    return atf_no_error();
}
