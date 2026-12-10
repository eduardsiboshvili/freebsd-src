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


struct job {
    int fd, result, error, admitted;
    bool raw_readonly;
    pthread_t thread;
    door_arg_t arg;
    char metadata[4], reply[8];
    door_cap_array_entry_t entries[3];
    unsigned count;
};
static void *caller(void *cookie)
{
    struct job *j=cookie;
    if(j->raw_readonly){
        size_t page=(size_t)getpagesize();
        struct door_ioc_call_cap_array *record=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
        ATF_REQUIRE(record!=MAP_FAILED);
        *record=(struct door_ioc_call_cap_array){.dicac_call={.dic_version=DOOR_ABI_VERSION,.dic_send_fd=-1,.dic_recv_fd=-1,
            .dic_request_ptr=(uintptr_t)j->metadata,.dic_request_size=1,.dic_reply_ptr=(uintptr_t)j->reply,.dic_reply_size=sizeof(j->reply)},
            .dicac_entries=(uintptr_t)j->entries,.dicac_count=j->count};
        ATF_REQUIRE(mprotect(record,page,PROT_READ)==0);
        long status=raw_op(DOOR_SC_CALL_CAP_ARRAY,j->fd,(long)(uintptr_t)record,0,0,0);
        j->error=status==-1?errno:(int)(status&DOOR_CALL_STATUS_MASK);
        j->admitted=status!=-1&&(status&DOOR_CALL_ADMITTED)!=0;
        j->result=j->error?-1:0;
        ATF_REQUIRE(munmap(record,page)==0);
    }else{
        j->result=door_call_cap_array(j->fd,&j->arg,j->count?j->entries:NULL,j->count,&j->admitted);
        j->error=errno;
    }
    return NULL;
}
static void init_job(struct job *j,int fd,int s,int move,unsigned count)
{
    memset(j,0,sizeof(*j));j->fd=fd;j->count=count;j->metadata[0]='q';
    j->arg=(door_arg_t){.data_ptr=j->metadata,.data_size=1,.rbuf=j->reply,.rsize=sizeof(j->reply)};
    j->entries[0]=(door_cap_array_entry_t){s,DOOR_CAP_MAKE_SEND};
    j->entries[1]=(door_cap_array_entry_t){move,DOOR_CAP_MOVE_SEND};
}
static void start(struct job *j){ATF_REQUIRE(pthread_create(&j->thread,NULL,caller,j)==0);}
static void join(struct job *j,int expected,bool admitted)
{
    ATF_REQUIRE(pthread_join(j->thread,NULL)==0);
    ATF_REQUIRE_MSG(j->result==(expected?-1:0)&&(!expected||j->error==expected)&&j->admitted==(int)admitted,
        "CALL result=%d errno=%d admitted=%d expected=%d/%d",j->result,j->error,j->admitted,expected,admitted);
}
static void ready(int fd){struct pollfd p={.fd=fd,.events=POLLIN};int n;do{n=poll(&p,1,10000);}while(n<0&&errno==EINTR);ATF_REQUIRE(n==1&&(p.revents&POLLIN));}
static int receive_call(int fd,unsigned count,bool capacity,bool fault,int *reply)
{
    char data[8];door_received_t request;door_desc_t desc;uint_t n;
    if(capacity){ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(fd,data,sizeof(data),&request,&desc,0,&n,0)==-1);ATF_REQUIRE(n==1);}
    if(fault)ATF_REQUIRE_ERRNO(EFAULT,door_receive_desc(fd,(void *)1,sizeof(data),&request,&desc,1,&n,0)==-1);
    ATF_REQUIRE(door_receive_desc(fd,data,sizeof(data),&request,&desc,1,&n,0)==0&&n==1&&request.dr_reply_fd>=0&&request.dr_size==1&&data[0]=='q');
    *reply=request.dr_reply_fd;uint_t actual;ATF_REQUIRE(door_cap_array_count(desc.d_descriptor,&actual)==0&&actual==count);
    return desc.d_descriptor;
}
static void contents(int a,const struct job *j)
{
    door_cap_array_entry_t out[3];uint_t n;
    ATF_REQUIRE(door_cap_array_unpack(a,j->count?out:NULL,j->count,&n)==0&&n==j->count);
    for(unsigned i=0;i<n;i++){ATF_REQUIRE(out[i].dca_disposition==j->entries[i].dca_disposition);check_call(out[i].dca_fd);close(out[i].dca_fd);}
}
static void handle_signal(int signo){(void)signo;}
enum mode {MIXED,COPY_ONLY,MOVE_ONLY,EMPTY,DUP_MAKE,MULTI,FULL,REFUSE,LIMIT,DEAD,
    BAD_DATA,BAD_TABLE,BAD_FD,BAD_DISPOSITION,DUP_MOVE,RIGHTS,POST_REVOKE,SIGNAL,
    REPLY_FAULT,RESOURCE_REPLY,MAPPED_REPLY,CAPACITY_RETRY,DATA_RETRY,RAW_READONLY};
static void run(enum mode mode)
{
    int s=source(),other=source(),t=target(mode==REFUSE),move=client(s),expected=0;
    struct job j;init_job(&j,t,s,move,mode==EMPTY?0:2);
    uint64_t before=issued(s),other_before=issued(other);unsigned queued=0;
    if(mode==COPY_ONLY){j.count=1;j.entries[0]=(door_cap_array_entry_t){move,DOOR_CAP_COPY_SEND};}
    if(mode==MOVE_ONLY){j.count=1;j.entries[0]=j.entries[1];}
    if(mode==DUP_MAKE)j.entries[1]=j.entries[0];
    if(mode==MULTI){j.count=3;j.entries[2]=(door_cap_array_entry_t){other,DOOR_CAP_MAKE_SEND};}
    if(mode==FULL){queued=fill(t);expected=EAGAIN;}
    if(mode==REFUSE)expected=ENOTSUP;
    if(mode==LIMIT){ATF_REQUIRE(door_setparam(t,DOOR_PARAM_DESC_MAX,0)==0);expected=ENFILE;}
    if(mode==DEAD){ATF_REQUIRE(door_revoke(t)==0);expected=EBADF;}
    if(mode==BAD_DATA){j.arg.data_ptr=(void *)1;expected=EFAULT;}
    /* Bad table is exercised directly, retaining the ordinary CALL arg. */
    if(mode==BAD_TABLE){int admitted=-1;ATF_REQUIRE_ERRNO(EFAULT,door_call_cap_array(t,&j.arg,(void *)1,2,&admitted)==-1);ATF_REQUIRE(admitted==0);expected=EFAULT;}
    if(mode==BAD_FD){j.entries[1].dca_fd=65535;expected=EBADF;}
    if(mode==BAD_DISPOSITION){j.entries[1].dca_disposition=99;expected=EINVAL;}
    if(mode==DUP_MOVE){j.entries[0]=j.entries[1];expected=EINVAL;}
    int alias=-1;
    if(mode==RIGHTS){alias=dup(s);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_DOOR_CALL);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);j.entries[0].dca_fd=alias;expected=ENOTCAPABLE;}
    if(mode==REPLY_FAULT)j.arg.rbuf=(void *)1;
    if(mode==MAPPED_REPLY){j.arg.rbuf=NULL;j.arg.rsize=0;}
    if(mode==RAW_READONLY)j.raw_readonly=true;
    struct sigaction action={.sa_handler=handle_signal},old;
    if(mode==SIGNAL){sigemptyset(&action.sa_mask);ATF_REQUIRE(sigaction(SIGUSR1,&action,&old)==0);}
    door_arg_t original=j.arg;
    if(mode!=BAD_TABLE)start(&j);
    if(expected){
        if(mode!=BAD_TABLE)join(&j,expected,false);
        ATF_REQUIRE(fcntl(move,F_GETFD)>=0&&issued(s)==before&&issued(other)==other_before);
        if(mode==FULL){drain(t,queued);init_job(&j,t,s,move,2);start(&j);}
    }
    if(!expected||mode==FULL){
        int reply,a=receive_call(t,j.count,mode==CAPACITY_RETRY,mode==DATA_RETRY,&reply);
        contents(a,&j);close(a);
        bool moved=mode!=EMPTY&&mode!=COPY_ONLY&&mode!=DUP_MAKE;
        /* Receive installs the detached reply FD first; it can reuse the
         * consumed source slot. That slot now names the reply, not the source. */
        if(moved){if(move!=reply)closed(move);move=-1;}
        unsigned makes=mode==EMPTY||mode==COPY_ONLY||mode==MOVE_ONLY?0:mode==DUP_MAKE?2:1;
        ATF_REQUIRE(issued(s)==before+makes&&issued(other)==other_before+(mode==MULTI));
        if(mode==POST_REVOKE){ATF_REQUIRE(door_revoke(t)==0);close(reply);join(&j,ECONNRESET,true);}
        else if(mode==SIGNAL){ATF_REQUIRE(pthread_kill(j.thread,SIGUSR1)==0);join(&j,EINTR,true);close(reply);}
        else {
            if(mode==RESOURCE_REPLY){door_desc_t desc={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=s};ATF_REQUIRE(door_reply_send_fds(reply,0,"ok",2,&desc,1)==0);}
            else ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);
            close(reply);join(&j,mode==REPLY_FAULT||mode==RAW_READONLY?EFAULT:0,true);
            if(mode==RESOURCE_REPLY){ATF_REQUIRE(j.arg.desc_num==1);close(j.arg.desc_ptr[0].d_descriptor);free(j.arg.desc_ptr);}
            if(mode==MAPPED_REPLY){ATF_REQUIRE(j.arg.rbuf!=NULL&&j.arg.data_size==2);ATF_REQUIRE(munmap(j.arg.rbuf,j.arg.rsize)==0);}
        }
        if(mode==REPLY_FAULT)ATF_REQUIRE(memcmp(&j.arg,&original,sizeof(original))==0);
    }
    if(mode==SIGNAL)ATF_REQUIRE(sigaction(SIGUSR1,&old,NULL)==0);
    if(alias>=0)close(alias);
    if(move>=0)close(move);
    stop(t,mode==DEAD||mode==POST_REVOKE);stop(s,false);stop(other,false);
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
    int *next=cookie;ATF_REQUIRE(count==1);
    door_forward_resource_t resource={fds[0].d_descriptor,DOOR_FORWARD_RESOURCE_CAP_ARRAY|DOOR_FORWARD_RESOURCE_MOVE};
    ATF_REQUIRE(door_forward_resources(*next,data,size,&resource,1)==0);
}
static void callback_or_forward(unsigned hops)
{
    int s=source(),move=client(s),backend=door_create(array_server,NULL,DOOR_ALLOW_FORWARD),one=-1,two=-1;
    ATF_REQUIRE(backend>=0);int fd=backend;
    if(hops){one=door_create(relay,&backend,DOOR_ALLOW_FORWARD);ATF_REQUIRE(one>=0);fd=one;}
    if(hops==2){two=door_create(relay,&one,DOOR_ALLOW_FORWARD);ATF_REQUIRE(two>=0);fd=two;}
    struct job j;init_job(&j,fd,s,move,2);uint64_t before=issued(s);start(&j);join(&j,0,true);
    ATF_REQUIRE(j.arg.data_size==2&&memcmp(j.arg.data_ptr,"ok",2)==0&&issued(s)==before+1);closed(move);
    if(two>=0)stop(two,false);
    if(one>=0)stop(one,false);
    stop(backend,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(callback_success);ATF_TC_BODY(callback_success,tc){(void)tc;callback_or_forward(0);}
ATF_TC_WITHOUT_HEAD(forward_chain);ATF_TC_BODY(forward_chain,tc){(void)tc;callback_or_forward(1);}
ATF_TC_WITHOUT_HEAD(two_relays);ATF_TC_BODY(two_relays,tc){(void)tc;callback_or_forward(2);}
ATF_TC_WITHOUT_HEAD(sender_fd_limit);ATF_TC_BODY(sender_fd_limit,tc)
{
    (void)tc;int s=source(),t=target(false),move=client(s);struct job j;init_job(&j,t,s,move,1);
    struct rlimit saved,small;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);
    int fds[128];unsigned n=0;while(n<128){int fd=open("/dev/null",O_RDONLY);if(fd<0)break;fds[n++]=fd;}ATF_REQUIRE(n<128&&errno==EMFILE);
    start(&j);ready(t);while(n)close(fds[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);
    int reply,a=receive_call(t,1,false,false,&reply);contents(a,&j);close(a);ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);close(reply);join(&j,0,true);
    close(move);stop(t,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(nonowner_preserves);ATF_TC_BODY(nonowner_preserves,tc)
{
    (void)tc;int s=source(),t=target(false),move=client(s);uint64_t before=issued(s);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){struct job j;init_job(&j,t,s,move,2);int admitted=-1;int rc=door_call_cap_array(t,&j.arg,j.entries,2,&admitted);_exit(rc==-1&&errno==EPERM&&admitted==0&&fcntl(move,F_GETFD)>=0?0:1);}
    int status;ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);ATF_REQUIRE(issued(s)==before&&fcntl(move,F_GETFD)>=0);
    close(move);stop(t,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(public_validation);ATF_TC_BODY(public_validation,tc)
{
    (void)tc;char data='q';door_arg_t arg={.data_ptr=&data,.data_size=1};door_cap_array_entry_t entry={4,DOOR_CAP_MAKE_SEND};int admitted=-1;
    ATF_REQUIRE_ERRNO(EINVAL,door_call_cap_array(-1,&arg,&entry,1,NULL)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_call_cap_array(-1,&arg,&entry,1,&entry.dca_fd)==-1);ATF_REQUIRE(entry.dca_fd==4);
    ATF_REQUIRE_ERRNO(EINVAL,door_call_cap_array(-1,NULL,&entry,1,&admitted)==-1);ATF_REQUIRE(admitted==0);
    ATF_REQUIRE_ERRNO(EINVAL,door_call_cap_array(-1,&arg,NULL,1,&admitted)==-1);
    ATF_REQUIRE_ERRNO(E2BIG,door_call_cap_array(-1,&arg,&entry,DOOR_CAP_ARRAY_MAX+1,&admitted)==-1);
    arg.desc_num=1;ATF_REQUIRE_ERRNO(EINVAL,door_call_cap_array(-1,&arg,&entry,1,&admitted)==-1);
}
ATF_TC_WITHOUT_HEAD(raw_validation);ATF_TC_BODY(raw_validation,tc)
{
    (void)tc;int s=source(),t=target(false);door_cap_array_entry_t entry={s,DOOR_CAP_MAKE_SEND};uint64_t before=issued(s);
    for(unsigned i=0;i<7;i++){
        struct door_ioc_call_cap_array a={.dicac_call={.dic_version=DOOR_ABI_VERSION,.dic_send_fd=-1,.dic_recv_fd=-1},.dicac_entries=(uintptr_t)&entry,.dicac_count=1};int expected=EINVAL;
        if(i==0)a.dicac_reserved=1;
        if(i==1)a.dicac_call.dic_flags=1;
        if(i==2)a.dicac_call.dic_send_desc_count=1;
        if(i==3)a.dicac_entries=0;
        if(i==4){a.dicac_count=DOOR_CAP_ARRAY_MAX+1;expected=E2BIG;}
        if(i==5){a.dicac_entries=1;expected=EFAULT;}if(i==6)a.dicac_call.dic_call_id=1;
        long rc=raw_op(DOOR_SC_CALL_CAP_ARRAY,t,(long)(uintptr_t)&a,0,0,0);
        if(i==5)ATF_REQUIRE(rc==EFAULT);else ATF_REQUIRE(rc==-1&&errno==expected);
        ATF_REQUIRE(issued(s)==before);
    }
    stop(t,false);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(creator_exit);ATF_TC_BODY(creator_exit,tc)
{
    (void)tc;alarm(30);int t=target(false);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){int s=source();struct job j;init_job(&j,t,s,-1,1);int admitted=0;int rc=door_call_cap_array(t,&j.arg,j.entries,1,&admitted);_exit(rc==0&&admitted?0:1);}
    int reply,a=receive_call(t,1,false,false,&reply);ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);close(reply);int status;
    ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    door_cap_array_entry_t entry;uint_t n;ATF_REQUIRE(door_cap_array_unpack(a,&entry,1,&n)==0&&n==1);
    char reply_data[8];door_arg_t arg={.rbuf=reply_data,.rsize=sizeof(reply_data)};ATF_REQUIRE_ERRNO(EBADF,door_call(entry.dca_fd,&arg)==-1);
    close(entry.dca_fd);close(a);stop(t,false);
}

ATF_TC_WITHOUT_HEAD(manual_mixed);ATF_TC_BODY(manual_mixed,tc){(void)tc;run(MIXED);}
ATF_TC_WITHOUT_HEAD(copy_only);ATF_TC_BODY(copy_only,tc){(void)tc;run(COPY_ONLY);}
ATF_TC_WITHOUT_HEAD(move_only);ATF_TC_BODY(move_only,tc){(void)tc;run(MOVE_ONLY);}
ATF_TC_WITHOUT_HEAD(empty);ATF_TC_BODY(empty,tc){(void)tc;run(EMPTY);}
ATF_TC_WITHOUT_HEAD(duplicate_make);ATF_TC_BODY(duplicate_make,tc){(void)tc;run(DUP_MAKE);}
ATF_TC_WITHOUT_HEAD(multiple_sources);ATF_TC_BODY(multiple_sources,tc){(void)tc;run(MULTI);}
ATF_TC_WITHOUT_HEAD(full_queue_retry);ATF_TC_BODY(full_queue_retry,tc){(void)tc;run(FULL);}
ATF_TC_WITHOUT_HEAD(refuse_preserves);ATF_TC_BODY(refuse_preserves,tc){(void)tc;run(REFUSE);}
ATF_TC_WITHOUT_HEAD(limit_preserves);ATF_TC_BODY(limit_preserves,tc){(void)tc;run(LIMIT);}
ATF_TC_WITHOUT_HEAD(dead_endpoint);ATF_TC_BODY(dead_endpoint,tc){(void)tc;run(DEAD);}
ATF_TC_WITHOUT_HEAD(metadata_fault);ATF_TC_BODY(metadata_fault,tc){(void)tc;run(BAD_DATA);}
ATF_TC_WITHOUT_HEAD(vector_fault);ATF_TC_BODY(vector_fault,tc){(void)tc;run(BAD_TABLE);}
ATF_TC_WITHOUT_HEAD(partial_capture);ATF_TC_BODY(partial_capture,tc){(void)tc;run(BAD_FD);}
ATF_TC_WITHOUT_HEAD(bad_disposition);ATF_TC_BODY(bad_disposition,tc){(void)tc;run(BAD_DISPOSITION);}
ATF_TC_WITHOUT_HEAD(duplicate_move);ATF_TC_BODY(duplicate_move,tc){(void)tc;run(DUP_MOVE);}
ATF_TC_WITHOUT_HEAD(capsicum_source);ATF_TC_BODY(capsicum_source,tc){(void)tc;run(RIGHTS);}
ATF_TC_WITHOUT_HEAD(revoke_after_admission);ATF_TC_BODY(revoke_after_admission,tc){(void)tc;run(POST_REVOKE);}
ATF_TC_WITHOUT_HEAD(signal_after_admission);ATF_TC_BODY(signal_after_admission,tc){(void)tc;run(SIGNAL);}
ATF_TC_WITHOUT_HEAD(reply_data_fault);ATF_TC_BODY(reply_data_fault,tc){(void)tc;run(REPLY_FAULT);}
ATF_TC_WITHOUT_HEAD(resource_reply);ATF_TC_BODY(resource_reply,tc){(void)tc;run(RESOURCE_REPLY);}
ATF_TC_WITHOUT_HEAD(mapped_reply);ATF_TC_BODY(mapped_reply,tc){(void)tc;run(MAPPED_REPLY);}
ATF_TC_WITHOUT_HEAD(receive_capacity_retry);ATF_TC_BODY(receive_capacity_retry,tc){(void)tc;run(CAPACITY_RETRY);}
ATF_TC_WITHOUT_HEAD(receive_fault_retry);ATF_TC_BODY(receive_fault_retry,tc){(void)tc;run(DATA_RETRY);}
ATF_TC_WITHOUT_HEAD(raw_readonly_record);ATF_TC_BODY(raw_readonly_record,tc){(void)tc;run(RAW_READONLY);}
ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,manual_mixed);
    ATF_TP_ADD_TC(tp,copy_only);
    ATF_TP_ADD_TC(tp,move_only);
    ATF_TP_ADD_TC(tp,empty);
    ATF_TP_ADD_TC(tp,duplicate_make);
    ATF_TP_ADD_TC(tp,multiple_sources);
    ATF_TP_ADD_TC(tp,full_queue_retry);
    ATF_TP_ADD_TC(tp,refuse_preserves);
    ATF_TP_ADD_TC(tp,limit_preserves);
    ATF_TP_ADD_TC(tp,dead_endpoint);
    ATF_TP_ADD_TC(tp,metadata_fault);
    ATF_TP_ADD_TC(tp,vector_fault);
    ATF_TP_ADD_TC(tp,partial_capture);
    ATF_TP_ADD_TC(tp,bad_disposition);
    ATF_TP_ADD_TC(tp,duplicate_move);
    ATF_TP_ADD_TC(tp,capsicum_source);
    ATF_TP_ADD_TC(tp,revoke_after_admission);
    ATF_TP_ADD_TC(tp,signal_after_admission);
    ATF_TP_ADD_TC(tp,reply_data_fault);
    ATF_TP_ADD_TC(tp,resource_reply);
    ATF_TP_ADD_TC(tp,mapped_reply);
    ATF_TP_ADD_TC(tp,receive_capacity_retry);
    ATF_TP_ADD_TC(tp,receive_fault_retry);
    ATF_TP_ADD_TC(tp,raw_readonly_record);
    ATF_TP_ADD_TC(tp,callback_success);
    ATF_TP_ADD_TC(tp,forward_chain);
    ATF_TP_ADD_TC(tp,two_relays);
    ATF_TP_ADD_TC(tp,sender_fd_limit);
    ATF_TP_ADD_TC(tp,nonowner_preserves);
    ATF_TP_ADD_TC(tp,public_validation);
    ATF_TP_ADD_TC(tp,raw_validation);
    ATF_TP_ADD_TC(tp,creator_exit);
    return atf_no_error();
}
