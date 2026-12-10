/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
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
static void state(int fd,unsigned expected){door_send_once_info_t info;ATF_REQUIRE(door_send_once_info(fd,&info)==0&&info.dsoi_state==expected);}
static int receive_array(int fd,unsigned count,bool capacity_retry,bool fault_retry){char data[8];door_received_t r;door_desc_t desc;uint_t n;if(capacity_retry){ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(fd,data,sizeof(data),&r,&desc,0,&n,0)==-1);ATF_REQUIRE(n==1);}if(fault_retry)ATF_REQUIRE_ERRNO(EFAULT,door_receive_desc(fd,(void *)1,sizeof(data),&r,&desc,1,&n,0)==-1);ATF_REQUIRE(door_receive_desc(fd,data,sizeof(data),&r,&desc,1,&n,0)==0&&n==1&&r.dr_reply_fd==-1&&r.dr_size==1&&data[0]=='q');ATF_REQUIRE(fcntl(desc.d_descriptor,F_GETFD)&FD_CLOEXEC);uint_t actual;ATF_REQUIRE(door_cap_array_count(desc.d_descriptor,&actual)==0&&actual==count);return desc.d_descriptor;}
static void check_array(int a,const door_cap_array_entry_t *input,unsigned count){door_cap_array_entry_t out[3];uint_t n;ATF_REQUIRE(door_cap_array_unpack(a,count?out:NULL,count,&n)==0&&n==count);for(unsigned i=0;i<count;i++){ATF_REQUIRE(out[i].dca_disposition==input[i].dca_disposition&&(fcntl(out[i].dca_fd,F_GETFD)&FD_CLOEXEC));if(out[i].dca_disposition!=DOOR_CAP_MOVE_SEND_ONCE)check_call(out[i].dca_fd);close(out[i].dca_fd);}}
static unsigned fill(int fd){unsigned n;for(n=0;n<8192;n++){int c=once(fd);int rc=door_send_once_send(c,NULL,0),error=errno;close(c);if(rc==-1){ATF_REQUIRE(error==EAGAIN);break;}}ATF_REQUIRE(n>0&&n<8192);return n;}
static void drain(int fd,unsigned n){for(unsigned i=0;i<n;i++){door_received_t r;ATF_REQUIRE(door_receive(fd,NULL,0,&r,0)==0&&r.dr_size==0&&r.dr_reply_fd==-1);}}

enum mode{NORMAL,EMPTY,DUPLICATE_MAKE,MULTI_SOURCE,FULL,REFUSE,LIMIT,DEAD,
    BAD_DATA,BAD_TABLE,BAD_FD,BAD_DISPOSITION,DUPLICATE_MOVE,REVOKED_SOURCE,
    SOURCE_RIGHTS,SENDER_FD_LIMIT,RECEIVE_RETRY,RECEIVE_FAULT,POST_REVOKE,RAW_READONLY};
static void run(enum mode mode)
{
    int s=source(),other=source(),t=target(mode==REFUSE),cap=once(t),move=client(s);
    door_cap_array_entry_t entries[3]={{s,DOOR_CAP_MAKE_SEND},{move,DOOR_CAP_MOVE_SEND},{other,DOOR_CAP_MAKE_SEND}};
    unsigned count=mode==EMPTY?0:mode==MULTI_SOURCE?3:2,queued=0;
    uint64_t before=issued(s),other_before=issued(other);
    const door_cap_array_entry_t *table=count?entries:NULL;
    const void *data="q";
    int expected=0;
    if(mode==DUPLICATE_MAKE)entries[1]=entries[0];
    if(mode==FULL){queued=fill(t);expected=EAGAIN;}
    if(mode==REFUSE)expected=ENOTSUP;
    if(mode==LIMIT){ATF_REQUIRE(door_setparam(t,DOOR_PARAM_DESC_MAX,0)==0);expected=ENFILE;}
    if(mode==DEAD){ATF_REQUIRE(door_revoke(t)==0);expected=EBADF;}
    if(mode==BAD_DATA){data=(void *)1;expected=EFAULT;}
    if(mode==BAD_TABLE){table=(void *)1;expected=EFAULT;}
    if(mode==BAD_FD){entries[1].dca_fd=65535;expected=EBADF;}
    if(mode==BAD_DISPOSITION){entries[1].dca_disposition=99;expected=EINVAL;}
    if(mode==DUPLICATE_MOVE){entries[0]=entries[1];expected=EINVAL;}
    if(mode==REVOKED_SOURCE){ATF_REQUIRE(door_revoke(s)==0);expected=EBADF;}
    int alias=-1;
    if(mode==SOURCE_RIGHTS){alias=dup(s);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_DOOR_CALL);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);entries[0].dca_fd=alias;expected=ENOTCAPABLE;}
    struct rlimit saved;int fds[128];unsigned used=0;
    if(mode==SENDER_FD_LIMIT){ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);while(used<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;fds[used++]=f;}ATF_REQUIRE(used<128&&errno==EMFILE);}
    size_t page=(size_t)getpagesize();void *record=MAP_FAILED;
    int rc;
    if(mode==RAW_READONLY){record=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(record!=MAP_FAILED);struct door_ioc_cap_array_send *r=record;*r=(struct door_ioc_cap_array_send){.dicas_version=DOOR_ABI_VERSION,.dicas_data=(uintptr_t)data,.dicas_size=1,.dicas_entries=(uintptr_t)table,.dicas_count=count};ATF_REQUIRE(mprotect(record,page,PROT_READ)==0);rc=(int)raw_op(DOOR_SC_SEND_ONCE_CAP_ARRAY,cap,(long)(uintptr_t)record,0,0,0);}
    else rc=door_send_once_send_cap_array(cap,data,1,table,count);
    int error=errno;
    if(mode==SENDER_FD_LIMIT){while(used)close(fds[--used]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);}
    if(record!=MAP_FAILED)ATF_REQUIRE(munmap(record,page)==0);
    if(expected){
        ATF_REQUIRE_MSG(rc==-1&&error==expected,"mode=%d result=%d errno=%d expected=%d",mode,rc,error,expected);
        ATF_REQUIRE(fcntl(move,F_GETFD)>=0);
        ATF_REQUIRE(issued(s)==before&&issued(other)==other_before);
        state(cap,mode==DEAD?DOOR_SEND_ONCE_DEAD:DOOR_SEND_ONCE_READY);
        if(mode==FULL){drain(t,queued);ATF_REQUIRE(door_send_once_send_cap_array(cap,"q",1,entries,2)==0);closed(move);move=-1;ATF_REQUIRE(issued(s)==before+1);int a=receive_array(t,2,false,false);check_array(a,entries,2);close(a);state(cap,DOOR_SEND_ONCE_SPENT);}
    }else{
        ATF_REQUIRE_MSG(rc==0,"mode=%d errno=%d",mode,error);
        state(cap,DOOR_SEND_ONCE_SPENT);
        if(count&&mode!=DUPLICATE_MAKE){closed(move);move=-1;}
        ATF_REQUIRE(issued(s)==before+(count?(mode==DUPLICATE_MAKE?2:1):0));
        ATF_REQUIRE(issued(other)==other_before+(mode==MULTI_SOURCE?1:0));
        if(mode==POST_REVOKE)ATF_REQUIRE(door_revoke(t)==0);
        else{int a=receive_array(t,count,mode==RECEIVE_RETRY,mode==RECEIVE_FAULT);check_array(a,entries,count);close(a);}
        ATF_REQUIRE(issued(s)==before+(count?(mode==DUPLICATE_MAKE?2:1):0));
    }
    if(alias>=0)close(alias);
    if(move>=0)close(move);
    close(cap);stop(t,mode==DEAD||mode==POST_REVOKE);stop(s,mode==REVOKED_SOURCE);stop(other,false);
}
#define CASE(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;run(mode);}
CASE(atomic_mixed,NORMAL)
CASE(atomic_empty,EMPTY)
CASE(atomic_duplicate_make,DUPLICATE_MAKE)
CASE(atomic_multi_source,MULTI_SOURCE)
CASE(full_preserves_and_retries,FULL)
CASE(refuse_preserves,REFUSE)
CASE(limit_preserves,LIMIT)
CASE(dead_target_preserves,DEAD)
CASE(metadata_fault_preserves,BAD_DATA)
CASE(table_fault_preserves,BAD_TABLE)
CASE(partial_capture_preserves,BAD_FD)
CASE(bad_disposition_preserves,BAD_DISPOSITION)
CASE(duplicate_move_preserves,DUPLICATE_MOVE)
CASE(revoked_source_preserves,REVOKED_SOURCE)
CASE(source_rights_preserve,SOURCE_RIGHTS)
CASE(no_sender_fd_required,SENDER_FD_LIMIT)
CASE(receiver_capacity_retry,RECEIVE_RETRY)
CASE(receiver_fault_retry,RECEIVE_FAULT)
CASE(revoke_after_admission,POST_REVOKE)
CASE(readonly_raw_record,RAW_READONLY)

ATF_TC_WITHOUT_HEAD(standalone_make);
ATF_TC_BODY(standalone_make,tc){(void)tc;int s=source();uint64_t before=issued(s);door_cap_array_entry_t e={s,DOOR_CAP_MAKE_SEND},out;int a=door_cap_array_create(&e,1);ATF_REQUIRE(a>=0&&issued(s)==before+1&&fcntl(s,F_GETFD)>=0);uint_t n;ATF_REQUIRE(door_cap_array_unpack(a,&out,1,&n)==0&&n==1&&out.dca_disposition==DOOR_CAP_MAKE_SEND);check_call(out.dca_fd);close(a);check_call(out.dca_fd);close(out.dca_fd);ATF_REQUIRE(issued(s)==before+1);stop(s,false);}
ATF_TC_WITHOUT_HEAD(standalone_independent);
ATF_TC_BODY(standalone_independent,tc){(void)tc;int s=source();uint64_t before=issued(s);int watch=door_no_senders_watch_sync(s,before+2);ATF_REQUIRE(watch>=0);door_cap_array_entry_t e[2]={{s,4},{s,4}},out[2];int a=door_cap_array_create(e,2);ATF_REQUIRE(a>=0&&issued(s)==before+2);uint_t n;ATF_REQUIRE(door_cap_array_unpack(a,out,2,&n)==0&&n==2);close(a);close(out[0].dca_fd);door_no_senders_sync_status_t st;ATF_REQUIRE(door_no_senders_status_sync(watch,&st)==0&&st.dnss_status.dns_state==DOOR_NO_SENDERS_WAITING);close(out[1].dca_fd);ATF_REQUIRE(door_no_senders_status_sync(watch,&st)==0&&st.dnss_status.dns_state==DOOR_NO_SENDERS_FIRED&&st.dnss_event_issued==before+2);close(watch);stop(s,false);}
ATF_TC_WITHOUT_HEAD(standalone_partial_failure);
ATF_TC_BODY(standalone_partial_failure,tc){(void)tc;int s=source();uint64_t before=issued(s);door_cap_array_entry_t e[2]={{s,4},{65535,1}};ATF_REQUIRE_ERRNO(EBADF,door_cap_array_create(e,2)==-1);ATF_REQUIRE(issued(s)==before);stop(s,false);}
ATF_TC_WITHOUT_HEAD(standalone_make_fd_limit);
ATF_TC_BODY(standalone_make_fd_limit,tc){(void)tc;int s=source();uint64_t before=issued(s);struct rlimit saved;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);int fds[128];unsigned n=0;while(n<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;fds[n++]=f;}ATF_REQUIRE(n<128&&errno==EMFILE);door_cap_array_entry_t e={s,4};int rc=door_cap_array_create(&e,1),error=errno;while(n)close(fds[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);ATF_REQUIRE(rc==-1&&error==EMFILE&&issued(s)==before);stop(s,false);}
ATF_TC_WITHOUT_HEAD(nonowner_batch_preserves);
ATF_TC_BODY(nonowner_batch_preserves,tc){(void)tc;int s=source(),t=target(false),cap=once(t),c=client(s);uint64_t before=issued(s);pid_t child=fork();ATF_REQUIRE(child>=0);if(!child){door_cap_array_entry_t e[2]={{s,4},{c,2}};int rc=door_send_once_send_cap_array(cap,"q",1,e,2),error=errno;_exit(rc==-1&&error==EPERM&&fcntl(c,F_GETFD)>=0?0:25);}int status;ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);ATF_REQUIRE(issued(s)==before);state(cap,DOOR_SEND_ONCE_READY);door_cap_array_entry_t e[2]={{s,4},{c,2}};ATF_REQUIRE(door_send_once_send_cap_array(cap,"q",1,e,2)==0);closed(c);int a=receive_array(t,2,false,false);check_array(a,e,2);close(a);close(cap);stop(t,false);stop(s,false);}
struct race{int cap,client,result,error;door_cap_array_entry_t entries[2];atomic_bool *go;};
static void *race_send(void *p){struct race *r=p;while(!atomic_load_explicit(r->go,memory_order_acquire))sched_yield();r->result=door_send_once_send_cap_array(r->cap,"q",1,r->entries,2);r->error=errno;return NULL;}
ATF_TC_WITHOUT_HEAD(alias_single_winner);
ATF_TC_BODY(alias_single_winner,tc){(void)tc;int s=source(),t=target(false),cap=once(t);atomic_bool go;atomic_init(&go,false);struct race jobs[2];pthread_t threads[2];for(unsigned i=0;i<2;i++){int c=client(s);jobs[i]=(struct race){.cap=cap,.client=c,.entries={{s,4},{c,2}},.go=&go};ATF_REQUIRE(pthread_create(&threads[i],NULL,race_send,&jobs[i])==0);}uint64_t before=issued(s);atomic_store_explicit(&go,true,memory_order_release);for(unsigned i=0;i<2;i++)ATF_REQUIRE(pthread_join(threads[i],NULL)==0);ATF_REQUIRE((jobs[0].result==0)!=(jobs[1].result==0));unsigned winner=jobs[0].result==0?0:1,loser=1-winner;ATF_REQUIRE(jobs[loser].error==EBUSY||jobs[loser].error==EALREADY);closed(jobs[winner].client);ATF_REQUIRE(fcntl(jobs[loser].client,F_GETFD)>=0&&issued(s)==before+1);int a=receive_array(t,2,false,false);check_array(a,jobs[winner].entries,2);close(a);close(jobs[loser].client);close(cap);stop(t,false);stop(s,false);}
ATF_TC_WITHOUT_HEAD(make_target_same_endpoint);
ATF_TC_BODY(make_target_same_endpoint,tc){(void)tc;alarm(30);int t=target(false),cap=once(t);uint64_t before=issued(t);door_cap_array_entry_t e={t,4},out;ATF_REQUIRE(door_send_once_send_cap_array(cap,"q",1,&e,1)==0&&issued(t)==before+1);int a=receive_array(t,1,false,false);uint_t n;ATF_REQUIRE(door_cap_array_unpack(a,&out,1,&n)==0&&n==1);door_info_t info;ATF_REQUIRE(door_info(out.dca_fd,&info)==0&&info.di_target==getpid());close(out.dca_fd);close(a);close(cap);stop(t,false);}
ATF_TC_WITHOUT_HEAD(raw_validation);
ATF_TC_BODY(raw_validation,tc){(void)tc;for(unsigned i=0;i<6;i++){struct door_ioc_cap_array_send a={.dicas_version=DOOR_ABI_VERSION};int expected=EINVAL;if(i==0)a.dicas_version++;if(i==1)a.dicas_flags=1;if(i==2)a.dicas_reserved=1;if(i==3)a.dicas_count=1;if(i==4){a.dicas_count=DOOR_CAP_ARRAY_MAX+1;expected=E2BIG;}if(i==5){a.dicas_entries=1;a.dicas_count=1;}/* Bad shape is rejected before the transport lookup, except a valid-shaped bad table. */if(i!=4){int t=target(false),cap=once(t);ATF_REQUIRE_ERRNO(i==5?EFAULT:expected,raw_op(DOOR_SC_SEND_ONCE_CAP_ARRAY,cap,(long)(uintptr_t)&a,0,0,0)==-1);close(cap);stop(t,false);}else ATF_REQUIRE_ERRNO(expected,raw_op(DOOR_SC_SEND_ONCE_CAP_ARRAY,-1,(long)(uintptr_t)&a,0,0,0)==-1);}}

ATF_TC_WITHOUT_HEAD(make_does_not_pin_service);
ATF_TC_BODY(make_does_not_pin_service,tc){(void)tc;int s=source();door_cap_array_entry_t e={s,DOOR_CAP_MAKE_SEND},out;int a=door_cap_array_create(&e,1);ATF_REQUIRE(a>=0);close(s);uint_t n;ATF_REQUIRE(door_cap_array_unpack(a,&out,1,&n)==0&&n==1);char q='q',reply[8];door_arg_t arg={.data_ptr=&q,.data_size=1,.rbuf=reply,.rsize=sizeof(reply)};ATF_REQUIRE_ERRNO(EBADF,door_call(out.dca_fd,&arg)==-1);close(out.dca_fd);close(a);}
ATF_TC_WITHOUT_HEAD(make_attenuation);
ATF_TC_BODY(make_attenuation,tc){(void)tc;int s=source(),alias=dup(s);ATF_REQUIRE(alias>=0);cap_rights_t rights,expected,actual;cap_rights_init(&rights,CAP_DOOR_CALL,CAP_DOOR_ADMIN);cap_rights_init(&expected,CAP_DOOR_CALL);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);door_cap_array_entry_t e={alias,DOOR_CAP_MAKE_SEND},out;int a=door_cap_array_create(&e,1);ATF_REQUIRE(a>=0);uint_t n;ATF_REQUIRE(door_cap_array_unpack(a,&out,1,&n)==0&&n==1);ATF_REQUIRE(cap_rights_get(out.dca_fd,&actual)==0&&cap_rights_contains(&expected,&actual)&&cap_rights_contains(&actual,&expected));check_call(out.dca_fd);close(out.dca_fd);close(a);close(alias);stop(s,false);}
ATF_TC_WITHOUT_HEAD(make_endpoint_bound);
ATF_TC_BODY(make_endpoint_bound,tc){(void)tc;int sources[DOOR_CAP_ARRAY_MAKE_ENDPOINTS_MAX+1];door_cap_array_entry_t e[DOOR_CAP_ARRAY_MAKE_ENDPOINTS_MAX+1];for(unsigned i=0;i<DOOR_CAP_ARRAY_MAKE_ENDPOINTS_MAX+1;i++){sources[i]=source();e[i]=(door_cap_array_entry_t){sources[i],DOOR_CAP_MAKE_SEND};}ATF_REQUIRE_ERRNO(E2BIG,door_cap_array_create(e,DOOR_CAP_ARRAY_MAKE_ENDPOINTS_MAX+1)==-1);for(unsigned i=0;i<DOOR_CAP_ARRAY_MAKE_ENDPOINTS_MAX+1;i++){ATF_REQUIRE(issued(sources[i])==0);stop(sources[i],false);}}
ATF_TC_WITHOUT_HEAD(make_from_client_rejected);
ATF_TC_BODY(make_from_client_rejected,tc){(void)tc;int s=source(),c=client(s);uint64_t before=issued(s);door_cap_array_entry_t e={c,DOOR_CAP_MAKE_SEND};ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_cap_array_create(&e,1)==-1);ATF_REQUIRE(issued(s)==before);close(c);stop(s,false);}
ATF_TP_ADD_TCS(tp){
#define ADD(n) ATF_TP_ADD_TC(tp,n)
    ADD(atomic_mixed);ADD(atomic_empty);ADD(atomic_duplicate_make);ADD(atomic_multi_source);
    ADD(full_preserves_and_retries);ADD(refuse_preserves);ADD(limit_preserves);ADD(dead_target_preserves);
    ADD(metadata_fault_preserves);ADD(table_fault_preserves);ADD(partial_capture_preserves);
    ADD(bad_disposition_preserves);ADD(duplicate_move_preserves);ADD(revoked_source_preserves);
    ADD(source_rights_preserve);ADD(no_sender_fd_required);ADD(receiver_capacity_retry);
    ADD(receiver_fault_retry);ADD(revoke_after_admission);ADD(readonly_raw_record);
    ADD(standalone_make);ADD(standalone_independent);ADD(standalone_partial_failure);
    ADD(standalone_make_fd_limit);ADD(nonowner_batch_preserves);ADD(alias_single_winner);
    ADD(make_target_same_endpoint);ADD(raw_validation);
    ADD(make_does_not_pin_service);ADD(make_attenuation);
    ADD(make_endpoint_bound);ADD(make_from_client_rejected);
#undef ADD
    return atf_no_error();
}
