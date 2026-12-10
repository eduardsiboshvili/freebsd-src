/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <sys/event.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct gate {atomic_int active,release,tag;};
struct context {char tag;struct gate *gate;int reply_fd;atomic_int stopping,active;};
struct answer {pid_t caller;char tag;};
struct peer {pid_t pid;int socket,service,client,backup;struct gate *gate;};
static void byte(int fd,char b){ATF_REQUIRE(write(fd,&b,1)==1);}
static char take(int fd){struct pollfd p={.fd=fd,.events=POLLIN};char b;ATF_REQUIRE(poll(&p,1,10000)==1&&read(fd,&b,1)==1);return b;}
static void wait_value(atomic_int *p,int value){for(unsigned n=0;n<10000;n++){if(atomic_load(p)==value)return;usleep(1000);}atf_tc_fail("callback gate did not reach %d",value);}
static void send_files(int socket,const int *files,unsigned count){
    char b='f';struct iovec io={.iov_base=&b,.iov_len=1};union {struct cmsghdr align;char bytes[CMSG_SPACE(3*sizeof(int))];} control;memset(&control,0,sizeof(control));struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=CMSG_SPACE(count*sizeof(int))};struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(count*sizeof(int));memcpy(CMSG_DATA(c),files,count*sizeof(int));ATF_REQUIRE(sendmsg(socket,&m,0)==1);
}
static void get_files(int socket,int *files,unsigned count){
    char b;struct iovec io={.iov_base=&b,.iov_len=1};union {struct cmsghdr align;char bytes[CMSG_SPACE(3*sizeof(int))];} control;memset(&control,0,sizeof(control));struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};ATF_REQUIRE(recvmsg(socket,&m,0)==1&&!(m.msg_flags&MSG_CTRUNC));struct cmsghdr *c=CMSG_FIRSTHDR(&m);ATF_REQUIRE(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(count*sizeof(int)));memcpy(files,CMSG_DATA(c),count*sizeof(int));
}
static void handle(struct context *ctx,char *data,size_t size,door_desc_t *fds,uint_t count){
    atomic_fetch_add(&ctx->active,1);
    ATF_REQUIRE(size==1);door_cred_t cred;ATF_REQUIRE(door_cred(&cred)==0);
    if(data[0]=='h'){ATF_REQUIRE(ctx->gate);atomic_store(&ctx->gate->active,1);wait_value(&ctx->gate->release,1);}
    if(data[0]=='d'){int reply=door_reply_export();ATF_REQUIRE(reply>=0);send_files(ctx->reply_fd,&reply,1);close(reply);atomic_fetch_sub(&ctx->active,1);return;}
    if(count){ATF_REQUIRE(count==2);door_ool_t view;ATF_REQUIRE(door_ool_map(fds[0].d_descriptor,&view)==0&&view.dol_size==4096&&((const unsigned char *)view.dol_addr)[0]==0x5a);ATF_REQUIRE(door_ool_release(&view)==0);close(fds[0].d_descriptor);close(fds[1].d_descriptor);}
    struct answer result;memset(&result,0,sizeof(result));result.tag=ctx->tag;result.caller=cred.dc_pid;if(ctx->gate)atomic_store(&ctx->gate->tag,result.tag);
    door_desc_t reply={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=ctx->reply_fd};
    /* RETURN also waits for the next request. The client can validate this
     * reply and revoke while that wait is blocked. Only explicit local
     * teardown may turn the completed callback's wait into EBADF. */
    int rc=door_return((char *)&result,sizeof(result),
        data[0]=='f'?&reply:NULL,data[0]=='f'?1:0);
    int error=rc==-1?errno:0;
    ATF_REQUIRE_MSG(rc==0||(rc==-1&&error==EBADF&&
        atomic_load(&ctx->stopping)),
        "RETURN result=%d errno=%d stopping=%d",rc,error,
        atomic_load(&ctx->stopping));
    atomic_fetch_sub(&ctx->active,1);
}
static void old_handler(void *c,char *d,size_t n,door_desc_t *fds,uint_t count){handle(c,d,n,fds,count);}
static void new_handler(void *c,char *d,size_t n,door_desc_t *fds,uint_t count){handle(c,d,n,fds,count);}
static struct answer call(int fd,char q,char expected){char buffer[64];door_arg_t a={.data_ptr=&q,.data_size=1,.rbuf=buffer,.rsize=sizeof(buffer)};int rc=door_call(fd,&a);ATF_REQUIRE_MSG(rc==0,"CALL rc=%d errno=%d",rc,errno);struct answer out;ATF_REQUIRE(a.data_size==sizeof(out));memcpy(&out,a.data_ptr,sizeof(out));ATF_REQUIRE(out.tag==expected&&out.caller==getpid());if(a.desc_num){ATF_REQUIRE(a.desc_num==1&&fcntl(a.desc_ptr[0].d_descriptor,F_GETFD)>=0);close(a.desc_ptr[0].d_descriptor);free(a.desc_ptr);}return out;}
static struct peer spawn(bool paused,uint_t flags){
    alarm(30);struct gate *gate=mmap(NULL,sizeof(*gate),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON,-1,0);ATF_REQUIRE(gate!=MAP_FAILED);atomic_init(&gate->active,0);atomic_init(&gate->release,0);atomic_init(&gate->tag,0);
    int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);pid_t pid=fork();ATF_REQUIRE(pid>=0);
    if(!pid){close(sockets[0]);struct context c={.tag='A',.gate=gate,.reply_fd=sockets[1]};int service=door_create(old_handler,&c,flags);ATF_REQUIRE(service>=0);if(!(flags&DOOR_ONEWAY))call(service,'q','A');atomic_store(&gate->tag,0);int client=door_client_export(service,0),backup=door_callback_backup_create(service);ATF_REQUIRE(client>=0&&backup>=0);if(paused)ATF_REQUIRE(door_callback_offer(service)>=0);int files[3]={service,client,backup};send_files(sockets[1],files,3);close(backup);byte(sockets[1],'a');
        for(;;){char command=take(sockets[1]);if(command=='x')_exit(0);if(command=='r'){ATF_REQUIRE(door_revoke(service)==0);byte(sockets[1],'a');}if(command=='o'){int token=door_callback_offer(service);ATF_REQUIRE(token>=0);send_files(sockets[1],&token,1);close(token);byte(sockets[1],'a');}}
    }
    close(sockets[1]);int files[3];get_files(sockets[0],files,3);ATF_REQUIRE(take(sockets[0])=='a');return (struct peer){pid,sockets[0],files[0],files[1],files[2],gate};
}
static void leave(struct peer *p,bool killed){if(killed)ATF_REQUIRE(kill(p->pid,SIGKILL)==0);else byte(p->socket,'x');int status;ATF_REQUIRE(waitpid(p->pid,&status,0)==p->pid);ATF_REQUIRE(killed?(WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL):(WIFEXITED(status)&&WEXITSTATUS(status)==0));p->pid=-1;}
static void dispose(struct peer *p){if(p->pid>0)leave(p,false);close(p->backup);close(p->client);close(p->service);close(p->socket);ATF_REQUIRE(munmap(p->gate,sizeof(*p->gate))==0);}
static int claim(struct peer *p){int fd=door_callback_backup_claim(p->backup);ATF_REQUIRE_MSG(fd>=0,"claim errno=%d",errno);ATF_REQUIRE(fcntl(fd,F_GETFD)&FD_CLOEXEC);return fd;}
static void stop(int fd){ATF_REQUIRE(door_revoke(fd)==0);close(fd);}
static void stop_callback(int fd,struct context *ctx){
    /* All expected replies have been checked before teardown starts. Keep
     * the cookie alive until the callback has observed revoke and unwound. */
    atomic_store(&ctx->stopping,1);
    ATF_REQUIRE(door_revoke(fd)==0);
    wait_value(&ctx->active,0);
    close(fd);
}
struct job {int fd,rc,error;char q,buffer[64];door_arg_t arg;pthread_t thread;};
static void *caller(void *cookie){struct job *j=cookie;j->rc=door_call(j->fd,&j->arg);j->error=errno;return NULL;}
static void start(struct job *j,int fd,char q){memset(j,0,sizeof(*j));j->fd=fd;j->q=q;j->arg=(door_arg_t){.data_ptr=&j->q,.data_size=1,.rbuf=j->buffer,.rsize=sizeof(j->buffer)};ATF_REQUIRE(pthread_create(&j->thread,NULL,caller,j)==0);raw_wait_pending(fd,1);}
static void finish(struct job *j,char tag){ATF_REQUIRE(pthread_join(j->thread,NULL)==0);ATF_REQUIRE_MSG(j->rc==0,"CALL errno=%d",j->error);struct answer a;ATF_REQUIRE(j->arg.data_size==sizeof(a));memcpy(&a,j->arg.data_ptr,sizeof(a));ATF_REQUIRE(a.tag==tag&&a.caller==getpid());}
struct completion {unsigned calls;int status;struct answer answer;};
static void completed(uint64_t id,int status,const void *data,size_t size,door_desc_t *fds,uint_t count,void *cookie){(void)fds;struct completion *c=cookie;ATF_REQUIRE(id&&++c->calls==1&&count==0);c->status=status;if(!status){ATF_REQUIRE(size==sizeof(c->answer));memcpy(&c->answer,data,size);}}
static void collect(door_async_t *ctx,struct completion *c,int expected,char tag){while(!c->calls){struct pollfd p={.fd=door_async_poll_fd(ctx),.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1&&door_async_dispatch(ctx,16)>=0);}ATF_REQUIRE(c->status==expected);if(!expected)ATF_REQUIRE(c->answer.tag==tag&&c->answer.caller==getpid());ATF_REQUIRE(door_async_close(ctx)==0);}

static door_receive_backup_status_t state(int fd,unsigned expected){door_receive_backup_status_t s;ATF_REQUIRE(door_callback_backup_query(fd,&s)==0&&s.drb_state==expected&&s.drb_reserved==0&&s.drb_epoch);return s;}
static void poll_state(int fd,bool ready){struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,ready?10000:0)==(ready?1:0));if(ready)ATF_REQUIRE(p.revents&POLLIN);}
static void recovery(unsigned mode){
    struct peer p=spawn(true,mode==2?DOOR_PRIVATE:mode==10?DOOR_ONEWAY:0);struct context c={.tag='B',.gate=p.gate,.reply_fd=-1};door_info_t before,after;ATF_REQUIRE(door_info(p.service,&before)==0);door_receive_backup_status_t first=state(p.backup,DOOR_RECEIVE_BACKUP_WAITING);struct job pending;door_async_t *async=NULL;struct completion completion={0};uint64_t id=0;int watch=-1,extra=-1;
    if(mode==3)start(&pending,p.client,'q');
    if(mode==4||mode==5||mode==6){ATF_REQUIRE(door_async_open_poll(p.client,4,&async)==0);door_desc_t fds[2];int ool=-1;if(mode==5){char data[4096];memset(data,0x5a,sizeof(data));ool=door_ool_create(data,sizeof(data));extra=open("/dev/null",O_RDONLY);ATF_REQUIRE(ool>=0&&extra>=0);fds[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=ool};fds[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=extra};}ATF_REQUIRE(door_async_submit_fds(async,"q",1,mode==5?fds:NULL,mode==5?2:0,completed,&completion,&id)==0);if(mode==5){close(ool);close(extra);extra=-1;}}
    if(mode==7){watch=door_endpoint_watch(p.client);ATF_REQUIRE(watch>=0);}
    if(mode==10){ATF_REQUIRE(door_oneway(p.client,"q",1)==0);raw_wait_pending(p.client,1);}
    leave(&p,mode==1);door_receive_backup_status_t ready=state(p.backup,DOOR_RECEIVE_BACKUP_READY);ATF_REQUIRE(ready.drb_epoch==first.drb_epoch+1);poll_state(p.backup,true);if(watch>=0)poll_state(watch,false);
    if(mode==6)ATF_REQUIRE(door_async_cancel(async,id)==0);
    if(mode==12)ATF_REQUIRE_ERRNO(EINVAL,door_receive_backup_claim(p.backup)==-1);
    int fd=claim(&p);door_receive_backup_status_t claimed=state(p.backup,DOOR_RECEIVE_BACKUP_CLAIMED);ATF_REQUIRE(claimed.drb_epoch==ready.drb_epoch+1);ATF_REQUIRE(door_info(fd,&after)==0&&after.di_target==getpid()&&after.di_uniquifier==before.di_uniquifier&&after.di_data==0);
    if(mode==11)ATF_REQUIRE_ERRNO(EINVAL,door_callback_attach(fd,NULL,NULL)==-1);
    if(mode==13)ATF_REQUIRE_ERRNO(EALREADY,door_callback_backup_claim(p.backup)==-1);
    if(mode==8){extra=open("/dev/null",O_RDONLY);ATF_REQUIRE(extra>=0);c.reply_fd=extra;}
    ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);
    if(mode==3)finish(&pending,'B');
    if(async)collect(async,&completion,mode==6?ECANCELED:0,'B');
    if(mode==10)wait_value(&p.gate->tag,'B');else call(p.client,mode==8?'f':'q','B');
    if(mode==9)for(unsigned i=0;i<32;i++)call(p.client,'q','B');
    if(mode==14)ATF_REQUIRE(door_info(fd,&after)==0&&after.di_data==(door_ptr_t)(uintptr_t)&c&&after.di_proc==(door_ptr_t)(uintptr_t)new_handler);
    stop_callback(fd,&c);if(watch>=0){poll_state(watch,true);close(watch);}if(extra>=0)close(extra);dispose(&p);
}
#define CASE(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;recovery(mode);}
CASE(owner_exit,0)
CASE(owner_sigkill,1)
CASE(private_pool,2)
CASE(queued_sync,3)
CASE(queued_async,4)
CASE(queued_ool_fd,5)
CASE(cancel_escrow,6)
CASE(identity_and_endpoint_watch,7)
CASE(resource_reply,8)
CASE(repeated_callbacks,9)
CASE(queued_oneway,10)
CASE(invalid_attach_retry,11)
CASE(wrong_claim_kind,12)
CASE(single_claim,13)
CASE(local_cookie_and_handler,14)
ATF_TC_WITHOUT_HEAD(waiting_does_not_pause);ATF_TC_BODY(waiting_does_not_pause,tc){(void)tc;struct peer p=spawn(false,0);state(p.backup,0);poll_state(p.backup,false);ATF_REQUIRE_ERRNO(EAGAIN,door_callback_backup_claim(p.backup)==-1);call(p.client,'q','A');dispose(&p);}
ATF_TC_WITHOUT_HEAD(last_waiting_close);ATF_TC_BODY(last_waiting_close,tc){(void)tc;struct peer p=spawn(false,0);close(p.backup);p.backup=-1;call(p.client,'q','A');int watch=door_endpoint_watch(p.client);ATF_REQUIRE(watch>=0);leave(&p,false);poll_state(watch,true);close(watch);dispose(&p);}
ATF_TC_WITHOUT_HEAD(last_ready_close);ATF_TC_BODY(last_ready_close,tc){(void)tc;struct peer p=spawn(true,0);int watch=door_endpoint_watch(p.client);ATF_REQUIRE(watch>=0);leave(&p,false);state(p.backup,1);close(p.backup);p.backup=-1;poll_state(watch,true);close(watch);dispose(&p);}
ATF_TC_WITHOUT_HEAD(explicit_revoke);ATF_TC_BODY(explicit_revoke,tc){(void)tc;struct peer p=spawn(true,0);byte(p.socket,'r');ATF_REQUIRE(take(p.socket)=='a');state(p.backup,DOOR_RECEIVE_BACKUP_DEAD);ATF_REQUIRE_ERRNO(EBADF,door_callback_backup_claim(p.backup)==-1);dispose(&p);}
ATF_TC_WITHOUT_HEAD(alias_lifetime);ATF_TC_BODY(alias_lifetime,tc){(void)tc;struct peer p=spawn(true,0);int alias=dup(p.backup);ATF_REQUIRE(alias>=0);close(p.backup);p.backup=alias;leave(&p,false);int fd=claim(&p);struct context c={.tag='B',.reply_fd=-1};ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);call(p.client,'q','B');stop_callback(fd,&c);dispose(&p);}
ATF_TC_WITHOUT_HEAD(capsicum_claim);ATF_TC_BODY(capsicum_claim,tc){(void)tc;struct peer p=spawn(true,0);int alias=dup(p.backup);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_FSTAT,CAP_EVENT);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);leave(&p,false);state(alias,1);ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_callback_backup_claim(alias)==-1);close(alias);int fd=claim(&p);stop(fd);dispose(&p);}
static void exhausted(bool attach){struct peer p=spawn(true,0);leave(&p,false);int fd=attach?claim(&p):-1;struct context c={.tag='B',.reply_fd=-1};struct rlimit saved;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);int files[128];unsigned n=0;while(n<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;files[n++]=f;}ATF_REQUIRE(n<128&&errno==EMFILE);if(attach)ATF_REQUIRE_ERRNO(EMFILE,door_callback_attach(fd,new_handler,&c)==-1);else ATF_REQUIRE_ERRNO(EMFILE,door_callback_backup_claim(p.backup)==-1);while(n)close(files[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);if(!attach)fd=claim(&p);ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);call(p.client,'q','B');stop_callback(fd,&c);dispose(&p);}
ATF_TC_WITHOUT_HEAD(claim_emfile_retry);ATF_TC_BODY(claim_emfile_retry,tc){(void)tc;exhausted(false);}
ATF_TC_WITHOUT_HEAD(attach_emfile_retry);ATF_TC_BODY(attach_emfile_retry,tc){(void)tc;exhausted(true);}
ATF_TC_WITHOUT_HEAD(query_copyout_retry);ATF_TC_BODY(query_copyout_retry,tc){(void)tc;struct peer p=spawn(true,0);size_t page=(size_t)getpagesize();void *data=mmap(NULL,page,PROT_READ,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(data!=MAP_FAILED);ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_RECEIVE_BACKUP_QUERY,p.backup,(long)(uintptr_t)data,0,0,0)==-1);state(p.backup,0);ATF_REQUIRE(munmap(data,page)==0);dispose(&p);}
ATF_TC_WITHOUT_HEAD(owner_required);ATF_TC_BODY(owner_required,tc){(void)tc;struct peer p=spawn(true,0);ATF_REQUIRE_ERRNO(EPERM,door_callback_backup_create(p.service)==-1);dispose(&p);}
ATF_TC_WITHOUT_HEAD(endpoint_types);ATF_TC_BODY(endpoint_types,tc){(void)tc;int fd=door_receive_create_desc(0);ATF_REQUIRE(fd>=0);ATF_REQUIRE_ERRNO(EOPNOTSUPP,door_callback_backup_create(fd)==-1);int backup=door_receive_backup_create(fd);ATF_REQUIRE(backup>=0);ATF_REQUIRE_ERRNO(EINVAL,door_callback_backup_claim(backup)==-1);close(backup);stop(fd);fd=(int)raw_op(DOOR_SC_CREATE,DOOR_PRIVATE,0,DOOR_CREATE_F_XCREATE,0,0);ATF_REQUIRE(fd>=0);backup=door_callback_backup_create(fd);ATF_REQUIRE(backup>=0);close(backup);stop(fd);}
ATF_TC_WITHOUT_HEAD(vfork_preserves);ATF_TC_BODY(vfork_preserves,tc){(void)tc;struct peer p=spawn(true,0);leave(&p,false);pid_t pid=vfork();ATF_REQUIRE(pid>=0);if(!pid)_exit(raw_op(DOOR_SC_CALLBACK_BACKUP_CLAIM,p.backup,0,0,0,0)==-1&&errno==EBUSY?0:1);int status;ATF_REQUIRE(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);int fd=claim(&p);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(detached_reply_survives);ATF_TC_BODY(detached_reply_survives,tc){(void)tc;struct peer p=spawn(false,DOOR_ALLOW_DEFER);door_async_t *async;ATF_REQUIRE(door_async_open_poll(p.client,4,&async)==0);struct completion done={0};uint64_t id;ATF_REQUIRE(door_async_submit_desc(async,"d",1,completed,&done,&id)==0);int reply;get_files(p.socket,&reply,1);leave(&p,true);int fd=claim(&p);struct context c={.tag='B',.reply_fd=-1};ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);call(p.client,'q','B');struct answer a;memset(&a,0,sizeof(a));a.tag='D';a.caller=getpid();ATF_REQUIRE(door_reply_send(reply,0,&a,sizeof(a))==0);close(reply);collect(async,&done,0,'D');stop_callback(fd,&c);dispose(&p);}
ATF_TC_WITHOUT_HEAD(active_call_not_replayed);ATF_TC_BODY(active_call_not_replayed,tc){(void)tc;struct peer p=spawn(false,0);struct job active;memset(&active,0,sizeof(active));active.fd=p.client;active.q='h';active.arg=(door_arg_t){.data_ptr=&active.q,.data_size=1,.rbuf=active.buffer,.rsize=sizeof(active.buffer)};ATF_REQUIRE(pthread_create(&active.thread,NULL,caller,&active)==0);wait_value(&p.gate->active,1);byte(p.socket,'o');int offer;get_files(p.socket,&offer,1);ATF_REQUIRE(take(p.socket)=='a');struct job queued;start(&queued,p.client,'q');leave(&p,true);ATF_REQUIRE(pthread_join(active.thread,NULL)==0);ATF_REQUIRE_MSG(active.rc==-1&&active.error==ECONNRESET,"active CALL result=%d errno=%d",active.rc,active.error);close(offer);int fd=claim(&p);struct context c={.tag='B',.reply_fd=-1};ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);finish(&queued,'B');ATF_REQUIRE(atomic_load(&p.gate->active)==1);stop_callback(fd,&c);dispose(&p);}
ATF_TC_WITHOUT_HEAD(live_claim_stales_backup);ATF_TC_BODY(live_claim_stales_backup,tc){(void)tc;struct peer p=spawn(false,0);byte(p.socket,'o');int offer;get_files(p.socket,&offer,1);ATF_REQUIRE(take(p.socket)=='a');int fd=door_callback_claim(offer);ATF_REQUIRE(fd>=0);state(p.backup,DOOR_RECEIVE_BACKUP_STALE);ATF_REQUIRE_ERRNO(EALREADY,door_callback_backup_claim(p.backup)==-1);close(offer);leave(&p,false);struct context c={.tag='B',.reply_fd=-1};ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);call(p.client,'q','B');stop_callback(fd,&c);dispose(&p);}
ATF_TC_WITHOUT_HEAD(recovered_owner_exit);ATF_TC_BODY(recovered_owner_exit,tc){(void)tc;struct peer p=spawn(true,0);leave(&p,false);int watch=door_endpoint_watch(p.client);ATF_REQUIRE(watch>=0);pid_t pid=fork();ATF_REQUIRE(pid>=0);if(!pid){ATF_REQUIRE(door_callback_backup_claim(p.backup)>=0);_exit(0);}int status;ATF_REQUIRE(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);state(p.backup,2);poll_state(watch,true);close(watch);dispose(&p);}
ATF_TC_WITHOUT_HEAD(second_recovery);ATF_TC_BODY(second_recovery,tc){(void)tc;struct peer p=spawn(true,0);leave(&p,false);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);pid_t pid=fork();ATF_REQUIRE(pid>=0);if(!pid){close(sockets[0]);int fd=door_callback_backup_claim(p.backup);ATF_REQUIRE(fd>=0);struct context c={.tag='B',.reply_fd=-1};ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);int backup=door_callback_backup_create(fd);ATF_REQUIRE(backup>=0);send_files(sockets[1],&backup,1);close(backup);byte(sockets[1],'a');ATF_REQUIRE(take(sockets[1])=='x');_exit(0);}close(sockets[1]);int backup;get_files(sockets[0],&backup,1);ATF_REQUIRE(take(sockets[0])=='a');byte(sockets[0],'x');int status;ATF_REQUIRE(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);state(backup,1);int fd=door_callback_backup_claim(backup);ATF_REQUIRE(fd>=0);ATF_REQUIRE(state(backup,2).drb_epoch==5);struct context c={.tag='C',.reply_fd=-1};ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);call(p.client,'q','C');stop_callback(fd,&c);close(backup);close(sockets[0]);dispose(&p);}

static void kqueue_case(bool late){struct peer p=spawn(true,0);int q=kqueue();ATF_REQUIRE(q>=0);struct kevent change,event;struct timespec zero={0,0};if(late)leave(&p,false);EV_SET(&change,p.backup,EVFILT_READ,EV_ADD,0,0,NULL);ATF_REQUIRE(kevent(q,&change,1,NULL,0,NULL)==0);if(!late){ATF_REQUIRE(kevent(q,NULL,0,&event,1,&zero)==0);leave(&p,false);}for(unsigned i=0;i<2;i++)ATF_REQUIRE(kevent(q,NULL,0,&event,1,&zero)==1&&event.data==DOOR_RECEIVE_BACKUP_READY);int fd=claim(&p);ATF_REQUIRE(kevent(q,NULL,0,&event,1,&zero)==1&&event.data==DOOR_RECEIVE_BACKUP_CLAIMED&&(event.flags&EV_EOF));close(q);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(kqueue_level);ATF_TC_BODY(kqueue_level,tc){(void)tc;kqueue_case(false);}
ATF_TC_WITHOUT_HEAD(kqueue_late);ATF_TC_BODY(kqueue_late,tc){(void)tc;kqueue_case(true);}
ATF_TC_WITHOUT_HEAD(single_registration);ATF_TC_BODY(single_registration,tc){(void)tc;struct context c={.tag='A',.reply_fd=-1};int fd=door_create(old_handler,&c,0);ATF_REQUIRE(fd>=0);int backup=door_callback_backup_create(fd);ATF_REQUIRE(backup>=0);ATF_REQUIRE_ERRNO(EBUSY,door_callback_backup_create(fd)==-1);close(backup);backup=door_callback_backup_create(fd);ATF_REQUIRE(backup>=0);close(backup);call(fd,'q','A');stop_callback(fd,&c);}
ATF_TC_WITHOUT_HEAD(create_emfile_rollback);ATF_TC_BODY(create_emfile_rollback,tc){(void)tc;struct context c={.tag='A',.reply_fd=-1};int fd=door_create(old_handler,&c,0);ATF_REQUIRE(fd>=0);call(fd,'q','A');struct rlimit saved;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);int files[128];unsigned n=0;while(n<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;files[n++]=f;}ATF_REQUIRE(n<128&&errno==EMFILE);ATF_REQUIRE_ERRNO(EMFILE,door_callback_backup_create(fd)==-1);while(n)close(files[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);int backup=door_callback_backup_create(fd);ATF_REQUIRE(backup>=0);close(backup);call(fd,'q','A');stop_callback(fd,&c);}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,owner_exit);
    ATF_TP_ADD_TC(tp,owner_sigkill);
    ATF_TP_ADD_TC(tp,private_pool);
    ATF_TP_ADD_TC(tp,queued_sync);
    ATF_TP_ADD_TC(tp,queued_async);
    ATF_TP_ADD_TC(tp,queued_ool_fd);
    ATF_TP_ADD_TC(tp,cancel_escrow);
    ATF_TP_ADD_TC(tp,identity_and_endpoint_watch);
    ATF_TP_ADD_TC(tp,resource_reply);
    ATF_TP_ADD_TC(tp,repeated_callbacks);
    ATF_TP_ADD_TC(tp,queued_oneway);
    ATF_TP_ADD_TC(tp,invalid_attach_retry);
    ATF_TP_ADD_TC(tp,wrong_claim_kind);
    ATF_TP_ADD_TC(tp,single_claim);
    ATF_TP_ADD_TC(tp,local_cookie_and_handler);
    ATF_TP_ADD_TC(tp,waiting_does_not_pause);
    ATF_TP_ADD_TC(tp,last_waiting_close);
    ATF_TP_ADD_TC(tp,last_ready_close);
    ATF_TP_ADD_TC(tp,explicit_revoke);
    ATF_TP_ADD_TC(tp,alias_lifetime);
    ATF_TP_ADD_TC(tp,capsicum_claim);
    ATF_TP_ADD_TC(tp,claim_emfile_retry);
    ATF_TP_ADD_TC(tp,attach_emfile_retry);
    ATF_TP_ADD_TC(tp,query_copyout_retry);
    ATF_TP_ADD_TC(tp,owner_required);
    ATF_TP_ADD_TC(tp,endpoint_types);
    ATF_TP_ADD_TC(tp,vfork_preserves);
    ATF_TP_ADD_TC(tp,detached_reply_survives);
    ATF_TP_ADD_TC(tp,active_call_not_replayed);
    ATF_TP_ADD_TC(tp,live_claim_stales_backup);
    ATF_TP_ADD_TC(tp,recovered_owner_exit);
    ATF_TP_ADD_TC(tp,second_recovery);
    ATF_TP_ADD_TC(tp,kqueue_level);
    ATF_TP_ADD_TC(tp,kqueue_late);
    ATF_TP_ADD_TC(tp,single_registration);
    ATF_TP_ADD_TC(tp,create_emfile_rollback);
    return atf_no_error();
}
