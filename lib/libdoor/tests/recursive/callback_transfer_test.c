/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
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
struct peer {pid_t pid;int socket,service,client,offer;struct gate *gate;};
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
static struct peer spawn(bool active,uint_t flags){
    alarm(30);struct gate *gate=mmap(NULL,sizeof(*gate),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON,-1,0);ATF_REQUIRE(gate!=MAP_FAILED);atomic_init(&gate->active,0);atomic_init(&gate->release,0);atomic_init(&gate->tag,0);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);pid_t pid=fork();ATF_REQUIRE(pid>=0);
    if(!pid){close(sockets[0]);struct context ctx={.tag='A',.gate=gate,.reply_fd=sockets[1]};int service=door_create(old_handler,&ctx,flags);ATF_REQUIRE(service>=0);if(!(flags&DOOR_ONEWAY))call(service,'q','A');atomic_store(&gate->tag,0);int client=door_client_export(service,0);ATF_REQUIRE(client>=0);int offer=active?-1:door_callback_offer(service);ATF_REQUIRE(active||offer>=0);int files[3]={service,client,offer};send_files(sockets[1],files,active?2:3);if(offer>=0)close(offer);byte(sockets[1],'a');
        for(;;){char command=take(sockets[1]);if(command=='x')_exit(0);if(command=='o'){int token=door_callback_offer(service);ATF_REQUIRE(token>=0);send_files(sockets[1],&token,1);close(token);byte(sockets[1],'a');}if(command=='p'){ATF_REQUIRE_ERRNO(EPERM,door_setparam(service,DOOR_PARAM_DATA_MAX,128)==-1);ATF_REQUIRE_ERRNO(EPERM,door_callback_offer(service)==-1);door_info_t info;ATF_REQUIRE(door_info(service,&info)==0&&info.di_proc==0);byte(sockets[1],'a');}if(command=='b'){int token;get_files(sockets[1],&token,1);int fd=door_callback_claim(token);ATF_REQUIRE(fd>=0);struct context replacement={.tag='C',.gate=gate,.reply_fd=-1};ATF_REQUIRE(door_callback_attach(fd,new_handler,&replacement)==0);byte(sockets[1],'a');ATF_REQUIRE(take(sockets[1])=='x');_exit(0);}}
    }
    close(sockets[1]);int files[3]={-1,-1,-1};get_files(sockets[0],files,active?2:3);ATF_REQUIRE(take(sockets[0])=='a');return (struct peer){pid,sockets[0],files[0],files[1],files[2],gate};
}
static void leave(struct peer *p){byte(p->socket,'x');int status;ATF_REQUIRE(waitpid(p->pid,&status,0)==p->pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);p->pid=-1;}
static void dispose(struct peer *p){if(p->pid>0)leave(p);close(p->offer);close(p->client);close(p->service);close(p->socket);ATF_REQUIRE(munmap(p->gate,sizeof(*p->gate))==0);}
static int claim(struct peer *p){int fd=door_callback_claim(p->offer);ATF_REQUIRE_MSG(fd>=0,"claim errno=%d",errno);ATF_REQUIRE(fcntl(fd,F_GETFD)&FD_CLOEXEC);return fd;}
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
static void basic(unsigned mode){
    struct peer p=spawn(false,mode==1?DOOR_PRIVATE:mode==2?DOOR_ONEWAY:0);struct context context={.tag='B',.gate=p.gate,.reply_fd=-1};struct job pending;door_info_t before,after;ATF_REQUIRE(door_info(p.service,&before)==0);
    if(mode==3)start(&pending,p.client,'q');
    if(mode==2){ATF_REQUIRE(door_oneway(p.client,"q",1)==0);raw_wait_pending(p.client,1);ATF_REQUIRE(atomic_load(&p.gate->tag)==0);}
    int fd=claim(&p);ATF_REQUIRE(door_info(fd,&after)==0&&after.di_target==getpid()&&after.di_uniquifier==before.di_uniquifier&&after.di_data==0);
    if(mode==4){leave(&p);}
    if(mode==5){byte(p.socket,'p');ATF_REQUIRE(take(p.socket)=='a');}
    if(mode==6){struct door_ioc_callback_control wrong={.dicb_version=DOOR_ABI_VERSION,.dicb_operation=DOOR_CALLBACK_BIND,.dicb_epoch=1};ATF_REQUIRE_ERRNO(ESTALE,raw_op(DOOR_SC_CALLBACK_CONTROL,fd,(long)(uintptr_t)&wrong,0,0,0)==-1);}
    if(mode==7){ATF_REQUIRE_ERRNO(EINVAL,door_callback_attach(fd,NULL,NULL)==-1);ATF_REQUIRE(fcntl(fd,F_GETFD)>=0);}
    if(mode==8){size_t page=(size_t)getpagesize();struct door_ioc_callback_control *r=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(r!=MAP_FAILED);*r=(struct door_ioc_callback_control){.dicb_version=DOOR_ABI_VERSION,.dicb_operation=DOOR_CALLBACK_QUERY};ATF_REQUIRE(mprotect(r,page,PROT_READ)==0);ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_CALLBACK_CONTROL,fd,(long)(uintptr_t)r,0,0,0)==-1);ATF_REQUIRE(munmap(r,page)==0);}
    ATF_REQUIRE_MSG(door_callback_attach(fd,new_handler,&context)==0,"attach errno=%d",errno);
    if(mode==3)finish(&pending,'B');
    if(mode==2)wait_value(&p.gate->tag,'B');else call(p.client,'q','B');
    if(mode==9){ATF_REQUIRE_ERRNO(EALREADY,door_callback_attach(fd,old_handler,NULL)==-1);call(p.client,'q','B');}
    if(mode==10){ATF_REQUIRE_ERRNO(EALREADY,door_callback_claim(p.offer)==-1);call(p.client,'q','B');}
    if(mode==11){ATF_REQUIRE(door_info(fd,&after)==0&&after.di_data==(door_ptr_t)(uintptr_t)&context&&after.di_proc==(door_ptr_t)(uintptr_t)new_handler);}
    if(mode==12){for(unsigned i=0;i<32;i++)call(p.client,'q','B');}
    if(mode==14){int extra=open("/dev/null",O_RDONLY);ATF_REQUIRE(extra>=0);context.reply_fd=extra;call(p.client,'f','B');close(extra);}
    if(mode==13){pid_t client=fork();ATF_REQUIRE(client>=0);if(!client){call(p.client,'q','B');_exit(0);}int status;ATF_REQUIRE(waitpid(client,&status,0)==client&&WIFEXITED(status)&&WEXITSTATUS(status)==0);}
    stop_callback(fd,&context);dispose(&p);
}
#define BASIC(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;basic(mode);}
BASIC(sync_handler,0)
BASIC(private_pool,1)
BASIC(oneway_queue,2)
BASIC(queued_sync,3)
BASIC(old_owner_exit,4)
BASIC(old_owner_denied,5)
BASIC(stale_bind_rejected,6)
BASIC(invalid_attach_preserves,7)
BASIC(readonly_query_preserves,8)
BASIC(duplicate_attach_preserves_handler,9)
BASIC(token_single_claim,10)
BASIC(local_cookie_and_proc,11)
BASIC(repeated_callbacks,12)
BASIC(cross_process_client,13)
BASIC(resource_reply,14)
static void async_case(unsigned mode){
    struct peer p=spawn(false,0);struct context context={.tag='B',.gate=p.gate,.reply_fd=-1};door_async_t *ctx;ATF_REQUIRE(door_async_open_poll(p.client,4,&ctx)==0);struct completion c={0};uint64_t id;door_desc_t inputs[2];int ool=-1,extra=-1;
    if(mode==1){char data[4096];memset(data,0x5a,sizeof(data));ool=door_ool_create(data,sizeof(data));extra=open("/dev/null",O_RDONLY);ATF_REQUIRE(ool>=0&&extra>=0);inputs[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=ool};inputs[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=extra};}
    ATF_REQUIRE(door_async_submit_fds(ctx,"q",1,mode==1?inputs:NULL,mode==1?2:0,completed,&c,&id)==0);if(mode==1){close(ool);close(extra);}
    int fd=claim(&p);if(mode==2)ATF_REQUIRE(door_async_cancel(ctx,id)==0);ATF_REQUIRE(door_callback_attach(fd,new_handler,&context)==0);if(mode==3)leave(&p);collect(ctx,&c,mode==2?ECANCELED:0,'B');stop_callback(fd,&context);dispose(&p);
}
#define ASYNC(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;async_case(mode);}
ASYNC(queued_async,0)
ASYNC(queued_ool_and_fd,1)
ASYNC(cancel_paused_request,2)
ASYNC(async_old_owner_exit,3)
ATF_TC_WITHOUT_HEAD(abort_offer_resumes);ATF_TC_BODY(abort_offer_resumes,tc){(void)tc;struct peer p=spawn(false,0);struct job j;start(&j,p.client,'q');close(p.offer);p.offer=-1;finish(&j,'A');call(p.client,'q','A');dispose(&p);}
ATF_TC_WITHOUT_HEAD(alias_close_keeps_paused);ATF_TC_BODY(alias_close_keeps_paused,tc){(void)tc;struct peer p=spawn(false,0);int alias=dup(p.offer);ATF_REQUIRE(alias>=0);close(p.offer);p.offer=alias;struct job j;start(&j,p.client,'q');int fd=claim(&p);struct context c={.tag='B',.reply_fd=-1};ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);finish(&j,'B');stop_callback(fd,&c);dispose(&p);}
static void exhausted(bool attach){struct peer p=spawn(false,0);int fd=attach?claim(&p):-1;struct context c={.tag='B',.reply_fd=-1};struct rlimit saved;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);int files[128];unsigned n=0;while(n<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;files[n++]=f;}ATF_REQUIRE(n<128&&errno==EMFILE);if(attach){ATF_REQUIRE_ERRNO(EMFILE,door_callback_attach(fd,new_handler,&c)==-1);ATF_REQUIRE(fcntl(fd,F_GETFD)>=0);}else ATF_REQUIRE_ERRNO(EMFILE,door_callback_claim(p.offer)==-1);while(n)close(files[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);if(!attach)fd=claim(&p);ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);call(p.client,'q','B');stop_callback(fd,&c);dispose(&p);}
ATF_TC_WITHOUT_HEAD(claim_emfile_retry);ATF_TC_BODY(claim_emfile_retry,tc){(void)tc;exhausted(false);}
ATF_TC_WITHOUT_HEAD(attach_emfile_retry);ATF_TC_BODY(attach_emfile_retry,tc){(void)tc;exhausted(true);}
ATF_TC_WITHOUT_HEAD(active_callback_busy_retry);ATF_TC_BODY(active_callback_busy_retry,tc){
    (void)tc;struct peer p=spawn(true,0);struct job active;memset(&active,0,sizeof(active));active.fd=p.client;active.q='h';active.arg=(door_arg_t){.data_ptr=&active.q,.data_size=1,.rbuf=active.buffer,.rsize=sizeof(active.buffer)};ATF_REQUIRE(pthread_create(&active.thread,NULL,caller,&active)==0);wait_value(&p.gate->active,1);byte(p.socket,'o');get_files(p.socket,&p.offer,1);ATF_REQUIRE(take(p.socket)=='a');ATF_REQUIRE_ERRNO(EBUSY,door_callback_claim(p.offer)==-1);struct job queued;start(&queued,p.client,'q');atomic_store(&p.gate->release,1);finish(&active,'A');int fd=claim(&p);struct context c={.tag='B',.reply_fd=-1};ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);finish(&queued,'B');stop_callback(fd,&c);dispose(&p);
}
ATF_TC_WITHOUT_HEAD(roundtrip_generation);ATF_TC_BODY(roundtrip_generation,tc){(void)tc;struct peer p=spawn(false,0);int fd=claim(&p);struct context c={.tag='B',.reply_fd=-1};ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);call(p.client,'q','B');int token=door_callback_offer(fd);ATF_REQUIRE(token>=0);byte(p.socket,'b');send_files(p.socket,&token,1);close(token);ATF_REQUIRE(take(p.socket)=='a');call(p.client,'q','C');wait_value(&c.active,0);leave(&p);close(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(owner_required);ATF_TC_BODY(owner_required,tc){(void)tc;struct peer p=spawn(false,0);ATF_REQUIRE_ERRNO(EPERM,door_callback_offer(p.service)==-1);dispose(&p);}
ATF_TC_WITHOUT_HEAD(wrong_claim_kind);ATF_TC_BODY(wrong_claim_kind,tc){(void)tc;struct peer p=spawn(false,0);ATF_REQUIRE_ERRNO(EINVAL,door_receive_claim(p.offer)==-1);int fd=claim(&p);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(claim_write_right);ATF_TC_BODY(claim_write_right,tc){(void)tc;struct peer p=spawn(false,0);int alias=dup(p.offer);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_FSTAT);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_callback_claim(alias)==-1);close(alias);int fd=claim(&p);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(manual_endpoint_rejected);ATF_TC_BODY(manual_endpoint_rejected,tc){(void)tc;int fd=door_receive_create_desc(0);ATF_REQUIRE(fd>=0);ATF_REQUIRE_ERRNO(EOPNOTSUPP,door_callback_offer(fd)==-1);int offer=door_receive_offer(fd);ATF_REQUIRE(offer>=0);ATF_REQUIRE_ERRNO(EINVAL,door_callback_claim(offer)==-1);close(offer);stop(fd);}
ATF_TC_WITHOUT_HEAD(xcreate_requires_xattach);ATF_TC_BODY(xcreate_requires_xattach,tc){(void)tc;int fd=(int)raw_op(DOOR_SC_CREATE,DOOR_PRIVATE,0,DOOR_CREATE_F_XCREATE,0,0);ATF_REQUIRE(fd>=0);ATF_REQUIRE_ERRNO(EOPNOTSUPP,door_callback_attach(fd,old_handler,NULL)==-1);int token=door_callback_offer(fd);ATF_REQUIRE(token>=0);close(token);stop(fd);}
ATF_TC_WITHOUT_HEAD(same_process_claim_rejected);ATF_TC_BODY(same_process_claim_rejected,tc){(void)tc;struct context c={.tag='A',.reply_fd=-1};int fd=door_create(old_handler,&c,0);ATF_REQUIRE(fd>=0);int token=door_callback_offer(fd);ATF_REQUIRE(token>=0);ATF_REQUIRE_ERRNO(EINVAL,door_callback_claim(token)==-1);close(token);call(fd,'q','A');stop_callback(fd,&c);}
ATF_TC_WITHOUT_HEAD(single_offer);ATF_TC_BODY(single_offer,tc){(void)tc;struct context c={.tag='A',.reply_fd=-1};int fd=door_create(old_handler,&c,0);ATF_REQUIRE(fd>=0);int token=door_callback_offer(fd);ATF_REQUIRE(token>=0);ATF_REQUIRE_ERRNO(EBUSY,door_callback_offer(fd)==-1);close(token);token=door_callback_offer(fd);ATF_REQUIRE(token>=0);close(token);call(fd,'q','A');stop_callback(fd,&c);}
ATF_TC_WITHOUT_HEAD(offer_emfile_rollback);ATF_TC_BODY(offer_emfile_rollback,tc){(void)tc;struct context c={.tag='A',.reply_fd=-1};int fd=door_create(old_handler,&c,0);ATF_REQUIRE(fd>=0);call(fd,'q','A');struct rlimit saved;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);int files[128];unsigned n=0;while(n<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;files[n++]=f;}ATF_REQUIRE(n<128&&errno==EMFILE);ATF_REQUIRE_ERRNO(EMFILE,door_callback_offer(fd)==-1);while(n)close(files[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);call(fd,'q','A');stop_callback(fd,&c);}
ATF_TC_WITHOUT_HEAD(input_record_validation);ATF_TC_BODY(input_record_validation,tc){(void)tc;struct peer p=spawn(false,0);int fd=claim(&p);struct door_ioc_callback_control a={.dicb_version=DOOR_ABI_VERSION,.dicb_operation=DOOR_CALLBACK_QUERY,.dicb_reserved=1};ATF_REQUIRE_ERRNO(EINVAL,raw_op(DOOR_SC_CALLBACK_CONTROL,fd,(long)(uintptr_t)&a,0,0,0)==-1);a.dicb_reserved=0;a.dicb_operation=DOOR_CALLBACK_CONFIGURE;a.dicb_epoch=1;ATF_REQUIRE_ERRNO(ESTALE,raw_op(DOOR_SC_CALLBACK_CONTROL,fd,(long)(uintptr_t)&a,0,0,0)==-1);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(vfork_preserves_offer);ATF_TC_BODY(vfork_preserves_offer,tc){(void)tc;struct peer p=spawn(false,0);pid_t pid=vfork();ATF_REQUIRE(pid>=0);if(!pid)_exit(raw_op(DOOR_SC_CALLBACK_CLAIM,p.offer,0,0,0,0)==-1&&errno==EBUSY?0:1);int status;ATF_REQUIRE(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);int fd=claim(&p);stop(fd);dispose(&p);}

ATF_TC_WITHOUT_HEAD(detached_reply_survives);ATF_TC_BODY(detached_reply_survives,tc)
{
    (void)tc;struct peer p=spawn(true,DOOR_ALLOW_DEFER);door_async_t *ctx;ATF_REQUIRE(door_async_open_poll(p.client,4,&ctx)==0);struct completion completion={0};uint64_t id;ATF_REQUIRE(door_async_submit_desc(ctx,"d",1,completed,&completion,&id)==0);int reply;get_files(p.socket,&reply,1);byte(p.socket,'o');get_files(p.socket,&p.offer,1);ATF_REQUIRE(take(p.socket)=='a');int fd=claim(&p);leave(&p);struct context c={.tag='B',.reply_fd=-1};ATF_REQUIRE(door_callback_attach(fd,new_handler,&c)==0);call(p.client,'q','B');struct answer answer;memset(&answer,0,sizeof(answer));answer.tag='D';answer.caller=getpid();ATF_REQUIRE(door_reply_send(reply,0,&answer,sizeof(answer))==0);close(reply);collect(ctx,&completion,0,'D');stop_callback(fd,&c);dispose(&p);
}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,abort_offer_resumes);
    ATF_TP_ADD_TC(tp,alias_close_keeps_paused);
    ATF_TP_ADD_TC(tp,claim_emfile_retry);
    ATF_TP_ADD_TC(tp,attach_emfile_retry);
    ATF_TP_ADD_TC(tp,active_callback_busy_retry);
    ATF_TP_ADD_TC(tp,roundtrip_generation);
    ATF_TP_ADD_TC(tp,owner_required);
    ATF_TP_ADD_TC(tp,wrong_claim_kind);
    ATF_TP_ADD_TC(tp,claim_write_right);
    ATF_TP_ADD_TC(tp,manual_endpoint_rejected);
    ATF_TP_ADD_TC(tp,xcreate_requires_xattach);
    ATF_TP_ADD_TC(tp,same_process_claim_rejected);
    ATF_TP_ADD_TC(tp,single_offer);
    ATF_TP_ADD_TC(tp,offer_emfile_rollback);
    ATF_TP_ADD_TC(tp,input_record_validation);
    ATF_TP_ADD_TC(tp,vfork_preserves_offer);
    ATF_TP_ADD_TC(tp,sync_handler);
    ATF_TP_ADD_TC(tp,private_pool);
    ATF_TP_ADD_TC(tp,oneway_queue);
    ATF_TP_ADD_TC(tp,queued_sync);
    ATF_TP_ADD_TC(tp,old_owner_exit);
    ATF_TP_ADD_TC(tp,old_owner_denied);
    ATF_TP_ADD_TC(tp,stale_bind_rejected);
    ATF_TP_ADD_TC(tp,invalid_attach_preserves);
    ATF_TP_ADD_TC(tp,readonly_query_preserves);
    ATF_TP_ADD_TC(tp,duplicate_attach_preserves_handler);
    ATF_TP_ADD_TC(tp,token_single_claim);
    ATF_TP_ADD_TC(tp,local_cookie_and_proc);
    ATF_TP_ADD_TC(tp,repeated_callbacks);
    ATF_TP_ADD_TC(tp,cross_process_client);
    ATF_TP_ADD_TC(tp,queued_async);
    ATF_TP_ADD_TC(tp,queued_ool_and_fd);
    ATF_TP_ADD_TC(tp,cancel_paused_request);
    ATF_TP_ADD_TC(tp,async_old_owner_exit);
    ATF_TP_ADD_TC(tp,resource_reply);
    ATF_TP_ADD_TC(tp,detached_reply_survives);
    return atf_no_error();
}
