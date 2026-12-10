/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <limits.h>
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

struct pool {atomic_int initial,depletion,setup;int fail_on;bool decline;void *handler_cookie;door_server_procedure_t *handler;};
static void setup(void *cookie){struct pool *p=cookie;atomic_fetch_add(&p->setup,1);}
static int factory(door_info_t *info,void *(*start_func)(void *),void *arg,void *cookie){
    struct pool *p=cookie;ATF_REQUIRE(info->di_target==getpid());ATF_REQUIRE((info->di_attributes&(DOOR_PRIVATE|DOOR_PRIVCREATE|DOOR_LOCAL))==(DOOR_PRIVATE|DOOR_PRIVCREATE|DOOR_LOCAL));ATF_REQUIRE(info->di_proc==(door_ptr_t)(uintptr_t)p->handler&&info->di_data==(door_ptr_t)(uintptr_t)p->handler_cookie);
    if(info->di_attributes&DOOR_DEPLETION_CB){atomic_fetch_add(&p->depletion,1);return 0;}
    int n=atomic_fetch_add(&p->initial,1)+1;if(n==p->fail_on){errno=EAGAIN;return p->decline?0:-1;}
    pthread_t thread;int error=pthread_create(&thread,NULL,start_func,arg);if(error){errno=error;return -1;}(void)pthread_detach(thread);return 1;
}
static int attach(int fd,struct context *c,struct pool *p,int count,bool hook){p->handler_cookie=c;p->handler=new_handler;return door_callback_xattach(fd,new_handler,c,factory,hook?setup:NULL,p,count);}
static struct peer spawn(bool backup,uint_t flags){
    alarm(30);struct gate *gate=mmap(NULL,sizeof(*gate),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON,-1,0);ATF_REQUIRE(gate!=MAP_FAILED);atomic_init(&gate->active,0);atomic_init(&gate->release,0);atomic_init(&gate->tag,0);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);pid_t pid=fork();ATF_REQUIRE(pid>=0);
    if(!pid){close(sockets[0]);struct context c={.tag='A',.gate=gate,.reply_fd=sockets[1]};struct pool pool={.handler_cookie=&c,.handler=old_handler};int service=door_xcreate(old_handler,&c,flags,factory,setup,&pool,2);ATF_REQUIRE(service>=0);if(!(flags&DOOR_ONEWAY))call(service,'q','A');atomic_store(&gate->tag,0);int client=door_client_export(service,0);ATF_REQUIRE(client>=0);int token=backup?door_callback_backup_create(service):door_callback_offer(service);ATF_REQUIRE(token>=0);if(backup)ATF_REQUIRE(door_callback_offer(service)>=0);int files[3]={service,client,token};send_files(sockets[1],files,3);close(token);byte(sockets[1],'a');
        for(;;){char command=take(sockets[1]);if(command=='x')_exit(0);if(command=='p'){ATF_REQUIRE_ERRNO(EPERM,door_callback_offer(service)==-1);byte(sockets[1],'a');}if(command=='b'){get_files(sockets[1],&token,1);int fd=door_callback_claim(token);ATF_REQUIRE(fd>=0);struct context next={.tag='C',.reply_fd=-1};struct pool replacement={0};ATF_REQUIRE(attach(fd,&next,&replacement,2,true)==0);byte(sockets[1],'a');ATF_REQUIRE(take(sockets[1])=='x');_exit(0);}}
    }
    close(sockets[1]);int files[3];get_files(sockets[0],files,3);ATF_REQUIRE(take(sockets[0])=='a');return (struct peer){pid,sockets[0],files[0],files[1],files[2],gate};
}
static void leave(struct peer *p){byte(p->socket,'x');int status;ATF_REQUIRE(waitpid(p->pid,&status,0)==p->pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);p->pid=-1;}
static void dispose(struct peer *p){if(p->pid>0)leave(p);close(p->offer);close(p->client);close(p->service);close(p->socket);ATF_REQUIRE(munmap(p->gate,sizeof(*p->gate))==0);}
static int claim(struct peer *p,bool backup){int fd=backup?door_callback_backup_claim(p->offer):door_callback_claim(p->offer);ATF_REQUIRE_MSG(fd>=0,"claim errno=%d",errno);ATF_REQUIRE(fcntl(fd,F_GETFD)&FD_CLOEXEC);return fd;}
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

static void recovery(unsigned mode){
    bool backup=mode>=22&&mode<=29;struct peer p=spawn(backup,mode==20?DOOR_ONEWAY:0);struct context c={.tag='B',.gate=p.gate,.reply_fd=-1};struct pool pool={0};struct job pending;door_async_t *async=NULL;struct completion done={0};uint64_t id=0;int extra=-1;
    bool asynchronous=mode==2||mode==3||mode==4||mode==25||mode==26||mode==27;
    if(asynchronous){ATF_REQUIRE(door_async_open_poll(p.client,4,&async)==0);door_desc_t fds[2];int ool=-1;bool resources=mode==3||mode==26;if(resources){char bytes[4096];memset(bytes,0x5a,sizeof(bytes));ool=door_ool_create(bytes,sizeof(bytes));extra=open("/dev/null",O_RDONLY);ATF_REQUIRE(ool>=0&&extra>=0);fds[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=ool};fds[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=extra};}ATF_REQUIRE(door_async_submit_fds(async,"q",1,resources?fds:NULL,resources?2:0,completed,&done,&id)==0);if(resources){close(ool);close(extra);extra=-1;}}
    else if(mode==20){ATF_REQUIRE(door_oneway(p.client,"q",1)==0);raw_wait_pending(p.client,1);}else start(&pending,p.client,'q');
    if(backup){if(mode==23){ATF_REQUIRE(kill(p.pid,SIGKILL)==0);int status;ATF_REQUIRE(waitpid(p.pid,&status,0)==p.pid&&WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL);p.pid=-1;}else leave(&p);door_receive_backup_status_t status;ATF_REQUIRE(door_callback_backup_query(p.offer,&status)==0&&status.drb_state==DOOR_RECEIVE_BACKUP_READY);}
    int fd=claim(&p,backup);
    if(mode==17)leave(&p);
    if(mode==18){byte(p.socket,'p');ATF_REQUIRE(take(p.socket)=='a');}
    if(mode==4||mode==27)ATF_REQUIRE(door_async_cancel(async,id)==0);
    if(mode==7||mode==29)ATF_REQUIRE_ERRNO(EOPNOTSUPP,door_callback_attach(fd,new_handler,&c)==-1);
    if(mode==12){ATF_REQUIRE_ERRNO(EINVAL,attach(fd,&c,&pool,0,true)==-1);ATF_REQUIRE_ERRNO(EINVAL,attach(fd,&c,&pool,INT_MAX,true)==-1);}
    if(mode==13)ATF_REQUIRE_ERRNO(EINVAL,door_callback_xattach(fd,new_handler,&c,NULL,setup,&pool,2)==-1);
    if(mode==14)ATF_REQUIRE_ERRNO(EINVAL,door_callback_xattach(fd,NULL,&c,factory,setup,&pool,2)==-1);
    if(mode==30)ATF_REQUIRE_ERRNO(EALREADY,door_callback_claim(p.offer)==-1);
    if(mode==31){struct door_ioc_callback_control bind={.dicb_version=DOOR_ABI_VERSION,.dicb_operation=DOOR_CALLBACK_BIND,.dicb_epoch=1};ATF_REQUIRE_ERRNO(ESTALE,raw_op(DOOR_SC_CALLBACK_CONTROL,fd,(long)(uintptr_t)&bind,0,0,0)==-1);}
    if(mode==8||mode==9||mode==10||mode==11||mode==24){pool.fail_on=mode==8||mode==9?1:2;pool.decline=mode==8||mode==11;door_info_t before;ATF_REQUIRE(door_info(fd,&before)==0);ATF_REQUIRE_ERRNO(pool.decline?EINVAL:EPIPE,attach(fd,&c,&pool,2,true)==-1);ATF_REQUIRE(atomic_load(&p.gate->tag)==0&&atomic_load(&c.active)==0&&fcntl(fd,F_GETFD)>=0);pool=(struct pool){0};}
    if(mode==32){struct rlimit saved;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);int files[128];unsigned n=0;while(n<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;files[n++]=f;}ATF_REQUIRE(n<128&&errno==EMFILE);ATF_REQUIRE_ERRNO(EMFILE,attach(fd,&c,&pool,2,true)==-1);while(n)close(files[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);ATF_REQUIRE(atomic_load(&p.gate->tag)==0);}
    int count=mode==1?4:2;ATF_REQUIRE_MSG(attach(fd,&c,&pool,count,mode!=6)==0,"xattach errno=%d",errno);ATF_REQUIRE(atomic_load(&pool.initial)==count&&atomic_load(&pool.setup)==(mode==6?0:count));
    if(async)collect(async,&done,mode==4||mode==27?ECANCELED:0,'B');else if(mode==20)wait_value(&p.gate->tag,'B');else finish(&pending,'B');
    if(mode!=20)call(p.client,'q','B');
    if(mode==5||mode==28){extra=open("/dev/null",O_RDONLY);ATF_REQUIRE(extra>=0);c.reply_fd=extra;call(p.client,'f','B');}
    if(mode==15)ATF_REQUIRE_ERRNO(EALREADY,attach(fd,&c,&pool,2,true)==-1);
    if(mode==16)for(unsigned i=0;i<32;i++)call(p.client,'q','B');
    if(mode==19){door_info_t info;ATF_REQUIRE(door_info(fd,&info)==0&&info.di_proc==(door_ptr_t)(uintptr_t)new_handler&&info.di_data==(door_ptr_t)(uintptr_t)&c&&(info.di_attributes&DOOR_PRIVCREATE));}
    if(mode==21){int watch=door_endpoint_watch(p.client);ATF_REQUIRE(watch>=0);stop_callback(fd,&c);struct pollfd pollfd={.fd=watch,.events=POLLIN};ATF_REQUIRE(poll(&pollfd,1,10000)==1);close(watch);}else stop_callback(fd,&c);
    if(extra>=0)close(extra);
    dispose(&p);
}
#define CASE(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;recovery(mode);}
CASE(sync_queue,0)
CASE(four_workers,1)
CASE(async_queue,2)
CASE(ool_fd_queue,3)
CASE(cancel_pending,4)
CASE(resource_reply,5)
CASE(default_setup,6)
CASE(ordinary_attach_rejected,7)
CASE(factory_declines_first,8)
CASE(factory_fails_first,9)
CASE(partial_factory_failure_retry,10)
CASE(partial_factory_decline_retry,11)
CASE(invalid_thread_count,12)
CASE(null_factory,13)
CASE(null_handler,14)
CASE(duplicate_attach,15)
CASE(repeated_callbacks,16)
CASE(old_owner_exit,17)
CASE(old_owner_denied,18)
CASE(local_hooks_and_cookie,19)
CASE(oneway_queue,20)
CASE(revoke_after_transfer,21)
CASE(backup_exit,22)
CASE(backup_sigkill,23)
CASE(backup_partial_failure_retry,24)
CASE(backup_async_queue,25)
CASE(backup_ool_fd_queue,26)
CASE(backup_cancel,27)
CASE(backup_resource_reply,28)
CASE(backup_requires_xattach,29)
CASE(single_claim,30)
CASE(stale_bind,31)
CASE(emfile_attach_retry,32)
ATF_TC_WITHOUT_HEAD(roundtrip);ATF_TC_BODY(roundtrip,tc){(void)tc;struct peer p=spawn(false,0);int fd=claim(&p,false);struct context c={.tag='B',.reply_fd=-1};struct pool pool={0};ATF_REQUIRE(attach(fd,&c,&pool,2,true)==0);call(p.client,'q','B');int token=door_callback_offer(fd);ATF_REQUIRE(token>=0);byte(p.socket,'b');send_files(p.socket,&token,1);close(token);ATF_REQUIRE(take(p.socket)=='a');call(p.client,'q','C');wait_value(&c.active,0);leave(&p);close(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(second_backup_recovery);ATF_TC_BODY(second_backup_recovery,tc){(void)tc;struct peer p=spawn(true,0);leave(&p);int channels[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,channels)==0);pid_t pid=fork();ATF_REQUIRE(pid>=0);if(!pid){close(channels[0]);int fd=door_callback_backup_claim(p.offer);ATF_REQUIRE(fd>=0);struct context c={.tag='B',.reply_fd=-1};struct pool pool={0};ATF_REQUIRE(attach(fd,&c,&pool,2,true)==0);int backup=door_callback_backup_create(fd);ATF_REQUIRE(backup>=0);send_files(channels[1],&backup,1);close(backup);byte(channels[1],'a');ATF_REQUIRE(take(channels[1])=='x');_exit(0);}close(channels[1]);int backup;get_files(channels[0],&backup,1);ATF_REQUIRE(take(channels[0])=='a');byte(channels[0],'x');int status;ATF_REQUIRE(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);int fd=door_callback_backup_claim(backup);ATF_REQUIRE(fd>=0);struct context c={.tag='C',.reply_fd=-1};struct pool pool={0};ATF_REQUIRE(attach(fd,&c,&pool,2,true)==0);call(p.client,'q','C');stop_callback(fd,&c);close(backup);close(channels[0]);dispose(&p);}
ATF_TC_WITHOUT_HEAD(ordinary_endpoint_rejected);ATF_TC_BODY(ordinary_endpoint_rejected,tc){(void)tc;struct context c={.tag='A',.reply_fd=-1};int fd=door_create(old_handler,&c,0);ATF_REQUIRE(fd>=0);struct pool pool={0};ATF_REQUIRE_ERRNO(EOPNOTSUPP,attach(fd,&c,&pool,2,true)==-1);call(fd,'q','A');stop_callback(fd,&c);}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,sync_queue);
    ATF_TP_ADD_TC(tp,four_workers);
    ATF_TP_ADD_TC(tp,async_queue);
    ATF_TP_ADD_TC(tp,ool_fd_queue);
    ATF_TP_ADD_TC(tp,cancel_pending);
    ATF_TP_ADD_TC(tp,resource_reply);
    ATF_TP_ADD_TC(tp,default_setup);
    ATF_TP_ADD_TC(tp,ordinary_attach_rejected);
    ATF_TP_ADD_TC(tp,factory_declines_first);
    ATF_TP_ADD_TC(tp,factory_fails_first);
    ATF_TP_ADD_TC(tp,partial_factory_failure_retry);
    ATF_TP_ADD_TC(tp,partial_factory_decline_retry);
    ATF_TP_ADD_TC(tp,invalid_thread_count);
    ATF_TP_ADD_TC(tp,null_factory);
    ATF_TP_ADD_TC(tp,null_handler);
    ATF_TP_ADD_TC(tp,duplicate_attach);
    ATF_TP_ADD_TC(tp,repeated_callbacks);
    ATF_TP_ADD_TC(tp,old_owner_exit);
    ATF_TP_ADD_TC(tp,old_owner_denied);
    ATF_TP_ADD_TC(tp,local_hooks_and_cookie);
    ATF_TP_ADD_TC(tp,oneway_queue);
    ATF_TP_ADD_TC(tp,revoke_after_transfer);
    ATF_TP_ADD_TC(tp,backup_exit);
    ATF_TP_ADD_TC(tp,backup_sigkill);
    ATF_TP_ADD_TC(tp,backup_partial_failure_retry);
    ATF_TP_ADD_TC(tp,backup_async_queue);
    ATF_TP_ADD_TC(tp,backup_ool_fd_queue);
    ATF_TP_ADD_TC(tp,backup_cancel);
    ATF_TP_ADD_TC(tp,backup_resource_reply);
    ATF_TP_ADD_TC(tp,backup_requires_xattach);
    ATF_TP_ADD_TC(tp,single_claim);
    ATF_TP_ADD_TC(tp,stale_bind);
    ATF_TP_ADD_TC(tp,emfile_attach_retry);
    ATF_TP_ADD_TC(tp,roundtrip);
    ATF_TP_ADD_TC(tp,second_backup_recovery);
    ATF_TP_ADD_TC(tp,ordinary_endpoint_rejected);
    return atf_no_error();
}
