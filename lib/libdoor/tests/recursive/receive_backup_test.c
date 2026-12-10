/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct peer {pid_t pid;int socket,service,backup,offer;};
static void byte(int fd,char value){ATF_REQUIRE(write(fd,&value,1)==1);}
static char take(int fd){char b;struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);ATF_REQUIRE(read(fd,&b,1)==1);return b;}
static void send_files(int fd,const int *files,unsigned count)
{
    char b='f';struct iovec io={.iov_base=&b,.iov_len=1};
    union {struct cmsghdr align;char bytes[CMSG_SPACE(3*sizeof(int))];} control;
    memset(&control,0,sizeof(control));struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=CMSG_SPACE(count*sizeof(int))};
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(count*sizeof(int));memcpy(CMSG_DATA(c),files,count*sizeof(int));ATF_REQUIRE(sendmsg(fd,&m,0)==1);
}
static void get_files(int fd,int *files,unsigned count)
{
    char b;struct iovec io={.iov_base=&b,.iov_len=1};
    union {struct cmsghdr align;char bytes[CMSG_SPACE(3*sizeof(int))];} control;
    memset(&control,0,sizeof(control));struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    ATF_REQUIRE(recvmsg(fd,&m,0)==1&&!(m.msg_flags&MSG_CTRUNC));struct cmsghdr *c=CMSG_FIRSTHDR(&m);ATF_REQUIRE(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(count*sizeof(int)));memcpy(files,CMSG_DATA(c),count*sizeof(int));
}
static struct peer spawn(bool descriptors,bool restricted)
{
    alarm(30);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);pid_t pid=fork();ATF_REQUIRE(pid>=0);
    if(pid==0){close(sockets[0]);int service=descriptors?door_receive_create_desc(DOOR_ALLOW_FORWARD):door_receive_create(DOOR_ALLOW_FORWARD);ATF_REQUIRE(service>=0);
        if(restricted){cap_rights_t rights;cap_rights_init(&rights,CAP_DOOR_ADMIN,CAP_DOOR_SERVICE,CAP_EVENT,CAP_FSTAT);ATF_REQUIRE(cap_rights_limit(service,&rights)==0);}
        int backup=door_receive_backup_create(service),offer=door_receive_offer(service);ATF_REQUIRE(backup>=0&&offer>=0);int files[3]={service,backup,offer};send_files(sockets[1],files,3);close(backup);close(offer);byte(sockets[1],'a');
        for(;;){char command=take(sockets[1]);if(command=='x')_exit(0);if(command=='r'){ATF_REQUIRE(door_revoke(service)==0);byte(sockets[1],'a');}
            if(command=='d'){char data[8];door_received_t request;ATF_REQUIRE(door_receive(service,data,sizeof(data),&request,0)==0&&request.dr_reply_fd>=0);send_files(sockets[1],&request.dr_reply_fd,1);close(request.dr_reply_fd);}}
    }
    close(sockets[1]);int files[3];get_files(sockets[0],files,3);ATF_REQUIRE(take(sockets[0])=='a');return (struct peer){pid,sockets[0],files[0],files[1],files[2]};
}
static void leave(struct peer *p,bool killed)
{
    if(killed)ATF_REQUIRE(kill(p->pid,SIGKILL)==0);else byte(p->socket,'x');int status;ATF_REQUIRE(waitpid(p->pid,&status,0)==p->pid);
    ATF_REQUIRE(killed?(WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL):(WIFEXITED(status)&&WEXITSTATUS(status)==0));p->pid=-1;
}
static void dispose(struct peer *p){if(p->pid>0)leave(p,false);close(p->service);close(p->backup);close(p->offer);close(p->socket);}
static door_receive_backup_status_t state(int fd,unsigned expected){door_receive_backup_status_t s;ATF_REQUIRE(door_receive_backup_query(fd,&s)==0&&s.drb_state==expected&&s.drb_reserved==0&&s.drb_epoch!=0);return s;}
static void poll_state(int fd,bool ready){struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,ready?10000:0)==(ready?1:0));if(ready)ATF_REQUIRE(p.revents&POLLIN);}
static int claim(struct peer *p){int fd=door_receive_backup_claim(p->backup);ATF_REQUIRE_MSG(fd>=0,"claim errno=%d",errno);ATF_REQUIRE(fcntl(fd,F_GETFD)&FD_CLOEXEC);state(p->backup,DOOR_RECEIVE_BACKUP_CLAIMED);return fd;}
static void stop(int fd){ATF_REQUIRE(door_revoke(fd)==0);close(fd);}

ATF_TC_WITHOUT_HEAD(waiting_and_early_claim);ATF_TC_BODY(waiting_and_early_claim,tc){(void)tc;struct peer p=spawn(true,false);state(p.backup,DOOR_RECEIVE_BACKUP_WAITING);poll_state(p.backup,false);ATF_REQUIRE_ERRNO(EAGAIN,door_receive_backup_claim(p.backup)==-1);dispose(&p);}
ATF_TC_WITHOUT_HEAD(owner_exit_ready);ATF_TC_BODY(owner_exit_ready,tc){(void)tc;struct peer p=spawn(true,false);door_receive_backup_status_t before=state(p.backup,0);leave(&p,false);door_receive_backup_status_t after=state(p.backup,1);ATF_REQUIRE(after.drb_epoch==before.drb_epoch+1);poll_state(p.backup,true);int fd=claim(&p);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(owner_sigkill);ATF_TC_BODY(owner_sigkill,tc){(void)tc;struct peer p=spawn(true,false);leave(&p,true);state(p.backup,1);int fd=claim(&p);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(stable_identity_and_watch);ATF_TC_BODY(stable_identity_and_watch,tc){(void)tc;struct peer p=spawn(true,false);door_info_t before,after;ATF_REQUIRE(door_info(p.service,&before)==0);int watch=door_endpoint_watch(p.service);ATF_REQUIRE(watch>=0);leave(&p,false);poll_state(watch,false);int fd=claim(&p);ATF_REQUIRE(door_info(fd,&after)==0&&after.di_uniquifier==before.di_uniquifier&&after.di_target==getpid());stop(fd);poll_state(watch,true);close(watch);dispose(&p);}
ATF_TC_WITHOUT_HEAD(aliases_single_claim);ATF_TC_BODY(aliases_single_claim,tc){(void)tc;struct peer p=spawn(true,false);int alias=dup(p.backup);ATF_REQUIRE(alias>=0);close(p.backup);p.backup=alias;leave(&p,false);int fd=claim(&p);ATF_REQUIRE_ERRNO(EALREADY,door_receive_backup_claim(p.backup)==-1);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(last_ready_close_revokes);ATF_TC_BODY(last_ready_close_revokes,tc){(void)tc;struct peer p=spawn(true,false);int watch=door_endpoint_watch(p.service);ATF_REQUIRE(watch>=0);leave(&p,false);close(p.backup);p.backup=-1;poll_state(watch,true);close(watch);dispose(&p);}
ATF_TC_WITHOUT_HEAD(last_waiting_close_disarms);ATF_TC_BODY(last_waiting_close_disarms,tc){(void)tc;struct peer p=spawn(true,false);int watch=door_endpoint_watch(p.service);ATF_REQUIRE(watch>=0);close(p.backup);p.backup=-1;poll_state(watch,false);leave(&p,false);poll_state(watch,true);close(watch);dispose(&p);}
ATF_TC_WITHOUT_HEAD(explicit_revoke_is_terminal);ATF_TC_BODY(explicit_revoke_is_terminal,tc){(void)tc;struct peer p=spawn(true,false);byte(p.socket,'r');ATF_REQUIRE(take(p.socket)=='a');state(p.backup,DOOR_RECEIVE_BACKUP_DEAD);ATF_REQUIRE_ERRNO(EBADF,door_receive_backup_claim(p.backup)==-1);leave(&p,false);dispose(&p);}
ATF_TC_WITHOUT_HEAD(ordinary_claim_invalidates_backup);ATF_TC_BODY(ordinary_claim_invalidates_backup,tc){(void)tc;struct peer p=spawn(true,false);int fd=door_receive_claim(p.offer);ATF_REQUIRE(fd>=0);state(p.backup,DOOR_RECEIVE_BACKUP_STALE);ATF_REQUIRE_ERRNO(EALREADY,door_receive_backup_claim(p.backup)==-1);leave(&p,false);door_received_t request;ATF_REQUIRE_ERRNO(EAGAIN,door_receive(fd,NULL,0,&request,DOOR_RECEIVE_NONBLOCK)==-1);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(old_offer_cannot_rescue);ATF_TC_BODY(old_offer_cannot_rescue,tc){(void)tc;struct peer p=spawn(true,false);leave(&p,false);ATF_REQUIRE_ERRNO(EBADF,door_receive_claim(p.offer)==-1);int fd=claim(&p);stop(fd);dispose(&p);}
static void kqueue_case(bool late){struct peer p=spawn(true,false);int q=kqueue();ATF_REQUIRE(q>=0);struct kevent change,event;struct timespec zero={0,0};if(late)leave(&p,false);EV_SET(&change,p.backup,EVFILT_READ,EV_ADD,0,0,NULL);ATF_REQUIRE(kevent(q,&change,1,NULL,0,NULL)==0);if(!late){ATF_REQUIRE(kevent(q,NULL,0,&event,1,&zero)==0);leave(&p,false);}for(unsigned i=0;i<2;i++){ATF_REQUIRE(kevent(q,NULL,0,&event,1,&zero)==1&&event.data==DOOR_RECEIVE_BACKUP_READY);}int fd=claim(&p);ATF_REQUIRE(kevent(q,NULL,0,&event,1,&zero)==1&&event.data==DOOR_RECEIVE_BACKUP_CLAIMED&&(event.flags&EV_EOF));close(q);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(kqueue_level);ATF_TC_BODY(kqueue_level,tc){(void)tc;kqueue_case(false);}
ATF_TC_WITHOUT_HEAD(kqueue_late);ATF_TC_BODY(kqueue_late,tc){(void)tc;kqueue_case(true);}
ATF_TC_WITHOUT_HEAD(claim_emfile_retry);ATF_TC_BODY(claim_emfile_retry,tc){(void)tc;struct peer p=spawn(true,false);leave(&p,false);struct rlimit saved;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit limited=saved;limited.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limited)==0);int files[128];unsigned n=0;while(n<128){int fd=open("/dev/null",O_RDONLY);if(fd<0)break;files[n++]=fd;}ATF_REQUIRE(n<128&&errno==EMFILE);ATF_REQUIRE_ERRNO(EMFILE,door_receive_backup_claim(p.backup)==-1);state(p.backup,1);while(n)close(files[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);int fd=claim(&p);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(capsicum_snapshot);ATF_TC_BODY(capsicum_snapshot,tc){(void)tc;struct peer p=spawn(true,true);leave(&p,false);int fd=claim(&p);door_arg_t arg={0};ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_call(fd,&arg)==-1);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(claim_right_required);ATF_TC_BODY(claim_right_required,tc){(void)tc;struct peer p=spawn(true,false);int alias=dup(p.backup);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_FSTAT);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);leave(&p,false);state(alias,1);ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_receive_backup_claim(alias)==-1);close(alias);int fd=claim(&p);stop(fd);dispose(&p);}
ATF_TC_WITHOUT_HEAD(query_right_required);ATF_TC_BODY(query_right_required,tc){(void)tc;struct peer p=spawn(true,false);int alias=dup(p.backup);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_WRITE);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);door_receive_backup_status_t out={.drb_state=99};ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_receive_backup_query(alias,&out)==-1);ATF_REQUIRE(out.drb_state==99);close(alias);dispose(&p);}
ATF_TC_WITHOUT_HEAD(raw_readonly_query);ATF_TC_BODY(raw_readonly_query,tc){(void)tc;struct peer p=spawn(true,false);void *page=mmap(NULL,(size_t)getpagesize(),PROT_READ,MAP_ANON|MAP_PRIVATE,-1,0);ATF_REQUIRE(page!=MAP_FAILED);ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_RECEIVE_BACKUP_QUERY,p.backup,(long)(uintptr_t)page,0,0,0)==-1);state(p.backup,0);ATF_REQUIRE(munmap(page,(size_t)getpagesize())==0);dispose(&p);}
ATF_TC_WITHOUT_HEAD(owner_required);ATF_TC_BODY(owner_required,tc){(void)tc;struct peer p=spawn(true,false);ATF_REQUIRE_ERRNO(EPERM,door_receive_backup_create(p.service)==-1);dispose(&p);}
ATF_TC_WITHOUT_HEAD(single_registration_and_rearm);ATF_TC_BODY(single_registration_and_rearm,tc){(void)tc;int fd=door_receive_create_desc(0);ATF_REQUIRE(fd>=0);int backup=door_receive_backup_create(fd);ATF_REQUIRE(backup>=0);ATF_REQUIRE_ERRNO(EBUSY,door_receive_backup_create(fd)==-1);close(backup);backup=door_receive_backup_create(fd);ATF_REQUIRE(backup>=0);close(backup);stop(fd);}
static void echo(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){(void)cookie;(void)fds;(void)count;(void)door_return(data,size,NULL,0);}
ATF_TC_WITHOUT_HEAD(callback_rejected);ATF_TC_BODY(callback_rejected,tc){(void)tc;int fd=door_create(echo,NULL,0);ATF_REQUIRE(fd>=0);ATF_REQUIRE_ERRNO(EOPNOTSUPP,door_receive_backup_create(fd)==-1);stop(fd);}
ATF_TC_WITHOUT_HEAD(wrong_type_and_null_output);ATF_TC_BODY(wrong_type_and_null_output,tc){(void)tc;int fd=open("/dev/null",O_RDWR);ATF_REQUIRE(fd>=0);door_receive_backup_status_t out={.drb_state=99};ATF_REQUIRE_ERRNO(EINVAL,door_receive_backup_create(fd)==-1);ATF_REQUIRE_ERRNO(EINVAL,door_receive_backup_claim(fd)==-1);ATF_REQUIRE_ERRNO(EINVAL,door_receive_backup_query(fd,&out)==-1);ATF_REQUIRE(out.drb_state==99);ATF_REQUIRE_ERRNO(EINVAL,door_receive_backup_query(fd,NULL)==-1);close(fd);}

struct completion {unsigned calls;int status;};
static void completed(uint64_t id,int status,const void *data,size_t size,door_desc_t *fds,uint_t count,void *cookie){struct completion *c=cookie;(void)fds;ATF_REQUIRE(id&&++c->calls==1&&count==0);c->status=status;if(!status)ATF_REQUIRE(size==2&&!memcmp(data,"ok",2));}
static void collect(door_async_t *ctx,struct completion *c,int expected){while(!c->calls){struct pollfd p={.fd=door_async_poll_fd(ctx),.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);ATF_REQUIRE(door_async_dispatch(ctx,16)>=0);}ATF_REQUIRE(c->status==expected);ATF_REQUIRE(door_async_close(ctx)==0);}
static void queued(unsigned mode)
{
    struct peer p=spawn(mode!=5,false);door_async_t *ctx;ATF_REQUIRE(door_async_open_poll(p.service,4,&ctx)==0);struct completion done={0};uint64_t id;int extra=-1,ool=-1;door_desc_t inputs[2];
    if(mode==1){char data[4096];memset(data,0x5a,sizeof(data));ool=door_ool_create(data,sizeof(data));extra=open("/dev/null",O_RDONLY);ATF_REQUIRE(ool>=0&&extra>=0);inputs[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=ool};inputs[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=extra};}
    ATF_REQUIRE(door_async_submit_fds(ctx,"q",1,mode==1?inputs:NULL,mode==1?2:0,completed,&done,&id)==0);
    if(mode==1){close(ool);close(extra);ool=extra=-1;} /* Only the queued bundle retains these resources. */
    int detached=-1;if(mode==6){byte(p.socket,'d');get_files(p.socket,&detached,1);}
    leave(&p,false);state(p.backup,1);
    if(mode==2)ATF_REQUIRE(door_async_cancel(ctx,id)==0);
    int fd=claim(&p),reply;char data[8];door_desc_t descriptors[2];uint_t count;door_received_t request;
    if(mode==2){ATF_REQUIRE_ERRNO(EAGAIN,door_receive(fd,data,sizeof(data),&request,DOOR_RECEIVE_NONBLOCK)==-1);collect(ctx,&done,ECANCELED);}
    else if(mode==6){ATF_REQUIRE(door_reply_send(detached,0,"ok",2)==0);close(detached);collect(ctx,&done,0);}
    else {
        if(mode==3){ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(fd,data,0,&request,descriptors,2,&count,0)==-1);ATF_REQUIRE(request.dr_size==1);}
        if(mode==4){ATF_REQUIRE_ERRNO(EFAULT,door_receive_desc(fd,(void *)1,sizeof(data),&request,descriptors,2,&count,0)==-1);}
        ATF_REQUIRE(door_receive_desc(fd,data,sizeof(data),&request,descriptors,2,&count,0)==0&&request.dr_id==id&&request.dr_cred.dc_pid==getpid()&&request.dr_size==1&&data[0]=='q'&&count==(mode==1?2U:0U));reply=request.dr_reply_fd;ATF_REQUIRE(reply>=0);
        if(mode==1){ATF_REQUIRE((fcntl(descriptors[0].d_descriptor,F_GETFD)&FD_CLOEXEC)&&(fcntl(descriptors[1].d_descriptor,F_GETFD)&FD_CLOEXEC));door_ool_t view;ATF_REQUIRE(door_ool_map(descriptors[0].d_descriptor,&view)==0&&view.dol_size==4096&&((const unsigned char *)view.dol_addr)[0]==0x5a);ATF_REQUIRE(door_ool_release(&view)==0);close(descriptors[0].d_descriptor);close(descriptors[1].d_descriptor);}
        ATF_REQUIRE(door_reply_send(reply,0,"ok",2)==0);close(reply);collect(ctx,&done,0);
    }
    stop(fd);dispose(&p);
}
#define QUEUED(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;queued(mode);}
QUEUED(queued_async,0)
QUEUED(queued_ool_and_fd,1)
QUEUED(cancel_during_escrow,2)
QUEUED(receive_capacity_retry,3)
QUEUED(receive_copyout_retry,4)
QUEUED(data_only_queue,5)
QUEUED(detached_reply_survives,6)
ATF_TC_WITHOUT_HEAD(new_owner_exit_revokes);ATF_TC_BODY(new_owner_exit_revokes,tc){(void)tc;struct peer p=spawn(true,false);leave(&p,false);int watch=door_endpoint_watch(p.service);ATF_REQUIRE(watch>=0);pid_t worker=fork();ATF_REQUIRE(worker>=0);if(!worker){int fd=door_receive_backup_claim(p.backup);ATF_REQUIRE(fd>=0);_exit(0);}int status;ATF_REQUIRE(waitpid(worker,&status,0)==worker&&WIFEXITED(status)&&WEXITSTATUS(status)==0);state(p.backup,2);poll_state(watch,true);close(watch);dispose(&p);}
ATF_TC_WITHOUT_HEAD(recovered_receive_set);ATF_TC_BODY(recovered_receive_set,tc){(void)tc;struct peer p=spawn(true,false);leave(&p,false);int fd=claim(&p),set=door_receive_set_create(0);ATF_REQUIRE(set>=0&&door_receive_set_add(set,fd,99)==0);int once=door_send_once_create(p.service,0);ATF_REQUIRE(once>=0&&door_send_once_send(once,"q",1)==0);char data[8];door_received_t request;door_receive_set_source_t source;ATF_REQUIRE(door_receive_set_wait(set,data,sizeof(data),&request,&source,0)==0&&source.drss_cookie==99&&data[0]=='q'&&request.dr_reply_fd==-1);close(once);close(set);stop(fd);dispose(&p);}

struct sync_job {int fd,result,error;char q,buffer[8];door_arg_t arg;};
static void *sync_caller(void *cookie){struct sync_job *j=cookie;j->result=door_call(j->fd,&j->arg);j->error=errno;return NULL;}
ATF_TC_WITHOUT_HEAD(queued_sync);ATF_TC_BODY(queued_sync,tc)
{
    (void)tc;struct peer p=spawn(true,false);struct sync_job j={.fd=p.service,.q='q'};j.arg=(door_arg_t){.data_ptr=&j.q,.data_size=1,.rbuf=j.buffer,.rsize=sizeof(j.buffer)};pthread_t thread;ATF_REQUIRE(pthread_create(&thread,NULL,sync_caller,&j)==0);raw_wait_pending(p.service,1);leave(&p,false);int fd=claim(&p);char data[8];door_received_t r;ATF_REQUIRE(door_receive(fd,data,sizeof(data),&r,0)==0&&r.dr_cred.dc_pid==getpid()&&r.dr_size==1&&data[0]=='q');ATF_REQUIRE(door_reply_send(r.dr_reply_fd,0,"ok",2)==0);close(r.dr_reply_fd);ATF_REQUIRE(pthread_join(thread,NULL)==0);ATF_REQUIRE_MSG(j.result==0&&j.arg.data_size==2&&!memcmp(j.arg.data_ptr,"ok",2),"sync result=%d errno=%d",j.result,j.error);stop(fd);dispose(&p);
}
struct claim_job {int token,result,error;pthread_barrier_t *barrier;};
static void *claim_racer(void *cookie){struct claim_job *j=cookie;(void)pthread_barrier_wait(j->barrier);j->result=door_receive_backup_claim(j->token);j->error=errno;return NULL;}
ATF_TC_WITHOUT_HEAD(competing_alias_claims);ATF_TC_BODY(competing_alias_claims,tc)
{
    (void)tc;struct peer p=spawn(true,false);leave(&p,false);pthread_barrier_t barrier;ATF_REQUIRE(pthread_barrier_init(&barrier,NULL,3)==0);struct claim_job j[2]={{.token=p.backup,.barrier=&barrier},{.token=p.backup,.barrier=&barrier}};pthread_t threads[2];for(unsigned i=0;i<2;i++)ATF_REQUIRE(pthread_create(&threads[i],NULL,claim_racer,&j[i])==0);(void)pthread_barrier_wait(&barrier);for(unsigned i=0;i<2;i++)ATF_REQUIRE(pthread_join(threads[i],NULL)==0);ATF_REQUIRE((j[0].result>=0)!=(j[1].result>=0));unsigned winner=j[0].result>=0?0:1;ATF_REQUIRE(j[1-winner].error==EALREADY);stop(j[winner].result);ATF_REQUIRE(pthread_barrier_destroy(&barrier)==0);dispose(&p);
}
ATF_TC_WITHOUT_HEAD(rearm_after_recovery);ATF_TC_BODY(rearm_after_recovery,tc)
{
    (void)tc;struct peer p=spawn(true,false);leave(&p,false);int channels[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,channels)==0);pid_t worker=fork();ATF_REQUIRE(worker>=0);
    if(!worker){close(channels[0]);int fd=door_receive_backup_claim(p.backup);ATF_REQUIRE(fd>=0);int backup=door_receive_backup_create(fd);ATF_REQUIRE(backup>=0);int files[2]={fd,backup};send_files(channels[1],files,2);close(backup);byte(channels[1],'a');ATF_REQUIRE(take(channels[1])=='x');_exit(0);}
    close(channels[1]);int files[2];get_files(channels[0],files,2);ATF_REQUIRE(take(channels[0])=='a');state(p.backup,DOOR_RECEIVE_BACKUP_CLAIMED);state(files[1],DOOR_RECEIVE_BACKUP_WAITING);byte(channels[0],'x');int status;ATF_REQUIRE(waitpid(worker,&status,0)==worker&&WIFEXITED(status)&&WEXITSTATUS(status)==0);state(files[1],DOOR_RECEIVE_BACKUP_READY);int fd=door_receive_backup_claim(files[1]);ATF_REQUIRE(fd>=0);door_receive_backup_status_t final=state(files[1],DOOR_RECEIVE_BACKUP_CLAIMED);ATF_REQUIRE(final.drb_epoch==5);stop(fd);close(files[0]);close(files[1]);close(channels[0]);dispose(&p);
}
ATF_TC_WITHOUT_HEAD(create_emfile_rollback);ATF_TC_BODY(create_emfile_rollback,tc)
{
    (void)tc;alarm(30);int fd=door_receive_create_desc(0);ATF_REQUIRE(fd>=0);struct rlimit saved;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit limited=saved;limited.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limited)==0);int files[128];unsigned n=0;while(n<128){int v=open("/dev/null",O_RDONLY);if(v<0)break;files[n++]=v;}ATF_REQUIRE(n<128&&errno==EMFILE);ATF_REQUIRE_ERRNO(EMFILE,door_receive_backup_create(fd)==-1);while(n)close(files[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);int backup=door_receive_backup_create(fd);ATF_REQUIRE(backup>=0);state(backup,0);close(backup);stop(fd);
}
ATF_TC_WITHOUT_HEAD(event_right_required);ATF_TC_BODY(event_right_required,tc)
{
    (void)tc;struct peer p=spawn(true,false);cap_rights_t rights;cap_rights_init(&rights,CAP_FSTAT);int alias=dup(p.backup);ATF_REQUIRE(alias>=0&&cap_rights_limit(alias,&rights)==0);struct pollfd event={.fd=alias,.events=POLLIN};ATF_REQUIRE(poll(&event,1,0)==1&&(event.revents&POLLNVAL));close(alias);dispose(&p);
}
ATF_TC_WITHOUT_HEAD(service_authority_required);ATF_TC_BODY(service_authority_required,tc)
{
    (void)tc;int fd=door_receive_create_desc(0);ATF_REQUIRE(fd>=0);int alias=dup(fd);cap_rights_t rights;cap_rights_init(&rights,CAP_DOOR_CALL,CAP_FSTAT);ATF_REQUIRE(alias>=0&&cap_rights_limit(alias,&rights)==0);ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_receive_backup_create(alias)==-1);close(alias);stop(fd);
}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,waiting_and_early_claim);
    ATF_TP_ADD_TC(tp,owner_exit_ready);
    ATF_TP_ADD_TC(tp,owner_sigkill);
    ATF_TP_ADD_TC(tp,stable_identity_and_watch);
    ATF_TP_ADD_TC(tp,aliases_single_claim);
    ATF_TP_ADD_TC(tp,last_ready_close_revokes);
    ATF_TP_ADD_TC(tp,last_waiting_close_disarms);
    ATF_TP_ADD_TC(tp,explicit_revoke_is_terminal);
    ATF_TP_ADD_TC(tp,ordinary_claim_invalidates_backup);
    ATF_TP_ADD_TC(tp,old_offer_cannot_rescue);
    ATF_TP_ADD_TC(tp,kqueue_level);
    ATF_TP_ADD_TC(tp,kqueue_late);
    ATF_TP_ADD_TC(tp,claim_emfile_retry);
    ATF_TP_ADD_TC(tp,capsicum_snapshot);
    ATF_TP_ADD_TC(tp,claim_right_required);
    ATF_TP_ADD_TC(tp,query_right_required);
    ATF_TP_ADD_TC(tp,raw_readonly_query);
    ATF_TP_ADD_TC(tp,owner_required);
    ATF_TP_ADD_TC(tp,single_registration_and_rearm);
    ATF_TP_ADD_TC(tp,callback_rejected);
    ATF_TP_ADD_TC(tp,wrong_type_and_null_output);
    ATF_TP_ADD_TC(tp,new_owner_exit_revokes);
    ATF_TP_ADD_TC(tp,recovered_receive_set);
    ATF_TP_ADD_TC(tp,queued_async);
    ATF_TP_ADD_TC(tp,queued_ool_and_fd);
    ATF_TP_ADD_TC(tp,cancel_during_escrow);
    ATF_TP_ADD_TC(tp,receive_capacity_retry);
    ATF_TP_ADD_TC(tp,receive_copyout_retry);
    ATF_TP_ADD_TC(tp,data_only_queue);
    ATF_TP_ADD_TC(tp,detached_reply_survives);
    ATF_TP_ADD_TC(tp,queued_sync);
    ATF_TP_ADD_TC(tp,competing_alias_claims);
    ATF_TP_ADD_TC(tp,rearm_after_recovery);
    ATF_TP_ADD_TC(tp,create_emfile_rollback);
    ATF_TP_ADD_TC(tp,event_right_required);
    ATF_TP_ADD_TC(tp,service_authority_required);
    return atf_no_error();
}
