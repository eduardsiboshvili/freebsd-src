/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/filio.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void echo(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t n)
{
    (void)cookie;(void)fds;(void)n;(void)door_return(data,size,NULL,0);
}
static int factory(door_info_t *info,void *(*start)(void *),void *arg,void *cookie)
{
    (void)cookie;if(info->di_attributes&DOOR_DEPLETION_CB)return 0;
    pthread_t thread;int error=pthread_create(&thread,NULL,start,arg);
    if(error){errno=error;return -1;}(void)pthread_detach(thread);return 1;
}
static void ping(int fd)
{
    char q='q',buffer[8];door_arg_t a={.data_ptr=&q,.data_size=1,.rbuf=buffer,.rsize=sizeof(buffer)};
    ATF_REQUIRE_MSG(door_call(fd,&a)==0&&a.data_size==1&&a.data_ptr[0]=='q',"CALL errno=%d",errno);
}
static int service(unsigned kind)
{
    alarm(40);int fd=kind==2?door_xcreate(echo,NULL,0,factory,NULL,NULL,2):
        kind==1?door_create(echo,NULL,0):door_receive_create_desc(DOOR_ALLOW_FORWARD);
    ATF_REQUIRE(fd>=0);if(kind)ping(fd);return fd;
}
static door_cap_array_entry_t unpack(int array)
{
    door_cap_array_entry_t out;uint_t count;
    ATF_REQUIRE(door_cap_array_unpack(array,&out,1,&count)==0&&count==1);
    ATF_REQUIRE(out.dca_disposition==DOOR_CAP_MOVE_RECEIVE&&(fcntl(out.dca_fd,F_GETFD)&FD_CLOEXEC));
    return out;
}
static int claim(int token,unsigned kind)
{
    door_receive_backup_status_t status;ATF_REQUIRE(door_receive_backup_query(token,&status)==0&&status.drb_state==DOOR_RECEIVE_BACKUP_READY);
    int fd=kind?door_callback_backup_claim(token):door_receive_backup_claim(token);
    ATF_REQUIRE_MSG(fd>=0,"claim errno=%d",errno);
    if(kind)ATF_REQUIRE((kind==2?door_callback_xattach(fd,echo,NULL,factory,NULL,NULL,2):door_callback_attach(fd,echo,NULL))==0);
    return fd;
}
static void no_owner(int alias,unsigned kind)
{
    if(kind){door_shm_region_info_t info;ATF_REQUIRE_ERRNO(EPERM,door_shm_region_next(alias,0,&info)==-1);}
    else{door_received_t request;ATF_REQUIRE_ERRNO(EPERM,door_receive(alias,NULL,0,&request,DOOR_RECEIVE_NONBLOCK)==-1);}
}
static void stop(int fd){ATF_REQUIRE(door_revoke(fd)==0);close(fd);}
static void receive_probe(int fd)
{
    door_received_t request;ATF_REQUIRE(door_receive(fd,NULL,0,&request,0)==0&&request.dr_size==0&&request.dr_reply_fd==-1);
}
static void local(unsigned mode)
{
    unsigned kind=mode==1?1:mode==2?2:0;
    int source=service(kind),alias=dup(source);ATF_REQUIRE(alias>=0);
    int second=-1,backup=-1,offer=-1;unsigned count=1;
    door_cap_array_entry_t entries[2]={{source,DOOR_CAP_MOVE_RECEIVE},{-1,DOOR_CAP_MOVE_RECEIVE}},out[2];
    int expected=0;
    if(mode==3||mode==12){second=service(0);entries[1].dca_fd=second;count=2;}
    if(mode==4||mode==18){entries[1]=(door_cap_array_entry_t){alias,DOOR_CAP_MAKE_SEND};count=2;if(mode==18){door_cap_array_entry_t t=entries[0];entries[0]=entries[1];entries[1]=t;}}
    if(mode==9){cap_rights_t rights;cap_rights_init(&rights,CAP_DOOR_SERVICE);ATF_REQUIRE(cap_rights_limit(source,&rights)==0);expected=ENOTCAPABLE;}
    if(mode==10){entries[1]=(door_cap_array_entry_t){65535,DOOR_CAP_COPY_SEND};count=2;expected=EBADF;}
    if(mode==11){entries[1]=entries[0];count=2;expected=EINVAL;}
    if(mode==12){backup=door_receive_backup_create(second);ATF_REQUIRE(backup>=0);expected=EBUSY;}
    if(mode==13){entries[1]=(door_cap_array_entry_t){alias,DOOR_CAP_MOVE_RECEIVE};count=2;expected=EINVAL;}
    if(mode==14){backup=door_receive_backup_create(source);ATF_REQUIRE(backup>=0);expected=EBUSY;}
    if(mode==19){offer=door_receive_offer(source);ATF_REQUIRE(offer>=0);}
    uint64_t before=0;if(mode==20)ATF_REQUIRE(door_client_issuance(source,&before)==0);
    int probe=kind?-1:door_send_once_create(alias,0);if(!kind)ATF_REQUIRE(probe>=0);
    if(mode==22)ATF_REQUIRE(door_send_once_send(probe,NULL,0)==0);
    struct rlimit saved;int files[128];unsigned used=0;
    if(mode==15){ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);while(used<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;files[used++]=f;}ATF_REQUIRE(used<128&&errno==EMFILE);expected=EMFILE;}
    int array=door_cap_array_create(entries,count),error=errno;
    if(mode==15){while(used){close(files[--used]);}ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);}
    if(expected){
        ATF_REQUIRE_MSG(array==-1&&error==expected,"mode=%u result=%d errno=%d expected=%d",mode,array,error,expected);
        ATF_REQUIRE(fcntl(source,F_GETFD)>=0);if(backup>=0)close(backup);
        if(second>=0){stop(second);}
        if(probe>=0){close(probe);}
        if(mode==9){close(source);stop(alias);}else{close(alias);stop(source);}
        return;
    }
    ATF_REQUIRE_MSG(array>=0,"array errno=%d",error);
    ATF_REQUIRE_ERRNO(EBADF,fcntl(source,F_GETFD)==-1);no_owner(alias,kind);
    if(mode==6){close(array);ATF_REQUIRE_ERRNO(EBADF,door_send_once_send(probe,NULL,0)==-1);close(probe);close(alias);return;}
    uint_t actual;
    if(mode==8){ATF_REQUIRE_ERRNO(EMSGSIZE,door_cap_array_unpack(array,NULL,0,&actual)==-1);ATF_REQUIRE(actual==count);}
    if(mode==7)ATF_REQUIRE_ERRNO(EFAULT,door_cap_array_unpack(array,(void *)1,count,&actual)==-1);
    ATF_REQUIRE(door_cap_array_unpack(array,out,count,&actual)==0&&actual==count);
    unsigned receive_index=mode==18?1:0;int token=out[receive_index].dca_fd;
    if(mode==5){door_cap_array_entry_t again=unpack(array);close(again.dca_fd);}
    if(mode==16){cap_rights_t rights;cap_rights_init(&rights,CAP_FSTAT);int limited=dup(token);ATF_REQUIRE(limited>=0);ATF_REQUIRE(cap_rights_limit(limited,&rights)==0);ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_receive_backup_claim(limited)==-1);close(limited);}
    if(mode==17){ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);while(used<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;files[used++]=f;}ATF_REQUIRE(used<128&&errno==EMFILE);ATF_REQUIRE_ERRNO(EMFILE,door_receive_backup_claim(token)==-1);while(used){close(files[--used]);}ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);}
    if(mode==21){int q=dup(token);ATF_REQUIRE(q>=0);close(token);token=q;out[receive_index].dca_fd=q;close(array);array=-1;}
    int moved=claim(token,kind);
    ATF_REQUIRE_ERRNO(EALREADY,(kind?door_callback_backup_claim(token):door_receive_backup_claim(token))==-1);
    if(mode==19)ATF_REQUIRE_ERRNO(EALREADY,door_receive_claim(offer)==-1);
    if(mode==20){uint64_t issued;ATF_REQUIRE(door_client_issuance(moved,&issued)==0&&issued==before);}
    if(kind)ping(moved);
    else{if(mode!=22)ATF_REQUIRE(door_send_once_send(probe,NULL,0)==0);receive_probe(moved);}
    if(mode==3){int other=claim(out[1].dca_fd,0);stop(other);}
    if(mode==23){int next=door_receive_backup_create(moved);ATF_REQUIRE(next>=0);close(next);}
    for(unsigned n=0;n<count;n++)close(out[n].dca_fd);
    if(array>=0)close(array);
    if(offer>=0)close(offer);
    if(probe>=0)close(probe);
    close(alias);stop(moved);
}

struct call_job {int fd,result,error,admitted;bool array_call;door_arg_t arg;char reply[16];door_cap_array_entry_t entry;pthread_t thread;};
static void *call_thread(void *cookie)
{
    struct call_job *j=cookie;
    j->result=j->array_call?door_call_cap_array(j->fd,&j->arg,&j->entry,1,&j->admitted):door_call(j->fd,&j->arg);
    j->error=errno;return NULL;
}
static void start_call(struct call_job *j,int fd,int moving,bool array)
{
    memset(j,0,sizeof(*j));j->fd=fd;j->array_call=array;j->entry=(door_cap_array_entry_t){moving,DOOR_CAP_MOVE_RECEIVE};
    j->arg=(door_arg_t){.rbuf=j->reply,.rsize=sizeof(j->reply)};
    ATF_REQUIRE(pthread_create(&j->thread,NULL,call_thread,j)==0);
}
static void finish_call(struct call_job *j)
{
    ATF_REQUIRE(pthread_join(j->thread,NULL)==0);
    ATF_REQUIRE_MSG(j->result==0&&(!j->array_call||j->admitted),"CALL result=%d errno=%d admitted=%d",j->result,j->error,j->admitted);
}
static int receive_array(int fd,int *reply)
{
    door_desc_t descriptor;door_received_t request;uint_t count;
    ATF_REQUIRE(door_receive_desc(fd,NULL,0,&request,&descriptor,1,&count,0)==0&&count==1);
    *reply=request.dr_reply_fd;return descriptor.d_descriptor;
}
struct completion {unsigned calls;int status;};
static void complete(uint64_t id,int status,const void *data,size_t size,door_desc_t *fds,uint_t count,void *cookie)
{
    struct completion *r=cookie;(void)data;(void)fds;ATF_REQUIRE(id&&size==0&&count==0);r->calls++;r->status=status;
}
struct relay {int moving,backend;bool forward;atomic_int done;};
static void callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    struct relay *r=cookie;(void)data;(void)fds;ATF_REQUIRE(size==0&&count==0);
    door_cap_array_entry_t e={r->moving,DOOR_CAP_MOVE_RECEIVE};
    int rc=r->forward?door_forward_cap_array(r->backend,NULL,0,&e,1):door_return_cap_array(NULL,0,&e,1);
    ATF_REQUIRE_MSG(rc==0,"callback transfer errno=%d",errno);atomic_store(&r->done,1);
}
static void transport(unsigned mode)
{
    int source=service(0),alias=dup(source),target=service(0);ATF_REQUIRE(alias>=0);
    door_cap_array_entry_t e={source,DOOR_CAP_MOVE_RECEIVE};int array=-1,reply=-1,once=-1,relayfd=-1;
    struct call_job job;door_async_t *ctx=NULL;struct completion result={0};struct relay relay={.moving=source,.backend=target,.forward=mode==5};
    if(mode==0){once=door_send_once_create(target,0);ATF_REQUIRE(once>=0);ATF_REQUIRE(door_send_once_send_cap_array(once,NULL,0,&e,1)==0);array=receive_array(target,&reply);ATF_REQUIRE(reply==-1);}
    if(mode==1){start_call(&job,target,source,true);array=receive_array(target,&reply);ATF_REQUIRE(door_reply_send(reply,0,NULL,0)==0);close(reply);finish_call(&job);}
    if(mode==2){uint64_t id;ATF_REQUIRE(door_async_open_poll(target,4,&ctx)==0);ATF_REQUIRE(door_async_submit_cap_array(ctx,NULL,0,&e,1,complete,&result,&id)==0);array=receive_array(target,&reply);ATF_REQUIRE(door_reply_send(reply,0,NULL,0)==0);close(reply);while(!result.calls){ATF_REQUIRE(door_async_dispatch(ctx,16)>=0);if(!result.calls){struct pollfd p={.fd=door_async_poll_fd(ctx),.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);}}ATF_REQUIRE(result.calls==1&&result.status==0);ATF_REQUIRE(door_async_close(ctx)==0);}
    if(mode==3){start_call(&job,target,-1,false);door_received_t request;ATF_REQUIRE(door_receive(target,NULL,0,&request,0)==0);ATF_REQUIRE(door_reply_send_cap_array(request.dr_reply_fd,NULL,0,&e,1)==0);close(request.dr_reply_fd);finish_call(&job);ATF_REQUIRE(job.arg.desc_num==1);array=job.arg.desc_ptr[0].d_descriptor;free(job.arg.desc_ptr);}
    if(mode==4||mode==5){relayfd=door_create(callback,&relay,DOOR_ALLOW_FORWARD);ATF_REQUIRE(relayfd>=0);start_call(&job,relayfd,-1,false);if(mode==5){array=receive_array(target,&reply);ATF_REQUIRE(door_reply_send(reply,0,NULL,0)==0);close(reply);}finish_call(&job);if(mode==4){ATF_REQUIRE(job.arg.desc_num==1);array=job.arg.desc_ptr[0].d_descriptor;free(job.arg.desc_ptr);}for(unsigned n=0;n<10000&&!atomic_load(&relay.done);n++)usleep(1000);ATF_REQUIRE(atomic_load(&relay.done));}
    no_owner(alias,0);door_cap_array_entry_t received=unpack(array);int moved=claim(received.dca_fd,0);
    int probe=door_send_once_create(moved,0);ATF_REQUIRE(probe>=0&&door_send_once_send(probe,NULL,0)==0);receive_probe(moved);close(probe);
    close(received.dca_fd);close(array);if(once>=0)close(once);if(relayfd>=0)stop(relayfd);stop(target);close(alias);stop(moved);
}
static void pass_fd(int socket,int fd)
{
    char b='f';struct iovec io={.iov_base=&b,.iov_len=1};union{struct cmsghdr align;char data[CMSG_SPACE(sizeof(int))];}control;
    memset(&control,0,sizeof(control));struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.data,.msg_controllen=sizeof(control)};
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(fd));memcpy(CMSG_DATA(c),&fd,sizeof(fd));ATF_REQUIRE(sendmsg(socket,&m,0)==1);
}
static int get_fd(int socket)
{
    char b;struct iovec io={.iov_base=&b,.iov_len=1};union{struct cmsghdr align;char data[CMSG_SPACE(sizeof(int))];}control;
    memset(&control,0,sizeof(control));struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.data,.msg_controllen=sizeof(control)};
    ATF_REQUIRE(recvmsg(socket,&m,0)==1&&!(m.msg_flags&MSG_CTRUNC));struct cmsghdr *c=CMSG_FIRSTHDR(&m);int fd;
    ATF_REQUIRE(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(sizeof(fd)));memcpy(&fd,CMSG_DATA(c),sizeof(fd));return fd;
}
static void sender_exit(unsigned kind)
{
    alarm(40);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(!child){close(sockets[0]);int fd=service(kind);door_cap_array_entry_t e={fd,DOOR_CAP_MOVE_RECEIVE};int array=door_cap_array_create(&e,1);ATF_REQUIRE(array>=0);pass_fd(sockets[1],array);close(array);_exit(0);}
    close(sockets[1]);int array=get_fd(sockets[0]),status;ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    door_cap_array_entry_t e=unpack(array);int fd=claim(e.dca_fd,kind);if(kind)ping(fd);else{int probe=door_send_once_create(fd,0);ATF_REQUIRE(probe>=0&&door_send_once_send(probe,NULL,0)==0);receive_probe(fd);close(probe);}close(e.dca_fd);close(array);close(sockets[0]);stop(fd);
}
#define CASE(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;local(mode);}
CASE(manual,0)
CASE(callback,1)
CASE(xcreate,2)
CASE(multiple_sources,3)
CASE(mixed_make,4)
CASE(token_aliases,5)
CASE(discard_revokes,6)
CASE(unpack_fault_retry,7)
CASE(capacity_retry,8)
CASE(source_rights,9)
CASE(bad_fd_preserves,10)
CASE(duplicate_fd,11)
CASE(second_source_busy_preserves,12)
CASE(duplicate_endpoint_alias,13)
CASE(armed_backup_busy,14)
CASE(create_emfile_preserves,15)
CASE(claim_rights,16)
CASE(claim_emfile_retry,17)
CASE(make_before_receive,18)
CASE(old_offer_stale,19)
CASE(issuance_unchanged,20)
CASE(array_close_keeps_token,21)
CASE(queued_request,22)
CASE(rearm_backup,23)
ATF_TC_WITHOUT_HEAD(send_once);ATF_TC_BODY(send_once,tc){(void)tc;transport(0);}
ATF_TC_WITHOUT_HEAD(sync_call);ATF_TC_BODY(sync_call,tc){(void)tc;transport(1);}
ATF_TC_WITHOUT_HEAD(async_call);ATF_TC_BODY(async_call,tc){(void)tc;transport(2);}
ATF_TC_WITHOUT_HEAD(detached_reply);ATF_TC_BODY(detached_reply,tc){(void)tc;transport(3);}
ATF_TC_WITHOUT_HEAD(bound_return);ATF_TC_BODY(bound_return,tc){(void)tc;transport(4);}
ATF_TC_WITHOUT_HEAD(native_forward);ATF_TC_BODY(native_forward,tc){(void)tc;transport(5);}
ATF_TC_WITHOUT_HEAD(manual_sender_exit);ATF_TC_BODY(manual_sender_exit,tc){(void)tc;sender_exit(0);}
ATF_TC_WITHOUT_HEAD(callback_sender_exit);ATF_TC_BODY(callback_sender_exit,tc){(void)tc;sender_exit(1);}

ATF_TC_WITHOUT_HEAD(receive_endpoint_limit);
ATF_TC_BODY(receive_endpoint_limit,tc)
{
    (void)tc;int endpoints[DOOR_CAP_ARRAY_RECEIVE_ENDPOINTS_MAX+1];door_cap_array_entry_t entries[DOOR_CAP_ARRAY_RECEIVE_ENDPOINTS_MAX+1];
    for(unsigned n=0;n<DOOR_CAP_ARRAY_RECEIVE_ENDPOINTS_MAX+1;n++){endpoints[n]=service(0);entries[n]=(door_cap_array_entry_t){endpoints[n],DOOR_CAP_MOVE_RECEIVE};}
    ATF_REQUIRE_ERRNO(E2BIG,door_cap_array_create(entries,DOOR_CAP_ARRAY_RECEIVE_ENDPOINTS_MAX+1)==-1);
    for(unsigned n=0;n<DOOR_CAP_ARRAY_RECEIVE_ENDPOINTS_MAX+1;n++){door_received_t r;ATF_REQUIRE(fcntl(endpoints[n],F_GETFD)>=0);ATF_REQUIRE_ERRNO(EAGAIN,door_receive(endpoints[n],NULL,0,&r,DOOR_RECEIVE_NONBLOCK)==-1);stop(endpoints[n]);}
}
ATF_TC_WITHOUT_HEAD(self_transport_preserves);
ATF_TC_BODY(self_transport_preserves,tc)
{
    (void)tc;int fd=service(0),alias=dup(fd),once=door_send_once_create(fd,0);ATF_REQUIRE(alias>=0&&once>=0);
    door_cap_array_entry_t entries[2]={{alias,DOOR_CAP_MAKE_SEND},{fd,DOOR_CAP_MOVE_RECEIVE}};
    ATF_REQUIRE_ERRNO(EINVAL,door_send_once_send_cap_array(once,NULL,0,entries+1,1)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_send_once_send_cap_array(once,NULL,0,entries,2)==-1);
    ATF_REQUIRE(fcntl(fd,F_GETFD)>=0&&door_send_once_send(once,NULL,0)==0);receive_probe(fd);close(once);close(alias);stop(fd);
}
ATF_TC_WITHOUT_HEAD(admission_refusal_preserves);
ATF_TC_BODY(admission_refusal_preserves,tc)
{
    (void)tc;int source=service(0),target=door_receive_create(0);ATF_REQUIRE(target>=0);int once=door_send_once_create(target,0);ATF_REQUIRE(once>=0);
    door_cap_array_entry_t entry={source,DOOR_CAP_MOVE_RECEIVE};ATF_REQUIRE_ERRNO(ENOTSUP,door_send_once_send_cap_array(once,NULL,0,&entry,1)==-1);
    ATF_REQUIRE(fcntl(source,F_GETFD)>=0);int offer=door_receive_offer(source);ATF_REQUIRE(offer>=0);close(offer);ATF_REQUIRE(door_send_once_send(once,NULL,0)==0);receive_probe(target);close(once);stop(source);stop(target);
}
ATF_TC_WITHOUT_HEAD(discarded_message_revokes);
ATF_TC_BODY(discarded_message_revokes,tc)
{
    (void)tc;int source=service(0),alias=dup(source),target=service(0),once=door_send_once_create(target,0),probe=door_send_once_create(source,0);ATF_REQUIRE(alias>=0&&once>=0&&probe>=0);
    door_cap_array_entry_t entry={source,DOOR_CAP_MOVE_RECEIVE};ATF_REQUIRE(door_send_once_send_cap_array(once,NULL,0,&entry,1)==0);no_owner(alias,0);
    stop(target);ATF_REQUIRE_ERRNO(EBADF,door_send_once_send(probe,NULL,0)==-1);close(probe);close(once);close(alias);
}
ATF_TC_WITHOUT_HEAD(non_owner_preserves);
ATF_TC_BODY(non_owner_preserves,tc)
{
    (void)tc;int source=service(0);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(!child){door_cap_array_entry_t entry={source,DOOR_CAP_MOVE_RECEIVE};ATF_REQUIRE_ERRNO(EPERM,door_cap_array_create(&entry,1)==-1);_exit(0);}
    int status;ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    int probe=door_send_once_create(source,0);ATF_REQUIRE(probe>=0&&door_send_once_send(probe,NULL,0)==0);receive_probe(source);close(probe);stop(source);
}
ATF_TC_WITHOUT_HEAD(captured_service_policy);
ATF_TC_BODY(captured_service_policy,tc)
{
    (void)tc;int source=service(0),alias=dup(source),probe=door_send_once_create(source,0);ATF_REQUIRE(alias>=0&&probe>=0);
    cap_rights_t rights;cap_rights_init(&rights,CAP_DOOR_ADMIN,CAP_DOOR_SERVICE,CAP_EVENT,CAP_FSTAT);ATF_REQUIRE(cap_rights_limit(source,&rights)==0);
    door_cap_array_entry_t entry={source,DOOR_CAP_MOVE_RECEIVE};int array=door_cap_array_create(&entry,1);ATF_REQUIRE(array>=0);
    door_cap_array_entry_t received=unpack(array);int fd=claim(received.dca_fd,0);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_send_once_create(fd,0)==-1);
    ATF_REQUIRE(door_send_once_send(probe,NULL,0)==0);receive_probe(fd);close(probe);close(received.dca_fd);close(array);close(alias);stop(fd);
}


/* Token policy is independent from the saved service policy. INVARIANTS
 * validates fc_nioctls/fc_fcntls when finstall imports the token. */
static void
token_caps(bool limited)
{
    int source = service(0);
    cap_ioctl_t allowed = FIONREAD, got;
    uint32_t source_fcntls, token_fcntls;
    if (limited) {
        ATF_REQUIRE(cap_ioctls_limit(source, &allowed, 1) == 0);
        ATF_REQUIRE(cap_fcntls_limit(source, CAP_FCNTL_GETFL) == 0);
    }
    ssize_t source_ioctls = cap_ioctls_get(source, NULL, 0);
    ATF_REQUIRE(source_ioctls >= 0);
    ATF_REQUIRE(cap_fcntls_get(source, &source_fcntls) == 0);
    door_cap_array_entry_t entry = {source, DOOR_CAP_MOVE_RECEIVE};
    int array = door_cap_array_create(&entry, 1);
    ATF_REQUIRE(array >= 0);
    door_cap_array_entry_t received = unpack(array);
    cap_rights_t rights;
    ATF_REQUIRE(cap_rights_get(received.dca_fd, &rights) == 0);
    ATF_REQUIRE(!cap_rights_is_set(&rights, CAP_IOCTL));
    ATF_REQUIRE(!cap_rights_is_set(&rights, CAP_FCNTL));
    ATF_REQUIRE(cap_ioctls_get(received.dca_fd, NULL, 0) == 0);
    ATF_REQUIRE(cap_fcntls_get(received.dca_fd, &token_fcntls) == 0 && token_fcntls == 0);
    int fd = claim(received.dca_fd, 0);
    ATF_REQUIRE(cap_ioctls_get(fd, NULL, 0) == source_ioctls);
    ATF_REQUIRE(cap_fcntls_get(fd, &token_fcntls) == 0 && token_fcntls == source_fcntls);
    if (limited)
        ATF_REQUIRE(cap_ioctls_get(fd, &got, 1) == 1 && got == allowed);
    close(received.dca_fd);
    close(array);
    stop(fd);
}
ATF_TC_WITHOUT_HEAD(token_default_aux_rights);
ATF_TC_BODY(token_default_aux_rights,tc) { (void)tc; token_caps(false); }
ATF_TC_WITHOUT_HEAD(token_limited_aux_rights);
ATF_TC_BODY(token_limited_aux_rights,tc) { (void)tc; token_caps(true); }

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,manual);
    ATF_TP_ADD_TC(tp,callback);
    ATF_TP_ADD_TC(tp,xcreate);
    ATF_TP_ADD_TC(tp,multiple_sources);
    ATF_TP_ADD_TC(tp,mixed_make);
    ATF_TP_ADD_TC(tp,token_aliases);
    ATF_TP_ADD_TC(tp,discard_revokes);
    ATF_TP_ADD_TC(tp,unpack_fault_retry);
    ATF_TP_ADD_TC(tp,capacity_retry);
    ATF_TP_ADD_TC(tp,source_rights);
    ATF_TP_ADD_TC(tp,bad_fd_preserves);
    ATF_TP_ADD_TC(tp,duplicate_fd);
    ATF_TP_ADD_TC(tp,second_source_busy_preserves);
    ATF_TP_ADD_TC(tp,duplicate_endpoint_alias);
    ATF_TP_ADD_TC(tp,armed_backup_busy);
    ATF_TP_ADD_TC(tp,create_emfile_preserves);
    ATF_TP_ADD_TC(tp,claim_rights);
    ATF_TP_ADD_TC(tp,claim_emfile_retry);
    ATF_TP_ADD_TC(tp,make_before_receive);
    ATF_TP_ADD_TC(tp,old_offer_stale);
    ATF_TP_ADD_TC(tp,issuance_unchanged);
    ATF_TP_ADD_TC(tp,array_close_keeps_token);
    ATF_TP_ADD_TC(tp,queued_request);
    ATF_TP_ADD_TC(tp,rearm_backup);
    ATF_TP_ADD_TC(tp,send_once);
    ATF_TP_ADD_TC(tp,sync_call);
    ATF_TP_ADD_TC(tp,async_call);
    ATF_TP_ADD_TC(tp,detached_reply);
    ATF_TP_ADD_TC(tp,bound_return);
    ATF_TP_ADD_TC(tp,native_forward);
    ATF_TP_ADD_TC(tp,manual_sender_exit);
    ATF_TP_ADD_TC(tp,callback_sender_exit);
    ATF_TP_ADD_TC(tp,receive_endpoint_limit);
    ATF_TP_ADD_TC(tp,self_transport_preserves);
    ATF_TP_ADD_TC(tp,admission_refusal_preserves);
    ATF_TP_ADD_TC(tp,discarded_message_revokes);
    ATF_TP_ADD_TC(tp,non_owner_preserves);
    ATF_TP_ADD_TC(tp,captured_service_policy);
    ATF_TP_ADD_TC(tp,token_default_aux_rights);
    ATF_TP_ADD_TC(tp,token_limited_aux_rights);
    return atf_no_error();
}
