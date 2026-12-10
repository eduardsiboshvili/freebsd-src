/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int service(void){alarm(30);int fd=door_receive_create_desc(0);ATF_REQUIRE(fd>=0);return fd;}
static int mint(int fd){int cap=door_send_once_create(fd,0);ATF_REQUIRE(cap>=0);return cap;}
static int observe(int cap){int fd=door_send_once_watch(cap);ATF_REQUIRE_MSG(fd>=0,"watch errno=%d",errno);ATF_REQUIRE((fcntl(fd,F_GETFD)&FD_CLOEXEC)!=0);return fd;}
static void stop(int fd,bool revoked){if(!revoked)ATF_REQUIRE(door_revoke(fd)==0);close(fd);}
static void state(int fd,unsigned expected){
    door_send_once_watch_status_t status;ATF_REQUIRE(door_send_once_watch_status(fd,&status)==0);
    ATF_REQUIRE_MSG(status.dsow_state==expected,"state=%u expected=%u error=%d",status.dsow_state,expected,status.dsow_error);
    ATF_REQUIRE(status.dsow_endpoint!=0&&status.dsow_error==(expected==DOOR_SEND_ONCE_WATCH_UNUSED?ECONNRESET:expected==DOOR_SEND_ONCE_WATCH_DEAD?EBADF:0));
    struct pollfd p={.fd=fd,.events=POLLIN};int rc=poll(&p,1,0);ATF_REQUIRE(rc==(expected==DOOR_SEND_ONCE_WATCH_WAITING?0:1));
    if(expected!=DOOR_SEND_ONCE_WATCH_WAITING)ATF_REQUIRE((p.revents&POLLIN)!=0);
    if(expected==DOOR_SEND_ONCE_WATCH_UNUSED||expected==DOOR_SEND_ONCE_WATCH_DEAD)ATF_REQUIRE((p.revents&POLLHUP)!=0);
}
static void ready(int fd){struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1&&(p.revents&POLLIN));}
static void byte(int fd){ATF_REQUIRE(write(fd,"x",1)==1);}
static void take_byte(int fd){struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);char b;ATF_REQUIRE(read(fd,&b,1)==1);}
static void wait_ok(pid_t child){int status;ATF_REQUIRE(waitpid(child,&status,0)==child);ATF_REQUIRE_MSG(WIFEXITED(status)&&WEXITSTATUS(status)==0,"status=%d",status);}
static void pass_fd(int socket,int fd){
    char b='x';struct iovec iov={.iov_base=&b,.iov_len=1};union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(int))];} control;
    memset(&control,0,sizeof(control));struct msghdr message={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    struct cmsghdr *c=CMSG_FIRSTHDR(&message);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(fd));memcpy(CMSG_DATA(c),&fd,sizeof(fd));ATF_REQUIRE(sendmsg(socket,&message,0)==1);
}
static int take_fd(int socket){
    char b;struct iovec iov={.iov_base=&b,.iov_len=1};union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(int))];} control;
    memset(&control,0,sizeof(control));struct msghdr message={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    ATF_REQUIRE(recvmsg(socket,&message,0)==1&&!(message.msg_flags&MSG_CTRUNC));struct cmsghdr *c=CMSG_FIRSTHDR(&message);ATF_REQUIRE(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(sizeof(int)));int fd;memcpy(&fd,CMSG_DATA(c),sizeof(fd));return fd;
}

ATF_TC_WITHOUT_HEAD(last_alias_close);ATF_TC_BODY(last_alias_close,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap),alias=dup(cap);ATF_REQUIRE(alias>=0);door_send_once_info_t info;ATF_REQUIRE(door_send_once_info(cap,&info)==0);door_send_once_watch_status_t status;ATF_REQUIRE(door_send_once_watch_status(watch,&status)==0&&status.dsow_endpoint==info.dsoi_endpoint_id);
    close(cap);state(watch,0);close(alias);ready(watch);for(unsigned n=0;n<4;n++)state(watch,1);close(watch);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(success_suppresses_unused);ATF_TC_BODY(success_suppresses_unused,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap);ATF_REQUIRE(door_send_once_send(cap,"x",1)==0);state(watch,2);close(cap);state(watch,2);ATF_REQUIRE(door_revoke(s)==0);state(watch,2);close(watch);stop(s,true);
}
ATF_TC_WITHOUT_HEAD(failed_send_preserves_waiting);ATF_TC_BODY(failed_send_preserves_waiting,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap);ATF_REQUIRE_ERRNO(EFAULT,door_send_once_send(cap,(void *)1,1)==-1);state(watch,0);door_send_once_info_t info;ATF_REQUIRE(door_send_once_info(cap,&info)==0&&info.dsoi_state==DOOR_SEND_ONCE_READY);close(cap);state(watch,1);close(watch);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(descriptor_failure_preserves_waiting);ATF_TC_BODY(descriptor_failure_preserves_waiting,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap),payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);
    door_desc_t descriptors[2]={{.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=payload},{.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=65535}};
    ATF_REQUIRE_ERRNO(EBADF,door_send_once_send_desc(cap,NULL,0,descriptors,2)==-1);state(watch,0);ATF_REQUIRE(fcntl(payload,F_GETFD)>=0);close(cap);state(watch,1);ATF_REQUIRE(fcntl(payload,F_GETFD)>=0);close(payload);close(watch);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(revoke_before_close);ATF_TC_BODY(revoke_before_close,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap);ATF_REQUIRE(door_revoke(s)==0);state(watch,3);close(cap);state(watch,3);close(watch);stop(s,true);
}
ATF_TC_WITHOUT_HEAD(unused_before_revoke);ATF_TC_BODY(unused_before_revoke,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap);close(cap);state(watch,1);ATF_REQUIRE(door_revoke(s)==0);state(watch,1);close(watch);stop(s,true);
}
ATF_TC_WITHOUT_HEAD(late_sent_registration);ATF_TC_BODY(late_sent_registration,tc){
    (void)tc;int s=service(),cap=mint(s);ATF_REQUIRE(door_send_once_send(cap,NULL,0)==0);ATF_REQUIRE(door_revoke(s)==0);int watch=observe(cap);state(watch,2);close(cap);close(watch);stop(s,true);
}
ATF_TC_WITHOUT_HEAD(late_dead_registration);ATF_TC_BODY(late_dead_registration,tc){
    (void)tc;int s=service(),cap=mint(s);ATF_REQUIRE(door_revoke(s)==0);int watch=observe(cap);state(watch,3);close(cap);close(watch);stop(s,true);
}
ATF_TC_WITHOUT_HEAD(independent_rights_and_observers);ATF_TC_BODY(independent_rights_and_observers,tc){
    (void)tc;int s=service(),a=mint(s),b=mint(s),wa=observe(a),wa2=observe(a),wb=observe(b);ATF_REQUIRE(door_send_once_send(a,NULL,0)==0);state(wa,2);state(wa2,2);state(wb,0);close(b);state(wb,1);state(wa,2);close(a);close(wa);close(wa2);close(wb);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(observer_close_preserves_right);ATF_TC_BODY(observer_close_preserves_right,tc){
    (void)tc;int s=service(),cap=mint(s),a=observe(cap),b=observe(cap);close(a);state(b,0);ATF_REQUIRE(door_send_once_send(cap,NULL,0)==0);state(b,2);close(cap);close(b);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(watch_does_not_pin_service);ATF_TC_BODY(watch_does_not_pin_service,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap);close(s);ready(watch);state(watch,3);door_send_once_info_t info;ATF_REQUIRE(door_send_once_info(cap,&info)==0&&info.dsoi_state==DOOR_SEND_ONCE_DEAD);close(cap);state(watch,3);close(watch);
}
ATF_TC_WITHOUT_HEAD(fork_last_close);ATF_TC_BODY(fork_last_close,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap),release[2];ATF_REQUIRE(pipe(release)==0);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){close(release[1]);close(watch);take_byte(release[0]);close(cap);_exit(0);}close(release[0]);close(cap);state(watch,0);byte(release[1]);wait_ok(child);state(watch,1);close(release[1]);close(watch);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(holder_sigkill);ATF_TC_BODY(holder_sigkill,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap),started[2];ATF_REQUIRE(pipe(started)==0);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){close(started[0]);close(watch);byte(started[1]);for(;;)pause();}close(started[1]);take_byte(started[0]);close(cap);state(watch,0);ATF_REQUIRE(kill(child,SIGKILL)==0);int status;ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL);ready(watch);state(watch,1);close(started[0]);close(watch);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(inflight_scm_capability);ATF_TC_BODY(inflight_scm_capability,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap),sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0);pass_fd(sockets[0],cap);close(cap);state(watch,0);cap=take_fd(sockets[1]);state(watch,0);close(cap);state(watch,1);close(sockets[0]);close(sockets[1]);close(watch);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(discarded_scm_capability);ATF_TC_BODY(discarded_scm_capability,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap),sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0);pass_fd(sockets[0],cap);close(cap);state(watch,0);close(sockets[1]);close(sockets[0]);ready(watch);state(watch,1);close(watch);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(transferred_watch);ATF_TC_BODY(transferred_watch,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap),sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0);pass_fd(sockets[0],watch);close(watch);watch=take_fd(sockets[1]);state(watch,0);close(cap);state(watch,1);close(watch);close(sockets[0]);close(sockets[1]);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(owner_exit);ATF_TC_BODY(owner_exit,tc){
    (void)tc;alarm(30);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){close(sockets[0]);int s=service(),cap=mint(s),watch=observe(cap);pass_fd(sockets[1],cap);pass_fd(sockets[1],watch);take_byte(sockets[1]);_exit(0);}close(sockets[1]);int cap=take_fd(sockets[0]),watch=take_fd(sockets[0]);state(watch,0);byte(sockets[0]);wait_ok(child);ready(watch);state(watch,3);close(cap);state(watch,3);close(watch);close(sockets[0]);
}
static void kqueue_case(bool late){
    int s=service(),cap=mint(s),watch=observe(cap),q=kqueue();ATF_REQUIRE(q>=0);if(late)close(cap);
    struct kevent change,event;struct timespec zero={0,0};EV_SET(&change,watch,EVFILT_READ,EV_ADD,0,0,NULL);ATF_REQUIRE(kevent(q,&change,1,NULL,0,NULL)==0);
    if(!late){ATF_REQUIRE(kevent(q,NULL,0,&event,1,&zero)==0);close(cap);}
    for(unsigned n=0;n<3;n++)ATF_REQUIRE(kevent(q,NULL,0,&event,1,&zero)==1&&event.filter==EVFILT_READ&&event.ident==(uintptr_t)watch&&event.data==1&&(event.flags&EV_EOF));
    state(watch,1);close(watch);close(q);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(kqueue_durable);ATF_TC_BODY(kqueue_durable,tc){(void)tc;kqueue_case(false);}
ATF_TC_WITHOUT_HEAD(kqueue_late_registration);ATF_TC_BODY(kqueue_late_registration,tc){(void)tc;kqueue_case(true);}
ATF_TC_WITHOUT_HEAD(kqueue_alias_close);ATF_TC_BODY(kqueue_alias_close,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap),alias=dup(watch),q=kqueue();ATF_REQUIRE(alias>=0&&q>=0);struct kevent change,event;struct timespec zero={0,0};EV_SET(&change,watch,EVFILT_READ,EV_ADD,0,0,NULL);ATF_REQUIRE(kevent(q,&change,1,NULL,0,NULL)==0);close(watch);close(cap);state(alias,1);EV_SET(&change,alias,EVFILT_READ,EV_ADD,0,0,NULL);ATF_REQUIRE(kevent(q,&change,1,&event,1,&zero)==1&&event.data==1);close(alias);close(q);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(event_rights_and_types);ATF_TC_BODY(event_rights_and_types,tc){
    (void)tc;int s=service(),cap=mint(s),alias=dup(cap);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_DOOR_CALL);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_send_once_watch(alias)==-1);close(alias);
    alias=dup(cap);ATF_REQUIRE(alias>=0);cap_rights_init(&rights,CAP_EVENT);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);int watch=observe(alias);close(alias);int query=dup(watch);ATF_REQUIRE(query>=0);cap_rights_init(&rights,CAP_FSTAT);ATF_REQUIRE(cap_rights_limit(query,&rights)==0);door_send_once_watch_status_t status;ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_send_once_watch_status(query,&status)==-1);close(query);
    ATF_REQUIRE_ERRNO(ENOTTY,door_send_once_watch(s)==-1);ATF_REQUIRE_ERRNO(ENOTTY,door_send_once_watch(watch)==-1);ATF_REQUIRE_ERRNO(EINVAL,door_send_once_watch_status(cap,&status)==-1);close(cap);state(watch,1);close(watch);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(no_pass_observation);ATF_TC_BODY(no_pass_observation,tc){
    (void)tc;int s=service(),cap=door_send_once_create(s,DOOR_SEND_ONCE_NO_PASS);ATF_REQUIRE(cap>=0);int watch=observe(cap);close(cap);state(watch,1);close(watch);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(query_preserves_output);ATF_TC_BODY(query_preserves_output,tc){
    (void)tc;door_send_once_watch_status_t status={.dsow_state=77,.dsow_error=88,.dsow_endpoint=99},before=status;ATF_REQUIRE_ERRNO(EINVAL,door_send_once_watch_status(-1,&status)==-1);ATF_REQUIRE(memcmp(&status,&before,sizeof(status))==0);ATF_REQUIRE_ERRNO(EINVAL,door_send_once_watch_status(0,NULL)==-1);
}
ATF_TC_WITHOUT_HEAD(raw_validation);ATF_TC_BODY(raw_validation,tc){
    (void)tc;int s=service(),cap=mint(s);for(unsigned mode=0;mode<5;mode++){struct door_ioc_send_once_watch arg={.disow_version=DOOR_ABI_VERSION,.disow_flags=DOOR_SEND_ONCE_WATCH_CREATE};if(mode==0)arg.disow_version++;if(mode==1)arg.disow_flags=2;if(mode==2)arg.disow_state=1;if(mode==3)arg.disow_error=1;if(mode==4)arg.disow_endpoint=1;ATF_REQUIRE_ERRNO(EINVAL,raw_op(DOOR_SC_SEND_ONCE_WATCH,cap,(long)(uintptr_t)&arg,0,0,0)==-1);}int watch=observe(cap);state(watch,0);close(cap);state(watch,1);close(watch);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(readonly_create_and_query_fault);ATF_TC_BODY(readonly_create_and_query_fault,tc){
    (void)tc;int s=service(),cap=mint(s);size_t page=(size_t)getpagesize();void *memory=mmap(NULL,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(memory!=MAP_FAILED);struct door_ioc_send_once_watch *create=memory,*query=(void *)((unsigned char *)memory+page);*create=(struct door_ioc_send_once_watch){.disow_version=DOOR_ABI_VERSION,.disow_flags=DOOR_SEND_ONCE_WATCH_CREATE};*query=(struct door_ioc_send_once_watch){.disow_version=DOOR_ABI_VERSION};ATF_REQUIRE(mprotect(memory,2*page,PROT_READ)==0);
    int watch=(int)raw_op(DOOR_SC_SEND_ONCE_WATCH,cap,(long)(uintptr_t)create,0,0,0);ATF_REQUIRE(watch>=0);ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_SEND_ONCE_WATCH,watch,(long)(uintptr_t)query,0,0,0)==-1);state(watch,0);close(cap);state(watch,1);close(watch);ATF_REQUIRE(munmap(memory,2*page)==0);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(fd_limit_cleanup);ATF_TC_BODY(fd_limit_cleanup,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap);struct rlimit saved;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);int fds[128];unsigned count=0;while(count<128){int fd=open("/dev/null",O_RDONLY);if(fd<0)break;fds[count++]=fd;}ATF_REQUIRE(count<128&&errno==EMFILE);int rc=door_send_once_watch(cap),error=errno;while(count)close(fds[--count]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);ATF_REQUIRE_MSG(rc==-1&&error==EMFILE,"result=%d errno=%d",rc,error);state(watch,0);int other=observe(cap);close(cap);state(watch,1);state(other,1);close(other);close(watch);stop(s,false);
}
struct area {unsigned char *base,*data;size_t size,page;};
static struct area area(void){struct area a={.page=(size_t)getpagesize()};a.size=256*a.page;a.base=mmap(NULL,a.size+2*a.page,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(a.base!=MAP_FAILED);a.data=a.base+a.page;ATF_REQUIRE(mmap(a.data,a.size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON|MAP_FIXED,-1,0)==a.data);memset(a.data,0x73,a.size);return a;}
static void missing(void *address){pid_t child=fork();ATF_REQUIRE(child>=0);if(child==0){struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit)!=0)_exit(11);volatile unsigned char b=*(volatile unsigned char *)address;(void)b;_exit(0);}int status;ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFSIGNALED(status)&&WTERMSIG(status)==SIGSEGV);}
ATF_TC_WITHOUT_HEAD(ool_consume_sent);ATF_TC_BODY(ool_consume_sent,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap);struct area a=area();ATF_REQUIRE(door_send_once_send_ool_consume(cap,NULL,0,a.data,a.size,NULL,0)==0);state(watch,2);close(cap);state(watch,2);missing(a.data);ATF_REQUIRE(munmap(a.base,a.size+2*a.page)==0);close(watch);stop(s,false);
}
ATF_TC_WITHOUT_HEAD(ool_failure_preserves_waiting);ATF_TC_BODY(ool_failure_preserves_waiting,tc){
    (void)tc;int s=service(),cap=mint(s),watch=observe(cap);struct area a=area();ATF_REQUIRE_ERRNO(EINVAL,door_send_once_send_ool_consume(cap,NULL,0,a.data+1,a.size-1,NULL,0)==-1);state(watch,0);ATF_REQUIRE(a.data[0]==0x73);close(cap);state(watch,1);ATF_REQUIRE(munmap(a.base,a.size+2*a.page)==0);close(watch);stop(s,false);
}
struct race {atomic_bool go;int service,cap,result,error;unsigned mode;struct area source;};
static void *racer(void *cookie){struct race *r=cookie;while(!atomic_load_explicit(&r->go,memory_order_acquire))sched_yield();r->result=r->mode==0?door_send_once_send(r->cap,NULL,0):r->mode==1?close(r->cap):r->mode==2?door_send_once_watch(r->cap):door_send_once_send_ool_consume(r->cap,NULL,0,r->source.data,r->source.size,NULL,0);r->error=errno;return NULL;}
static void *revoker(void *cookie){struct race *r=cookie;while(!atomic_load_explicit(&r->go,memory_order_acquire))sched_yield();ATF_REQUIRE(door_revoke(r->service)==0);return NULL;}
static void *closer(void *cookie){struct race *r=cookie;while(!atomic_load_explicit(&r->go,memory_order_acquire))sched_yield();ATF_REQUIRE(close(r->cap)==0);return NULL;}
static void race(unsigned mode){
    alarm(30);for(unsigned n=0;n<(mode==3?16U:64U);n++){
        int s=service(),cap=mint(s),watch=mode==2?-1:observe(cap);struct race r={.service=s,.cap=cap,.mode=mode};atomic_init(&r.go,false);if(mode==3)r.source=area();pthread_t a,b;ATF_REQUIRE(pthread_create(&a,NULL,racer,&r)==0);ATF_REQUIRE(pthread_create(&b,NULL,mode==2?closer:revoker,&r)==0);atomic_store_explicit(&r.go,true,memory_order_release);ATF_REQUIRE(pthread_join(a,NULL)==0&&pthread_join(b,NULL)==0);
        if(mode==2){if(r.result>=0){watch=r.result;state(watch,1);close(watch);}else ATF_REQUIRE(r.error==EBADF);stop(s,false);continue;}
        if(mode==1){ATF_REQUIRE(r.result==0);door_send_once_watch_status_t status;ATF_REQUIRE(door_send_once_watch_status(watch,&status)==0);ATF_REQUIRE(status.dsow_state==1||status.dsow_state==3);state(watch,status.dsow_state);}
        else {ATF_REQUIRE_MSG(r.result==0||(r.result==-1&&r.error==EBADF),"result=%d errno=%d",r.result,r.error);state(watch,r.result==0?2:3);close(cap);state(watch,r.result==0?2:3);if(mode==3){if(r.result==0)missing(r.source.data);else ATF_REQUIRE(r.source.data[0]==0x73);ATF_REQUIRE(munmap(r.source.base,r.source.size+2*r.source.page)==0);}}
        close(watch);stop(s,true);
    }
}
ATF_TC_WITHOUT_HEAD(send_revoke_single_terminal);ATF_TC_BODY(send_revoke_single_terminal,tc){(void)tc;race(0);}
ATF_TC_WITHOUT_HEAD(close_revoke_single_terminal);ATF_TC_BODY(close_revoke_single_terminal,tc){(void)tc;race(1);}
ATF_TC_WITHOUT_HEAD(register_close_race);ATF_TC_BODY(register_close_race,tc){(void)tc;race(2);}
ATF_TC_WITHOUT_HEAD(consume_revoke_single_terminal);ATF_TC_BODY(consume_revoke_single_terminal,tc){(void)tc;race(3);}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp, descriptor_failure_preserves_waiting);
    ATF_TP_ADD_TC(tp, last_alias_close);
    ATF_TP_ADD_TC(tp, success_suppresses_unused);
    ATF_TP_ADD_TC(tp, failed_send_preserves_waiting);
    ATF_TP_ADD_TC(tp, revoke_before_close);
    ATF_TP_ADD_TC(tp, unused_before_revoke);
    ATF_TP_ADD_TC(tp, late_sent_registration);
    ATF_TP_ADD_TC(tp, late_dead_registration);
    ATF_TP_ADD_TC(tp, independent_rights_and_observers);
    ATF_TP_ADD_TC(tp, observer_close_preserves_right);
    ATF_TP_ADD_TC(tp, watch_does_not_pin_service);
    ATF_TP_ADD_TC(tp, fork_last_close);
    ATF_TP_ADD_TC(tp, holder_sigkill);
    ATF_TP_ADD_TC(tp, inflight_scm_capability);
    ATF_TP_ADD_TC(tp, discarded_scm_capability);
    ATF_TP_ADD_TC(tp, transferred_watch);
    ATF_TP_ADD_TC(tp, owner_exit);
    ATF_TP_ADD_TC(tp, kqueue_durable);
    ATF_TP_ADD_TC(tp, kqueue_late_registration);
    ATF_TP_ADD_TC(tp, kqueue_alias_close);
    ATF_TP_ADD_TC(tp, event_rights_and_types);
    ATF_TP_ADD_TC(tp, no_pass_observation);
    ATF_TP_ADD_TC(tp, query_preserves_output);
    ATF_TP_ADD_TC(tp, raw_validation);
    ATF_TP_ADD_TC(tp, readonly_create_and_query_fault);
    ATF_TP_ADD_TC(tp, fd_limit_cleanup);
    ATF_TP_ADD_TC(tp, ool_consume_sent);
    ATF_TP_ADD_TC(tp, ool_failure_preserves_waiting);
    ATF_TP_ADD_TC(tp, send_revoke_single_terminal);
    ATF_TP_ADD_TC(tp, close_revoke_single_terminal);
    ATF_TP_ADD_TC(tp, register_close_race);
    ATF_TP_ADD_TC(tp, consume_revoke_single_terminal);
    return atf_no_error();
}
