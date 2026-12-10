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
static int completion(void){int fd=(int)raw_op(DOOR_SC_CREATE,DOOR_ONEWAY|DOOR_PRIVATE|DOOR_NO_DEPLETION_CB,0,DOOR_CREATE_F_COMPLETION,0,0);ATF_REQUIRE(fd>=0);return fd;}
static int mint(int fd){int cap=door_send_once_create(fd,0);ATF_REQUIRE(cap>=0);return cap;}
static int watch(int fd,unsigned kind){int w=door_send_possible_watch(fd,kind);ATF_REQUIRE_MSG(w>=0,"watch errno=%d",errno);ATF_REQUIRE((fcntl(w,F_GETFD)&FD_CLOEXEC)!=0);return w;}
static void state(int fd,unsigned kind,unsigned expected){door_send_possible_status_t s;ATF_REQUIRE(door_send_possible_status(fd,&s)==0);ATF_REQUIRE_MSG(s.dsps_kind==kind&&s.dsps_state==expected&&s.dsps_error==(expected==2?EBADF:0)&&!s.dsps_reserved&&s.dsps_endpoint,"kind=%u state=%u expected=%u errno=%d",s.dsps_kind,s.dsps_state,expected,s.dsps_error);struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,0)==(expected?1:0));if(expected)ATF_REQUIRE(p.revents&POLLIN);if(expected==2)ATF_REQUIRE(p.revents&POLLHUP);}
static void ready(int fd){struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1&&(p.revents&POLLIN));}
static void stop(int fd,bool revoked){if(!revoked)ATF_REQUIRE(door_revoke(fd)==0);close(fd);}
static int send_message(int fd){int cap=mint(fd);int rc=door_send_once_send(cap,"q",1),error=errno;close(cap);errno=error;return rc;}
static unsigned fill(int fd){unsigned n;for(n=0;n<8192;n++){int rc=send_message(fd);if(rc==-1){ATF_REQUIRE(errno==EAGAIN);break;}}ATF_REQUIRE(n>0&&n<8192);return n;}
static void receive_one(int fd){char data;door_received_t r;ATF_REQUIRE(door_receive(fd,&data,1,&r,0)==0&&r.dr_size==1&&data=='q'&&r.dr_reply_fd==-1);}
static void byte(int fd){ATF_REQUIRE(write(fd,"x",1)==1);}
static void take_byte(int fd){struct pollfd p={.fd=fd,.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);char b;ATF_REQUIRE(read(fd,&b,1)==1);}
static void wait_ok(pid_t child){int s;ATF_REQUIRE(waitpid(child,&s,0)==child&&WIFEXITED(s)&&WEXITSTATUS(s)==0);}
static void pass_fd(int socket,int fd){char b='x';struct iovec iov={.iov_base=&b,.iov_len=1};union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(int))];} control;memset(&control,0,sizeof(control));struct msghdr m={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(fd));memcpy(CMSG_DATA(c),&fd,sizeof(fd));ATF_REQUIRE(sendmsg(socket,&m,0)==1);}
static int take_fd(int socket){char b;struct iovec iov={.iov_base=&b,.iov_len=1};union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(int))];} control;memset(&control,0,sizeof(control));struct msghdr m={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};ATF_REQUIRE(recvmsg(socket,&m,0)==1&&!(m.msg_flags&MSG_CTRUNC));struct cmsghdr *c=CMSG_FIRSTHDR(&m);ATF_REQUIRE(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(sizeof(int)));int fd;memcpy(&fd,CMSG_DATA(c),sizeof(fd));return fd;}

ATF_TC_WITHOUT_HEAD(immediate_request);ATF_TC_BODY(immediate_request,tc){(void)tc;int s=service(),w=watch(s,0);state(w,0,1);close(w);stop(s,false);}
ATF_TC_WITHOUT_HEAD(manual_receive_wakes);ATF_TC_BODY(manual_receive_wakes,tc){(void)tc;int s=service();fill(s);int w=watch(s,0);state(w,0,0);receive_one(s);ready(w);state(w,0,1);close(w);stop(s,false);}
ATF_TC_WITHOUT_HEAD(late_registration_after_eagain);ATF_TC_BODY(late_registration_after_eagain,tc){(void)tc;int s=service();fill(s);receive_one(s);int w=watch(s,0);state(w,0,1);close(w);stop(s,false);}
ATF_TC_WITHOUT_HEAD(sticky_after_refill);ATF_TC_BODY(sticky_after_refill,tc){(void)tc;int s=service();fill(s);int w=watch(s,0);receive_one(s);state(w,0,1);ATF_REQUIRE(send_message(s)==0);state(w,0,1);int next=watch(s,0);state(next,0,0);receive_one(s);state(next,0,1);close(next);close(w);stop(s,false);}
ATF_TC_WITHOUT_HEAD(hint_does_not_reserve);ATF_TC_BODY(hint_does_not_reserve,tc){(void)tc;int s=service();fill(s);int a=watch(s,0),b=watch(s,0);receive_one(s);state(a,0,1);state(b,0,1);ATF_REQUIRE(send_message(s)==0);ATF_REQUIRE_ERRNO(EAGAIN,send_message(s)==-1);state(a,0,1);state(b,0,1);close(a);close(b);stop(s,false);}
ATF_TC_WITHOUT_HEAD(receive_errors_preserve_waiting);ATF_TC_BODY(receive_errors_preserve_waiting,tc){(void)tc;int s=service();fill(s);int w=watch(s,0);door_received_t r;ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive(s,NULL,0,&r,0)==-1);state(w,0,0);ATF_REQUIRE_ERRNO(EFAULT,door_receive(s,(void *)1,1,&r,0)==-1);state(w,0,0);receive_one(s);state(w,0,1);close(w);stop(s,false);}
ATF_TC_WITHOUT_HEAD(revoke_before_ready);ATF_TC_BODY(revoke_before_ready,tc){(void)tc;int s=service();fill(s);int w=watch(s,0);ATF_REQUIRE(door_revoke(s)==0);state(w,0,2);close(w);stop(s,true);}
ATF_TC_WITHOUT_HEAD(ready_before_revoke);ATF_TC_BODY(ready_before_revoke,tc){(void)tc;int s=service(),w=watch(s,0);state(w,0,1);ATF_REQUIRE(door_revoke(s)==0);state(w,0,1);close(w);stop(s,true);}
ATF_TC_WITHOUT_HEAD(late_dead_registration);ATF_TC_BODY(late_dead_registration,tc){(void)tc;int s=service();ATF_REQUIRE(door_revoke(s)==0);int w=watch(s,0);state(w,0,2);close(w);stop(s,true);}
ATF_TC_WITHOUT_HEAD(observer_close_is_passive);ATF_TC_BODY(observer_close_is_passive,tc){(void)tc;int s=service();fill(s);int w=watch(s,0);close(w);ATF_REQUIRE_ERRNO(EAGAIN,send_message(s)==-1);w=watch(s,0);state(w,0,0);receive_one(s);state(w,0,1);close(w);stop(s,false);}
ATF_TC_WITHOUT_HEAD(watch_does_not_pin_service);ATF_TC_BODY(watch_does_not_pin_service,tc){(void)tc;int s=service();fill(s);int w=watch(s,0);close(s);ready(w);state(w,0,2);close(w);}
ATF_TC_WITHOUT_HEAD(send_once_source);ATF_TC_BODY(send_once_source,tc){(void)tc;int s=service();fill(s);int cap=mint(s),w=watch(cap,0);state(w,0,0);close(cap);state(w,0,0);receive_one(s);state(w,0,1);close(w);stop(s,false);}
ATF_TC_WITHOUT_HEAD(exported_client_source);ATF_TC_BODY(exported_client_source,tc){(void)tc;int s=service();fill(s);int client=door_client_export(s,0);ATF_REQUIRE(client>=0);int w=watch(client,0);close(client);state(w,0,0);receive_one(s);state(w,0,1);close(w);stop(s,false);}
ATF_TC_WITHOUT_HEAD(transferred_watch);ATF_TC_BODY(transferred_watch,tc){(void)tc;int s=service();fill(s);int w=watch(s,0),sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0);pass_fd(sockets[0],w);close(w);w=take_fd(sockets[1]);state(w,0,0);receive_one(s);state(w,0,1);close(w);close(sockets[0]);close(sockets[1]);stop(s,false);}
ATF_TC_WITHOUT_HEAD(owner_exit);ATF_TC_BODY(owner_exit,tc){(void)tc;alarm(30);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,sockets)==0);pid_t child=fork();ATF_REQUIRE(child>=0);if(child==0){close(sockets[0]);int s=service();fill(s);int w=watch(s,0);pass_fd(sockets[1],w);take_byte(sockets[1]);_exit(0);}close(sockets[1]);int w=take_fd(sockets[0]);state(w,0,0);byte(sockets[0]);wait_ok(child);ready(w);state(w,0,2);close(w);close(sockets[0]);}
static void kqueue_case(bool late){int s=service();fill(s);int w=watch(s,0),q=kqueue();ATF_REQUIRE(q>=0);if(late)receive_one(s);struct kevent e,c;struct timespec zero={0,0};EV_SET(&c,w,EVFILT_READ,EV_ADD,0,0,NULL);ATF_REQUIRE(kevent(q,&c,1,NULL,0,NULL)==0);if(!late){ATF_REQUIRE(kevent(q,NULL,0,&e,1,&zero)==0);receive_one(s);}for(unsigned n=0;n<3;n++)ATF_REQUIRE(kevent(q,NULL,0,&e,1,&zero)==1&&e.data==1&&!(e.flags&EV_EOF));state(w,0,1);close(w);close(q);stop(s,false);}
ATF_TC_WITHOUT_HEAD(kqueue_durable);ATF_TC_BODY(kqueue_durable,tc){(void)tc;kqueue_case(false);}
ATF_TC_WITHOUT_HEAD(kqueue_late_registration);ATF_TC_BODY(kqueue_late_registration,tc){(void)tc;kqueue_case(true);}
ATF_TC_WITHOUT_HEAD(rights_and_types);ATF_TC_BODY(rights_and_types,tc){(void)tc;int s=service(),alias=dup(s);ATF_REQUIRE(alias>=0);cap_rights_t r;cap_rights_init(&r,CAP_EVENT);ATF_REQUIRE(cap_rights_limit(alias,&r)==0);ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_send_possible_watch(alias,0)==-1);close(alias);alias=dup(s);ATF_REQUIRE(alias>=0);cap_rights_init(&r,CAP_DOOR_CALL);ATF_REQUIRE(cap_rights_limit(alias,&r)==0);ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_send_possible_watch(alias,0)==-1);close(alias);ATF_REQUIRE_ERRNO(EOPNOTSUPP,door_send_possible_watch(s,1)==-1);int w=watch(s,0),query=dup(w);ATF_REQUIRE(query>=0);cap_rights_init(&r,CAP_FSTAT);ATF_REQUIRE(cap_rights_limit(query,&r)==0);door_send_possible_status_t st;ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_send_possible_status(query,&st)==-1);close(query);ATF_REQUIRE_ERRNO(EINVAL,door_send_possible_status(s,&st)==-1);close(w);stop(s,false);}
ATF_TC_WITHOUT_HEAD(raw_validation);ATF_TC_BODY(raw_validation,tc){(void)tc;int s=service();for(unsigned n=0;n<8;n++){struct door_ioc_send_possible a={.disp_version=DOOR_ABI_VERSION,.disp_flags=DOOR_SEND_POSSIBLE_CREATE};if(n==0)a.disp_version++;if(n==1)a.disp_flags=2;if(n==2)a.disp_kind=2;if(n==3)a.disp_state=1;if(n==4)a.disp_error=1;if(n==5)a.disp_reserved=1;if(n==6)a.disp_endpoint=1;if(n==7){a.disp_flags=0;a.disp_kind=1;}ATF_REQUIRE_ERRNO(EINVAL,raw_op(DOOR_SC_SEND_POSSIBLE,s,(long)(uintptr_t)&a,0,0,0)==-1);}stop(s,false);}
ATF_TC_WITHOUT_HEAD(readonly_create_query_fault);ATF_TC_BODY(readonly_create_query_fault,tc){(void)tc;int s=service();size_t page=(size_t)getpagesize();void *p=mmap(NULL,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(p!=MAP_FAILED);struct door_ioc_send_possible *a=p,*b=(void *)((unsigned char *)p+page);*a=(struct door_ioc_send_possible){.disp_version=DOOR_ABI_VERSION,.disp_flags=DOOR_SEND_POSSIBLE_CREATE};*b=(struct door_ioc_send_possible){.disp_version=DOOR_ABI_VERSION};ATF_REQUIRE(mprotect(p,2*page,PROT_READ)==0);int w=(int)raw_op(DOOR_SC_SEND_POSSIBLE,s,(long)(uintptr_t)a,0,0,0);ATF_REQUIRE(w>=0);ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_SEND_POSSIBLE,w,(long)(uintptr_t)b,0,0,0)==-1);state(w,0,1);close(w);ATF_REQUIRE(munmap(p,2*page)==0);stop(s,false);}
ATF_TC_WITHOUT_HEAD(unchanged_outputs);ATF_TC_BODY(unchanged_outputs,tc){(void)tc;door_send_possible_status_t a={.dsps_state=33,.dsps_endpoint=44},before=a;ATF_REQUIRE_ERRNO(EINVAL,door_send_possible_status(-1,&a)==-1);ATF_REQUIRE(memcmp(&a,&before,sizeof(a))==0);ATF_REQUIRE_ERRNO(EINVAL,door_send_possible_watch(0,2)==-1);ATF_REQUIRE_ERRNO(EINVAL,door_send_possible_status(0,NULL)==-1);}
ATF_TC_WITHOUT_HEAD(fd_limit_cleanup);ATF_TC_BODY(fd_limit_cleanup,tc){(void)tc;int s=service();fill(s);int w=watch(s,0);struct rlimit old;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&old)==0);struct rlimit small=old;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);int fds[128];unsigned n=0;while(n<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;fds[n++]=f;}ATF_REQUIRE(n<128&&errno==EMFILE);int rc=door_send_possible_watch(s,0),error=errno;while(n)close(fds[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&old)==0);ATF_REQUIRE(rc==-1&&error==EMFILE);state(w,0,0);int next=watch(s,0);receive_one(s);state(w,0,1);state(next,0,1);close(w);close(next);stop(s,false);}
ATF_TC_WITHOUT_HEAD(completion_event_only_authority);ATF_TC_BODY(completion_event_only_authority,tc){(void)tc;int c=completion(),alias=dup(c);ATF_REQUIRE(alias>=0);cap_rights_t r;cap_rights_init(&r,CAP_EVENT);ATF_REQUIRE(cap_rights_limit(alias,&r)==0);int w=watch(alias,1);state(w,1,1);close(alias);close(w);stop(c,false);}
static void cancel(int s,int c,uint64_t id){ATF_REQUIRE(raw_op(DOOR_SC_ASYNC_CANCEL,s,c,(long)id,0,0)==0);}
ATF_TC_WITHOUT_HEAD(completion_budget_release);ATF_TC_BODY(completion_budget_release,tc){(void)tc;int s=service(),c=completion();for(unsigned n=0;n<256;n++)ATF_REQUIRE(raw_submit(s,c,n+1,NULL,0)==0);ATF_REQUIRE_ERRNO(EAGAIN,raw_submit(s,c,300,NULL,0)==-1);int w=watch(c,1);state(w,1,0);cancel(s,c,1);ready(w);state(w,1,1);ATF_REQUIRE(raw_submit(s,c,300,NULL,0)==0);state(w,1,1);int next=watch(c,1);state(next,1,0);cancel(s,c,2);ready(next);state(next,1,1);close(next);close(w);stop(s,false);stop(c,false);}
ATF_TC_WITHOUT_HEAD(cancel_pending_releases_request_slot);
ATF_TC_BODY(cancel_pending_releases_request_slot,tc)
{
    (void)tc;
    int s=service(),c=completion();
    unsigned queued=fill(s);
    ATF_REQUIRE(queued>99);
    receive_one(s);
    /* The queued send-once messages still own their generated IDs (including
     * 99). Use a distinct ID, not a value inside the filled queue's range. */
    ATF_REQUIRE_ERRNO(EEXIST,raw_submit(s,c,99,NULL,0)==-1);
    const uint64_t id=UINT64_MAX;
    int rc=(int)raw_submit(s,c,id,NULL,0),error=errno;
    ATF_REQUIRE_MSG(rc==0,"async submit id=%ju result=%d errno=%d",
        (uintmax_t)id,rc,error);
    int w=watch(s,DOOR_SEND_POSSIBLE_REQUEST);
    state(w,DOOR_SEND_POSSIBLE_REQUEST,DOOR_SEND_POSSIBLE_WAITING);
    cancel(s,c,id);
    ready(w);
    state(w,DOOR_SEND_POSSIBLE_REQUEST,DOOR_SEND_POSSIBLE_READY);
    close(w);
    stop(s,false);
    stop(c,false);
}
ATF_TC_WITHOUT_HEAD(completion_conversion_is_atomic);ATF_TC_BODY(completion_conversion_is_atomic,tc){(void)tc;int s=service(),c=completion();uint64_t id=1;for(unsigned batch=0;batch<16;batch++){uint64_t first=id;for(unsigned n=0;n<256;n++,id++)ATF_REQUIRE(raw_submit(s,c,id,NULL,0)==0);for(unsigned n=0;n<256;n++)cancel(s,c,first+n);raw_wait_pending(c,(batch+1)*256);}int w=watch(c,1);state(w,1,0);struct door_async_completion h;ATF_REQUIRE(read(c,&h,sizeof(h))==(ssize_t)sizeof(h));state(w,1,1);ATF_REQUIRE(raw_submit(s,c,9000,NULL,0)==0);int next=watch(c,1);state(next,1,0);cancel(s,c,9000);raw_wait_pending(c,4096);state(next,1,0);ATF_REQUIRE(read(c,&h,sizeof(h))==(ssize_t)sizeof(h));state(next,1,1);close(next);close(w);stop(s,false);stop(c,false);}
struct worker {int fd,ready[2],resume[2];bool resize;};
static void *worker(void *cookie){struct worker *w=cookie;ATF_REQUIRE(raw_op(DOOR_SC_BIND,w->fd,0,0,0,0)==0);char b;struct door_ioc_return_shm r;if(w->resize){raw_receive_init(&r,NULL,0);ATF_REQUIRE(raw_return_shm(&r)==0&&(r.dirs_return.dir_flags&DOOR_RETURN_F_NEED_BUFS));byte(w->ready[1]);take_byte(w->resume[0]);}raw_receive_init(&r,&b,1);ATF_REQUIRE(raw_return_shm(&r)==0&&r.dirs_return.dir_request_size==1&&b=='q');byte(w->ready[1]);ATF_REQUIRE(door_revoke(w->fd)==0);return NULL;}
static void
worker_case(bool resize)
{
    alarm(30);
    int s = raw_create(DOOR_ONEWAY), late = -1;
    unsigned n;
    for (n = 0; n < 8192; n++) {
        if (door_oneway(s, "q", 1) == -1) {
            ATF_REQUIRE(errno == EAGAIN);
            break;
        }
    }
    ATF_REQUIRE(n > 0 && n < 8192);
    int w = watch(s, DOOR_SEND_POSSIBLE_REQUEST);
    state(w, DOOR_SEND_POSSIBLE_REQUEST, DOOR_SEND_POSSIBLE_WAITING);
    struct worker r = {.fd = s, .resize = resize};
    ATF_REQUIRE(pipe(r.ready) == 0 && pipe(r.resume) == 0);
    pthread_t thread;
    ATF_REQUIRE(pthread_create(&thread, NULL, worker, &r) == 0);
    if (resize) {
        take_byte(r.ready[0]);
        /* NEED_BUFS requeued the request; no slot was released. The worker
         * stays parked until both existing and late watches are checked. */
        state(w, DOOR_SEND_POSSIBLE_REQUEST, DOOR_SEND_POSSIBLE_WAITING);
        late = watch(s, DOOR_SEND_POSSIBLE_REQUEST);
        state(late, DOOR_SEND_POSSIBLE_REQUEST, DOOR_SEND_POSSIBLE_WAITING);
        byte(r.resume[1]);
    }
    take_byte(r.ready[0]);
    ATF_REQUIRE(pthread_join(thread, NULL) == 0);
    state(w, DOOR_SEND_POSSIBLE_REQUEST, DOOR_SEND_POSSIBLE_READY);
    if (late >= 0) {
        state(late, DOOR_SEND_POSSIBLE_REQUEST, DOOR_SEND_POSSIBLE_READY);
        close(late);
    }
    close(w);
    close(r.ready[0]); close(r.ready[1]);
    close(r.resume[0]); close(r.resume[1]);
    stop(s, true);
}
ATF_TC_WITHOUT_HEAD(callback_dequeue_wakes);ATF_TC_BODY(callback_dequeue_wakes,tc){(void)tc;worker_case(false);}
ATF_TC_WITHOUT_HEAD(resize_requeue_does_not_fire);ATF_TC_BODY(resize_requeue_does_not_fire,tc){(void)tc;worker_case(true);}
struct race {int service,watch;atomic_bool go;bool revoke;};
static void *racer(void *p){struct race *r=p;while(!atomic_load_explicit(&r->go,memory_order_acquire))sched_yield();if(r->revoke)ATF_REQUIRE(door_revoke(r->service)==0);else receive_one(r->service);return NULL;}
static void race(bool revoke){alarm(30);for(unsigned n=0;n<8;n++){int s=service();fill(s);struct race r={.service=s,.revoke=revoke};atomic_init(&r.go,false);pthread_t t;ATF_REQUIRE(pthread_create(&t,NULL,racer,&r)==0);atomic_store_explicit(&r.go,true,memory_order_release);int w=watch(s,0);ATF_REQUIRE(pthread_join(t,NULL)==0);ready(w);state(w,0,revoke?2:1);close(w);stop(s,revoke);}}
ATF_TC_WITHOUT_HEAD(register_receive_race);ATF_TC_BODY(register_receive_race,tc){(void)tc;race(false);}
ATF_TC_WITHOUT_HEAD(register_revoke_race);ATF_TC_BODY(register_revoke_race,tc){(void)tc;race(true);}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp, immediate_request);
    ATF_TP_ADD_TC(tp, manual_receive_wakes);
    ATF_TP_ADD_TC(tp, late_registration_after_eagain);
    ATF_TP_ADD_TC(tp, sticky_after_refill);
    ATF_TP_ADD_TC(tp, hint_does_not_reserve);
    ATF_TP_ADD_TC(tp, receive_errors_preserve_waiting);
    ATF_TP_ADD_TC(tp, revoke_before_ready);
    ATF_TP_ADD_TC(tp, ready_before_revoke);
    ATF_TP_ADD_TC(tp, late_dead_registration);
    ATF_TP_ADD_TC(tp, observer_close_is_passive);
    ATF_TP_ADD_TC(tp, watch_does_not_pin_service);
    ATF_TP_ADD_TC(tp, send_once_source);
    ATF_TP_ADD_TC(tp, exported_client_source);
    ATF_TP_ADD_TC(tp, transferred_watch);
    ATF_TP_ADD_TC(tp, owner_exit);
    ATF_TP_ADD_TC(tp, kqueue_durable);
    ATF_TP_ADD_TC(tp, kqueue_late_registration);
    ATF_TP_ADD_TC(tp, rights_and_types);
    ATF_TP_ADD_TC(tp, raw_validation);
    ATF_TP_ADD_TC(tp, readonly_create_query_fault);
    ATF_TP_ADD_TC(tp, unchanged_outputs);
    ATF_TP_ADD_TC(tp, fd_limit_cleanup);
    ATF_TP_ADD_TC(tp, completion_event_only_authority);
    ATF_TP_ADD_TC(tp, completion_budget_release);
    ATF_TP_ADD_TC(tp, cancel_pending_releases_request_slot);
    ATF_TP_ADD_TC(tp, completion_conversion_is_atomic);
    ATF_TP_ADD_TC(tp, callback_dequeue_wakes);
    ATF_TP_ADD_TC(tp, resize_requeue_does_not_fire);
    ATF_TP_ADD_TC(tp, register_receive_race);
    ATF_TP_ADD_TC(tp, register_revoke_race);
    return atf_no_error();
}
