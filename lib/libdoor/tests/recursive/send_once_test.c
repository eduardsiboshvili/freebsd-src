/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static void
byte_recv(int fd)
{
    char c;
    ATF_REQUIRE(read(fd, &c, 1) == 1);
}

static void
send_fd(int socket, int fd)
{
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    char c = 'x';
    struct iovec iov = { .iov_base = &c, .iov_len = 1 };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes) };
    struct cmsghdr *cm;
    memset(&control, 0, sizeof(control));
    cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(fd));
    memcpy(CMSG_DATA(cm), &fd, sizeof(fd));
    ATF_REQUIRE(sendmsg(socket, &msg, 0) == 1);
}

static int
recv_fd(int socket)
{
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    char c;
    int fd;
    struct iovec iov = { .iov_base = &c, .iov_len = 1 };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes) };
    struct cmsghdr *cm;
    ATF_REQUIRE(recvmsg(socket, &msg, 0) == 1 && !(msg.msg_flags & MSG_CTRUNC));
    cm = CMSG_FIRSTHDR(&msg);
    ATF_REQUIRE(cm != NULL && cm->cmsg_level == SOL_SOCKET &&
        cm->cmsg_type == SCM_RIGHTS && cm->cmsg_len == CMSG_LEN(sizeof(fd)));
    memcpy(&fd, CMSG_DATA(cm), sizeof(fd));
    return (fd);
}

static void
wait_child(pid_t child)
{
    int status;
    ATF_REQUIRE(waitpid(child, &status, 0) == child);
    ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "child status=%d", status);
}


static int
endpoint(void)
{
    int fd = door_receive_create_desc(0);
    alarm(30);
    ATF_REQUIRE(fd >= 0);
    return (fd);
}

static int minted(int service, uint_t flags) {
    int fd = door_send_once_create(service, flags);
    ATF_REQUIRE_MSG(fd >= 0, "send-once create errno=%d", errno);
    ATF_REQUIRE((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
    return fd;
}
static void state(int fd, uint32_t expected) {
    door_send_once_info_t info;
    ATF_REQUIRE(door_send_once_info(fd, &info) == 0);
    ATF_REQUIRE(info.dsoi_state == expected && info.dsoi_endpoint_id != 0 && !info.dsoi_reserved);
}
static void message(int service, const char *expected, size_t size) {
    char data[64]; door_received_t request;
    ATF_REQUIRE(door_receive(service, data, sizeof(data), &request, DOOR_RECEIVE_NONBLOCK) == 0);
    ATF_REQUIRE(request.dr_reply_fd == -1 && request.dr_id != 0 && request.dr_size == size);
    ATF_REQUIRE(!memcmp(data, expected, size));
}
static void shutdown_service(int service) { ATF_REQUIRE(door_revoke(service) == 0); close(service); }
ATF_TC_WITHOUT_HEAD(single_and_alias);
ATF_TC_BODY(single_and_alias, tc) {
    int service=endpoint(), cap=minted(service,0), alias=dup(cap); (void)tc;
    state(alias,DOOR_SEND_ONCE_READY);
    ATF_REQUIRE(door_send_once_send(alias,"hello",5)==0);
    state(cap,DOOR_SEND_ONCE_SPENT);
    ATF_REQUIRE_ERRNO(EALREADY,door_send_once_send(cap,NULL,0)==-1);
    message(service,"hello",5);
    close(alias);close(cap);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(independent_mints);
ATF_TC_BODY(independent_mints, tc) {
    int service=endpoint(), a=minted(service,0), b=minted(service,0); (void)tc;
    ATF_REQUIRE(door_send_once_send(a,"a",1)==0);ATF_REQUIRE(door_send_once_send(b,"b",1)==0);
    message(service,"a",1);message(service,"b",1);close(a);close(b);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(data_fault_retry);
ATF_TC_BODY(data_fault_retry, tc) {
    int service=endpoint(), cap=minted(service,0); (void)tc;
    ATF_REQUIRE_ERRNO(EFAULT,door_send_once_send(cap,(void *)(uintptr_t)1,1)==-1);
    state(cap,DOOR_SEND_ONCE_READY);ATF_REQUIRE(door_send_once_send(cap,"ok",2)==0);
    message(service,"ok",2);close(cap);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(limits_preserve_move);
ATF_TC_BODY(limits_preserve_move, tc) {
    int service=endpoint(), cap=minted(service,0), fd=test_make_regular_fd(); (void)tc;
    door_desc_t desc={.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=fd};
    ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DESC_MAX,0)==0);
    ATF_REQUIRE_ERRNO(ENFILE,door_send_once_send_desc(cap,NULL,0,&desc,1)==-1);
    test_require_fd_valid(fd);state(cap,DOOR_SEND_ONCE_READY);
    ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DESC_MAX,4)==0);
    ATF_REQUIRE(door_send_once_send_desc(cap,NULL,0,&desc,1)==0);
    ATF_REQUIRE_ERRNO(EBADF,fcntl(fd,F_GETFD)==-1);
    door_received_t req;door_desc_t got;uint_t count;
    ATF_REQUIRE(door_receive_desc(service,NULL,0,&req,&got,1,&count,DOOR_RECEIVE_NONBLOCK)==0);
    ATF_REQUIRE(count==1 && req.dr_reply_fd==-1);close(got.d_descriptor);close(cap);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(partial_capture_retry);
ATF_TC_BODY(partial_capture_retry, tc) {
    int service=endpoint(),cap=minted(service,0),fd=test_make_regular_fd(); (void)tc;
    door_desc_t desc[2]={{.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=fd},
        {.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=1000000}};
    ATF_REQUIRE_ERRNO(EBADF,door_send_once_send_desc(cap,"x",1,desc,2)==-1);
    test_require_fd_valid(fd);state(cap,DOOR_SEND_ONCE_READY);
    ATF_REQUIRE(door_send_once_send_desc(cap,"x",1,desc,1)==0);
    ATF_REQUIRE_ERRNO(EBADF,fcntl(fd,F_GETFD)==-1);
    door_received_t req;door_desc_t got;uint_t count;char data;
    ATF_REQUIRE(door_receive_desc(service,&data,1,&req,&got,1,&count,0)==0);
    ATF_REQUIRE(count==1 && data=='x' && req.dr_reply_fd==-1);close(got.d_descriptor);close(cap);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(receive_retry_and_set);
ATF_TC_BODY(receive_retry_and_set, tc) {
    int service=endpoint(),cap=minted(service,0),set=door_receive_set_create(0); (void)tc;
    ATF_REQUIRE(set>=0 && door_receive_set_add(set,service,91)==0);
    ATF_REQUIRE(door_send_once_send(cap,"hello",5)==0);
    char data[8];door_received_t req;door_receive_set_source_t source;
    ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_set_wait(set,data,1,&req,&source,0)==-1);
    ATF_REQUIRE(req.dr_size==5 && req.dr_reply_fd==-1 && source.drss_cookie==91);
    ATF_REQUIRE_ERRNO(EFAULT,door_receive_set_wait(set,(void *)(uintptr_t)1,8,&req,&source,0)==-1);
    ATF_REQUIRE(door_receive_set_wait(set,data,sizeof(data),&req,&source,0)==0);
    ATF_REQUIRE(req.dr_reply_fd==-1 && req.dr_size==5 && source.drss_cookie==91 && !memcmp(data,"hello",5));
    state(cap,DOOR_SEND_ONCE_SPENT);close(set);close(cap);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(ool_and_fd);
ATF_TC_BODY(ool_and_fd, tc) {
    int service=endpoint(),cap=minted(service,0),fd=test_make_regular_fd(); (void)tc;
    char bytes[4096];memset(bytes,0x5a,sizeof(bytes));int ool=door_ool_create(bytes,sizeof(bytes));ATF_REQUIRE(ool>=0);
    door_desc_t desc[2]={{.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=ool},
        {.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=fd}}, got[2];
    ATF_REQUIRE(door_send_once_send_desc(cap,"m",1,desc,2)==0);close(ool);
    door_received_t req;uint_t count;char data;
    ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(service,&data,1,&req,got,1,&count,0)==-1);
    ATF_REQUIRE(count==2 && req.dr_reply_fd==-1);
    ATF_REQUIRE(door_receive_desc(service,&data,1,&req,got,2,&count,0)==0);
    ATF_REQUIRE(count==2 && req.dr_reply_fd==-1 && data=='m');
    door_ool_t view;ATF_REQUIRE(door_ool_map(got[0].d_descriptor,&view)==0);
    ATF_REQUIRE(view.dol_size==sizeof(bytes) && !memcmp(view.dol_addr,bytes,sizeof(bytes)));
    ATF_REQUIRE(door_ool_release(&view)==0);
    for(unsigned i=0;i<2;i++){ATF_REQUIRE((fcntl(got[i].d_descriptor,F_GETFD)&FD_CLOEXEC)!=0);close(got[i].d_descriptor);}
    close(cap);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(fork_single_winner);
ATF_TC_BODY(fork_single_winner, tc) {
    int service=endpoint(),cap=minted(service,0); (void)tc;pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){ATF_REQUIRE(door_send_once_send(cap,"child",5)==0);_exit(0);}wait_child(child);
    ATF_REQUIRE_ERRNO(EALREADY,door_send_once_send(cap,NULL,0)==-1);
    char data[8];door_received_t request;
    ATF_REQUIRE(door_receive(service,data,sizeof(data),&request,0)==0);
    ATF_REQUIRE(request.dr_reply_fd==-1 && request.dr_cred.dc_pid==child &&
        request.dr_size==5 && !memcmp(data,"child",5));
    close(cap);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(scm_transfer);
ATF_TC_BODY(scm_transfer, tc) {
    int service=endpoint(),cap=minted(service,0),sockets[2]; (void)tc;
    ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);send_fd(sockets[0],cap);
    int alias=recv_fd(sockets[1]);close(cap);
    ATF_REQUIRE(door_send_once_send(alias,"scm",3)==0);message(service,"scm",3);
    state(alias,DOOR_SEND_ONCE_SPENT);close(alias);close(sockets[0]);close(sockets[1]);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(doors_transfer);
ATF_TC_BODY(doors_transfer, tc) {
    int service=endpoint(),carrier=endpoint(),cap=minted(service,0),outer=minted(carrier,0); (void)tc;
    door_desc_t desc={.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=cap},got;door_received_t req;uint_t count;
    ATF_REQUIRE(door_send_once_send_desc(outer,NULL,0,&desc,1)==0);
    ATF_REQUIRE(door_receive_desc(carrier,NULL,0,&req,&got,1,&count,0)==0);
    ATF_REQUIRE(count==1 && req.dr_reply_fd==-1);ATF_REQUIRE(door_send_once_send(got.d_descriptor,"door",4)==0);
    message(service,"door",4);close(got.d_descriptor);close(outer);shutdown_service(carrier);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(last_service_close);
ATF_TC_BODY(last_service_close, tc) {
    int service=endpoint(),cap=minted(service,0); (void)tc;close(service);
    state(cap,DOOR_SEND_ONCE_DEAD);ATF_REQUIRE_ERRNO(EBADF,door_send_once_send(cap,NULL,0)==-1);close(cap);
}
ATF_TC_WITHOUT_HEAD(revoke_after_send);
ATF_TC_BODY(revoke_after_send, tc) {
    int service=endpoint(),a=minted(service,0),b=minted(service,0); (void)tc;
    ATF_REQUIRE(door_send_once_send(a,NULL,0)==0);ATF_REQUIRE(door_revoke(service)==0);
    state(a,DOOR_SEND_ONCE_SPENT);state(b,DOOR_SEND_ONCE_DEAD);
    ATF_REQUIRE_ERRNO(EALREADY,door_send_once_send(a,NULL,0)==-1);
    ATF_REQUIRE_ERRNO(EBADF,door_send_once_send(b,NULL,0)==-1);close(a);close(b);close(service);
}
ATF_TC_WITHOUT_HEAD(authority_and_capsicum);
ATF_TC_BODY(authority_and_capsicum, tc) {
    int service=endpoint(),cap=minted(service,0),client=door_client_export(service,0); (void)tc;
    ATF_REQUIRE(client>=0);ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_send_once_create(client,0)==-1);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_send_once_create(cap,0)==-1);
    cap_rights_t rights;cap_rights_init(&rights,CAP_DOOR_INFO);
    ATF_REQUIRE(cap_rights_limit(cap,&rights)==0);state(cap,DOOR_SEND_ONCE_READY);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_send_once_send(cap,NULL,0)==-1);
    pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){ATF_REQUIRE_ERRNO(EPERM,door_send_once_create(service,0)==-1);_exit(0);}wait_child(child);
    close(cap);close(client);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(no_pass_fork);
ATF_TC_BODY(no_pass_fork, tc) {
    int service=endpoint(),cap=minted(service,DOOR_SEND_ONCE_NO_PASS),sockets[2]; (void)tc;
    ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);
    union{struct cmsghdr align;char bytes[CMSG_SPACE(sizeof(int))];}control;
    char c='x';struct iovec iov={.iov_base=&c,.iov_len=1};
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
    memset(&control,0,sizeof(control));struct cmsghdr *cm=CMSG_FIRSTHDR(&msg);
    cm->cmsg_level=SOL_SOCKET;cm->cmsg_type=SCM_RIGHTS;cm->cmsg_len=CMSG_LEN(sizeof(cap));memcpy(CMSG_DATA(cm),&cap,sizeof(cap));
    ATF_REQUIRE_ERRNO(EOPNOTSUPP,sendmsg(sockets[0],&msg,0)==-1);
    pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){ATF_REQUIRE(door_send_once_send(cap,"np",2)==0);_exit(0);}wait_child(child);
    message(service,"np",2);state(cap,DOOR_SEND_ONCE_SPENT);close(cap);close(sockets[0]);close(sockets[1]);shutdown_service(service);
}
struct racer {int cap,result,error;atomic_int *go;};
static void *race_send(void *arg) {
    struct racer *r=arg;while(!atomic_load_explicit(r->go,memory_order_acquire)){}
    r->result=door_send_once_send(r->cap,"x",1);r->error=errno;return NULL;
}
ATF_TC_WITHOUT_HEAD(thread_single_winner);
ATF_TC_BODY(thread_single_winner, tc) {
    int service=endpoint(); (void)tc;
    for(unsigned run=0;run<32;run++) {
        int cap=minted(service,0);atomic_int go=0;struct racer racers[2]={{.cap=cap,.go=&go},{.cap=cap,.go=&go}};pthread_t threads[2];
        for(unsigned i=0;i<2;i++)ATF_REQUIRE(pthread_create(&threads[i],NULL,race_send,&racers[i])==0);
        atomic_store_explicit(&go,1,memory_order_release);unsigned winners=0;
        for(unsigned i=0;i<2;i++){ATF_REQUIRE(pthread_join(threads[i],NULL)==0);if(racers[i].result==0)winners++;else ATF_REQUIRE(racers[i].error==EALREADY||racers[i].error==EBUSY);}
        ATF_REQUIRE(winners==1);message(service,"x",1);close(cap);
    }shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(raw_validation);
ATF_TC_BODY(raw_validation, tc) {
    int service=endpoint(),cap=minted(service,0); (void)tc;
    struct door_ioc_send_once_send arg={.disos_version=DOOR_ABI_VERSION,.disos_flags=1};
    ATF_REQUIRE_ERRNO(EINVAL,__syscall((quad_t)SYS_door,DOOR_SC_SEND_ONCE_SEND,(long)cap,(long)(uintptr_t)&arg,0,0,0)==-1);
    arg.disos_flags=0;arg.disos_desc_count=DOOR_RECEIVE_MAX_DESC+1;
    ATF_REQUIRE_ERRNO(E2BIG,__syscall((quad_t)SYS_door,DOOR_SC_SEND_ONCE_SEND,(long)cap,(long)(uintptr_t)&arg,0,0,0)==-1);
    arg.disos_desc_count=0;arg.disos_data_ptr=1;arg.disos_data_size=1;
    ATF_REQUIRE_ERRNO(EFAULT,__syscall((quad_t)SYS_door,DOOR_SC_SEND_ONCE_SEND,(long)cap,(long)(uintptr_t)&arg,0,0,0)==-1);
    state(cap,DOOR_SEND_ONCE_READY);
    door_send_once_info_t info;memset(&info,0x5a,sizeof(info));door_send_once_info_t before=info;
    ATF_REQUIRE_ERRNO(ENOTTY,door_send_once_info(service,&info)==-1);ATF_REQUIRE(!memcmp(&before,&info,sizeof(info)));
    close(cap);shutdown_service(service);
}
static void callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count) {
    int fd=*(int *)cookie;(void)fds;if(count!=0||size!=1||data[0]!='c')_exit(41);
    if(write(fd,"c",1)!=1)_exit(42);
    (void)door_return(NULL,0,NULL,0);
}
ATF_TC_WITHOUT_HEAD(callback_endpoint);
ATF_TC_BODY(callback_endpoint, tc) {
    int p[2];(void)tc;alarm(30);ATF_REQUIRE(pipe(p)==0);
    int service=door_create(callback,&p[1],0);ATF_REQUIRE(service>=0);int cap=minted(service,0);
    ATF_REQUIRE(door_send_once_send(cap,"c",1)==0);struct pollfd pollfd={.fd=p[0],.events=POLLIN};
    ATF_REQUIRE(poll(&pollfd,1,5000)==1);byte_recv(p[0]);close(cap);shutdown_service(service);close(p[0]);close(p[1]);
}

ATF_TC_WITHOUT_HEAD(sender_exit);
ATF_TC_BODY(sender_exit, tc) {
    int service=endpoint(),cap=minted(service,0);(void)tc;
    pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){ATF_REQUIRE(door_send_once_send(cap,"exit",4)==0);_exit(0);}
    wait_child(child);message(service,"exit",4);state(cap,DOOR_SEND_ONCE_SPENT);
    close(cap);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(full_queue_retry);
ATF_TC_BODY(full_queue_retry, tc) {
    int service=endpoint(),cap=-1;unsigned accepted=0;(void)tc;
    for(;accepted<8192;accepted++) {
        cap=minted(service,0);
        if(door_send_once_send(cap,NULL,0)==-1){ATF_REQUIRE(errno==EAGAIN);break;}
        close(cap);cap=-1;
    }
    ATF_REQUIRE(cap>=0 && accepted>0 && accepted<8192);state(cap,DOOR_SEND_ONCE_READY);
    message(service,"",0);ATF_REQUIRE(door_send_once_send(cap,NULL,0)==0);
    state(cap,DOOR_SEND_ONCE_SPENT);close(cap);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(create_fd_limit_cleanup);
ATF_TC_BODY(create_fd_limit_cleanup, tc) {
    int service=endpoint();(void)tc;struct rlimit saved,limited;
    ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);limited=saved;
    if(limited.rlim_cur>64)limited.rlim_cur=64;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limited)==0);
    int held[64];unsigned n=0;
    while(n<64){int fd=open("/dev/null",O_RDONLY);if(fd==-1)break;held[n++]=fd;}
    ATF_REQUIRE_ERRNO(EMFILE,door_send_once_create(service,0)==-1);
    while(n)close(held[--n]);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);
    int cap=minted(service,0);ATF_REQUIRE(door_send_once_send(cap,NULL,0)==0);
    message(service,"",0);close(cap);shutdown_service(service);
}

ATF_TC_WITHOUT_HEAD(no_senders_exclusion);
ATF_TC_BODY(no_senders_exclusion, tc) {
    int service=endpoint(),watch=door_no_senders_watch(service);(void)tc;
    uint64_t before,after;door_no_senders_status_t status;
    ATF_REQUIRE(watch>=0 && door_client_issuance(service,&before)==0);
    int cap=minted(service,0);ATF_REQUIRE(door_send_once_send(cap,NULL,0)==0);
    ATF_REQUIRE(door_client_issuance(service,&after)==0 && after==before);
    ATF_REQUIRE(door_no_senders_status(watch,&status)==0 && status.dns_clients==0);
    message(service,"",0);close(cap);close(watch);shutdown_service(service);
}
ATF_TC_WITHOUT_HEAD(readonly_send_record);
ATF_TC_BODY(readonly_send_record, tc) {
    int service=endpoint(),cap=minted(service,0);(void)tc;size_t page=(size_t)getpagesize();
    struct door_ioc_send_once_send *arg=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_ANON|MAP_PRIVATE,-1,0);
    ATF_REQUIRE(arg!=MAP_FAILED);*arg=(struct door_ioc_send_once_send){.disos_version=DOOR_ABI_VERSION};
    ATF_REQUIRE(mprotect(arg,page,PROT_READ)==0);
    ATF_REQUIRE(__syscall((quad_t)SYS_door,DOOR_SC_SEND_ONCE_SEND,(long)cap,(long)(uintptr_t)arg,0,0,0)==0);
    state(cap,DOOR_SEND_ONCE_SPENT);message(service,"",0);
    ATF_REQUIRE(munmap(arg,page)==0);close(cap);shutdown_service(service);
}

ATF_TP_ADD_TCS(tp) {
    ATF_TP_ADD_TC(tp, single_and_alias);
    ATF_TP_ADD_TC(tp, independent_mints);
    ATF_TP_ADD_TC(tp, data_fault_retry);
    ATF_TP_ADD_TC(tp, limits_preserve_move);
    ATF_TP_ADD_TC(tp, partial_capture_retry);
    ATF_TP_ADD_TC(tp, receive_retry_and_set);
    ATF_TP_ADD_TC(tp, ool_and_fd);
    ATF_TP_ADD_TC(tp, fork_single_winner);
    ATF_TP_ADD_TC(tp, scm_transfer);
    ATF_TP_ADD_TC(tp, doors_transfer);
    ATF_TP_ADD_TC(tp, last_service_close);
    ATF_TP_ADD_TC(tp, revoke_after_send);
    ATF_TP_ADD_TC(tp, authority_and_capsicum);
    ATF_TP_ADD_TC(tp, no_pass_fork);
    ATF_TP_ADD_TC(tp, thread_single_winner);
    ATF_TP_ADD_TC(tp, raw_validation);
    ATF_TP_ADD_TC(tp, callback_endpoint);
    ATF_TP_ADD_TC(tp, sender_exit);
    ATF_TP_ADD_TC(tp, full_queue_retry);
    ATF_TP_ADD_TC(tp, create_fd_limit_cleanup);
    ATF_TP_ADD_TC(tp, no_senders_exclusion);
    ATF_TP_ADD_TC(tp, readonly_send_record);
    return atf_no_error();
}
