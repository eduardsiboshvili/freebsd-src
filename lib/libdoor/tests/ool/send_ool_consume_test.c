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
struct area { unsigned char *base, *data; size_t size, page; };
static struct area area(unsigned pages)
{
    struct area a = { .page = (size_t)getpagesize() };
    a.size = pages * a.page;
    a.base = mmap(NULL, a.size + 2*a.page, PROT_NONE, MAP_PRIVATE|MAP_ANON, -1, 0);
    ATF_REQUIRE(a.base != MAP_FAILED);
    a.data = a.base + a.page;
    ATF_REQUIRE(mmap(a.data, a.size, PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANON|MAP_FIXED, -1, 0) == a.data);
    memset(a.data, 0x73, a.size);
    return a;
}
static void destroy(struct area a)
{
    ATF_REQUIRE(munmap(a.base, a.size + 2*a.page) == 0);
}
static void wait_ok(pid_t child)
{
    int status;
    ATF_REQUIRE(waitpid(child, &status, 0) == child);
    ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0, "status=%d", status);
}
static void missing(void *address)
{
    pid_t child = fork(); int status;
    ATF_REQUIRE(child >= 0);
    if (child == 0) {
        struct rlimit limit = {0, 0};
        if (setrlimit(RLIMIT_CORE, &limit) != 0) _exit(21);
        volatile unsigned char byte = *(volatile unsigned char *)address;
        (void)byte; _exit(0);
    }
    ATF_REQUIRE(waitpid(child, &status, 0) == child);
    ATF_REQUIRE_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV,
        "source range remains readable: status=%d", status);
}
static void check(int fd, size_t size, unsigned char value)
{
    door_ool_t view;
    ATF_REQUIRE((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
    ATF_REQUIRE(door_ool_map(fd, &view) == 0 && view.dol_size == size);
    for (size_t i=0; i<size; i++) ATF_REQUIRE(((const unsigned char *)view.dol_addr)[i] == value);
    ATF_REQUIRE(door_ool_release(&view) == 0);
}

static int endpoint(void) {int fd=door_receive_create_desc(0);alarm(30);ATF_REQUIRE(fd>=0);return fd;}
static int minted(int service) {int fd=door_send_once_create(service,0);ATF_REQUIRE(fd>=0);return fd;}
static void state(int cap,uint32_t value) {door_send_once_info_t info;ATF_REQUIRE(door_send_once_info(cap,&info)==0 && info.dsoi_state==value);}
static void stop(int service,int cap) {ATF_REQUIRE(door_revoke(service)==0);close(cap);close(service);}
static int send_area(int cap,struct area a,const door_desc_t *extra,uint_t n) {
    return door_send_once_send_ool_consume(cap,"meta",4,a.data,a.size,extra,n);
}
static void receive_area_as(int service,size_t size,unsigned char value,pid_t caller) {
    door_received_t request;door_desc_t desc;uint_t count;char data[16];
    ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&request,&desc,1,&count,DOOR_RECEIVE_NONBLOCK)==0);
    ATF_REQUIRE(request.dr_reply_fd==-1 && request.dr_size==4 && count==1 && !memcmp(data,"meta",4));
    ATF_REQUIRE(request.dr_cred.dc_pid==caller);check(desc.d_descriptor,size,value);close(desc.d_descriptor);
}
static void receive_area(int service,size_t size,unsigned char value) {receive_area_as(service,size,value,getpid());}
ATF_TC_WITHOUT_HEAD(success);
ATF_TC_BODY(success,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(4);
    ATF_REQUIRE(send_area(cap,a,NULL,0)==0);state(cap,DOOR_SEND_ONCE_SPENT);missing(a.data);
    receive_area(service,a.size,0x73);destroy(a);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(receiver_retry);
ATF_TC_BODY(receiver_retry,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(4);
    ATF_REQUIRE(send_area(cap,a,NULL,0)==0);door_received_t req;door_desc_t fd;uint_t count;char data[16];
    ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(service,data,1,&req,&fd,1,&count,0)==-1);
    ATF_REQUIRE(req.dr_size==4 && count==1 && req.dr_reply_fd==-1);
    ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(service,data,sizeof(data),&req,NULL,0,&count,0)==-1);
    ATF_REQUIRE(count==1);
    ATF_REQUIRE_ERRNO(EFAULT,door_receive_desc(service,(void *)(uintptr_t)1,sizeof(data),&req,&fd,1,&count,0)==-1);
    missing(a.data);receive_area(service,a.size,0x73);state(cap,DOOR_SEND_ONCE_SPENT);destroy(a);stop(service,cap);
}
static void extra_case(bool move) {
    int service=endpoint(),cap=minted(service),file=test_make_regular_fd();struct area a=area(2);
    door_desc_t extra={.d_attributes=DOOR_DESCRIPTOR|(move?DOOR_RELEASE:0),.d_descriptor=file};
    ATF_REQUIRE(send_area(cap,a,&extra,1)==0);
    if(move)ATF_REQUIRE_ERRNO(EBADF,fcntl(file,F_GETFD)==-1);else test_require_fd_valid(file);
    door_received_t req;door_desc_t got[2];uint_t count;char data[8];
    ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&req,got,2,&count,0)==0 && count==2 && req.dr_reply_fd==-1);
    check(got[0].d_descriptor,a.size,0x73);ATF_REQUIRE(write(got[1].d_descriptor,"x",1)==1);
    close(got[0].d_descriptor);close(got[1].d_descriptor);if(!move)close(file);missing(a.data);destroy(a);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(extra_copy);ATF_TC_BODY(extra_copy,tc){(void)tc;extra_case(false);}
ATF_TC_WITHOUT_HEAD(extra_move);ATF_TC_BODY(extra_move,tc){(void)tc;extra_case(true);}
ATF_TC_WITHOUT_HEAD(partial_capture_preserves);
ATF_TC_BODY(partial_capture_preserves,tc) {
    (void)tc;int service=endpoint(),cap=minted(service),file=test_make_regular_fd();struct area a=area(2);
    door_desc_t extra[2]={{.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=file},
        {.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=1000000}};
    ATF_REQUIRE_ERRNO(EBADF,send_area(cap,a,extra,2)==-1);test_require_fd_valid(file);state(cap,DOOR_SEND_ONCE_READY);
    ATF_REQUIRE(a.data[0]==0x73);ATF_REQUIRE(send_area(cap,a,NULL,0)==0);receive_area(service,a.size,0x73);
    close(file);destroy(a);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(limits_preserve_and_retry);
ATF_TC_BODY(limits_preserve_and_retry,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(2);
    ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DESC_MAX,0)==0);
    ATF_REQUIRE_ERRNO(ENFILE,send_area(cap,a,NULL,0)==-1);state(cap,DOOR_SEND_ONCE_READY);ATF_REQUIRE(a.data[0]==0x73);
    ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DESC_MAX,2)==0);
    ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DATA_MAX,0)==0);
    ATF_REQUIRE_ERRNO(ENOBUFS,send_area(cap,a,NULL,0)==-1);state(cap,DOOR_SEND_ONCE_READY);memset(a.data,0x19,a.size);
    ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DATA_MAX,64)==0);
    ATF_REQUIRE(send_area(cap,a,NULL,0)==0);receive_area(service,a.size,0x19);destroy(a);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(refusal_preserves);
ATF_TC_BODY(refusal_preserves,tc) {
    (void)tc;int service=door_receive_create(0);ATF_REQUIRE(service>=0);int cap=minted(service);struct area a=area(2);
    ATF_REQUIRE_ERRNO(ENOTSUP,send_area(cap,a,NULL,0)==-1);ATF_REQUIRE(a.data[0]==0x73);state(cap,DOOR_SEND_ONCE_READY);
    destroy(a);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(metadata_fault_preserves);
ATF_TC_BODY(metadata_fault_preserves,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(2);
    ATF_REQUIRE_ERRNO(EFAULT,door_send_once_send_ool_consume(cap,(void *)(uintptr_t)1,4,a.data,a.size,NULL,0)==-1);
    ATF_REQUIRE(a.data[0]==0x73);state(cap,DOOR_SEND_ONCE_READY);
    ATF_REQUIRE(send_area(cap,a,NULL,0)==0);receive_area(service,a.size,0x73);destroy(a);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(ineligible_preserves);
ATF_TC_BODY(ineligible_preserves,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(2);
    ATF_REQUIRE_ERRNO(EINVAL,door_send_once_send_ool_consume(cap,NULL,0,a.data+1,a.page,NULL,0)==-1);
    ATF_REQUIRE(a.data[0]==0x73);state(cap,DOOR_SEND_ONCE_READY);
    ATF_REQUIRE(mprotect(a.data,a.size,PROT_NONE)==0);
    ATF_REQUIRE_ERRNO(ENOTSUP,send_area(cap,a,NULL,0)==-1);
    ATF_REQUIRE(mprotect(a.data,a.size,PROT_READ|PROT_WRITE)==0);ATF_REQUIRE(a.data[0]==0x73);
    ATF_REQUIRE(send_area(cap,a,NULL,0)==0);receive_area(service,a.size,0x73);destroy(a);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(dead_endpoint_preserves);
ATF_TC_BODY(dead_endpoint_preserves,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(2);ATF_REQUIRE(door_revoke(service)==0);
    ATF_REQUIRE_ERRNO(EBADF,send_area(cap,a,NULL,0)==-1);ATF_REQUIRE(a.data[0]==0x73);state(cap,DOOR_SEND_ONCE_DEAD);
    destroy(a);close(cap);close(service);
}
ATF_TC_WITHOUT_HEAD(empty_ool);
ATF_TC_BODY(empty_ool,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a={0};
    ATF_REQUIRE(send_area(cap,a,NULL,0)==0);receive_area(service,0,0);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(subrange);
ATF_TC_BODY(subrange,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(8),part=a;part.data+=2*a.page;part.size=3*a.page;
    ATF_REQUIRE(send_area(cap,part,NULL,0)==0);ATF_REQUIRE(a.data[0]==0x73 && a.data[5*a.page]==0x73);
    missing(part.data);memset(a.data,0x19,2*a.page);receive_area(service,part.size,0x73);destroy(a);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(sender_fd_limit);
ATF_TC_BODY(sender_fd_limit,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(2);struct rlimit saved,limit;
    ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);limit=saved;if(limit.rlim_cur>64)limit.rlim_cur=64;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limit)==0);int held[64];unsigned n=0;
    while(n<64){int fd=open("/dev/null",O_RDONLY);if(fd==-1)break;held[n++]=fd;}
    ATF_REQUIRE_MSG(send_area(cap,a,NULL,0)==0,"send under FD exhaustion errno=%d",errno);
    while(n)close(held[--n]);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);missing(a.data);receive_area(service,a.size,0x73);destroy(a);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(full_queue_preserves);
ATF_TC_BODY(full_queue_preserves,tc) {
    (void)tc;int service=endpoint();unsigned accepted=0;
    for(;accepted<8192;accepted++){int token=minted(service);int rc=door_send_once_send(token,NULL,0);int error=errno;close(token);if(rc==-1){ATF_REQUIRE(error==EAGAIN);break;}}
    ATF_REQUIRE(accepted>0 && accepted<8192);int cap=minted(service);struct area a=area(2);
    ATF_REQUIRE_ERRNO(EAGAIN,send_area(cap,a,NULL,0)==-1);ATF_REQUIRE(a.data[0]==0x73);state(cap,DOOR_SEND_ONCE_READY);
    door_received_t req;ATF_REQUIRE(door_receive(service,NULL,0,&req,0)==0 && req.dr_reply_fd==-1);
    ATF_REQUIRE(send_area(cap,a,NULL,0)==0);missing(a.data);state(cap,DOOR_SEND_ONCE_SPENT);destroy(a);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(capsicum_preserves);
ATF_TC_BODY(capsicum_preserves,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(2);cap_rights_t rights;
    cap_rights_init(&rights,CAP_DOOR_INFO);ATF_REQUIRE(cap_rights_limit(cap,&rights)==0);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE,send_area(cap,a,NULL,0)==-1);state(cap,DOOR_SEND_ONCE_READY);ATF_REQUIRE(a.data[0]==0x73);
    destroy(a);stop(service,cap);
}
struct racing {int cap,result,error;struct area source;atomic_int *go;};
static void *race_send(void *arg) {struct racing *r=arg;while(!atomic_load_explicit(r->go,memory_order_acquire)){}
    r->result=send_area(r->cap,r->source,NULL,0);r->error=errno;return NULL;}
ATF_TC_WITHOUT_HEAD(alias_race);
ATF_TC_BODY(alias_race,tc) {
    (void)tc;int service=endpoint(),cap=minted(service),alias=dup(cap);ATF_REQUIRE(alias>=0);struct area a=area(2);atomic_int go=0;
    struct racing r[2]={{.cap=cap,.source=a,.go=&go},{.cap=alias,.source=a,.go=&go}};pthread_t threads[2];
    for(unsigned i=0;i<2;i++)ATF_REQUIRE(pthread_create(&threads[i],NULL,race_send,&r[i])==0);
    atomic_store_explicit(&go,1,memory_order_release);unsigned winners=0;
    for(unsigned i=0;i<2;i++){ATF_REQUIRE(pthread_join(threads[i],NULL)==0);if(r[i].result==0)winners++;else ATF_REQUIRE(r[i].error==EBUSY||r[i].error==EALREADY);}
    ATF_REQUIRE(winners==1);missing(a.data);receive_area(service,a.size,0x73);close(alias);destroy(a);stop(service,cap);
}
static void callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count) {
    int pipefd=*(int *)cookie;
    if(count!=1||size!=4||memcmp(data,"meta",4))_exit(31);
    door_ool_t view;if(door_ool_map(fds[0].d_descriptor,&view)!=0)_exit(32);
    if(view.dol_size!=2*(size_t)getpagesize()||((const unsigned char *)view.dol_addr)[0]!=0x73)_exit(33);
    if(door_ool_release(&view)!=0)_exit(34);
    close(fds[0].d_descriptor);
    if(write(pipefd,"x",1)!=1)_exit(35);
    (void)door_return(NULL,0,NULL,0);
}
ATF_TC_WITHOUT_HEAD(callback_endpoint);
ATF_TC_BODY(callback_endpoint,tc) {
    (void)tc;alarm(30);int p[2];ATF_REQUIRE(pipe(p)==0);int service=door_create(callback,&p[1],0);ATF_REQUIRE(service>=0);
    int cap=minted(service);struct area a=area(2);ATF_REQUIRE(send_area(cap,a,NULL,0)==0);
    struct pollfd pollfd={.fd=p[0],.events=POLLIN};ATF_REQUIRE(poll(&pollfd,1,5000)==1);char byte;ATF_REQUIRE(read(p[0],&byte,1)==1);
    missing(a.data);destroy(a);stop(service,cap);close(p[0]);close(p[1]);
}
ATF_TC_WITHOUT_HEAD(raw_readonly_record);
ATF_TC_BODY(raw_readonly_record,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(2);
    struct door_ioc_send_once_ool *arg=mmap(NULL,a.page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(arg!=MAP_FAILED);
    *arg=(struct door_ioc_send_once_ool){.disoo_message={.disos_version=DOOR_ABI_VERSION,.disos_data_ptr=(uintptr_t)"meta",.disos_data_size=4},
        .disoo_source=(uintptr_t)a.data,.disoo_size=a.size};ATF_REQUIRE(mprotect(arg,a.page,PROT_READ)==0);
    ATF_REQUIRE(__syscall((quad_t)SYS_door,DOOR_SC_SEND_ONCE_OOL_CONSUME,(long)cap,(long)(uintptr_t)arg,0,0,0)==0);
    ATF_REQUIRE(munmap(arg,a.page)==0);missing(a.data);receive_area(service,a.size,0x73);destroy(a);stop(service,cap);
}


ATF_TC_WITHOUT_HEAD(sender_exit);
ATF_TC_BODY(sender_exit,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){struct area a=area(2);ATF_REQUIRE(send_area(cap,a,NULL,0)==0);destroy(a);_exit(0);}
    wait_ok(child);receive_area_as(service,2*(size_t)getpagesize(),0x73,child);state(cap,DOOR_SEND_ONCE_SPENT);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(vfork_preserves);
ATF_TC_BODY(vfork_preserves,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(2);
    struct door_ioc_send_once_ool arg={.disoo_message={.disos_version=DOOR_ABI_VERSION},.disoo_source=(uintptr_t)a.data,.disoo_size=a.size};
    pid_t child=vfork();
    if(child==0){long result=__syscall((quad_t)SYS_door,DOOR_SC_SEND_ONCE_OOL_CONSUME,(long)cap,(long)(uintptr_t)&arg,0,0,0);_exit(result==-1&&errno==EBUSY?0:23);}
    ATF_REQUIRE(child>=0);wait_ok(child);ATF_REQUIRE(a.data[0]==0x73);state(cap,DOOR_SEND_ONCE_READY);destroy(a);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(raw_record_in_source);
ATF_TC_BODY(raw_record_in_source,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(2);
    struct door_ioc_send_once_ool *arg=(void *)a.data;
    *arg=(struct door_ioc_send_once_ool){.disoo_message={.disos_version=DOOR_ABI_VERSION,.disos_data_ptr=(uintptr_t)"meta",.disos_data_size=4},.disoo_source=(uintptr_t)a.data,.disoo_size=a.size};
    ATF_REQUIRE(__syscall((quad_t)SYS_door,DOOR_SC_SEND_ONCE_OOL_CONSUME,(long)cap,(long)(uintptr_t)arg,0,0,0)==0);
    missing(a.data);door_received_t req;door_desc_t desc;uint_t count;char data[8];
    ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&req,&desc,1,&count,0)==0 && count==1 && req.dr_reply_fd==-1);
    door_ool_t view;ATF_REQUIRE(door_ool_map(desc.d_descriptor,&view)==0);
    const struct door_ioc_send_once_ool *saved=view.dol_addr;
    ATF_REQUIRE(saved->disoo_source==(uintptr_t)a.data && saved->disoo_size==a.size);
    ATF_REQUIRE(door_ool_release(&view)==0);close(desc.d_descriptor);destroy(a);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(private_view_version);
ATF_TC_BODY(private_view_version,tc) {
    (void)tc;int service=endpoint(),cap=minted(service);struct area a=area(2);
    int base=door_ool_create_flags(a.data,a.size,DOOR_OOL_CREATE_REQUIRE_COW);ATF_REQUIRE(base>=0);
    door_ool_private_t view;ATF_REQUIRE(door_ool_map_private(base,&view)==0);memset(view.dop_addr,0x19,view.dop_size);
    ATF_REQUIRE(door_send_once_send_ool_consume(cap,"meta",4,view.dop_addr,view.dop_size,NULL,0)==0);
    missing(view.dop_addr);close(view.dop_fd);check(base,a.size,0x73);receive_area(service,a.size,0x19);
    destroy(a);close(base);stop(service,cap);
}
struct revoke_race {int service,result;atomic_int *go;};
static void *revoke_send(void *arg) {struct revoke_race *r=arg;while(!atomic_load_explicit(r->go,memory_order_acquire)){}r->result=door_revoke(r->service);return NULL;}
ATF_TC_WITHOUT_HEAD(revoke_race);
ATF_TC_BODY(revoke_race,tc) {
    (void)tc;for(unsigned run=0;run<8;run++){
        int service=endpoint(),cap=minted(service);struct area a=area(2);atomic_int go=0;struct revoke_race r={.service=service,.go=&go};pthread_t thread;
        ATF_REQUIRE(pthread_create(&thread,NULL,revoke_send,&r)==0);atomic_store_explicit(&go,1,memory_order_release);
        int result=send_area(cap,a,NULL,0),error=errno;ATF_REQUIRE(pthread_join(thread,NULL)==0 && r.result==0);
        if(result==0){missing(a.data);state(cap,DOOR_SEND_ONCE_SPENT);}else{ATF_REQUIRE(error==EBADF && a.data[0]==0x73);state(cap,DOOR_SEND_ONCE_DEAD);}
        destroy(a);close(cap);close(service);
    }
}

struct forward_control {int pipefd,target;};
static void no_reply_forward(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count) {
    struct forward_control *control=cookie;if(count!=1)_exit(41);
    door_forward_resource_t resource={fds[0].d_descriptor,DOOR_FORWARD_RESOURCE_OOL};
    if(door_forward_resources(control->target,data,size,&resource,1)!=-1 || errno!=ENOTSUP)_exit(42);
    size_t length;if(door_ool_size(fds[0].d_descriptor,&length)!=0 || length!=2*(size_t)getpagesize())_exit(43);
    close(fds[0].d_descriptor);if(write(control->pipefd,"x",1)!=1)_exit(44);
    (void)door_return(NULL,0,NULL,0);
}
ATF_TC_WITHOUT_HEAD(no_reply_forward_rejected);
ATF_TC_BODY(no_reply_forward_rejected,tc) {
    (void)tc;alarm(30);int p[2];ATF_REQUIRE(pipe(p)==0);
    int backend=door_receive_create_desc(DOOR_ALLOW_FORWARD);ATF_REQUIRE(backend>=0);
    struct forward_control control={.pipefd=p[1],.target=backend};
    int service=door_create(no_reply_forward,&control,DOOR_ALLOW_FORWARD);ATF_REQUIRE(service>=0);
    int cap=minted(service);struct area a=area(2);ATF_REQUIRE(send_area(cap,a,NULL,0)==0);
    struct pollfd pollfd={.fd=p[0],.events=POLLIN};ATF_REQUIRE(poll(&pollfd,1,5000)==1);char byte;ATF_REQUIRE(read(p[0],&byte,1)==1);
    door_received_t req;ATF_REQUIRE_ERRNO(EAGAIN,door_receive(backend,NULL,0,&req,DOOR_RECEIVE_NONBLOCK)==-1);
    destroy(a);stop(service,cap);ATF_REQUIRE(door_revoke(backend)==0);close(backend);close(p[0]);close(p[1]);
}
ATF_TP_ADD_TCS(tp) {
    ATF_TP_ADD_TC(tp, success);
    ATF_TP_ADD_TC(tp, receiver_retry);
    ATF_TP_ADD_TC(tp, extra_copy);
    ATF_TP_ADD_TC(tp, extra_move);
    ATF_TP_ADD_TC(tp, partial_capture_preserves);
    ATF_TP_ADD_TC(tp, limits_preserve_and_retry);
    ATF_TP_ADD_TC(tp, refusal_preserves);
    ATF_TP_ADD_TC(tp, metadata_fault_preserves);
    ATF_TP_ADD_TC(tp, ineligible_preserves);
    ATF_TP_ADD_TC(tp, dead_endpoint_preserves);
    ATF_TP_ADD_TC(tp, empty_ool);
    ATF_TP_ADD_TC(tp, subrange);
    ATF_TP_ADD_TC(tp, sender_fd_limit);
    ATF_TP_ADD_TC(tp, full_queue_preserves);
    ATF_TP_ADD_TC(tp, capsicum_preserves);
    ATF_TP_ADD_TC(tp, alias_race);
    ATF_TP_ADD_TC(tp, callback_endpoint);
    ATF_TP_ADD_TC(tp, raw_readonly_record);
    ATF_TP_ADD_TC(tp, sender_exit);
    ATF_TP_ADD_TC(tp, vfork_preserves);
    ATF_TP_ADD_TC(tp, raw_record_in_source);
    ATF_TP_ADD_TC(tp, private_view_version);
    ATF_TP_ADD_TC(tp, revoke_race);
    ATF_TP_ADD_TC(tp, no_reply_forward_rejected);
    return atf_no_error();
}
