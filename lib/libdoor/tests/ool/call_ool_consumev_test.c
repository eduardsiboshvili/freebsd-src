/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/resource.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct area { unsigned char *base, *data; size_t size, page; };
static struct area
area(unsigned char value)
{
    struct area a = { .page = (size_t)getpagesize() };
    a.size = 2 * a.page;
    a.base = mmap(NULL, a.size + 2*a.page, PROT_NONE, MAP_PRIVATE|MAP_ANON, -1, 0);
    ATF_REQUIRE(a.base != MAP_FAILED);
    a.data = a.base + a.page;
    ATF_REQUIRE(mmap(a.data, a.size, PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANON|MAP_FIXED, -1, 0) == a.data);
    memset(a.data, value, a.size);
    return a;
}
static void destroy(struct area a) { ATF_REQUIRE(munmap(a.base,a.size+2*a.page)==0); }
static void missing(struct area a) { char vec[2]; ATF_REQUIRE_ERRNO(ENOMEM,mincore(a.data,a.size,vec)==-1); }
static int manual(void) { alarm(30); int fd=door_receive_create_desc(DOOR_ALLOW_FORWARD); ATF_REQUIRE(fd>=0); return fd; }
static void finish(int fd) { ATF_REQUIRE(door_revoke(fd)==0); close(fd); }
static void readable(int fd) { struct pollfd p={.fd=fd,.events=POLLIN}; ATF_REQUIRE(poll(&p,1,10000)==1&&(p.revents&POLLIN)); }
static void check_policy(int fd, size_t size, unsigned char value, bool cloexec)
{
    door_ool_t view;
    int flags=fcntl(fd,F_GETFD);
    ATF_REQUIRE(flags>=0);
    ATF_REQUIRE_MSG(((flags&FD_CLOEXEC)!=0)==cloexec,
        "fd=%d flags=%#x expected CLOEXEC=%d",fd,flags,cloexec);
    ATF_REQUIRE(door_ool_map(fd,&view)==0&&view.dol_size==size);
    for(size_t i=0;i<size;i++) { ATF_REQUIRE(((const unsigned char *)view.dol_addr)[i]==value); }
    ATF_REQUIRE(door_ool_release(&view)==0);
}
/* Manual receive and native-forward callbacks import CLOEXEC capabilities. */
static void check(int fd, size_t size, unsigned char value)
{
    check_policy(fd,size,value,true);
}

struct job {
    int service,result,error,consumed;
    uint_t count;
    struct area areas[16];
    door_ool_source_t sources[16];
    const door_ool_source_t *input;
    door_arg_t arg;
    char metadata[4],reply[16];
};
static void init(struct job *j,int service,uint_t count)
{
    memset(j,0,sizeof(*j)); j->service=service;j->count=count;j->input=j->sources;
    memcpy(j->metadata,"meta",4);
    j->arg=(door_arg_t){.data_ptr=j->metadata,.data_size=4,.rbuf=j->reply,.rsize=sizeof(j->reply)};
    for(uint_t i=0;i<count;i++) { j->areas[i]=area((unsigned char)(0x51+i));j->sources[i]=(door_ool_source_t){j->areas[i].data,j->areas[i].size}; }
}
static void cleanup(struct job *j) { for(uint_t i=0;i<j->count;i++) { destroy(j->areas[i]); } }
static void *caller(void *p)
{
    struct job *j=p;j->consumed=-9;errno=0;
    j->result=door_call_ool_consumev(j->service,&j->arg,j->input,j->count,&j->consumed);
    j->error=errno;return NULL;
}
static void joined(pthread_t t,struct job *j,int expected)
{
    ATF_REQUIRE(pthread_join(t,NULL)==0);
    ATF_REQUIRE_MSG(j->result==(expected? -1:0)&&j->consumed==1&&(!expected||j->error==expected),
        "result=%d errno=%d consumed=%d expected=%d",j->result,j->error,j->consumed,expected);
    if(!expected) { ATF_REQUIRE(j->arg.data_size==2&&!memcmp(j->arg.data_ptr,"ok",2)); }
}
/* mode: ordinary, receive capacity/data/FD fault, COPY/MOVE, metadata/vector
 * in source, mapped reply, maximum, zero sources, empty member, resource reply. */
static void success(unsigned mode)
{
    int service=manual();struct job j;init(&j,service,mode==9?16:mode==10?0:2);
    int payload=-1;door_desc_t extra;
    if(mode==4||mode==5) {
        payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);
        extra=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|(mode==5?DOOR_RELEASE:0),.d_descriptor=payload};
        j.arg.desc_ptr=&extra;j.arg.desc_num=1;
    }
    if(mode==6) { memcpy(j.areas[0].data,"meta",4);j.arg.data_ptr=(char *)j.areas[0].data; }
    if(mode==7) { memcpy(j.areas[0].data,j.sources,2*sizeof(j.sources[0]));j.input=(const void *)j.areas[0].data; }
    if(mode==8) { j.arg.rbuf=NULL;j.arg.rsize=0; }
    if(mode==11) { j.sources[1]=(door_ool_source_t){NULL,0}; }
    pthread_t t;ATF_REQUIRE(pthread_create(&t,NULL,caller,&j)==0);readable(service);
    for(uint_t i=0;i<j.count;i++) { if(j.sources[i].dos_size)missing(j.areas[i]); }
    /* Check MOVE before receive can recycle the original numerical FD. */
    if(mode==5) { ATF_REQUIRE_ERRNO(EBADF,fcntl(payload,F_GETFD)==-1); }
    if(mode==4) { ATF_REQUIRE(fcntl(payload,F_GETFD)>=0); }
    char data[16];door_received_t req;door_desc_t fds[17];uint_t count=0;
    if(mode==1) { ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(service,data,1,&req,fds,17,&count,0)==-1); }
    if(mode==2) { ATF_REQUIRE_ERRNO(EFAULT,door_receive_desc(service,(void *)1,sizeof(data),&req,fds,17,&count,0)==-1); }
    if(mode==3) {
        /* Public descriptors are filled by libdoor after kernel return. Use
         * the raw ABI to fault kernel copyout, keeping the request retryable. */
        struct door_ioc_receive_desc raw={
            .dird_receive={.direc_version=DOOR_ABI_VERSION,
                .direc_ptr=(uintptr_t)data,.direc_capacity=sizeof(data)},
            .dird_desc_ptr=1,.dird_capacity=17
        };
        ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_RECEIVE_DESC,service,
            (long)(uintptr_t)&raw,0,0,0)==-1);
        readable(service);
    }
    ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&req,fds,17,&count,0)==0);
    ATF_REQUIRE(count==j.count+(payload>=0)&&req.dr_size==4&&!memcmp(data,"meta",4));
    for(uint_t i=0;i<j.count;i++) {
        if(mode==6&&i==0) { door_ool_t view;ATF_REQUIRE(door_ool_map(fds[i].d_descriptor,&view)==0);ATF_REQUIRE(!memcmp(view.dol_addr,"meta",4));ATF_REQUIRE(door_ool_release(&view)==0); }
        else if(mode==7&&i==0) { door_ool_t view;ATF_REQUIRE(door_ool_map(fds[i].d_descriptor,&view)==0);ATF_REQUIRE(!memcmp(view.dol_addr,j.sources,2*sizeof(j.sources[0])));ATF_REQUIRE(door_ool_release(&view)==0); }
        else { check(fds[i].d_descriptor,j.sources[i].dos_size,(unsigned char)(0x51+i)); }
    }
    if(mode==12) { ATF_REQUIRE(door_reply_send_fds(req.dr_reply_fd,0,"ok",2,fds,1)==0); }
    else { ATF_REQUIRE(door_reply_send(req.dr_reply_fd,0,"ok",2)==0); }
    for(uint_t i=0;i<count;i++) { close(fds[i].d_descriptor); }
    close(req.dr_reply_fd);joined(t,&j,0);
    if(mode==12) { ATF_REQUIRE(j.arg.desc_num==1);check(j.arg.desc_ptr[0].d_descriptor,j.areas[0].size,0x51);close(j.arg.desc_ptr[0].d_descriptor); }
    free(j.arg.desc_ptr);
    if(mode==8) { ATF_REQUIRE(munmap(j.arg.rbuf,j.arg.rsize)==0); }
    if(mode==4)close(payload);
    cleanup(&j);finish(service);
}
static void reject(unsigned mode)
{
    int service=manual(),expected=EINVAL,payload=-1;struct job j;init(&j,service,2);
    door_desc_t extras[2];
    if(mode==0) { ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DESC_MAX,1)==0);expected=ENFILE; }
    if(mode==1) { j.arg.data_ptr=(char *)1;expected=EFAULT; }
    if(mode==2) { j.sources[1].dos_addr=(char *)j.sources[1].dos_addr+1;j.sources[1].dos_size--; }
    if(mode==3) { j.sources[1]=j.sources[0]; }
    if(mode==4) { ATF_REQUIRE(mprotect(j.areas[1].data,j.areas[1].size,PROT_NONE)==0);expected=ENOTSUP; }
    if(mode==5) { ATF_REQUIRE(door_revoke(service)==0);expected=EBADF; }
    if(mode==6) {
        payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);
        extras[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=payload};
        extras[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=65535};
        j.arg.desc_ptr=extras;j.arg.desc_num=2;expected=EBADF;
    }
    if(mode==7) { ATF_REQUIRE(mlock(j.areas[1].data,j.areas[1].size)==0);expected=ENOTSUP; }
    if(mode==8) { j.sources[1].dos_addr=(char *)j.sources[1].dos_addr+j.areas[1].page;j.sources[1].dos_size=j.areas[1].page;expected=ENOTSUP; }
    if(mode==9) { j.sources[0].dos_size=DOOR_OOL_MAX_SIZE;j.sources[1].dos_size=DOOR_OOL_MAX_SIZE;expected=EMSGSIZE; }
    caller(&j);
    ATF_REQUIRE_MSG(j.result==-1&&j.error==expected&&j.consumed==0,"mode=%u result=%d errno=%d expected=%d consumed=%d",mode,j.result,j.error,expected,j.consumed);
    if(mode==4) { ATF_REQUIRE(mprotect(j.areas[1].data,j.areas[1].size,PROT_READ|PROT_WRITE)==0); }
    if(mode==7) { ATF_REQUIRE(munlock(j.areas[1].data,j.areas[1].size)==0); }
    for(uint_t i=0;i<2;i++) { ATF_REQUIRE(j.areas[i].data[0]==0x51+i); }
    if(payload>=0) { ATF_REQUIRE(fcntl(payload,F_GETFD)>=0);close(payload); }
    cleanup(&j);if(mode==5)close(service);else finish(service);
}
static void signal_handler(int signo) { (void)signo; }
static void post(unsigned mode)
{
    int service=manual();struct job j;init(&j,service,2);
    struct sigaction action={.sa_handler=signal_handler},old;
    if(mode==0) { j.arg.rbuf=(char *)1; }
    if(mode==3) { sigemptyset(&action.sa_mask);ATF_REQUIRE(sigaction(SIGUSR1,&action,&old)==0); }
    pthread_t t;ATF_REQUIRE(pthread_create(&t,NULL,caller,&j)==0);
    char data[16];door_received_t req;door_desc_t fds[2];uint_t count;
    ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&req,fds,2,&count,0)==0&&count==2);
    for(uint_t i=0;i<2;i++) { close(fds[i].d_descriptor); }
    if(mode==1||mode==2) { ATF_REQUIRE(door_revoke(service)==0); }
    if(mode==0||mode==2) { ATF_REQUIRE(door_reply_send(req.dr_reply_fd,0,"ok",2)==0); }
    if(mode==3) { ATF_REQUIRE(pthread_kill(t,SIGUSR1)==0);joined(t,&j,EINTR);close(req.dr_reply_fd);ATF_REQUIRE(sigaction(SIGUSR1,&old,NULL)==0); }
    else { close(req.dr_reply_fd);joined(t,&j,mode==0?EFAULT:mode==1?ECONNRESET:0); }
    if(mode==2)free(j.arg.desc_ptr);
    cleanup(&j);if(mode==1||mode==2)close(service);else finish(service);
}
static void callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    bool cloexec=*(const bool *)cookie;
    if(count!=2||size!=4||memcmp(data,"meta",4))_exit(41);
    for(uint_t i=0;i<2;i++) { check_policy(fds[i].d_descriptor,2*(size_t)getpagesize(),(unsigned char)(0x51+i),cloexec);close(fds[i].d_descriptor); }
    char reply[]="ok";(void)door_return(reply,2,NULL,0);
}
static void relay(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    int target=*(int *)cookie;if(count!=2)_exit(42);
    door_forward_resource_t resources[2];
    for(uint_t i=0;i<2;i++) { resources[i]=(door_forward_resource_t){fds[i].d_descriptor,DOOR_FORWARD_RESOURCE_OOL}; }
    if(door_forward_resources(target,data,size,resources,2)!=0)_exit(43);
    for(uint_t i=0;i<2;i++) { close(fds[i].d_descriptor); }
}
static void callback_case(unsigned mode)
{
    bool cloexec=mode==1; /* Ordinary callback CALL retains legacy FD flags. */
    alarm(30);int backend=door_create(callback,&cloexec,mode==2?DOOR_ONEWAY:DOOR_ALLOW_FORWARD);ATF_REQUIRE(backend>=0);
    int first=-1,second=-1,service=backend;
    if(mode==1) { second=door_create(relay,&backend,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);first=door_create(relay,&second,DOOR_ALLOW_FORWARD);ATF_REQUIRE(first>=0);service=first; }
    struct job j;init(&j,service,2);caller(&j);
    if(mode==2) { ATF_REQUIRE(j.result==-1&&j.error==EOPNOTSUPP&&j.consumed==0); }
    else { ATF_REQUIRE_MSG(j.result==0&&j.consumed==1,"errno=%d",j.error);for(uint_t i=0;i<2;i++) { missing(j.areas[i]); }free(j.arg.desc_ptr); }
    cleanup(&j);if(first>=0)finish(first);if(second>=0)finish(second);finish(backend);
}
static void validation(void)
{
    int service=manual(),consumed=-1;struct job j;init(&j,service,2);
    ATF_REQUIRE_ERRNO(EINVAL,door_call_ool_consumev(service,&j.arg,j.sources,2,NULL)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_call_ool_consumev(service,NULL,j.sources,2,&consumed)==-1);ATF_REQUIRE(consumed==0);
    ATF_REQUIRE_ERRNO(E2BIG,door_call_ool_consumev(service,&j.arg,j.sources,17,&consumed)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_call_ool_consumev(service,&j.arg,NULL,2,&consumed)==-1);
    int *inside=(void *)j.areas[1].data;
    ATF_REQUIRE_ERRNO(EINVAL,door_call_ool_consumev(service,&j.arg,j.sources,2,inside)==-1);
    ATF_REQUIRE(j.areas[0].data[0]==0x51&&j.areas[1].data[0]==0x52);
    cleanup(&j);finish(service);
}
static void full(void)
{
    int service=manual();unsigned queued=0;
    for(;;) { int cap=door_send_once_create(service,0);ATF_REQUIRE(cap>=0);int result=door_send_once_send(cap,NULL,0),error=errno;close(cap);if(result==-1) { ATF_REQUIRE(error==EAGAIN);break; }ATF_REQUIRE(++queued<=8192); }
    struct job j;init(&j,service,2);caller(&j);ATF_REQUIRE(j.result==-1&&j.error==EAGAIN&&j.consumed==0);
    ATF_REQUIRE(j.areas[0].data[0]==0x51&&j.areas[1].data[0]==0x52);cleanup(&j);finish(service);
}
struct raw_job { int service; struct door_ioc_call_oolv *arg; long result; int error; };
static void *raw_caller(void *p)
{
    struct raw_job *j=p;errno=0;j->result=raw_op(DOOR_SC_CALL_OOL_CONSUMEV,j->service,(long)(uintptr_t)j->arg,0,0,0);j->error=errno;return NULL;
}
static void raw_record(bool inside)
{
    int service=manual();struct job j;init(&j,service,2);
    struct door_ool_range ranges[2];for(uint_t i=0;i<2;i++) { ranges[i]=(struct door_ool_range){(uintptr_t)j.sources[i].dos_addr,j.sources[i].dos_size}; }
    struct door_ioc_call_oolv *arg=inside?(void *)j.areas[0].data:mmap(NULL,j.areas[0].page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(arg!=MAP_FAILED);
    *arg=(struct door_ioc_call_oolv){.dicov_call={.dic_version=DOOR_ABI_VERSION,.dic_send_fd=-1,.dic_recv_fd=-1,.dic_reply_ptr=(uintptr_t)j.reply,.dic_reply_size=sizeof(j.reply)},.dicov_ranges=(uintptr_t)ranges,.dicov_count=2};
    if(!inside) { ATF_REQUIRE(mprotect(arg,j.areas[0].page,PROT_READ)==0); }
    struct raw_job raw={service,arg,0,0};pthread_t t;ATF_REQUIRE(pthread_create(&t,NULL,raw_caller,&raw)==0);
    door_received_t req;door_desc_t fds[2];uint_t count;char data[16];
    ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&req,fds,2,&count,0)==0&&count==2);
    for(uint_t i=0;i<2;i++) { close(fds[i].d_descriptor);missing(j.areas[i]); }
    ATF_REQUIRE(door_reply_send(req.dr_reply_fd,0,"ok",2)==0);close(req.dr_reply_fd);
    ATF_REQUIRE(pthread_join(t,NULL)==0);
    ATF_REQUIRE_MSG(raw.result==(DOOR_CALL_CONSUMED|EFAULT),"result=%ld errno=%d",raw.result,raw.error);
    if(!inside) { ATF_REQUIRE(munmap(arg,j.areas[0].page)==0); }
    cleanup(&j);finish(service);
}
static void vfork_case(void)
{
    int service=manual();struct job j;init(&j,service,2);
    struct door_ool_range ranges[2];for(uint_t i=0;i<2;i++) { ranges[i]=(struct door_ool_range){(uintptr_t)j.sources[i].dos_addr,j.sources[i].dos_size}; }
    struct door_ioc_call_oolv arg={.dicov_call={.dic_version=DOOR_ABI_VERSION,.dic_send_fd=-1,.dic_recv_fd=-1},.dicov_ranges=(uintptr_t)ranges,.dicov_count=2};
    pid_t pid=vfork();if(pid==0) { long result=raw_op(DOOR_SC_CALL_OOL_CONSUMEV,service,(long)(uintptr_t)&arg,0,0,0);_exit(result==-1&&errno==EBUSY?0:61); }
    int status;ATF_REQUIRE(pid>0&&waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    ATF_REQUIRE(j.areas[0].data[0]==0x51&&j.areas[1].data[0]==0x52);cleanup(&j);finish(service);
}

static void cross_process(bool pressure)
{
    int service=manual();pid_t pid=fork();ATF_REQUIRE(pid>=0);
    if(pid==0) {
        size_t page=(size_t)getpagesize();door_ool_source_t sources[2];
        for(unsigned n=0;n<2;n++) {
            void *base=mmap(NULL,4*page,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);
            if(base==MAP_FAILED)_exit(71);
            void *data=(char *)base+page;
            if(mmap(data,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON|MAP_FIXED,-1,0)!=data)_exit(72);
            memset(data,0x51+n,2*page);sources[n]=(door_ool_source_t){data,2*page};
        }
        if(pressure) {
            struct rlimit limit;if(getrlimit(RLIMIT_NOFILE,&limit)!=0)_exit(73);
            if(limit.rlim_cur>64)limit.rlim_cur=64;
            if(setrlimit(RLIMIT_NOFILE,&limit)!=0)_exit(74);
            unsigned opened=0;while(open("/dev/null",O_RDONLY)>=0) { if(++opened>64)_exit(75); }
            if(errno!=EMFILE)_exit(76);
        }
        char data[]="meta",reply[16];int consumed=-1;
        door_arg_t arg={.data_ptr=data,.data_size=4,.rbuf=reply,.rsize=sizeof(reply)};
        if(door_call_ool_consumev(service,&arg,sources,2,&consumed)!=0||consumed!=1||arg.data_size!=2||memcmp(arg.data_ptr,"ok",2))_exit(77);
        char vec[2];for(unsigned n=0;n<2;n++) { if(mincore(sources[n].dos_addr,sources[n].dos_size,vec)!=-1||errno!=ENOMEM)_exit(78); }
        _exit(0);
    }
    char data[16];door_received_t req;door_desc_t fds[2];uint_t count;
    ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&req,fds,2,&count,0)==0&&count==2&&req.dr_size==4&&!memcmp(data,"meta",4));
    for(uint_t n=0;n<2;n++) { check(fds[n].d_descriptor,2*(size_t)getpagesize(),(unsigned char)(0x51+n));close(fds[n].d_descriptor); }
    ATF_REQUIRE(door_reply_send(req.dr_reply_fd,0,"ok",2)==0);close(req.dr_reply_fd);
    int status;ATF_REQUIRE(waitpid(pid,&status,0)==pid);ATF_REQUIRE_MSG(WIFEXITED(status)&&WEXITSTATUS(status)==0,"child status=%d pressure=%d",status,pressure);finish(service);
}
ATF_TC_WITHOUT_HEAD(cross_process_call);
ATF_TC_BODY(cross_process_call,tc) { (void)tc;cross_process(false); }
ATF_TC_WITHOUT_HEAD(sender_fd_limit);
ATF_TC_BODY(sender_fd_limit,tc) { (void)tc;cross_process(true); }

ATF_TC_WITHOUT_HEAD(manual_success);
ATF_TC_BODY(manual_success,tc) { (void)tc;success(0); }

ATF_TC_WITHOUT_HEAD(receive_capacity_retry);
ATF_TC_BODY(receive_capacity_retry,tc) { (void)tc;success(1); }

ATF_TC_WITHOUT_HEAD(receive_data_fault_retry);
ATF_TC_BODY(receive_data_fault_retry,tc) { (void)tc;success(2); }

ATF_TC_WITHOUT_HEAD(receive_descriptor_fault_retry);
ATF_TC_BODY(receive_descriptor_fault_retry,tc) { (void)tc;success(3); }

ATF_TC_WITHOUT_HEAD(extra_copy);
ATF_TC_BODY(extra_copy,tc) { (void)tc;success(4); }

ATF_TC_WITHOUT_HEAD(extra_move);
ATF_TC_BODY(extra_move,tc) { (void)tc;success(5); }

ATF_TC_WITHOUT_HEAD(metadata_in_source);
ATF_TC_BODY(metadata_in_source,tc) { (void)tc;success(6); }

ATF_TC_WITHOUT_HEAD(vector_in_source);
ATF_TC_BODY(vector_in_source,tc) { (void)tc;success(7); }

ATF_TC_WITHOUT_HEAD(mapped_reply);
ATF_TC_BODY(mapped_reply,tc) { (void)tc;success(8); }

ATF_TC_WITHOUT_HEAD(maximum);
ATF_TC_BODY(maximum,tc) { (void)tc;success(9); }

ATF_TC_WITHOUT_HEAD(zero_sources);
ATF_TC_BODY(zero_sources,tc) { (void)tc;success(10); }

ATF_TC_WITHOUT_HEAD(empty_member);
ATF_TC_BODY(empty_member,tc) { (void)tc;success(11); }

ATF_TC_WITHOUT_HEAD(resource_reply);
ATF_TC_BODY(resource_reply,tc) { (void)tc;success(12); }

ATF_TC_WITHOUT_HEAD(target_limit_preserves);
ATF_TC_BODY(target_limit_preserves,tc) { (void)tc;reject(0); }

ATF_TC_WITHOUT_HEAD(metadata_fault);
ATF_TC_BODY(metadata_fault,tc) { (void)tc;reject(1); }

ATF_TC_WITHOUT_HEAD(unaligned_second);
ATF_TC_BODY(unaligned_second,tc) { (void)tc;reject(2); }

ATF_TC_WITHOUT_HEAD(duplicate_source);
ATF_TC_BODY(duplicate_source,tc) { (void)tc;reject(3); }

ATF_TC_WITHOUT_HEAD(unreadable_second);
ATF_TC_BODY(unreadable_second,tc) { (void)tc;reject(4); }

ATF_TC_WITHOUT_HEAD(dead_endpoint);
ATF_TC_BODY(dead_endpoint,tc) { (void)tc;reject(5); }

ATF_TC_WITHOUT_HEAD(partial_move_capture);
ATF_TC_BODY(partial_move_capture,tc) { (void)tc;reject(6); }

ATF_TC_WITHOUT_HEAD(wired_second);
ATF_TC_BODY(wired_second,tc) { (void)tc;reject(7); }

ATF_TC_WITHOUT_HEAD(subrange_rejected);
ATF_TC_BODY(subrange_rejected,tc) { (void)tc;reject(8); }

ATF_TC_WITHOUT_HEAD(total_limit);
ATF_TC_BODY(total_limit,tc) { (void)tc;reject(9); }

ATF_TC_WITHOUT_HEAD(reply_data_fault);
ATF_TC_BODY(reply_data_fault,tc) { (void)tc;post(0); }

ATF_TC_WITHOUT_HEAD(last_reply_close);
ATF_TC_BODY(last_reply_close,tc) { (void)tc;post(1); }

ATF_TC_WITHOUT_HEAD(revoke_preserves_detached_reply);
ATF_TC_BODY(revoke_preserves_detached_reply,tc) { (void)tc;post(2); }

ATF_TC_WITHOUT_HEAD(signal_after_admission);
ATF_TC_BODY(signal_after_admission,tc) { (void)tc;post(3); }

ATF_TC_WITHOUT_HEAD(callback_success);
ATF_TC_BODY(callback_success,tc) { (void)tc;callback_case(0); }

ATF_TC_WITHOUT_HEAD(forward_chain);
ATF_TC_BODY(forward_chain,tc) { (void)tc;callback_case(1); }

ATF_TC_WITHOUT_HEAD(oneway_rejected);
ATF_TC_BODY(oneway_rejected,tc) { (void)tc;callback_case(2); }

ATF_TC_WITHOUT_HEAD(public_validation);
ATF_TC_BODY(public_validation,tc) { (void)tc;validation(); }

ATF_TC_WITHOUT_HEAD(full_queue_preserves);
ATF_TC_BODY(full_queue_preserves,tc) { (void)tc;full(); }

ATF_TC_WITHOUT_HEAD(raw_readonly_record);
ATF_TC_BODY(raw_readonly_record,tc) { (void)tc;raw_record(false); }

ATF_TC_WITHOUT_HEAD(raw_record_in_source);
ATF_TC_BODY(raw_record_in_source,tc) { (void)tc;raw_record(true); }

ATF_TC_WITHOUT_HEAD(vfork_preserves);
ATF_TC_BODY(vfork_preserves,tc) { (void)tc;vfork_case(); }

ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp,manual_success);
    ATF_TP_ADD_TC(tp,receive_capacity_retry);
    ATF_TP_ADD_TC(tp,receive_data_fault_retry);
    ATF_TP_ADD_TC(tp,receive_descriptor_fault_retry);
    ATF_TP_ADD_TC(tp,extra_copy);
    ATF_TP_ADD_TC(tp,extra_move);
    ATF_TP_ADD_TC(tp,metadata_in_source);
    ATF_TP_ADD_TC(tp,vector_in_source);
    ATF_TP_ADD_TC(tp,mapped_reply);
    ATF_TP_ADD_TC(tp,maximum);
    ATF_TP_ADD_TC(tp,zero_sources);
    ATF_TP_ADD_TC(tp,empty_member);
    ATF_TP_ADD_TC(tp,resource_reply);
    ATF_TP_ADD_TC(tp,target_limit_preserves);
    ATF_TP_ADD_TC(tp,metadata_fault);
    ATF_TP_ADD_TC(tp,unaligned_second);
    ATF_TP_ADD_TC(tp,duplicate_source);
    ATF_TP_ADD_TC(tp,unreadable_second);
    ATF_TP_ADD_TC(tp,dead_endpoint);
    ATF_TP_ADD_TC(tp,partial_move_capture);
    ATF_TP_ADD_TC(tp,wired_second);
    ATF_TP_ADD_TC(tp,subrange_rejected);
    ATF_TP_ADD_TC(tp,total_limit);
    ATF_TP_ADD_TC(tp,reply_data_fault);
    ATF_TP_ADD_TC(tp,last_reply_close);
    ATF_TP_ADD_TC(tp,revoke_preserves_detached_reply);
    ATF_TP_ADD_TC(tp,signal_after_admission);
    ATF_TP_ADD_TC(tp,callback_success);
    ATF_TP_ADD_TC(tp,forward_chain);
    ATF_TP_ADD_TC(tp,oneway_rejected);
    ATF_TP_ADD_TC(tp,public_validation);
    ATF_TP_ADD_TC(tp,full_queue_preserves);
    ATF_TP_ADD_TC(tp,raw_readonly_record);
    ATF_TP_ADD_TC(tp,raw_record_in_source);
    ATF_TP_ADD_TC(tp,vfork_preserves);
    ATF_TP_ADD_TC(tp,cross_process_call);
    ATF_TP_ADD_TC(tp,sender_fd_limit);
    return atf_no_error();
}
