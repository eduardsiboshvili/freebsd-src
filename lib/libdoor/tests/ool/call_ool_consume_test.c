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


struct job { int service, result, error, consumed; struct area source; door_arg_t arg; char metadata[4], reply[16]; };
static void init_job(struct job *j,int service,struct area source) {
    memset(j,0,sizeof(*j));j->service=service;j->source=source;
    memcpy(j->metadata,"meta",sizeof(j->metadata));
    j->arg=(door_arg_t){.data_ptr=j->metadata,.data_size=4,.rbuf=j->reply,.rsize=sizeof(j->reply)};
}
static void *caller(void *p) {struct job *j=p;j->consumed=-9;errno=0;
    j->result=door_call_ool_consume(j->service,&j->arg,j->source.data,j->source.size,&j->consumed);j->error=errno;return NULL;}
static int manual(void) {alarm(30);int fd=door_receive_create_desc(DOOR_ALLOW_FORWARD);ATF_REQUIRE(fd>=0);return fd;}
static void finish(int service) {ATF_REQUIRE(door_revoke(service)==0);close(service);}
static void joined(pthread_t thread,struct job *j) {ATF_REQUIRE(pthread_join(thread,NULL)==0);
    ATF_REQUIRE_MSG(j->result==0&&j->consumed==1,"result=%d errno=%d consumed=%d",j->result,j->error,j->consumed);
    ATF_REQUIRE(j->arg.data_size==2&&!memcmp(j->arg.data_ptr,"ok",2));missing(j->source.data);}
static void received(int service,struct job *j,int mode) {
    char data[16];door_received_t req;door_desc_t fds[2];uint_t count;
    if(mode==1) {ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(service,data,1,&req,fds,2,&count,0)==-1);
        ATF_REQUIRE(count==1);}
    ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&req,fds,2,&count,0)==0);
    ATF_REQUIRE(req.dr_reply_fd>=0&&req.dr_size==4&&!memcmp(data,"meta",4));
    ATF_REQUIRE(count==(mode>=2?2U:1U));check(fds[0].d_descriptor,j->source.size,0x73);
    close(fds[0].d_descriptor);if(count==2)close(fds[1].d_descriptor);
    ATF_REQUIRE(door_reply_send(req.dr_reply_fd,0,"ok",2)==0);close(req.dr_reply_fd);
}
static void manual_case(int mode) {
    int service=manual(),fd=-1;struct area a=area(2);struct job j;init_job(&j,service,a);door_desc_t descriptor;
    if(mode>=2) {fd=open("/dev/null",O_RDONLY);ATF_REQUIRE(fd>=0);descriptor=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|(mode==3?DOOR_RELEASE:0),.d_descriptor=fd};j.arg.desc_ptr=&descriptor;j.arg.desc_num=1;}
    pthread_t thread;ATF_REQUIRE(pthread_create(&thread,NULL,caller,&j)==0);received(service,&j,mode);joined(thread,&j);
    if(mode==2) {ATF_REQUIRE(fcntl(fd,F_GETFD)>=0);close(fd);}if(mode==3)ATF_REQUIRE_ERRNO(EBADF,fcntl(fd,F_GETFD)==-1);
    free(j.arg.desc_ptr);destroy(a);finish(service);
}
ATF_TC_WITHOUT_HEAD(manual_success);ATF_TC_BODY(manual_success,tc){(void)tc;manual_case(0);}
ATF_TC_WITHOUT_HEAD(receive_retry);ATF_TC_BODY(receive_retry,tc){(void)tc;manual_case(1);}
ATF_TC_WITHOUT_HEAD(extra_copy);ATF_TC_BODY(extra_copy,tc){(void)tc;manual_case(2);}
ATF_TC_WITHOUT_HEAD(extra_move);ATF_TC_BODY(extra_move,tc){(void)tc;manual_case(3);}
static void callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count) {
    size_t expected=*(size_t *)cookie;door_ool_t view;
    if(count!=1||size!=4||memcmp(data,"meta",4)||door_ool_map(fds[0].d_descriptor,&view)!=0||view.dol_size!=expected)_exit(41);
    if(expected && ((const unsigned char *)view.dol_addr)[expected-1]!=0x73)_exit(42);
    if(door_ool_release(&view)!=0)_exit(43);
    char reply[]="ok";
    close(fds[0].d_descriptor);(void)door_return(reply,2,NULL,0);
}
static void callback_case(bool empty) {
    struct area a=area(2);if(empty)a.size=0;size_t expected=a.size;
    int service=door_create(callback,&expected,0);ATF_REQUIRE(service>=0);alarm(30);
    struct job j;init_job(&j,service,a);caller(&j);ATF_REQUIRE_MSG(j.result==0&&j.consumed==1,"errno=%d",j.error);
    if(!empty)missing(a.data);else ATF_REQUIRE(a.data[0]==0x73);
    a.size=2*a.page;destroy(a);free(j.arg.desc_ptr);finish(service);
}
ATF_TC_WITHOUT_HEAD(callback_success);ATF_TC_BODY(callback_success,tc){(void)tc;callback_case(false);}
ATF_TC_WITHOUT_HEAD(empty_ool);ATF_TC_BODY(empty_ool,tc){(void)tc;callback_case(true);}
static void rejected_case(int mode) {
    int service=manual();struct area a=area(2);struct job j;init_job(&j,service,a);int expected=EINVAL;door_desc_t descriptors[2];int payload=-1;
    if(mode==0){ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DESC_MAX,0)==0);expected=ENFILE;}
    if(mode==1){j.arg.data_ptr=(char *)1;expected=EFAULT;}
    if(mode==2){j.source.data++;j.source.size--;expected=EINVAL;}
    if(mode==3){ATF_REQUIRE(door_revoke(service)==0);expected=EBADF;}
    if(mode==4){payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);descriptors[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|DOOR_RELEASE,.d_descriptor=payload};descriptors[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=65535};j.arg.desc_ptr=descriptors;j.arg.desc_num=2;expected=EBADF;}
    if(mode==5){ATF_REQUIRE(mprotect(a.data,a.size,PROT_NONE)==0);expected=ENOTSUP;}
    caller(&j);ATF_REQUIRE_MSG(j.result==-1&&j.error==expected&&j.consumed==0,"result=%d errno=%d expected=%d consumed=%d",j.result,j.error,expected,j.consumed);
    if(mode==5)ATF_REQUIRE(mprotect(a.data,a.size,PROT_READ|PROT_WRITE)==0);
    ATF_REQUIRE(a.data[0]==0x73);
    if(payload>=0){ATF_REQUIRE(fcntl(payload,F_GETFD)>=0);close(payload);}
    if(mode==0){ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DESC_MAX,16)==0);init_job(&j,service,a);pthread_t thread;ATF_REQUIRE(pthread_create(&thread,NULL,caller,&j)==0);received(service,&j,0);joined(thread,&j);free(j.arg.desc_ptr);}
    destroy(a);if(mode==3)close(service);else finish(service);
}
ATF_TC_WITHOUT_HEAD(limits_retry);ATF_TC_BODY(limits_retry,tc){(void)tc;rejected_case(0);}
ATF_TC_WITHOUT_HEAD(metadata_fault);ATF_TC_BODY(metadata_fault,tc){(void)tc;rejected_case(1);}
ATF_TC_WITHOUT_HEAD(unaligned_source);ATF_TC_BODY(unaligned_source,tc){(void)tc;rejected_case(2);}
ATF_TC_WITHOUT_HEAD(dead_endpoint);ATF_TC_BODY(dead_endpoint,tc){(void)tc;rejected_case(3);}
ATF_TC_WITHOUT_HEAD(partial_fd_capture);ATF_TC_BODY(partial_fd_capture,tc){(void)tc;rejected_case(4);}
ATF_TC_WITHOUT_HEAD(unreadable_source);ATF_TC_BODY(unreadable_source,tc){(void)tc;rejected_case(5);}
static void post_admission(int mode) {
    int service=manual();struct area a=area(2);struct job j;init_job(&j,service,a);
    if(mode==1){j.arg.rbuf=(char *)1;j.arg.rsize=16;}
    pthread_t thread;ATF_REQUIRE(pthread_create(&thread,NULL,caller,&j)==0);
    char data[16];door_received_t req;door_desc_t descriptor;uint_t count;
    ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&req,&descriptor,1,&count,0)==0);
    check(descriptor.d_descriptor,a.size,0x73);close(descriptor.d_descriptor);
    /* Receive exported a detached reply: revoke preserves it. Closing the
     * last unused holder, rather than revoke itself, terminates with reset. */
    if(mode!=1)ATF_REQUIRE(door_revoke(service)==0);
    if(mode!=0)ATF_REQUIRE(door_reply_send(req.dr_reply_fd,0,"ok",2)==0);
    close(req.dr_reply_fd);ATF_REQUIRE(pthread_join(thread,NULL)==0);
    if(mode==2) {
        ATF_REQUIRE_MSG(j.result==0&&j.consumed==1,"result=%d errno=%d consumed=%d",j.result,j.error,j.consumed);
        ATF_REQUIRE(j.arg.data_size==2&&!memcmp(j.arg.data_ptr,"ok",2));
        free(j.arg.desc_ptr);
    } else {
        ATF_REQUIRE_MSG(j.result==-1&&j.consumed==1&&j.error==(mode==0?ECONNRESET:EFAULT),"result=%d errno=%d consumed=%d",j.result,j.error,j.consumed);
    }
    missing(a.data);destroy(a);if(mode!=1)close(service);else finish(service);
}
ATF_TC_WITHOUT_HEAD(revoke_after_admission);ATF_TC_BODY(revoke_after_admission,tc){(void)tc;post_admission(0);}
ATF_TC_WITHOUT_HEAD(revoke_preserves_detached_reply);ATF_TC_BODY(revoke_preserves_detached_reply,tc){(void)tc;post_admission(2);}
ATF_TC_WITHOUT_HEAD(reply_data_fault);ATF_TC_BODY(reply_data_fault,tc){(void)tc;post_admission(1);}
static void signal_handler(int signo){(void)signo;}
ATF_TC_WITHOUT_HEAD(signal_after_admission);ATF_TC_BODY(signal_after_admission,tc){
    (void)tc;struct sigaction action={.sa_handler=signal_handler},old;sigemptyset(&action.sa_mask);ATF_REQUIRE(sigaction(SIGUSR1,&action,&old)==0);
    int service=manual();struct area a=area(2);struct job j;init_job(&j,service,a);pthread_t thread;ATF_REQUIRE(pthread_create(&thread,NULL,caller,&j)==0);
    char data[16];door_received_t req;door_desc_t descriptor;uint_t count;ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&req,&descriptor,1,&count,0)==0);close(descriptor.d_descriptor);
    ATF_REQUIRE(pthread_kill(thread,SIGUSR1)==0);ATF_REQUIRE(pthread_join(thread,NULL)==0);
    ATF_REQUIRE_MSG(j.result==-1&&j.error==EINTR&&j.consumed==1,"result=%d errno=%d consumed=%d",j.result,j.error,j.consumed);
    close(req.dr_reply_fd);missing(a.data);destroy(a);finish(service);ATF_REQUIRE(sigaction(SIGUSR1,&old,NULL)==0);
}
ATF_TC_WITHOUT_HEAD(mapped_resource_reply);ATF_TC_BODY(mapped_resource_reply,tc){
    (void)tc;int service=manual(),payload=open("/dev/null",O_RDONLY);ATF_REQUIRE(payload>=0);struct area a=area(2);struct job j;init_job(&j,service,a);j.arg.rsize=0;j.arg.rbuf=NULL;
    pthread_t thread;ATF_REQUIRE(pthread_create(&thread,NULL,caller,&j)==0);char data[16];door_received_t req;door_desc_t descriptor;uint_t count;
    ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&req,&descriptor,1,&count,0)==0);close(descriptor.d_descriptor);
    descriptor=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=payload};ATF_REQUIRE(door_reply_send_fds(req.dr_reply_fd,0,"ok",2,&descriptor,1)==0);close(req.dr_reply_fd);
    joined(thread,&j);ATF_REQUIRE(j.arg.desc_num==1&&fcntl(j.arg.desc_ptr[0].d_descriptor,F_GETFD)>=0);close(j.arg.desc_ptr[0].d_descriptor);free(j.arg.desc_ptr);
    ATF_REQUIRE(munmap(j.arg.rbuf,j.arg.rsize)==0);close(payload);destroy(a);finish(service);
}
struct raw_job {int service;struct door_ioc_call_ool *arg;long result;int error;};
static void *raw_caller(void *p){struct raw_job *j=p;j->result=(long)__syscall((quad_t)SYS_door,DOOR_SC_CALL_OOL_CONSUME,(long)j->service,(long)(uintptr_t)j->arg,0,0,0);j->error=errno;return NULL;}
static void raw_record_case(bool inside) {
    int service=manual();struct area a=area(2);struct door_ioc_call_ool *arg=inside?(void *)a.data:mmap(NULL,a.page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(arg!=MAP_FAILED);
    char reply[16];struct door_kdesc desc;
    *arg=(struct door_ioc_call_ool){.dico_call={.dic_version=DOOR_ABI_VERSION,.dic_send_fd=-1,.dic_recv_fd=-1,.dic_reply_ptr=(uintptr_t)reply,.dic_reply_size=sizeof(reply),.dic_recv_desc_ptr=(uintptr_t)&desc,.dic_recv_desc_count=1},.dico_source=(uintptr_t)a.data,.dico_size=a.size};
    if(!inside)ATF_REQUIRE(mprotect(arg,a.page,PROT_READ)==0);
    struct raw_job j={.service=service,.arg=arg};pthread_t thread;ATF_REQUIRE(pthread_create(&thread,NULL,raw_caller,&j)==0);
    door_received_t req;door_desc_t fd;uint_t count;ATF_REQUIRE(door_receive_desc(service,NULL,0,&req,&fd,1,&count,0)==0);close(fd.d_descriptor);
    ATF_REQUIRE(door_reply_send(req.dr_reply_fd,0,"ok",2)==0);close(req.dr_reply_fd);ATF_REQUIRE(pthread_join(thread,NULL)==0);
    ATF_REQUIRE_MSG(j.result==(DOOR_CALL_CONSUMED|EFAULT),"result=%ld errno=%d",j.result,j.error);missing(a.data);if(!inside)ATF_REQUIRE(munmap(arg,a.page)==0);destroy(a);finish(service);
}
ATF_TC_WITHOUT_HEAD(readonly_result_record);ATF_TC_BODY(readonly_result_record,tc){(void)tc;raw_record_case(false);}
ATF_TC_WITHOUT_HEAD(result_record_in_source);ATF_TC_BODY(result_record_in_source,tc){(void)tc;raw_record_case(true);}
ATF_TC_WITHOUT_HEAD(vfork_preserves);ATF_TC_BODY(vfork_preserves,tc){
    (void)tc;int service=manual();struct area a=area(2);struct door_ioc_call_ool arg={.dico_call={.dic_version=DOOR_ABI_VERSION,.dic_send_fd=-1,.dic_recv_fd=-1},.dico_source=(uintptr_t)a.data,.dico_size=a.size};
    pid_t child=vfork();if(child==0){long rc=(long)__syscall((quad_t)SYS_door,DOOR_SC_CALL_OOL_CONSUME,(long)service,(long)(uintptr_t)&arg,0,0,0);_exit(rc==-1&&errno==EBUSY?0:61);}ATF_REQUIRE(child>0);wait_ok(child);ATF_REQUIRE(a.data[0]==0x73);destroy(a);finish(service);
}
ATF_TC_WITHOUT_HEAD(public_validation);ATF_TC_BODY(public_validation,tc){
    (void)tc;struct area a=area(2);int consumed=-1;door_arg_t arg={0};
    ATF_REQUIRE_ERRNO(EINVAL,door_call_ool_consume(-1,&arg,a.data,a.size,NULL)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_call_ool_consume(-1,NULL,a.data,a.size,&consumed)==-1);ATF_REQUIRE(consumed==0&&a.data[0]==0x73);
    /* mmap and the page offset guarantee alignment of this test output. */
    int *inside_source=(void *)a.data;
    ATF_REQUIRE_ERRNO(EINVAL,door_call_ool_consume(-1,&arg,a.data,a.size,inside_source)==-1);destroy(a);
}

static void relay_callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count) {
    int target=*(int *)cookie;if(count!=1)_exit(51);
    door_forward_resource_t resource={fds[0].d_descriptor,DOOR_FORWARD_RESOURCE_OOL};
    if(door_forward_resources(target,data,size,&resource,1)!=0)_exit(52);
    close(fds[0].d_descriptor);
}
ATF_TC_WITHOUT_HEAD(forward_chain);ATF_TC_BODY(forward_chain,tc){
    (void)tc;alarm(30);struct area a=area(2);size_t size=a.size;
    int backend=door_create(callback,&size,DOOR_ALLOW_FORWARD);ATF_REQUIRE(backend>=0);
    int second=door_create(relay_callback,&backend,DOOR_ALLOW_FORWARD);ATF_REQUIRE(second>=0);
    int first=door_create(relay_callback,&second,DOOR_ALLOW_FORWARD);ATF_REQUIRE(first>=0);
    struct job j;init_job(&j,first,a);caller(&j);ATF_REQUIRE_MSG(j.result==0&&j.consumed==1,"errno=%d consumed=%d",j.error,j.consumed);
    ATF_REQUIRE(j.arg.data_size==2&&!memcmp(j.arg.data_ptr,"ok",2));missing(a.data);free(j.arg.desc_ptr);destroy(a);finish(first);finish(second);finish(backend);
}
ATF_TC_WITHOUT_HEAD(full_queue_preserves);ATF_TC_BODY(full_queue_preserves,tc){
    (void)tc;int service=manual();unsigned queued=0;
    for(;;){int token=door_send_once_create(service,0);ATF_REQUIRE(token>=0);int rc=door_send_once_send(token,NULL,0);int error=errno;close(token);if(rc==-1){ATF_REQUIRE(error==EAGAIN);break;}ATF_REQUIRE(++queued<=8192);}
    struct area a=area(2);struct job j;init_job(&j,service,a);caller(&j);ATF_REQUIRE(j.result==-1&&j.error==EAGAIN&&j.consumed==0&&a.data[0]==0x73);destroy(a);finish(service);
}

ATF_TC_WITHOUT_HEAD(large_metadata_in_source);ATF_TC_BODY(large_metadata_in_source,tc){
    (void)tc;int service=manual();struct area a=area(4);struct job j;init_job(&j,service,a);j.arg.data_ptr=(char *)a.data;j.arg.data_size=2*a.page;
    pthread_t thread;ATF_REQUIRE(pthread_create(&thread,NULL,caller,&j)==0);char *data=malloc(2*a.page);ATF_REQUIRE(data!=NULL);
    door_received_t req;door_desc_t fd;uint_t count;ATF_REQUIRE(door_receive_desc(service,data,2*a.page,&req,&fd,1,&count,0)==0);ATF_REQUIRE(req.dr_size==2*a.page&&count==1);
    for(size_t n=0;n<2*a.page;n++)ATF_REQUIRE((unsigned char)data[n]==0x73);
    check(fd.d_descriptor,a.size,0x73);close(fd.d_descriptor);ATF_REQUIRE(door_reply_send(req.dr_reply_fd,0,"ok",2)==0);close(req.dr_reply_fd);joined(thread,&j);free(j.arg.desc_ptr);free(data);destroy(a);finish(service);
}
ATF_TC_WITHOUT_HEAD(oneway_rejected);ATF_TC_BODY(oneway_rejected,tc){
    (void)tc;struct area a=area(2);size_t size=a.size;int service=door_create(callback,&size,DOOR_ONEWAY);ATF_REQUIRE(service>=0);alarm(30);
    struct job j;init_job(&j,service,a);caller(&j);ATF_REQUIRE(j.result==-1&&j.error==EOPNOTSUPP&&j.consumed==0&&a.data[0]==0x73);destroy(a);finish(service);
}

ATF_TP_ADD_TCS(tp) {
    ATF_TP_ADD_TC(tp, manual_success);
    ATF_TP_ADD_TC(tp, receive_retry);
    ATF_TP_ADD_TC(tp, extra_copy);
    ATF_TP_ADD_TC(tp, extra_move);
    ATF_TP_ADD_TC(tp, callback_success);
    ATF_TP_ADD_TC(tp, empty_ool);
    ATF_TP_ADD_TC(tp, limits_retry);
    ATF_TP_ADD_TC(tp, metadata_fault);
    ATF_TP_ADD_TC(tp, unaligned_source);
    ATF_TP_ADD_TC(tp, dead_endpoint);
    ATF_TP_ADD_TC(tp, partial_fd_capture);
    ATF_TP_ADD_TC(tp, unreadable_source);
    ATF_TP_ADD_TC(tp, revoke_after_admission);
    ATF_TP_ADD_TC(tp, revoke_preserves_detached_reply);
    ATF_TP_ADD_TC(tp, reply_data_fault);
    ATF_TP_ADD_TC(tp, signal_after_admission);
    ATF_TP_ADD_TC(tp, mapped_resource_reply);
    ATF_TP_ADD_TC(tp, readonly_result_record);
    ATF_TP_ADD_TC(tp, result_record_in_source);
    ATF_TP_ADD_TC(tp, vfork_preserves);
    ATF_TP_ADD_TC(tp, public_validation);
    ATF_TP_ADD_TC(tp, forward_chain);
    ATF_TP_ADD_TC(tp, full_queue_preserves);
    ATF_TP_ADD_TC(tp, large_metadata_in_source);
    ATF_TP_ADD_TC(tp, oneway_rejected);
    return atf_no_error();
}
