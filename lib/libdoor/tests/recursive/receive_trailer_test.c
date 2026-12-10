/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct receiver {unsigned kind;int fd,set;door_receive_selection_t selection;door_receive_set_source_t source;};
static struct receiver setup(unsigned kind)
{
    alarm(40);struct receiver r={.kind=kind,.set=-1};r.fd=door_receive_create_desc(DOOR_ALLOW_FORWARD);ATF_REQUIRE(r.fd>=0);
    if(kind==2){r.set=door_receive_set_create(0);ATF_REQUIRE(r.set>=0&&door_receive_set_add(r.set,r.fd,1001)==0);}
    return r;
}
static int receive(struct receiver *r,void *data,size_t capacity,door_received_t *request,door_desc_t *fds,uint_t slots,uint_t *count,door_receive_trailer_t *trailer,uint_t flags)
{
    if(r->kind==0)return door_receive_desc_trailer(r->fd,data,capacity,request,fds,slots,count,trailer,flags);
    if(r->kind==1)return door_receive_set_desc_trailer(&r->fd,1,data,capacity,request,fds,slots,count,&r->selection,trailer,flags);
    return door_receive_set_wait_desc_trailer(r->set,data,capacity,request,fds,slots,count,&r->source,trailer,flags);
}
static void teardown(struct receiver *r){if(r->set>=0)close(r->set);ATF_REQUIRE(door_revoke(r->fd)==0);close(r->fd);}
static void metadata(struct receiver *r,const door_received_t *request,const door_receive_trailer_t *trailer,unsigned fds,unsigned flags,unsigned depth)
{
    door_info_t info;ATF_REQUIRE(door_info(r->fd,&info)==0);
    ATF_REQUIRE(trailer->drt_version==1&&trailer->drt_size==sizeof(*trailer)&&trailer->drt_reserved==0);
    ATF_REQUIRE(trailer->drt_endpoint==info.di_uniquifier&&trailer->drt_receive_epoch>0&&trailer->drt_call_id==request->dr_id);
    ATF_REQUIRE(trailer->drt_fd_count==fds&&trailer->drt_flags==flags&&trailer->drt_forward_depth==depth);
    ATF_REQUIRE(request->dr_cred.dc_pid==getpid());
    if(r->kind==1)ATF_REQUIRE(r->selection.drs_index==0&&r->selection.drs_endpoint_id==trailer->drt_endpoint);
    if(r->kind==2)ATF_REQUIRE(r->source.drss_cookie==1001&&r->source.drss_endpoint_id==trailer->drt_endpoint);
}
struct job {int fd,result,error;char q,reply[8];door_arg_t arg;pthread_t thread;};
static void *caller(void *cookie){struct job *j=cookie;j->result=door_call(j->fd,&j->arg);j->error=errno;return NULL;}
static void start(struct job *j,int fd){memset(j,0,sizeof(*j));j->fd=fd;j->q='q';j->arg=(door_arg_t){.data_ptr=&j->q,.data_size=1,.rbuf=j->reply,.rsize=sizeof(j->reply)};ATF_REQUIRE(pthread_create(&j->thread,NULL,caller,j)==0);}
static void finish(struct job *j){ATF_REQUIRE(pthread_join(j->thread,NULL)==0);ATF_REQUIRE_MSG(j->result==0,"CALL errno=%d",j->error);}
struct completion {unsigned calls;int status;};
static void completed(uint64_t id,int status,const void *data,size_t size,void *cookie){struct completion *c=cookie;(void)data;ATF_REQUIRE(id&&size==0);c->calls++;c->status=status;}
static void collect(door_async_t *ctx,struct completion *c){while(!c->calls){ATF_REQUIRE(door_async_dispatch(ctx,16)>=0);if(!c->calls){struct pollfd p={.fd=door_async_poll_fd(ctx),.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);}}ATF_REQUIRE(c->calls==1&&c->status==0);ATF_REQUIRE(door_async_close(ctx)==0);}
static int free_slot(int fd){int slot=fcntl(fd,F_DUPFD_CLOEXEC,0);ATF_REQUIRE(slot>=0);close(slot);return slot;}
static void raw_record_fault(struct receiver *r,unsigned count,bool descriptor_fault)
{
    size_t page=(size_t)getpagesize();char *mapping=mmap(NULL,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(mapping!=MAP_FAILED);
    union {struct door_ioc_receive_desc single;struct door_ioc_receive_set vector;struct door_ioc_receive_set_wait persistent;}wire;memset(&wire,0,sizeof(wire));
    size_t size=r->kind==0?sizeof(wire.single):r->kind==1?sizeof(wire.vector):sizeof(wire.persistent);
    char data[8];struct door_kdesc descriptors[3];wire.single=(struct door_ioc_receive_desc){.dird_receive={.direc_version=DOOR_ABI_VERSION,.direc_flags=DOOR_RECEIVE_WITH_TRAILER,.direc_ptr=(uintptr_t)data,.direc_capacity=sizeof(data)},.dird_desc_ptr=descriptor_fault?1:(uintptr_t)descriptors,.dird_capacity=count};
    if(r->kind==1){wire.vector.dirs_fds=(uintptr_t)&r->fd;wire.vector.dirs_count=1;}
    void *record=mapping+page-size;memcpy(record,&wire,size);if(!descriptor_fault)ATF_REQUIRE(mprotect(mapping+page,page,PROT_READ)==0);
    int before=free_slot(r->fd);long result;
    if(r->kind==0)result=raw_op(DOOR_SC_RECEIVE_DESC,r->fd,(long)(uintptr_t)record,0,0,0);
    else if(r->kind==1)result=raw_op(DOOR_SC_RECEIVE_SET,(long)(uintptr_t)record,0,0,0,0);
    else result=raw_op(DOOR_SC_RECEIVE_SET_WAIT,r->set,(long)(uintptr_t)record,0,0,0);
    int error=errno;ATF_REQUIRE_MSG(result==-1&&error==EFAULT,"raw result=%ld errno=%d",result,error);
    ATF_REQUIRE(free_slot(r->fd)==before);ATF_REQUIRE(munmap(mapping,2*page)==0);
}
static void run(unsigned kind,unsigned mode)
{
    struct receiver r=setup(kind);door_received_t request;door_desc_t descriptors[3];uint_t count=99;char data[8];door_receive_trailer_t trailer,sentinel;memset(&trailer,0xa5,sizeof(trailer));sentinel=trailer;
    if(mode==6){ATF_REQUIRE_ERRNO(EAGAIN,receive(&r,data,sizeof(data),&request,descriptors,3,&count,&trailer,DOOR_RECEIVE_NONBLOCK)==-1);ATF_REQUIRE(!memcmp(&trailer,&sentinel,sizeof(trailer)));}
    bool resources=mode>=1&&mode<=5;unsigned n=resources?3:0;int originals[3]={-1,-1,-1};door_desc_t send[3];
    struct job job;door_async_t *ctx=NULL;struct completion completion={0};int once=-1;
    if(mode==7)start(&job,r.fd);
    else if(mode==8){uint64_t id;ATF_REQUIRE(door_async_open_poll(r.fd,2,&ctx)==0);ATF_REQUIRE(door_async_submit(ctx,"q",1,completed,&completion,&id)==0);}
    else{
        if(resources){originals[0]=open("/dev/null",O_RDONLY);originals[1]=door_ool_create("snapshot",8);originals[2]=door_cap_array_create(NULL,0);for(unsigned i=0;i<3;i++){ATF_REQUIRE(originals[i]>=0);send[i]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=originals[i]};}}
        once=door_send_once_create(r.fd,0);ATF_REQUIRE(once>=0);
        ATF_REQUIRE(door_send_once_send_desc(once,"q",1,resources?send:NULL,n)==0);
        if(resources)for(unsigned i=0;i<3;i++)close(originals[i]);
    }
    if(mode==2){ATF_REQUIRE_ERRNO(EMSGSIZE,receive(&r,data,sizeof(data),&request,descriptors,0,&count,&trailer,0)==-1);ATF_REQUIRE(count==n&&!memcmp(&trailer,&sentinel,sizeof(trailer)));}
    if(mode==3){ATF_REQUIRE_ERRNO(EFAULT,receive(&r,(void *)1,sizeof(data),&request,descriptors,3,&count,&trailer,0)==-1);ATF_REQUIRE(!memcmp(&trailer,&sentinel,sizeof(trailer)));}
    if(mode==4)raw_record_fault(&r,n,true);
    if(mode==5)raw_record_fault(&r,n,false);
    ATF_REQUIRE_MSG(receive(&r,data,sizeof(data),&request,descriptors,3,&count,&trailer,0)==0,"receive kind=%u mode=%u errno=%d",kind,mode,errno);
    ATF_REQUIRE(count==n&&request.dr_size==1&&data[0]=='q');
    unsigned flags=mode==7?0:mode==8?DOOR_RECEIVE_TRAILER_ASYNC_TRANSPORT:DOOR_RECEIVE_TRAILER_NO_REPLY;
    if(resources)flags|=DOOR_RECEIVE_TRAILER_HAS_OOL|DOOR_RECEIVE_TRAILER_HAS_CAP_ARRAY;
    metadata(&r,&request,&trailer,n,flags,0);ATF_REQUIRE(trailer.drt_ool_count==(unsigned)resources&&trailer.drt_cap_array_count==(unsigned)resources);
    if(resources){for(unsigned i=0;i<3;i++)ATF_REQUIRE(fcntl(descriptors[i].d_descriptor,F_GETFD)&FD_CLOEXEC);door_ool_t view;ATF_REQUIRE(door_ool_map(descriptors[1].d_descriptor,&view)==0&&view.dol_size==8&&!memcmp(view.dol_addr,"snapshot",8));ATF_REQUIRE(door_ool_release(&view)==0);uint_t actual;ATF_REQUIRE(door_cap_array_count(descriptors[2].d_descriptor,&actual)==0&&actual==0);for(unsigned i=0;i<3;i++)close(descriptors[i].d_descriptor);}
    if(mode==7||mode==8){ATF_REQUIRE(request.dr_reply_fd>=0&&door_reply_send(request.dr_reply_fd,0,NULL,0)==0);close(request.dr_reply_fd);if(mode==7)finish(&job);else collect(ctx,&completion);}
    else ATF_REQUIRE(request.dr_reply_fd==-1);
    if(once>=0){close(once);}
    teardown(&r);
}
struct relay {int backend;atomic_int done;};
static void forward(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){struct relay *r=cookie;(void)fds;ATF_REQUIRE(count==0&&door_forward(r->backend,data,size)==0);atomic_store(&r->done,1);}
static void forwarded(unsigned kind)
{
    struct receiver r=setup(kind);struct relay relay={.backend=r.fd};int fd=door_create(forward,&relay,DOOR_ALLOW_FORWARD);ATF_REQUIRE(fd>=0);struct job job;start(&job,fd);
    char data[8];door_desc_t descriptors[1];uint_t count;door_received_t request;door_receive_trailer_t trailer;
    ATF_REQUIRE(receive(&r,data,sizeof(data),&request,descriptors,1,&count,&trailer,0)==0&&count==0);
    metadata(&r,&request,&trailer,0,DOOR_RECEIVE_TRAILER_FORWARDED|DOOR_RECEIVE_TRAILER_ASYNC_TRANSPORT,1);
    ATF_REQUIRE(door_reply_send(request.dr_reply_fd,0,NULL,0)==0);close(request.dr_reply_fd);finish(&job);
    for(unsigned n=0;n<10000&&!atomic_load(&relay.done);n++){usleep(1000);}
    ATF_REQUIRE(atomic_load(&relay.done));ATF_REQUIRE(door_revoke(fd)==0);close(fd);teardown(&r);
}
static void epoch(unsigned kind)
{
    struct receiver r=setup(kind);door_received_t request;door_desc_t descriptor;uint_t count;char data[8];door_receive_trailer_t before,after;
    int once=door_send_once_create(r.fd,0);ATF_REQUIRE(once>=0&&door_send_once_send(once,"q",1)==0);ATF_REQUIRE(receive(&r,data,sizeof(data),&request,&descriptor,1,&count,&before,0)==0);close(once);
    int moving=dup(r.fd);ATF_REQUIRE(moving>=0);door_cap_array_entry_t entry={moving,DOOR_CAP_MOVE_RECEIVE},out;int array=door_cap_array_create(&entry,1);ATF_REQUIRE(array>=0&&door_cap_array_unpack(array,&out,1,&count)==0);int fd=door_receive_backup_claim(out.dca_fd);ATF_REQUIRE(fd>=0);close(out.dca_fd);close(array);
    if(kind==2){memset(&after,0xa5,sizeof(after));door_receive_trailer_t sentinel=after;ATF_REQUIRE_ERRNO(EPERM,receive(&r,data,sizeof(data),&request,&descriptor,1,&count,&after,DOOR_RECEIVE_NONBLOCK)==-1);ATF_REQUIRE(!memcmp(&after,&sentinel,sizeof(after)));ATF_REQUIRE(door_receive_set_remove(r.set,1001)==0&&door_receive_set_add(r.set,fd,1001)==0);}
    close(r.fd);r.fd=fd;once=door_send_once_create(fd,0);ATF_REQUIRE(once>=0&&door_send_once_send(once,"q",1)==0);ATF_REQUIRE(receive(&r,data,sizeof(data),&request,&descriptor,1,&count,&after,0)==0);ATF_REQUIRE(after.drt_endpoint==before.drt_endpoint&&after.drt_receive_epoch>before.drt_receive_epoch);close(once);teardown(&r);
}
#define CASE(name,kind,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;run(kind,mode);}
CASE(single_oneway,0,0)
CASE(single_resources,0,1)
CASE(single_capacity_retry,0,2)
CASE(single_data_fault,0,3)
CASE(single_descriptor_fault,0,4)
CASE(single_trailer_copyout_fault,0,5)
CASE(single_empty_retry,0,6)
CASE(single_sync_call,0,7)
CASE(single_async_call,0,8)
ATF_TC_WITHOUT_HEAD(single_forwarded);ATF_TC_BODY(single_forwarded,tc){(void)tc;forwarded(0);}
ATF_TC_WITHOUT_HEAD(single_epoch);ATF_TC_BODY(single_epoch,tc){(void)tc;epoch(0);}
CASE(vector_oneway,1,0)
CASE(vector_resources,1,1)
CASE(vector_capacity_retry,1,2)
CASE(vector_data_fault,1,3)
CASE(vector_descriptor_fault,1,4)
CASE(vector_trailer_copyout_fault,1,5)
CASE(vector_empty_retry,1,6)
CASE(vector_sync_call,1,7)
CASE(vector_async_call,1,8)
ATF_TC_WITHOUT_HEAD(vector_forwarded);ATF_TC_BODY(vector_forwarded,tc){(void)tc;forwarded(1);}
ATF_TC_WITHOUT_HEAD(vector_epoch);ATF_TC_BODY(vector_epoch,tc){(void)tc;epoch(1);}
CASE(persistent_oneway,2,0)
CASE(persistent_resources,2,1)
CASE(persistent_capacity_retry,2,2)
CASE(persistent_data_fault,2,3)
CASE(persistent_descriptor_fault,2,4)
CASE(persistent_trailer_copyout_fault,2,5)
CASE(persistent_empty_retry,2,6)
CASE(persistent_sync_call,2,7)
CASE(persistent_async_call,2,8)
ATF_TC_WITHOUT_HEAD(persistent_forwarded);ATF_TC_BODY(persistent_forwarded,tc){(void)tc;forwarded(2);}
ATF_TC_WITHOUT_HEAD(persistent_epoch);ATF_TC_BODY(persistent_epoch,tc){(void)tc;epoch(2);}

ATF_TC_WITHOUT_HEAD(layout);
ATF_TC_BODY(layout,tc){(void)tc;ATF_REQUIRE(sizeof(door_receive_trailer_t)==56&&offsetof(door_receive_trailer_t,drt_endpoint)==16&&offsetof(door_receive_trailer_t,drt_fd_count)==40);ATF_REQUIRE(sizeof(struct door_ioc_receive_desc)==160&&sizeof(struct door_ioc_receive_set)==192&&sizeof(struct door_ioc_receive_set_wait)==176);ATF_REQUIRE(sizeof(struct door_ioc_receive_desc_trailer)==216&&sizeof(struct door_ioc_receive_set_trailer)==248&&sizeof(struct door_ioc_receive_set_wait_trailer)==232);}
ATF_TC_WITHOUT_HEAD(validation);
ATF_TC_BODY(validation,tc){(void)tc;struct receiver r=setup(0);door_received_t req;door_desc_t d;uint_t n;door_receive_trailer_t trailer;ATF_REQUIRE_ERRNO(EINVAL,door_receive_desc_trailer(r.fd,NULL,0,&req,&d,1,&n,NULL,0)==-1);ATF_REQUIRE_ERRNO(EINVAL,door_receive_desc_trailer(r.fd,NULL,0,&req,&d,1,&n,&trailer,128)==-1);ATF_REQUIRE_ERRNO(EINVAL,door_receive_desc(r.fd,NULL,0,&req,&d,1,&n,DOOR_RECEIVE_WITH_TRAILER)==-1);teardown(&r);}
ATF_TC_WITHOUT_HEAD(legacy_receive);
ATF_TC_BODY(legacy_receive,tc){(void)tc;struct receiver r=setup(0);int once=door_send_once_create(r.fd,0);ATF_REQUIRE(once>=0&&door_send_once_send(once,NULL,0)==0);door_received_t req;ATF_REQUIRE(door_receive(r.fd,NULL,0,&req,0)==0&&req.dr_reply_fd==-1&&req.dr_size==0);close(once);teardown(&r);}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,single_oneway);
    ATF_TP_ADD_TC(tp,single_resources);
    ATF_TP_ADD_TC(tp,single_capacity_retry);
    ATF_TP_ADD_TC(tp,single_data_fault);
    ATF_TP_ADD_TC(tp,single_descriptor_fault);
    ATF_TP_ADD_TC(tp,single_trailer_copyout_fault);
    ATF_TP_ADD_TC(tp,single_empty_retry);
    ATF_TP_ADD_TC(tp,single_sync_call);
    ATF_TP_ADD_TC(tp,single_async_call);
    ATF_TP_ADD_TC(tp,single_forwarded);
    ATF_TP_ADD_TC(tp,single_epoch);
    ATF_TP_ADD_TC(tp,vector_oneway);
    ATF_TP_ADD_TC(tp,vector_resources);
    ATF_TP_ADD_TC(tp,vector_capacity_retry);
    ATF_TP_ADD_TC(tp,vector_data_fault);
    ATF_TP_ADD_TC(tp,vector_descriptor_fault);
    ATF_TP_ADD_TC(tp,vector_trailer_copyout_fault);
    ATF_TP_ADD_TC(tp,vector_empty_retry);
    ATF_TP_ADD_TC(tp,vector_sync_call);
    ATF_TP_ADD_TC(tp,vector_async_call);
    ATF_TP_ADD_TC(tp,vector_forwarded);
    ATF_TP_ADD_TC(tp,vector_epoch);
    ATF_TP_ADD_TC(tp,persistent_oneway);
    ATF_TP_ADD_TC(tp,persistent_resources);
    ATF_TP_ADD_TC(tp,persistent_capacity_retry);
    ATF_TP_ADD_TC(tp,persistent_data_fault);
    ATF_TP_ADD_TC(tp,persistent_descriptor_fault);
    ATF_TP_ADD_TC(tp,persistent_trailer_copyout_fault);
    ATF_TP_ADD_TC(tp,persistent_empty_retry);
    ATF_TP_ADD_TC(tp,persistent_sync_call);
    ATF_TP_ADD_TC(tp,persistent_async_call);
    ATF_TP_ADD_TC(tp,persistent_forwarded);
    ATF_TP_ADD_TC(tp,persistent_epoch);
    ATF_TP_ADD_TC(tp,layout);
    ATF_TP_ADD_TC(tp,validation);
    ATF_TP_ADD_TC(tp,legacy_receive);
    return atf_no_error();
}
