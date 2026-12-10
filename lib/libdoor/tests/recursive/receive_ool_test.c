/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct receiver { unsigned kind; int fd, set; door_receive_selection_t selection; door_receive_set_source_t source; };
static struct receiver setup(unsigned kind)
{
    alarm(40);
    struct receiver r = {.kind=kind,.set=-1};
    r.fd=door_receive_create_desc(DOOR_ALLOW_FORWARD);
    ATF_REQUIRE(r.fd>=0);
    if(kind==2){r.set=door_receive_set_create(0);ATF_REQUIRE(r.set>=0&&door_receive_set_add(r.set,r.fd,1001)==0);}
    return r;
}
static void teardown(struct receiver *r)
{
    if(r->set>=0)close(r->set);
    ATF_REQUIRE(door_revoke(r->fd)==0);close(r->fd);
}
static int receive(struct receiver *r,void *data,size_t capacity,door_received_t *request,
    door_desc_t *fds,uint_t slots,uint_t *count,door_receive_ool_t *maps,
    uint_t map_slots,uint_t *map_count,door_receive_trailer_t *trailer,uint_t flags)
{
    if(r->kind==0)return door_receive_desc_ool(r->fd,data,capacity,request,fds,slots,count,maps,map_slots,map_count,trailer,flags);
    if(r->kind==1)return door_receive_set_desc_ool(&r->fd,1,data,capacity,request,fds,slots,count,&r->selection,maps,map_slots,map_count,trailer,flags);
    return door_receive_set_wait_desc_ool(r->set,data,capacity,request,fds,slots,count,&r->source,maps,map_slots,map_count,trailer,flags);
}
static int free_slot(int fd)
{
    int slot=fcntl(fd,F_DUPFD_CLOEXEC,0);ATF_REQUIRE(slot>=0);close(slot);return slot;
}
static void unmapped(const door_receive_ool_t *map)
{
    if(map->dro_length==0)return;
    char state;
    ATF_REQUIRE_ERRNO(ENOMEM,mincore((void *)(uintptr_t)map->dro_address,(size_t)getpagesize(),&state)==-1);
}
/* Every raw fault happens after VM maps exist. Observe their copied-out
 * addresses, require rollback, then recover the same queued request. */
static void raw_fault(struct receiver *r,unsigned mode)
{
    union {struct door_ioc_receive_desc_ool single;struct door_ioc_receive_set_ool vector;struct door_ioc_receive_set_wait_ool persistent;} a;
    memset(&a,0,sizeof(a));
    struct door_ioc_receive_desc *base=&a.single.diro_receive.dirt_receive;
    struct door_receive_ool_ctl *ctl=r->kind==0?&a.single.diro_ool:r->kind==1?&a.vector.dirso_ool:&a.persistent.dirswo_ool;
    size_t length=r->kind==0?sizeof(a.single):r->kind==1?sizeof(a.vector):sizeof(a.persistent);
    char data[8];struct door_kdesc fds[3];door_receive_ool_t maps[2];memset(maps,0,sizeof(maps));
    *base=(struct door_ioc_receive_desc){.dird_receive={.direc_version=DOOR_ABI_VERSION,.direc_flags=DOOR_RECEIVE_MAP_OOL|DOOR_RECEIVE_WITH_TRAILER,.direc_ptr=(uintptr_t)data,.direc_capacity=sizeof(data)},.dird_capacity=3,.dird_desc_ptr=mode==1?1:(uintptr_t)fds};
    *ctl=(struct door_receive_ool_ctl){.droc_ptr=mode==2?1:(uintptr_t)maps,.droc_capacity=2};
    if(r->kind==1){a.vector.dirso_receive.dirst_receive.dirs_fds=(uintptr_t)&r->fd;a.vector.dirso_receive.dirst_receive.dirs_count=1;}
    size_t page=(size_t)getpagesize();void *record=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(record!=MAP_FAILED);memcpy(record,&a,length);
    if(mode==0)ATF_REQUIRE(mprotect(record,page,PROT_READ)==0);
    int before=free_slot(r->fd);long result;
    if(r->kind==0)result=raw_op(DOOR_SC_RECEIVE_DESC,r->fd,(long)(uintptr_t)record,0,0,0);
    else if(r->kind==1)result=raw_op(DOOR_SC_RECEIVE_SET,(long)(uintptr_t)record,0,0,0,0);
    else result=raw_op(DOOR_SC_RECEIVE_SET_WAIT,r->set,(long)(uintptr_t)record,0,0,0);
    int error=errno;
    ATF_REQUIRE_MSG(result==-1&&error==EFAULT,"raw mode=%u result=%ld errno=%d",mode,result,error);
    ATF_REQUIRE(free_slot(r->fd)==before);
    if(mode!=2){ATF_REQUIRE(maps[0].dro_length>0&&maps[1].dro_length>0);unmapped(&maps[0]);unmapped(&maps[1]);}
    ATF_REQUIRE(munmap(record,page)==0);
}
static void enqueue(struct receiver *r,const door_desc_t *fds,uint_t count)
{
    int once=door_send_once_create(r->fd,0);ATF_REQUIRE(once>=0);
    ATF_REQUIRE(door_send_once_send_desc(once,"q",1,fds,count)==0);close(once);
}
/* Minting requires the endpoint owner; sending an issued capability does not.
 * The child creates its own snapshots, so no creator FD survives its exit. */
static pid_t enqueue_from_child(struct receiver *r,const int inherited[3])
{
    int once=door_send_once_create(r->fd,0),channel[2];
    ATF_REQUIRE(once>=0&&pipe(channel)==0);
    pid_t pid=fork();ATF_REQUIRE(pid>=0);
    if(pid==0){
        close(channel[0]);close(r->fd);if(r->set>=0)close(r->set);
        for(unsigned i=0;i<3;i++)close(inherited[i]);
        int originals[3];
        struct {int result,error,stage;} report={.result=-1};
        door_desc_t send[3];
        for(unsigned i=0;i<3;i++){
            originals[i]=i==0?open("/dev/null",O_RDONLY):i==1?door_ool_create("snapshot",8):door_ool_create("second",6);
            if(originals[i]<0){report.error=errno;report.stage=(int)i+1;goto report;}
            send[i]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=originals[i]};
        }
        report.stage=4;
        report.result=door_send_once_send_desc(once,"q",1,send,3);
        report.error=report.result==-1?errno:0;
report:
        ;ssize_t written;
        do {written=write(channel[1],&report,sizeof(report));} while(written==-1&&errno==EINTR);
        _exit(written==(ssize_t)sizeof(report)&&report.result==0?0:1);
    }
    close(channel[1]);close(once);
    struct {int result,error,stage;} report={.result=-1};ssize_t bytes;
    do {bytes=read(channel[0],&report,sizeof(report));} while(bytes==-1&&errno==EINTR);
    close(channel[0]);
    int status=0;pid_t waited;
    do {waited=waitpid(pid,&status,0);} while(waited==-1&&errno==EINTR);
    ATF_REQUIRE_MSG(waited==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0&&
        bytes==(ssize_t)sizeof(report)&&report.result==0,
        "sender pid=%ld wait=%ld status=%d report_bytes=%ld stage=%d result=%d errno=%d",
        (long)pid,(long)waited,status,(long)bytes,report.stage,report.result,report.error);
    return pid;
}
/* 0 mixed COPY, 1 OOL capacity, 2 payload fault, 3 FD fault,
 * 4 record fault, 5 mapping-vector fault, 6 duplicate OOL,
 * 7 empty OOL, 8 COW, 9 missing mmap rights, 10 empty queue,
 * 11 source process exit, 12 descriptor capacity, 13 MOVE. */
static void run(unsigned kind,unsigned mode)
{
    struct receiver r=setup(kind);size_t page=(size_t)getpagesize();
    char *reservation=mmap(NULL,4*page,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(reservation!=MAP_FAILED);
    void *source=reservation+page;
    ATF_REQUIRE(mmap(source,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON|MAP_FIXED,-1,0)==source);memset(source,0x51,2*page);
    int originals[3];originals[0]=open("/dev/null",O_RDONLY);
    originals[1]=mode==7?door_ool_create(NULL,0):mode==8?door_ool_create_flags(source,2*page,DOOR_OOL_CREATE_REQUIRE_COW):door_ool_create("snapshot",8);
    originals[2]=mode==6?dup(originals[1]):door_ool_create("second",6);
    door_desc_t send[3];for(unsigned i=0;i<3;i++){ATF_REQUIRE(originals[i]>=0);send[i]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|(mode==13?DOOR_RELEASE:0),.d_descriptor=originals[i]};}
    if(mode==9){cap_rights_t rights;cap_rights_init(&rights,CAP_READ,CAP_FSTAT);ATF_REQUIRE(cap_rights_limit(originals[2],&rights)==0);}
    door_received_t request;door_desc_t fds[3];door_receive_ool_t maps[2];uint_t count=0,map_count=99;char data[8];door_receive_trailer_t trailer,sentinel;memset(&trailer,0xa5,sizeof(trailer));sentinel=trailer;
    if(mode==10){ATF_REQUIRE_ERRNO(EAGAIN,receive(&r,data,sizeof(data),&request,fds,3,&count,maps,2,&map_count,&trailer,DOOR_RECEIVE_NONBLOCK)==-1);ATF_REQUIRE(map_count==99&&!memcmp(&trailer,&sentinel,sizeof(trailer)));}
    pid_t sender=getpid();
    if(mode==11)sender=enqueue_from_child(&r,originals);
    else enqueue(&r,send,3);
    if(mode!=13)for(unsigned i=0;i<3;i++)close(originals[i]);
    if(mode==8)memset(source,0x7a,2*page);
    ATF_REQUIRE(munmap(reservation,4*page)==0);
    int before=free_slot(r.fd);
    if(mode==1){ATF_REQUIRE_ERRNO(EMSGSIZE,receive(&r,data,sizeof(data),&request,fds,3,&count,maps,1,&map_count,&trailer,0)==-1);ATF_REQUIRE(map_count==2&&count==3);}
    if(mode==12){ATF_REQUIRE_ERRNO(EMSGSIZE,receive(&r,data,sizeof(data),&request,fds,1,&count,maps,2,&map_count,&trailer,0)==-1);ATF_REQUIRE(map_count==2&&count==3);}
    if(mode==2){ATF_REQUIRE_ERRNO(EFAULT,receive(&r,(void *)1,sizeof(data),&request,fds,3,&count,maps,2,&map_count,&trailer,0)==-1);unmapped(&maps[0]);unmapped(&maps[1]);}
    if(mode>=3&&mode<=5)raw_fault(&r,mode==3?1:mode==4?0:2);
    if(mode==9){
        ATF_REQUIRE_ERRNO(ENOTCAPABLE,receive(&r,data,sizeof(data),&request,fds,3,&count,maps,2,&map_count,&trailer,0)==-1);
        ATF_REQUIRE(free_slot(r.fd)==before&&!memcmp(&trailer,&sentinel,sizeof(trailer)));
        /* Explicit legacy receive still transfers the attenuated capability. */
        ATF_REQUIRE(door_receive_desc(r.fd,data,sizeof(data),&request,fds,3,&count,0)==0);
        for(unsigned i=0;i<3;i++)close(fds[i].d_descriptor);
        teardown(&r);return;
    }
    ATF_REQUIRE(free_slot(r.fd)==before);
    ATF_REQUIRE_MSG(receive(&r,data,sizeof(data),&request,fds,3,&count,maps,2,&map_count,&trailer,0)==0,"kind=%u mode=%u errno=%d",kind,mode,errno);
    ATF_REQUIRE(count==3&&map_count==2&&request.dr_reply_fd==-1&&request.dr_size==1&&data[0]=='q');
    ATF_REQUIRE(request.dr_cred.dc_pid==sender);
    ATF_REQUIRE(trailer.drt_version==1&&trailer.drt_ool_count==2&&trailer.drt_fd_count==3);
    if(kind==1)ATF_REQUIRE(r.selection.drs_endpoint_id==trailer.drt_endpoint);
    if(kind==2)ATF_REQUIRE(r.source.drss_cookie==1001&&r.source.drss_endpoint_id==trailer.drt_endpoint);
    for(unsigned i=0;i<3;i++){ATF_REQUIRE(fcntl(fds[i].d_descriptor,F_GETFD)&FD_CLOEXEC);close(fds[i].d_descriptor);}
    /* Mapping keeps the object alive after sender exit, source unmap and every FD close. */
    for(unsigned i=0;i<2;i++){
        ATF_REQUIRE(maps[i].dro_index==i+1&&maps[i].dro_flags==DOOR_RECEIVE_OOL_IMMUTABLE);
        if(mode==7&&i==0){ATF_REQUIRE(maps[i].dro_size==0&&maps[i].dro_length==0&&maps[i].dro_address==0);continue;}
        ATF_REQUIRE(maps[i].dro_length>=maps[i].dro_size&&maps[i].dro_length%page==0);
        const unsigned char *p=(const void *)(uintptr_t)maps[i].dro_address;
        if(mode==8&&i==0){ATF_REQUIRE(maps[i].dro_size==2*page);for(size_t n=0;n<2*page;n++)ATF_REQUIRE(p[n]==0x51);}
        else ATF_REQUIRE(!memcmp(p,i==0||mode==6?"snapshot":"second",i==0||mode==6?8:6));
        ATF_REQUIRE_ERRNO(EACCES,mprotect((void *)(uintptr_t)maps[i].dro_address,(size_t)maps[i].dro_length,PROT_READ|PROT_WRITE)==-1);
        ATF_REQUIRE_ERRNO(EACCES,mprotect((void *)(uintptr_t)maps[i].dro_address,(size_t)maps[i].dro_length,PROT_READ|PROT_EXEC)==-1);
        ATF_REQUIRE(munmap((void *)(uintptr_t)maps[i].dro_address,(size_t)maps[i].dro_length)==0);
    }
    teardown(&r);
}

struct job {int fd,result,error;char query,reply[8];door_desc_t desc;door_arg_t arg;pthread_t thread;};
static void *call_thread(void *cookie)
{
    struct job *j=cookie;j->result=door_call(j->fd,&j->arg);j->error=errno;return NULL;
}
struct completion {unsigned calls;int status;};
static void completed(uint64_t id,int status,const void *data,size_t size,door_desc_t *fds,uint_t count,void *cookie)
{
    (void)data;(void)fds;struct completion *c=cookie;ATF_REQUIRE(id!=0&&size==0&&count==0);c->calls++;c->status=status;
}
struct relay {int target;};
static void forward(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    struct relay *r=cookie;ATF_REQUIRE(count==1);
    ATF_REQUIRE(door_forward_ool(r->target,data,size,fds[0].d_descriptor)==0);
    close(fds[0].d_descriptor);
}
static void call_case(unsigned kind,unsigned mode)
{
    struct receiver r=setup(kind);int ool=door_ool_create("call",4);ATF_REQUIRE(ool>=0);
    int relay_fd=-1;struct relay relay={.target=r.fd};
    if(mode==2){relay_fd=door_create(forward,&relay,DOOR_ALLOW_FORWARD);ATF_REQUIRE(relay_fd>=0);}
    struct job j={.fd=mode==2?relay_fd:r.fd,.query='q',.desc={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=ool}};
    j.arg=(door_arg_t){.data_ptr=&j.query,.data_size=1,.desc_ptr=&j.desc,.desc_num=1,.rbuf=j.reply,.rsize=sizeof(j.reply)};
    door_async_t *ctx=NULL;struct completion done={0};
    if(mode==1){uint64_t id;ATF_REQUIRE(door_async_open_poll(r.fd,2,&ctx)==0);ATF_REQUIRE(door_async_submit_fds(ctx,&j.query,1,&j.desc,1,completed,&done,&id)==0);}
    else ATF_REQUIRE(pthread_create(&j.thread,NULL,call_thread,&j)==0);
    door_received_t request;door_desc_t fd;door_receive_ool_t map;uint_t n,m;door_receive_trailer_t trailer;char data[8];
    ATF_REQUIRE(receive(&r,data,sizeof(data),&request,&fd,1,&n,&map,1,&m,&trailer,0)==0);
    ATF_REQUIRE(n==1&&m==1&&map.dro_index==0&&map.dro_size==4&&!memcmp((void *)(uintptr_t)map.dro_address,"call",4));
    ATF_REQUIRE(request.dr_reply_fd>=0&&request.dr_cred.dc_pid==getpid());
    if(mode==2)ATF_REQUIRE(trailer.drt_forward_depth==1&&(trailer.drt_flags&DOOR_RECEIVE_TRAILER_FORWARDED));
    ATF_REQUIRE(door_reply_send(request.dr_reply_fd,0,NULL,0)==0);close(request.dr_reply_fd);close(fd.d_descriptor);close(ool);
    ATF_REQUIRE(munmap((void *)(uintptr_t)map.dro_address,(size_t)map.dro_length)==0);
    if(mode==1){while(!done.calls){ATF_REQUIRE(door_async_dispatch(ctx,16)>=0);if(!done.calls){struct pollfd p={.fd=door_async_poll_fd(ctx),.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);}}ATF_REQUIRE(done.calls==1&&done.status==0&&door_async_close(ctx)==0);}
    else {ATF_REQUIRE(pthread_join(j.thread,NULL)==0);ATF_REQUIRE_MSG(j.result==0,"CALL errno=%d",j.error);}
    if(relay_fd>=0){ATF_REQUIRE(door_revoke(relay_fd)==0);close(relay_fd);}
    teardown(&r);
}

ATF_TC_WITHOUT_HEAD(single_mixed);
ATF_TC_BODY(single_mixed,tc){(void)tc;run(0,0);}

ATF_TC_WITHOUT_HEAD(single_capacity_retry);
ATF_TC_BODY(single_capacity_retry,tc){(void)tc;run(0,1);}

ATF_TC_WITHOUT_HEAD(single_data_fault);
ATF_TC_BODY(single_data_fault,tc){(void)tc;run(0,2);}

ATF_TC_WITHOUT_HEAD(single_descriptor_fault);
ATF_TC_BODY(single_descriptor_fault,tc){(void)tc;run(0,3);}

ATF_TC_WITHOUT_HEAD(single_record_fault);
ATF_TC_BODY(single_record_fault,tc){(void)tc;run(0,4);}

ATF_TC_WITHOUT_HEAD(single_mapping_fault);
ATF_TC_BODY(single_mapping_fault,tc){(void)tc;run(0,5);}

ATF_TC_WITHOUT_HEAD(single_duplicate_ool);
ATF_TC_BODY(single_duplicate_ool,tc){(void)tc;run(0,6);}

ATF_TC_WITHOUT_HEAD(single_empty_ool);
ATF_TC_BODY(single_empty_ool,tc){(void)tc;run(0,7);}

ATF_TC_WITHOUT_HEAD(single_cow);
ATF_TC_BODY(single_cow,tc){(void)tc;run(0,8);}

ATF_TC_WITHOUT_HEAD(single_rights_retry);
ATF_TC_BODY(single_rights_retry,tc){(void)tc;run(0,9);}

ATF_TC_WITHOUT_HEAD(single_empty_queue);
ATF_TC_BODY(single_empty_queue,tc){(void)tc;run(0,10);}

ATF_TC_WITHOUT_HEAD(single_sender_exit);
ATF_TC_BODY(single_sender_exit,tc){(void)tc;run(0,11);}

ATF_TC_WITHOUT_HEAD(single_fd_capacity);
ATF_TC_BODY(single_fd_capacity,tc){(void)tc;run(0,12);}

ATF_TC_WITHOUT_HEAD(single_move);
ATF_TC_BODY(single_move,tc){(void)tc;run(0,13);}

ATF_TC_WITHOUT_HEAD(vector_mixed);
ATF_TC_BODY(vector_mixed,tc){(void)tc;run(1,0);}

ATF_TC_WITHOUT_HEAD(vector_capacity_retry);
ATF_TC_BODY(vector_capacity_retry,tc){(void)tc;run(1,1);}

ATF_TC_WITHOUT_HEAD(vector_data_fault);
ATF_TC_BODY(vector_data_fault,tc){(void)tc;run(1,2);}

ATF_TC_WITHOUT_HEAD(vector_descriptor_fault);
ATF_TC_BODY(vector_descriptor_fault,tc){(void)tc;run(1,3);}

ATF_TC_WITHOUT_HEAD(vector_record_fault);
ATF_TC_BODY(vector_record_fault,tc){(void)tc;run(1,4);}

ATF_TC_WITHOUT_HEAD(vector_mapping_fault);
ATF_TC_BODY(vector_mapping_fault,tc){(void)tc;run(1,5);}

ATF_TC_WITHOUT_HEAD(vector_duplicate_ool);
ATF_TC_BODY(vector_duplicate_ool,tc){(void)tc;run(1,6);}

ATF_TC_WITHOUT_HEAD(vector_empty_ool);
ATF_TC_BODY(vector_empty_ool,tc){(void)tc;run(1,7);}

ATF_TC_WITHOUT_HEAD(vector_cow);
ATF_TC_BODY(vector_cow,tc){(void)tc;run(1,8);}

ATF_TC_WITHOUT_HEAD(vector_rights_retry);
ATF_TC_BODY(vector_rights_retry,tc){(void)tc;run(1,9);}

ATF_TC_WITHOUT_HEAD(vector_empty_queue);
ATF_TC_BODY(vector_empty_queue,tc){(void)tc;run(1,10);}

ATF_TC_WITHOUT_HEAD(vector_sender_exit);
ATF_TC_BODY(vector_sender_exit,tc){(void)tc;run(1,11);}

ATF_TC_WITHOUT_HEAD(vector_fd_capacity);
ATF_TC_BODY(vector_fd_capacity,tc){(void)tc;run(1,12);}

ATF_TC_WITHOUT_HEAD(vector_move);
ATF_TC_BODY(vector_move,tc){(void)tc;run(1,13);}

ATF_TC_WITHOUT_HEAD(persistent_mixed);
ATF_TC_BODY(persistent_mixed,tc){(void)tc;run(2,0);}

ATF_TC_WITHOUT_HEAD(persistent_capacity_retry);
ATF_TC_BODY(persistent_capacity_retry,tc){(void)tc;run(2,1);}

ATF_TC_WITHOUT_HEAD(persistent_data_fault);
ATF_TC_BODY(persistent_data_fault,tc){(void)tc;run(2,2);}

ATF_TC_WITHOUT_HEAD(persistent_descriptor_fault);
ATF_TC_BODY(persistent_descriptor_fault,tc){(void)tc;run(2,3);}

ATF_TC_WITHOUT_HEAD(persistent_record_fault);
ATF_TC_BODY(persistent_record_fault,tc){(void)tc;run(2,4);}

ATF_TC_WITHOUT_HEAD(persistent_mapping_fault);
ATF_TC_BODY(persistent_mapping_fault,tc){(void)tc;run(2,5);}

ATF_TC_WITHOUT_HEAD(persistent_duplicate_ool);
ATF_TC_BODY(persistent_duplicate_ool,tc){(void)tc;run(2,6);}

ATF_TC_WITHOUT_HEAD(persistent_empty_ool);
ATF_TC_BODY(persistent_empty_ool,tc){(void)tc;run(2,7);}

ATF_TC_WITHOUT_HEAD(persistent_cow);
ATF_TC_BODY(persistent_cow,tc){(void)tc;run(2,8);}

ATF_TC_WITHOUT_HEAD(persistent_rights_retry);
ATF_TC_BODY(persistent_rights_retry,tc){(void)tc;run(2,9);}

ATF_TC_WITHOUT_HEAD(persistent_empty_queue);
ATF_TC_BODY(persistent_empty_queue,tc){(void)tc;run(2,10);}

ATF_TC_WITHOUT_HEAD(persistent_sender_exit);
ATF_TC_BODY(persistent_sender_exit,tc){(void)tc;run(2,11);}

ATF_TC_WITHOUT_HEAD(persistent_fd_capacity);
ATF_TC_BODY(persistent_fd_capacity,tc){(void)tc;run(2,12);}

ATF_TC_WITHOUT_HEAD(persistent_move);
ATF_TC_BODY(persistent_move,tc){(void)tc;run(2,13);}

ATF_TC_WITHOUT_HEAD(single_sync_call);
ATF_TC_BODY(single_sync_call,tc){(void)tc;call_case(0,0);}

ATF_TC_WITHOUT_HEAD(single_async_call);
ATF_TC_BODY(single_async_call,tc){(void)tc;call_case(0,1);}

ATF_TC_WITHOUT_HEAD(single_forwarded);
ATF_TC_BODY(single_forwarded,tc){(void)tc;call_case(0,2);}

ATF_TC_WITHOUT_HEAD(vector_sync_call);
ATF_TC_BODY(vector_sync_call,tc){(void)tc;call_case(1,0);}

ATF_TC_WITHOUT_HEAD(vector_async_call);
ATF_TC_BODY(vector_async_call,tc){(void)tc;call_case(1,1);}

ATF_TC_WITHOUT_HEAD(vector_forwarded);
ATF_TC_BODY(vector_forwarded,tc){(void)tc;call_case(1,2);}

ATF_TC_WITHOUT_HEAD(persistent_sync_call);
ATF_TC_BODY(persistent_sync_call,tc){(void)tc;call_case(2,0);}

ATF_TC_WITHOUT_HEAD(persistent_async_call);
ATF_TC_BODY(persistent_async_call,tc){(void)tc;call_case(2,1);}

ATF_TC_WITHOUT_HEAD(persistent_forwarded);
ATF_TC_BODY(persistent_forwarded,tc){(void)tc;call_case(2,2);}

ATF_TC_WITHOUT_HEAD(validation);
ATF_TC_BODY(validation,tc)
{
    (void)tc;struct receiver r=setup(0);door_received_t req;door_desc_t fd;door_receive_ool_t map;uint_t n,m=99;door_receive_trailer_t trailer;
    ATF_REQUIRE(sizeof(map)==32&&sizeof(struct door_receive_ool_ctl)==16);
    ATF_REQUIRE(sizeof(struct door_ioc_receive_desc_ool)==232&&sizeof(struct door_ioc_receive_set_ool)==264&&sizeof(struct door_ioc_receive_set_wait_ool)==248);
    ATF_REQUIRE_ERRNO(EINVAL,door_receive_desc_ool(r.fd,NULL,0,&req,&fd,1,&n,&map,1,NULL,&trailer,0)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_receive_desc_ool(r.fd,NULL,0,&req,&fd,1,&n,&map,1,&m,NULL,0)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_receive_desc_ool(r.fd,NULL,0,&req,&fd,1,&n,NULL,1,&m,&trailer,0)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_receive_desc_ool(r.fd,NULL,0,&req,&fd,1,&n,&map,1,&m,&trailer,DOOR_RECEIVE_MAP_OOL)==-1);
    ATF_REQUIRE_ERRNO(E2BIG,door_receive_desc_ool(r.fd,NULL,0,&req,&fd,1,&n,&map,1025,&m,&trailer,0)==-1);
    teardown(&r);
}
ATF_TC_WITHOUT_HEAD(no_ool_resources);
ATF_TC_BODY(no_ool_resources,tc)
{
    (void)tc;struct receiver r=setup(0);int array=door_cap_array_create(NULL,0);ATF_REQUIRE(array>=0);
    door_desc_t send={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=array};enqueue(&r,&send,1);close(array);
    door_received_t req;door_desc_t fd;uint_t n,m=99;door_receive_trailer_t trailer;char data[8];
    ATF_REQUIRE(receive(&r,data,sizeof(data),&req,&fd,1,&n,NULL,0,&m,&trailer,0)==0);
    ATF_REQUIRE(n==1&&m==0&&trailer.drt_ool_count==0&&trailer.drt_cap_array_count==1);
    uint_t elements;ATF_REQUIRE(door_cap_array_count(fd.d_descriptor,&elements)==0&&elements==0);close(fd.d_descriptor);teardown(&r);
}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,single_mixed);
    ATF_TP_ADD_TC(tp,single_capacity_retry);
    ATF_TP_ADD_TC(tp,single_data_fault);
    ATF_TP_ADD_TC(tp,single_descriptor_fault);
    ATF_TP_ADD_TC(tp,single_record_fault);
    ATF_TP_ADD_TC(tp,single_mapping_fault);
    ATF_TP_ADD_TC(tp,single_duplicate_ool);
    ATF_TP_ADD_TC(tp,single_empty_ool);
    ATF_TP_ADD_TC(tp,single_cow);
    ATF_TP_ADD_TC(tp,single_rights_retry);
    ATF_TP_ADD_TC(tp,single_empty_queue);
    ATF_TP_ADD_TC(tp,single_sender_exit);
    ATF_TP_ADD_TC(tp,single_fd_capacity);
    ATF_TP_ADD_TC(tp,single_move);
    ATF_TP_ADD_TC(tp,vector_mixed);
    ATF_TP_ADD_TC(tp,vector_capacity_retry);
    ATF_TP_ADD_TC(tp,vector_data_fault);
    ATF_TP_ADD_TC(tp,vector_descriptor_fault);
    ATF_TP_ADD_TC(tp,vector_record_fault);
    ATF_TP_ADD_TC(tp,vector_mapping_fault);
    ATF_TP_ADD_TC(tp,vector_duplicate_ool);
    ATF_TP_ADD_TC(tp,vector_empty_ool);
    ATF_TP_ADD_TC(tp,vector_cow);
    ATF_TP_ADD_TC(tp,vector_rights_retry);
    ATF_TP_ADD_TC(tp,vector_empty_queue);
    ATF_TP_ADD_TC(tp,vector_sender_exit);
    ATF_TP_ADD_TC(tp,vector_fd_capacity);
    ATF_TP_ADD_TC(tp,vector_move);
    ATF_TP_ADD_TC(tp,persistent_mixed);
    ATF_TP_ADD_TC(tp,persistent_capacity_retry);
    ATF_TP_ADD_TC(tp,persistent_data_fault);
    ATF_TP_ADD_TC(tp,persistent_descriptor_fault);
    ATF_TP_ADD_TC(tp,persistent_record_fault);
    ATF_TP_ADD_TC(tp,persistent_mapping_fault);
    ATF_TP_ADD_TC(tp,persistent_duplicate_ool);
    ATF_TP_ADD_TC(tp,persistent_empty_ool);
    ATF_TP_ADD_TC(tp,persistent_cow);
    ATF_TP_ADD_TC(tp,persistent_rights_retry);
    ATF_TP_ADD_TC(tp,persistent_empty_queue);
    ATF_TP_ADD_TC(tp,persistent_sender_exit);
    ATF_TP_ADD_TC(tp,persistent_fd_capacity);
    ATF_TP_ADD_TC(tp,persistent_move);
    ATF_TP_ADD_TC(tp,single_sync_call);
    ATF_TP_ADD_TC(tp,single_async_call);
    ATF_TP_ADD_TC(tp,single_forwarded);
    ATF_TP_ADD_TC(tp,vector_sync_call);
    ATF_TP_ADD_TC(tp,vector_async_call);
    ATF_TP_ADD_TC(tp,vector_forwarded);
    ATF_TP_ADD_TC(tp,persistent_sync_call);
    ATF_TP_ADD_TC(tp,persistent_async_call);
    ATF_TP_ADD_TC(tp,persistent_forwarded);
    ATF_TP_ADD_TC(tp,validation);
    ATF_TP_ADD_TC(tp,no_ool_resources);
    return atf_no_error();
}
