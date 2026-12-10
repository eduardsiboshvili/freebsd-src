/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct area {char *base,*data;size_t size,page;};
static struct area area(unsigned value)
{
    struct area a={.page=(size_t)getpagesize()};a.size=2*a.page;
    a.base=mmap(NULL,a.size+2*a.page,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(a.base!=MAP_FAILED);a.data=a.base+a.page;
    ATF_REQUIRE(mmap(a.data,a.size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON|MAP_FIXED,-1,0)==a.data);memset(a.data,(int)value,a.size);return a;
}
static void destroy(struct area a){ATF_REQUIRE(munmap(a.base,a.size+2*a.page)==0);}
static void missing(struct area a){char state;ATF_REQUIRE_ERRNO(ENOMEM,mincore(a.data,a.page,&state)==-1);}
static void intact(struct area a,unsigned value){for(size_t i=0;i<a.size;i++)ATF_REQUIRE((unsigned char)a.data[i]==value);a.data[0]=(char)value;}
static int endpoint(void){alarm(40);int fd=door_receive_create_desc(0);ATF_REQUIRE(fd>=0);return fd;}
static int mint(int fd){int cap=door_send_once_create(fd,0);ATF_REQUIRE(cap>=0);return cap;}
static void state(int cap,unsigned expected){door_send_once_info_t info;ATF_REQUIRE(door_send_once_info(cap,&info)==0&&info.dsoi_state==expected);}
static void stop(int service,int cap){ATF_REQUIRE(door_revoke(service)==0);close(cap);close(service);}
static int send_batch(int cap,const void *metadata,const door_ool_source_t *ranges,uint_t count,const door_desc_t *extras,uint_t extra_count)
{
    return door_send_once_send_ool_consumev(cap,metadata,4,ranges,count,extras,extra_count);
}
static void receive_batch(int service,unsigned count,const size_t *sizes,const unsigned *values,unsigned extras,pid_t caller)
{
    char data[8];door_received_t request;door_desc_t fds[DOOR_OOL_CONSUMEV_MAX+1];uint_t n;
    ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&request,fds,DOOR_OOL_CONSUMEV_MAX+1,&n,DOOR_RECEIVE_NONBLOCK)==0);
    ATF_REQUIRE(n==count+extras&&request.dr_reply_fd==-1&&request.dr_size==4&&!memcmp(data,"meta",4)&&request.dr_cred.dc_pid==caller);
    for(unsigned i=0;i<n;i++){
        ATF_REQUIRE(fcntl(fds[i].d_descriptor,F_GETFD)&FD_CLOEXEC);
        if(i<count){door_ool_t map;ATF_REQUIRE(door_ool_map(fds[i].d_descriptor,&map)==0&&map.dol_size==sizes[i]);const unsigned char *p=map.dol_addr;
            for(size_t j=0;j<sizes[i];j++){ATF_REQUIRE(p[j]==values[i]);}ATF_REQUIRE(door_ool_release(&map)==0);}
        close(fds[i].d_descriptor);
    }
}
/* Success and deterministic pre-commit rollback cases share identical retry. */
static void run(unsigned mode)
{
    int service=endpoint(),cap=mint(service);unsigned count=mode==1?DOOR_OOL_CONSUMEV_MAX:mode==3?0:2;
    struct area areas[DOOR_OOL_CONSUMEV_MAX];door_ool_source_t ranges[DOOR_OOL_CONSUMEV_MAX];size_t sizes[DOOR_OOL_CONSUMEV_MAX];unsigned values[DOOR_OOL_CONSUMEV_MAX];
    for(unsigned i=0;i<count;i++){areas[i]=area(0x51+i);ranges[i]=(door_ool_source_t){areas[i].data,areas[i].size};sizes[i]=areas[i].size;values[i]=0x51+i;}
    if(mode==2){door_ool_source_t t=ranges[0];ranges[0]=ranges[1];ranges[1]=t;unsigned v=values[0];values[0]=values[1];values[1]=v;}
    if(mode==4){ranges[1]=(door_ool_source_t){NULL,0};sizes[1]=0;}
    const void *metadata="meta";int expected=0,file=-1;door_desc_t extras[2];unsigned extra_count=0;
    if(mode==5){ranges[1].dos_addr=areas[1].data+1;expected=EINVAL;}
    if(mode==6){ATF_REQUIRE(mprotect(areas[1].data,areas[1].size,PROT_NONE)==0);expected=ENOTSUP;}
    if(mode==7){ATF_REQUIRE(mlock(areas[1].data,areas[1].size)==0);expected=ENOTSUP;}
    if(mode==8){ranges[1]=ranges[0];expected=EINVAL;}
    if(mode==9){ranges[1].dos_addr=areas[1].data+areas[1].page;ranges[1].dos_size=areas[1].page;expected=ENOTSUP;}
    if(mode==10){ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DESC_MAX,1)==0);expected=ENFILE;}
    if(mode==11){ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DATA_MAX,0)==0);expected=ENOBUFS;}
    if(mode==12||mode==16||mode==17){file=open("/dev/null",O_RDONLY);ATF_REQUIRE(file>=0);extras[0]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR|(mode==16?0:DOOR_RELEASE),.d_descriptor=file};extra_count=1;
        if(mode==12){extras[1]=(door_desc_t){.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=1000000};extra_count=2;expected=EBADF;}}
    if(mode==13){metadata=(void *)(uintptr_t)1;expected=EFAULT;}
    if(mode==14){ATF_REQUIRE(mmap(areas[1].data,areas[1].size,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON|MAP_FIXED,-1,0)==areas[1].data);memset(areas[1].data,0x52,areas[1].size);expected=ENOTSUP;}
    if(mode==15){ranges[0]=(door_ool_source_t){(void *)(uintptr_t)0x10000000,DOOR_OOL_MAX_SIZE};ranges[1]=(door_ool_source_t){(void *)(uintptr_t)0x20000000,DOOR_OOL_MAX_SIZE};expected=EMSGSIZE;}
    struct rlimit saved,limit;int held[64];unsigned held_count=0;
    if(mode==19){ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);limit=saved;if(limit.rlim_cur>64)limit.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limit)==0);
        while(held_count<64){int fd=open("/dev/null",O_RDONLY);if(fd<0)break;held[held_count++]=fd;}ATF_REQUIRE(held_count>0&&held_count<64);}
    int result=send_batch(cap,metadata,ranges,count,extras,extra_count),error=errno;
    if(mode==19){while(held_count){close(held[--held_count]);}ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);}
    if(expected){
        ATF_REQUIRE_MSG(result==-1&&error==expected,"mode=%u result=%d errno=%d expected=%d",mode,result,error,expected);state(cap,DOOR_SEND_ONCE_READY);
        if(mode==6)ATF_REQUIRE(mprotect(areas[1].data,areas[1].size,PROT_READ|PROT_WRITE)==0);
        if(mode==7)ATF_REQUIRE(munlock(areas[1].data,areas[1].size)==0);
        for(unsigned i=0;i<count;i++)intact(areas[i],0x51+i);
        if(file>=0){ATF_REQUIRE(fcntl(file,F_GETFD)>=0);close(file);file=-1;}
        if(mode==14){ATF_REQUIRE(mmap(areas[1].data,areas[1].size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON|MAP_FIXED,-1,0)==areas[1].data);memset(areas[1].data,0x52,areas[1].size);}
        for(unsigned i=0;i<count;i++)ranges[i]=(door_ool_source_t){areas[i].data,areas[i].size};
        ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DESC_MAX,DOOR_OOL_CONSUMEV_MAX+1)==0);ATF_REQUIRE(door_setparam(service,DOOR_PARAM_DATA_MAX,64)==0);
        extra_count=0;ATF_REQUIRE(send_batch(cap,"meta",ranges,count,NULL,0)==0);
    }else ATF_REQUIRE_MSG(result==0,"mode=%u errno=%d",mode,error);
    state(cap,DOOR_SEND_ONCE_SPENT);
    if(mode==17)ATF_REQUIRE_ERRNO(EBADF,fcntl(file,F_GETFD)==-1);
    for(unsigned i=0;i<count;i++){if(mode==4&&i==1)intact(areas[i],0x51+i);else missing(areas[i]);}
    if(mode==18){door_received_t req;door_desc_t fds[2];uint_t n;char data[8];
        ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(service,data,1,&req,fds,2,&n,0)==-1);ATF_REQUIRE(n==2&&req.dr_size==4);
        ATF_REQUIRE_ERRNO(EMSGSIZE,door_receive_desc(service,data,sizeof(data),&req,NULL,0,&n,0)==-1);ATF_REQUIRE(n==2);
        ATF_REQUIRE_ERRNO(EFAULT,door_receive_desc(service,(void *)(uintptr_t)1,sizeof(data),&req,fds,2,&n,0)==-1);}
    receive_batch(service,count,sizes,values,extra_count,getpid());
    if(mode==16)close(file);
    for(unsigned i=0;i<count;i++){destroy(areas[i]);}stop(service,cap);
}

ATF_TC_WITHOUT_HEAD(success);
ATF_TC_BODY(success,tc){(void)tc;run(0);}

ATF_TC_WITHOUT_HEAD(maximum);
ATF_TC_BODY(maximum,tc){(void)tc;run(1);}

ATF_TC_WITHOUT_HEAD(reverse_order);
ATF_TC_BODY(reverse_order,tc){(void)tc;run(2);}

ATF_TC_WITHOUT_HEAD(empty_vector);
ATF_TC_BODY(empty_vector,tc){(void)tc;run(3);}

ATF_TC_WITHOUT_HEAD(empty_member);
ATF_TC_BODY(empty_member,tc){(void)tc;run(4);}

ATF_TC_WITHOUT_HEAD(unaligned_retry);
ATF_TC_BODY(unaligned_retry,tc){(void)tc;run(5);}

ATF_TC_WITHOUT_HEAD(unreadable_retry);
ATF_TC_BODY(unreadable_retry,tc){(void)tc;run(6);}

ATF_TC_WITHOUT_HEAD(wired_retry);
ATF_TC_BODY(wired_retry,tc){(void)tc;run(7);}

ATF_TC_WITHOUT_HEAD(duplicate_retry);
ATF_TC_BODY(duplicate_retry,tc){(void)tc;run(8);}

ATF_TC_WITHOUT_HEAD(subrange_retry);
ATF_TC_BODY(subrange_retry,tc){(void)tc;run(9);}

ATF_TC_WITHOUT_HEAD(descriptor_limit_retry);
ATF_TC_BODY(descriptor_limit_retry,tc){(void)tc;run(10);}

ATF_TC_WITHOUT_HEAD(data_limit_retry);
ATF_TC_BODY(data_limit_retry,tc){(void)tc;run(11);}

ATF_TC_WITHOUT_HEAD(partial_capture_retry);
ATF_TC_BODY(partial_capture_retry,tc){(void)tc;run(12);}

ATF_TC_WITHOUT_HEAD(metadata_fault_retry);
ATF_TC_BODY(metadata_fault_retry,tc){(void)tc;run(13);}

ATF_TC_WITHOUT_HEAD(shared_retry);
ATF_TC_BODY(shared_retry,tc){(void)tc;run(14);}

ATF_TC_WITHOUT_HEAD(aggregate_limit_retry);
ATF_TC_BODY(aggregate_limit_retry,tc){(void)tc;run(15);}

ATF_TC_WITHOUT_HEAD(extra_copy);
ATF_TC_BODY(extra_copy,tc){(void)tc;run(16);}

ATF_TC_WITHOUT_HEAD(extra_move);
ATF_TC_BODY(extra_move,tc){(void)tc;run(17);}

ATF_TC_WITHOUT_HEAD(receive_retry);
ATF_TC_BODY(receive_retry,tc){(void)tc;run(18);}

ATF_TC_WITHOUT_HEAD(sender_fd_limit);
ATF_TC_BODY(sender_fd_limit,tc){(void)tc;run(19);}

static void denied(unsigned mode)
{
    int service=mode==1?door_receive_create(0):endpoint();ATF_REQUIRE(service>=0);int cap=mint(service);struct area a[2]={area(0x51),area(0x52)};door_ool_source_t ranges[2]={{a[0].data,a[0].size},{a[1].data,a[1].size}};
    int expected=ENOTSUP;
    if(mode==0){ATF_REQUIRE(door_revoke(service)==0);expected=EBADF;}
    if(mode==2){cap_rights_t rights;cap_rights_init(&rights,CAP_DOOR_INFO);ATF_REQUIRE(cap_rights_limit(cap,&rights)==0);expected=ENOTCAPABLE;}
    ATF_REQUIRE_ERRNO(expected,send_batch(cap,"meta",ranges,2,NULL,0)==-1);state(cap,mode==0?DOOR_SEND_ONCE_DEAD:DOOR_SEND_ONCE_READY);
    for(unsigned i=0;i<2;i++){intact(a[i],0x51+i);destroy(a[i]);}
    if(mode==0){close(cap);close(service);}else stop(service,cap);
}
#define DENIED_CASE(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;denied(mode);}
DENIED_CASE(dead_endpoint,0)
DENIED_CASE(descriptor_refusal,1)
DENIED_CASE(capsicum_preserves,2)
ATF_TC_WITHOUT_HEAD(full_queue_retry);
ATF_TC_BODY(full_queue_retry,tc)
{
    (void)tc;int service=endpoint();unsigned queued=0;
    for(;queued<8192;queued++){int token=mint(service);int result=door_send_once_send(token,NULL,0),error=errno;close(token);if(result==-1){ATF_REQUIRE(error==EAGAIN);break;}}
    ATF_REQUIRE(queued>0&&queued<8192);int cap=mint(service);struct area a[2]={area(0x51),area(0x52)};door_ool_source_t ranges[2]={{a[0].data,a[0].size},{a[1].data,a[1].size}};
    ATF_REQUIRE_ERRNO(EAGAIN,send_batch(cap,"meta",ranges,2,NULL,0)==-1);state(cap,DOOR_SEND_ONCE_READY);for(unsigned i=0;i<2;i++)intact(a[i],0x51+i);
    door_received_t request;ATF_REQUIRE(door_receive(service,NULL,0,&request,0)==0&&request.dr_reply_fd==-1);
    ATF_REQUIRE(send_batch(cap,"meta",ranges,2,NULL,0)==0);
    for(unsigned i=1;i<queued;i++)ATF_REQUIRE(door_receive(service,NULL,0,&request,0)==0&&request.dr_reply_fd==-1);
    size_t sizes[2]={a[0].size,a[1].size};unsigned values[2]={0x51,0x52};receive_batch(service,2,sizes,values,0,getpid());
    for(unsigned i=0;i<2;i++){missing(a[i]);destroy(a[i]);}stop(service,cap);
}
struct racing {int cap,result,error;door_ool_source_t ranges[2];atomic_int *go;};
static void *race_send(void *cookie)
{
    struct racing *r=cookie;while(!atomic_load_explicit(r->go,memory_order_acquire)){}
    r->result=send_batch(r->cap,"meta",r->ranges,2,NULL,0);r->error=errno;return NULL;
}
ATF_TC_WITHOUT_HEAD(alias_single_winner);
ATF_TC_BODY(alias_single_winner,tc)
{
    (void)tc;int service=endpoint(),cap=mint(service),alias=dup(cap);ATF_REQUIRE(alias>=0);struct area a[2][2];struct racing jobs[2];pthread_t threads[2];atomic_int go=0;
    for(unsigned i=0;i<2;i++){jobs[i]=(struct racing){.cap=i?alias:cap,.go=&go};for(unsigned j=0;j<2;j++){a[i][j]=area(0x51+2*i+j);jobs[i].ranges[j]=(door_ool_source_t){a[i][j].data,a[i][j].size};}ATF_REQUIRE(pthread_create(&threads[i],NULL,race_send,&jobs[i])==0);}
    atomic_store_explicit(&go,1,memory_order_release);unsigned winners=0,winner=0;
    for(unsigned i=0;i<2;i++){ATF_REQUIRE(pthread_join(threads[i],NULL)==0);if(jobs[i].result==0){winners++;winner=i;}else ATF_REQUIRE(jobs[i].error==EBUSY||jobs[i].error==EALREADY);}
    ATF_REQUIRE(winners==1);for(unsigned i=0;i<2;i++)for(unsigned j=0;j<2;j++){if(i==winner)missing(a[i][j]);else intact(a[i][j],0x51+2*i+j);}
    size_t sizes[2]={a[winner][0].size,a[winner][1].size};unsigned values[2]={0x51+2*winner,0x52+2*winner};receive_batch(service,2,sizes,values,0,getpid());
    for(unsigned i=0;i<2;i++){for(unsigned j=0;j<2;j++){destroy(a[i][j]);}}close(alias);stop(service,cap);
}
static void callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count)
{
    int output=*(int *)cookie;if(size!=4||count!=2||memcmp(data,"meta",4))_exit(31);
    for(unsigned i=0;i<2;i++){door_ool_t map;if(door_ool_map(fds[i].d_descriptor,&map)==-1)_exit(32);const unsigned char *p=map.dol_addr;
        if(map.dol_size!=2*(size_t)getpagesize()||p[0]!=0x51+i||p[map.dol_size-1]!=0x51+i)_exit(33);
        if(door_ool_release(&map)==-1){_exit(34);}close(fds[i].d_descriptor);}
    if(write(output,"x",1)!=1){_exit(35);}(void)door_return(NULL,0,NULL,0);
}
ATF_TC_WITHOUT_HEAD(callback_endpoint);
ATF_TC_BODY(callback_endpoint,tc)
{
    (void)tc;alarm(40);int p[2];ATF_REQUIRE(pipe(p)==0);int service=door_create(callback,&p[1],0);ATF_REQUIRE(service>=0);int cap=mint(service);struct area a[2]={area(0x51),area(0x52)};door_ool_source_t ranges[2]={{a[0].data,a[0].size},{a[1].data,a[1].size}};
    ATF_REQUIRE(send_batch(cap,"meta",ranges,2,NULL,0)==0);struct pollfd pollfd={.fd=p[0],.events=POLLIN};ATF_REQUIRE(poll(&pollfd,1,10000)==1);char byte;ATF_REQUIRE(read(p[0],&byte,1)==1);
    for(unsigned i=0;i<2;i++){destroy(a[i]);}stop(service,cap);close(p[0]);close(p[1]);
}
ATF_TC_WITHOUT_HEAD(automatic_receive_placement);
ATF_TC_BODY(automatic_receive_placement,tc)
{
    (void)tc;int service=endpoint(),cap=mint(service);struct area a[2]={area(0x51),area(0x52)};door_ool_source_t ranges[2]={{a[0].data,a[0].size},{a[1].data,a[1].size}};
    ATF_REQUIRE(send_batch(cap,"meta",ranges,2,NULL,0)==0);for(unsigned i=0;i<2;i++){missing(a[i]);destroy(a[i]);}
    door_received_t request;door_desc_t fds[2];door_receive_ool_t maps[2];door_receive_trailer_t trailer;uint_t count,n;char data[8];
    ATF_REQUIRE(door_receive_desc_ool(service,data,sizeof(data),&request,fds,2,&count,maps,2,&n,&trailer,0)==0&&count==2&&n==2&&trailer.drt_ool_count==2&&request.dr_reply_fd==-1);
    for(unsigned i=0;i<2;i++)close(fds[i].d_descriptor);
    for(unsigned i=0;i<2;i++){const unsigned char *p=(const void *)(uintptr_t)maps[i].dro_address;ATF_REQUIRE(maps[i].dro_index==i&&p[0]==0x51+i&&p[maps[i].dro_size-1]==0x51+i);ATF_REQUIRE(munmap((void *)(uintptr_t)maps[i].dro_address,(size_t)maps[i].dro_length)==0);}stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(sender_exit);
ATF_TC_BODY(sender_exit,tc)
{
    (void)tc;int service=endpoint(),cap=mint(service);pid_t pid=fork();ATF_REQUIRE(pid>=0);
    if(pid==0){
        close(service);size_t page=(size_t)getpagesize();door_ool_source_t ranges[2];
        for(unsigned i=0;i<2;i++){char *base=mmap(NULL,4*page,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);if(base==MAP_FAILED)_exit(1);void *data=base+page;
            if(mmap(data,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON|MAP_FIXED,-1,0)!=data){_exit(2);}memset(data,0x51+(int)i,2*page);ranges[i]=(door_ool_source_t){data,2*page};}
        _exit(send_batch(cap,"meta",ranges,2,NULL,0)==0?0:3);
    }
    int status;ATF_REQUIRE(waitpid(pid,&status,0)==pid);ATF_REQUIRE_MSG(WIFEXITED(status)&&WEXITSTATUS(status)==0,"sender status=%d",status);
    size_t sizes[2]={2*(size_t)getpagesize(),2*(size_t)getpagesize()};unsigned values[2]={0x51,0x52};receive_batch(service,2,sizes,values,0,pid);state(cap,DOOR_SEND_ONCE_SPENT);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(public_validation);
ATF_TC_BODY(public_validation,tc)
{
    (void)tc;int service=endpoint(),cap=mint(service);door_ool_source_t source={0};
    ATF_REQUIRE_ERRNO(EINVAL,door_send_once_send_ool_consumev(cap,NULL,0,NULL,1,NULL,0)==-1);
    ATF_REQUIRE_ERRNO(E2BIG,door_send_once_send_ool_consumev(cap,NULL,0,&source,DOOR_OOL_CONSUMEV_MAX+1,NULL,0)==-1);
    ATF_REQUIRE_ERRNO(E2BIG,door_send_once_send_ool_consumev(cap,NULL,0,&source,1,NULL,1024)==-1);
    ATF_REQUIRE_ERRNO(EMSGSIZE,door_send_once_send_ool_consumev(cap,"q",DOOR_FORWARD_DATA_MAX+1,NULL,0,NULL,0)==-1);
    state(cap,DOOR_SEND_ONCE_READY);stop(service,cap);
}
ATF_TC_WITHOUT_HEAD(vfork_preserves);
ATF_TC_BODY(vfork_preserves,tc)
{
    (void)tc;int service=endpoint(),cap=mint(service);struct area a[2]={area(0x51),area(0x52)};door_ool_source_t ranges[2]={{a[0].data,a[0].size},{a[1].data,a[1].size}};pid_t pid=vfork();ATF_REQUIRE(pid>=0);
    if(pid==0){int result=send_batch(cap,"meta",ranges,2,NULL,0);_exit(result==-1&&errno==EBUSY?0:1);}int status;ATF_REQUIRE(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    state(cap,DOOR_SEND_ONCE_READY);for(unsigned i=0;i<2;i++){intact(a[i],0x51+i);destroy(a[i]);}stop(service,cap);
}

static void raw_inputs(unsigned mode)
{
    int service=endpoint(),cap=mint(service);struct area a[2]={area(0x51),area(0x52)};struct door_ool_range vector[2]={{(uintptr_t)a[0].data,a[0].size},{(uintptr_t)a[1].data,a[1].size}};
    struct door_ioc_send_once_oolv arg={.disov_message={.disos_version=DOOR_ABI_VERSION,.disos_data_ptr=(uintptr_t)"meta",.disos_data_size=4},.disov_ranges=(uintptr_t)vector,.disov_count=2};
    void *record=&arg;void *readonly=NULL;
    if(mode==0){readonly=mmap(NULL,a[0].page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(readonly!=MAP_FAILED);memcpy(readonly,&arg,sizeof(arg));ATF_REQUIRE(mprotect(readonly,a[0].page,PROT_READ)==0);record=readonly;}
    if(mode==1){memcpy(a[0].data,&arg,sizeof(arg));record=a[0].data;}
    if(mode==2){memcpy(a[0].data,vector,sizeof(vector));arg.disov_ranges=(uintptr_t)a[0].data;}
    if(mode==3){memcpy(a[0].data,"meta",4);arg.disov_message.disos_data_ptr=(uintptr_t)a[0].data;}
    unsigned char *expected[2];for(unsigned i=0;i<2;i++){expected[i]=malloc(a[i].size);ATF_REQUIRE(expected[i]!=NULL);memcpy(expected[i],a[i].data,a[i].size);}
    ATF_REQUIRE_MSG(raw_op(DOOR_SC_SEND_ONCE_OOL_CONSUMEV,cap,(long)(uintptr_t)record,0,0,0)==0,"raw mode=%u errno=%d",mode,errno);
    if(readonly!=NULL)ATF_REQUIRE(munmap(readonly,a[0].page)==0);
    for(unsigned i=0;i<2;i++){missing(a[i]);}state(cap,DOOR_SEND_ONCE_SPENT);
    char data[8];door_received_t request;door_desc_t fds[2];uint_t count;
    ATF_REQUIRE(door_receive_desc(service,data,sizeof(data),&request,fds,2,&count,0)==0&&count==2&&request.dr_reply_fd==-1&&!memcmp(data,"meta",4));
    for(unsigned i=0;i<2;i++){door_ool_t map;ATF_REQUIRE(door_ool_map(fds[i].d_descriptor,&map)==0&&map.dol_size==a[i].size&&!memcmp(map.dol_addr,expected[i],a[i].size));ATF_REQUIRE(door_ool_release(&map)==0);close(fds[i].d_descriptor);free(expected[i]);destroy(a[i]);}stop(service,cap);
}
#define RAW_CASE(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;raw_inputs(mode);}
RAW_CASE(raw_readonly_record,0)
RAW_CASE(raw_record_in_source,1)
RAW_CASE(raw_vector_in_source,2)
RAW_CASE(metadata_in_source,3)
ATF_TC_WITHOUT_HEAD(raw_validation_retry);
ATF_TC_BODY(raw_validation_retry,tc)
{
    (void)tc;int service=endpoint(),cap=mint(service);struct area a[2]={area(0x51),area(0x52)};struct door_ool_range vector[2]={{(uintptr_t)a[0].data,a[0].size},{(uintptr_t)a[1].data,a[1].size}};
    struct door_ioc_send_once_oolv arg={.disov_message={.disos_version=DOOR_ABI_VERSION,.disos_data_ptr=(uintptr_t)"meta",.disos_data_size=4},.disov_ranges=(uintptr_t)vector,.disov_count=2,.disov_reserved=1};
    ATF_REQUIRE_ERRNO(EINVAL,raw_op(DOOR_SC_SEND_ONCE_OOL_CONSUMEV,cap,(long)(uintptr_t)&arg,0,0,0)==-1);arg.disov_reserved=0;
    arg.disov_ranges=1;ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_SEND_ONCE_OOL_CONSUMEV,cap,(long)(uintptr_t)&arg,0,0,0)==-1);arg.disov_ranges=(uintptr_t)vector;
    arg.disov_count=17;ATF_REQUIRE_ERRNO(E2BIG,raw_op(DOOR_SC_SEND_ONCE_OOL_CONSUMEV,cap,(long)(uintptr_t)&arg,0,0,0)==-1);arg.disov_count=2;
    arg.disov_message.disos_desc_count=1;arg.disov_message.disos_desc_ptr=1;ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_SEND_ONCE_OOL_CONSUMEV,cap,(long)(uintptr_t)&arg,0,0,0)==-1);
    state(cap,DOOR_SEND_ONCE_READY);for(unsigned i=0;i<2;i++)intact(a[i],0x51+i);
    arg.disov_message.disos_desc_count=0;arg.disov_message.disos_desc_ptr=0;ATF_REQUIRE(raw_op(DOOR_SC_SEND_ONCE_OOL_CONSUMEV,cap,(long)(uintptr_t)&arg,0,0,0)==0);
    size_t sizes[2]={a[0].size,a[1].size};unsigned values[2]={0x51,0x52};receive_batch(service,2,sizes,values,0,getpid());for(unsigned i=0;i<2;i++){destroy(a[i]);}stop(service,cap);
}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,success);
    ATF_TP_ADD_TC(tp,maximum);
    ATF_TP_ADD_TC(tp,reverse_order);
    ATF_TP_ADD_TC(tp,empty_vector);
    ATF_TP_ADD_TC(tp,empty_member);
    ATF_TP_ADD_TC(tp,unaligned_retry);
    ATF_TP_ADD_TC(tp,unreadable_retry);
    ATF_TP_ADD_TC(tp,wired_retry);
    ATF_TP_ADD_TC(tp,duplicate_retry);
    ATF_TP_ADD_TC(tp,subrange_retry);
    ATF_TP_ADD_TC(tp,descriptor_limit_retry);
    ATF_TP_ADD_TC(tp,data_limit_retry);
    ATF_TP_ADD_TC(tp,partial_capture_retry);
    ATF_TP_ADD_TC(tp,metadata_fault_retry);
    ATF_TP_ADD_TC(tp,shared_retry);
    ATF_TP_ADD_TC(tp,aggregate_limit_retry);
    ATF_TP_ADD_TC(tp,extra_copy);
    ATF_TP_ADD_TC(tp,extra_move);
    ATF_TP_ADD_TC(tp,receive_retry);
    ATF_TP_ADD_TC(tp,sender_fd_limit);
    ATF_TP_ADD_TC(tp,dead_endpoint);
    ATF_TP_ADD_TC(tp,descriptor_refusal);
    ATF_TP_ADD_TC(tp,capsicum_preserves);
    ATF_TP_ADD_TC(tp,full_queue_retry);
    ATF_TP_ADD_TC(tp,alias_single_winner);
    ATF_TP_ADD_TC(tp,callback_endpoint);
    ATF_TP_ADD_TC(tp,automatic_receive_placement);
    ATF_TP_ADD_TC(tp,sender_exit);
    ATF_TP_ADD_TC(tp,public_validation);
    ATF_TP_ADD_TC(tp,vfork_preserves);
    ATF_TP_ADD_TC(tp,raw_readonly_record);
    ATF_TP_ADD_TC(tp,raw_record_in_source);
    ATF_TP_ADD_TC(tp,raw_vector_in_source);
    ATF_TP_ADD_TC(tp,metadata_in_source);
    ATF_TP_ADD_TC(tp,raw_validation_retry);
    return atf_no_error();
}
