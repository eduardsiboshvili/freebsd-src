/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/resource.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct area {char *base,*data;size_t page,size;};
static struct area area(unsigned value)
{
    struct area a={.page=(size_t)getpagesize()};a.size=2*a.page;
    a.base=mmap(NULL,a.size+2*a.page,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(a.base!=MAP_FAILED);
    a.data=a.base+a.page;
    ATF_REQUIRE(mmap(a.data,a.size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON|MAP_FIXED,-1,0)==a.data);
    memset(a.data,(int)value,a.size);return a;
}
static void destroy(struct area a){ATF_REQUIRE(munmap(a.base,a.size+2*a.page)==0);}
static void preserved(struct area a,unsigned value)
{
    for(size_t i=0;i<a.size;i++)ATF_REQUIRE((unsigned char)a.data[i]==value);
    a.data[0]='z';a.data[0]=(char)value;
}
static void absent(struct area a)
{
    char state;ATF_REQUIRE_ERRNO(ENOMEM,mincore(a.data,a.page,&state)==-1);
}
static void snapshot(int fd,size_t size,unsigned value)
{
    door_ool_t map;ATF_REQUIRE(door_ool_map(fd,&map)==0&&map.dol_size==size);
    const unsigned char *p=map.dol_addr;
    for(size_t i=0;i<size;i++)ATF_REQUIRE(p[i]==value);
    if(size)ATF_REQUIRE_ERRNO(EACCES,mprotect((void *)(uintptr_t)map.dol_addr,size,PROT_READ|PROT_WRITE)==-1);
    ATF_REQUIRE(door_ool_release(&map)==0);
}
static int free_slot(void)
{
    int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);ATF_REQUIRE(fd>=0);close(fd);return fd;
}
static void success(unsigned count,bool reverse,bool empty,bool readonly)
{
    alarm(40);struct area areas[DOOR_OOL_CONSUMEV_MAX];door_ool_source_t ranges[DOOR_OOL_CONSUMEV_MAX];int fds[DOOR_OOL_CONSUMEV_MAX];
    for(unsigned i=0;i<count;i++){areas[i]=area(0x40+i);ranges[i]=(door_ool_source_t){areas[i].data,areas[i].size};}
    if(reverse)for(unsigned i=0;i<count/2;i++){door_ool_source_t t=ranges[i];ranges[i]=ranges[count-1-i];ranges[count-1-i]=t;}
    if(empty){ranges[1]=(door_ool_source_t){NULL,0};}
    if(readonly)ATF_REQUIRE(mprotect(areas[0].data,areas[0].size,PROT_READ)==0);
    ATF_REQUIRE_MSG(door_ool_create_consumev(ranges,count,fds)==0,"consumev errno=%d",errno);
    for(unsigned i=0;i<count;i++){
        unsigned index=reverse?count-1-i:i;
        ATF_REQUIRE(fcntl(fds[i],F_GETFD)&FD_CLOEXEC);
        if(empty&&i==1){snapshot(fds[i],0,0);preserved(areas[i],0x40+i);}
        else {absent(areas[index]);snapshot(fds[i],areas[index].size,0x40+index);}
        close(fds[i]);
    }
    for(unsigned i=0;i<count;i++)destroy(areas[i]);
}
/* All errors must preserve both nonempty mappings, including failure of the
 * second COW proof after successful preparation of the first snapshot. */
static void failure(unsigned mode)
{
    alarm(40);struct area a[2]={area(0x51),area(0x52)};
    door_ool_source_t ranges[2]={{a[0].data,a[0].size},{a[1].data,a[1].size}};
    int fds[2],expected=EINVAL;bool unreadable=false,wired=false;
    if(mode==0)ranges[1]=ranges[0];
    if(mode==1){ranges[1].dos_addr=a[0].data+a[0].page;ranges[1].dos_size=a[0].page;}
    if(mode==2){ranges[1].dos_addr=a[1].data+1;}
    if(mode==3){ranges[1].dos_size--;}
    if(mode==4){ATF_REQUIRE(munmap(a[1].base,a[1].page)==0);ranges[1].dos_addr=a[1].base;expected=ENOTSUP;}
    if(mode==5){ATF_REQUIRE(mprotect(a[1].data,a[1].size,PROT_NONE)==0);unreadable=true;expected=ENOTSUP;}
    if(mode==6){ATF_REQUIRE(mlock(a[1].data,a[1].size)==0);wired=true;expected=ENOTSUP;}
    if(mode==7){ranges[1].dos_addr=a[1].data+a[1].page;ranges[1].dos_size=a[1].page;expected=ENOTSUP;}
    if(mode==8){ranges[1].dos_size=DOOR_OOL_MAX_SIZE+a[1].page;expected=EMSGSIZE;}
    int before=free_slot();
    ATF_REQUIRE_ERRNO(expected,door_ool_create_consumev(ranges,2,fds)==-1);
    ATF_REQUIRE(free_slot()==before);
    if(unreadable)ATF_REQUIRE(mprotect(a[1].data,a[1].size,PROT_READ|PROT_WRITE)==0);
    if(wired)ATF_REQUIRE(munlock(a[1].data,a[1].size)==0);
    preserved(a[0],0x51);preserved(a[1],0x52);
    ranges[0]=(door_ool_source_t){a[0].data,a[0].size};ranges[1]=(door_ool_source_t){a[1].data,a[1].size};
    ATF_REQUIRE(door_ool_create_consumev(ranges,2,fds)==0);
    for(unsigned i=0;i<2;i++){absent(a[i]);snapshot(fds[i],a[i].size,0x51+i);close(fds[i]);destroy(a[i]);}
}
ATF_TC_WITHOUT_HEAD(two);
ATF_TC_BODY(two,tc){(void)tc;success(2,false,false,false);}
ATF_TC_WITHOUT_HEAD(maximum);
ATF_TC_BODY(maximum,tc){(void)tc;success(DOOR_OOL_CONSUMEV_MAX,false,false,false);}
ATF_TC_WITHOUT_HEAD(reverse_order);
ATF_TC_BODY(reverse_order,tc){(void)tc;success(3,true,false,false);}
ATF_TC_WITHOUT_HEAD(empty_member);
ATF_TC_BODY(empty_member,tc){(void)tc;success(3,false,true,false);}
ATF_TC_WITHOUT_HEAD(readonly_source);
ATF_TC_BODY(readonly_source,tc){(void)tc;success(2,false,false,true);}
#define FAIL_CASE(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;failure(mode);}
FAIL_CASE(duplicate,0)
FAIL_CASE(overlap,1)
FAIL_CASE(unaligned_address,2)
FAIL_CASE(unaligned_size,3)
FAIL_CASE(unmapped_member,4)
FAIL_CASE(unreadable_member,5)
FAIL_CASE(wired_member,6)
FAIL_CASE(partial_entry,7)
FAIL_CASE(oversized_member,8)
ATF_TC_WITHOUT_HEAD(empty_vector);
ATF_TC_BODY(empty_vector,tc){(void)tc;ATF_REQUIRE(door_ool_create_consumev(NULL,0,NULL)==0);}
ATF_TC_WITHOUT_HEAD(validation);
ATF_TC_BODY(validation,tc)
{
    (void)tc;int fd;door_ool_source_t source={0};
    ATF_REQUIRE(sizeof(struct door_ool_range)==16&&sizeof(struct door_ioc_ool_consumev)==32);
    ATF_REQUIRE_ERRNO(EINVAL,door_ool_create_consumev(NULL,1,&fd)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_ool_create_consumev(&source,1,NULL)==-1);
    ATF_REQUIRE_ERRNO(E2BIG,door_ool_create_consumev(&source,DOOR_OOL_CONSUMEV_MAX+1,&fd)==-1);
}
ATF_TC_WITHOUT_HEAD(output_in_source);
ATF_TC_BODY(output_in_source,tc)
{
    (void)tc;struct area a=area(0x51);door_ool_source_t source={a.data,a.size};int *out=(void *)a.data;
    ATF_REQUIRE_ERRNO(EINVAL,door_ool_create_consumev(&source,1,out)==-1);preserved(a,0x51);destroy(a);
}
ATF_TC_WITHOUT_HEAD(readonly_output);
ATF_TC_BODY(readonly_output,tc)
{
    (void)tc;struct area a[2]={area(0x51),area(0x52)};door_ool_source_t sources[2]={{a[0].data,a[0].size},{a[1].data,a[1].size}};
    size_t page=(size_t)getpagesize();void *output=mmap(NULL,page,PROT_READ,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(output!=MAP_FAILED);
    int before=free_slot();ATF_REQUIRE_ERRNO(EFAULT,door_ool_create_consumev(sources,2,output)==-1);ATF_REQUIRE(free_slot()==before);
    for(unsigned i=0;i<2;i++){preserved(a[i],0x51+i);destroy(a[i]);}ATF_REQUIRE(munmap(output,page)==0);
}
ATF_TC_WITHOUT_HEAD(input_in_source);
ATF_TC_BODY(input_in_source,tc)
{
    (void)tc;struct area a[2]={area(0x51),area(0x52)};door_ool_source_t *sources=(void *)a[0].data;
    sources[0]=(door_ool_source_t){a[0].data,a[0].size};sources[1]=(door_ool_source_t){a[1].data,a[1].size};
    unsigned char saved[2*sizeof(*sources)];memcpy(saved,sources,sizeof(saved));int fds[2];
    ATF_REQUIRE(door_ool_create_consumev(sources,2,fds)==0);door_ool_t view;
    ATF_REQUIRE(door_ool_map(fds[0],&view)==0&&!memcmp(view.dol_addr,saved,sizeof(saved)));ATF_REQUIRE(door_ool_release(&view)==0);
    for(unsigned i=0;i<2;i++){absent(a[i]);close(fds[i]);destroy(a[i]);}
}
ATF_TC_WITHOUT_HEAD(fd_limit_retry);
ATF_TC_BODY(fd_limit_retry,tc)
{
    (void)tc;struct area a[3]={area(0x51),area(0x52),area(0x53)};door_ool_source_t ranges[3];int fds[3],held[64];unsigned n=0;
    for(unsigned i=0;i<3;i++)ranges[i]=(door_ool_source_t){a[i].data,a[i].size};
    struct rlimit original,limited;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&original)==0);limited=original;if(limited.rlim_cur>32)limited.rlim_cur=32;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limited)==0);
    while(n<64){int fd=open("/dev/null",O_RDONLY);if(fd<0)break;held[n++]=fd;}
    ATF_REQUIRE(n>=2&&n<64);close(held[--n]);close(held[--n]);
    int result=door_ool_create_consumev(ranges,3,fds),error=errno;
    while(n){close(held[--n]);}ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&original)==0);
    ATF_REQUIRE_MSG(result==-1&&error==EMFILE,"result=%d errno=%d",result,error);
    for(unsigned i=0;i<3;i++)preserved(a[i],0x51+i);
    ATF_REQUIRE(door_ool_create_consumev(ranges,3,fds)==0);
    for(unsigned i=0;i<3;i++){snapshot(fds[i],a[i].size,0x51+i);close(fds[i]);destroy(a[i]);}
}
ATF_TC_WITHOUT_HEAD(mapping_lifetime);
ATF_TC_BODY(mapping_lifetime,tc)
{
    (void)tc;struct area a[2]={area(0x51),area(0x52)};door_ool_source_t ranges[2]={{a[0].data,a[0].size},{a[1].data,a[1].size}};int fds[2];door_ool_t views[2];
    ATF_REQUIRE(door_ool_create_consumev(ranges,2,fds)==0);
    /* Retire reservations before mapping snapshots: VM may reuse consumed VAs. */
    for(unsigned i=0;i<2;i++)destroy(a[i]);
    for(unsigned i=0;i<2;i++){ATF_REQUIRE(door_ool_map(fds[i],&views[i])==0);close(fds[i]);}
    for(unsigned i=0;i<2;i++){const unsigned char *p=views[i].dol_addr;ATF_REQUIRE(p[0]==0x51+i&&p[views[i].dol_size-1]==0x51+i);ATF_REQUIRE(door_ool_release(&views[i])==0);}
}
ATF_TC_WITHOUT_HEAD(vfork_preserves);
ATF_TC_BODY(vfork_preserves,tc)
{
    (void)tc;struct area a=area(0x51);door_ool_source_t range={a.data,a.size};int fd=-1;pid_t child=vfork();ATF_REQUIRE(child>=0);
    if(child==0){int result=door_ool_create_consumev(&range,1,&fd);_exit(result==-1&&errno==EBUSY?0:1);}
    int status;ATF_REQUIRE(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);preserved(a,0x51);destroy(a);
}
ATF_TC_WITHOUT_HEAD(raw_validation);
ATF_TC_BODY(raw_validation,tc)
{
    (void)tc;struct door_ioc_ool_consumev arg={.diocv_version=DOOR_ABI_VERSION};
    arg.diocv_flags=1;ATF_REQUIRE_ERRNO(EINVAL,raw_op(DOOR_SC_OOL_CONSUMEV,(long)(uintptr_t)&arg,0,0,0,0)==-1);
    arg.diocv_flags=0;arg.diocv_count=DOOR_OOL_CONSUMEV_MAX+1;arg.diocv_ranges=1;ATF_REQUIRE_ERRNO(E2BIG,raw_op(DOOR_SC_OOL_CONSUMEV,(long)(uintptr_t)&arg,0,0,0,0)==-1);
    arg.diocv_count=1;int fd;arg.diocv_fds=(uintptr_t)&fd;ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_OOL_CONSUMEV,(long)(uintptr_t)&arg,0,0,0,0)==-1);
}

ATF_TC_WITHOUT_HEAD(aggregate_limit);
ATF_TC_BODY(aggregate_limit,tc)
{
    (void)tc;struct area a[2]={area(0x51),area(0x52)};door_ool_source_t sources[2]={{(void *)(uintptr_t)0x10000000,DOOR_OOL_MAX_SIZE},{(void *)(uintptr_t)0x20000000,DOOR_OOL_MAX_SIZE}};int fds[2];
    ATF_REQUIRE_ERRNO(EMSGSIZE,door_ool_create_consumev(sources,2,fds)==-1);
    for(unsigned i=0;i<2;i++){preserved(a[i],0x51+i);destroy(a[i]);}
}
ATF_TC_WITHOUT_HEAD(partial_output_fault);
ATF_TC_BODY(partial_output_fault,tc)
{
    (void)tc;struct area a[2]={area(0x51),area(0x52)};door_ool_source_t sources[2]={{a[0].data,a[0].size},{a[1].data,a[1].size}};
    size_t page=(size_t)getpagesize();char *out=mmap(NULL,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(out!=MAP_FAILED);ATF_REQUIRE(mprotect(out+page,page,PROT_READ)==0);
    int *fds=(void *)(out+page-sizeof(int));int before=free_slot();
    ATF_REQUIRE_ERRNO(EFAULT,door_ool_create_consumev(sources,2,fds)==-1);ATF_REQUIRE(free_slot()==before);
    for(unsigned i=0;i<2;i++){preserved(a[i],0x51+i);destroy(a[i]);}ATF_REQUIRE(munmap(out,2*page)==0);
}
ATF_TC_WITHOUT_HEAD(raw_record_in_source);
ATF_TC_BODY(raw_record_in_source,tc)
{
    (void)tc;struct area a[2]={area(0x51),area(0x52)};struct door_ool_range ranges[2]={{(uintptr_t)a[0].data,a[0].size},{(uintptr_t)a[1].data,a[1].size}};int fds[2];
    struct door_ioc_ool_consumev *arg=(void *)a[0].data;
    *arg=(struct door_ioc_ool_consumev){.diocv_version=DOOR_ABI_VERSION,.diocv_ranges=(uintptr_t)ranges,.diocv_fds=(uintptr_t)fds,.diocv_count=2};struct door_ioc_ool_consumev saved=*arg;
    ATF_REQUIRE(raw_op(DOOR_SC_OOL_CONSUMEV,(long)(uintptr_t)arg,0,0,0,0)==0);door_ool_t map;
    ATF_REQUIRE(door_ool_map(fds[0],&map)==0&&!memcmp(map.dol_addr,&saved,sizeof(saved)));ATF_REQUIRE(door_ool_release(&map)==0);
    for(unsigned i=0;i<2;i++){absent(a[i]);close(fds[i]);destroy(a[i]);}
}

ATF_TC_WITHOUT_HEAD(creator_exit_scm);
ATF_TC_BODY(creator_exit_scm,tc)
{
    (void)tc;alarm(40);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_DGRAM,0,sockets)==0);
    pid_t pid=fork();ATF_REQUIRE(pid>=0);
    if(pid==0){
        close(sockets[0]);size_t page=(size_t)getpagesize();door_ool_source_t ranges[2];int fds[2];
        for(unsigned i=0;i<2;i++){
            char *base=mmap(NULL,4*page,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);if(base==MAP_FAILED)_exit(1);
            void *data=base+page;if(mmap(data,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON|MAP_FIXED,-1,0)!=data)_exit(2);
            memset(data,0x51+(int)i,2*page);ranges[i]=(door_ool_source_t){data,2*page};
        }
        if(door_ool_create_consumev(ranges,2,fds)==-1)_exit(3);
        union {struct cmsghdr alignment;char bytes[CMSG_SPACE(sizeof(fds))];} control;
        memset(&control,0,sizeof(control));char byte='q';struct iovec iov={&byte,1};struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
        struct cmsghdr *c=CMSG_FIRSTHDR(&msg);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(fds));memcpy(CMSG_DATA(c),fds,sizeof(fds));
        _exit(sendmsg(sockets[1],&msg,0)==1?0:4);
    }
    close(sockets[1]);int status;ATF_REQUIRE(waitpid(pid,&status,0)==pid);ATF_REQUIRE_MSG(WIFEXITED(status)&&WEXITSTATUS(status)==0,"creator status=%d",status);
    int fds[2];union {struct cmsghdr alignment;char bytes[CMSG_SPACE(sizeof(fds))];} control;
    memset(&control,0,sizeof(control));char byte;struct iovec iov={&byte,1};struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
    ATF_REQUIRE(recvmsg(sockets[0],&msg,0)==1&&!(msg.msg_flags&MSG_CTRUNC));struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
    ATF_REQUIRE(c!=NULL&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(sizeof(fds)));memcpy(fds,CMSG_DATA(c),sizeof(fds));
    for(unsigned i=0;i<2;i++){snapshot(fds[i],2*(size_t)getpagesize(),0x51+i);close(fds[i]);}close(sockets[0]);
}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,two);
    ATF_TP_ADD_TC(tp,maximum);
    ATF_TP_ADD_TC(tp,reverse_order);
    ATF_TP_ADD_TC(tp,empty_member);
    ATF_TP_ADD_TC(tp,readonly_source);
    ATF_TP_ADD_TC(tp,empty_vector);
    ATF_TP_ADD_TC(tp,validation);
    ATF_TP_ADD_TC(tp,output_in_source);
    ATF_TP_ADD_TC(tp,readonly_output);
    ATF_TP_ADD_TC(tp,input_in_source);
    ATF_TP_ADD_TC(tp,fd_limit_retry);
    ATF_TP_ADD_TC(tp,mapping_lifetime);
    ATF_TP_ADD_TC(tp,vfork_preserves);
    ATF_TP_ADD_TC(tp,raw_validation);
    ATF_TP_ADD_TC(tp,duplicate);
    ATF_TP_ADD_TC(tp,overlap);
    ATF_TP_ADD_TC(tp,unaligned_address);
    ATF_TP_ADD_TC(tp,unaligned_size);
    ATF_TP_ADD_TC(tp,unmapped_member);
    ATF_TP_ADD_TC(tp,unreadable_member);
    ATF_TP_ADD_TC(tp,wired_member);
    ATF_TP_ADD_TC(tp,partial_entry);
    ATF_TP_ADD_TC(tp,oversized_member);
    ATF_TP_ADD_TC(tp,aggregate_limit);
    ATF_TP_ADD_TC(tp,partial_output_fault);
    ATF_TP_ADD_TC(tp,raw_record_in_source);
    ATF_TP_ADD_TC(tp,creator_exit_scm);
    return atf_no_error();
}
