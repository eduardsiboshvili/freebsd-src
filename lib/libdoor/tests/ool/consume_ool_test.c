/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/resource.h>
#include <fcntl.h>
#include <signal.h>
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
static int consume(struct area a)
{
    int fd = door_ool_create_consume(a.data, a.size);
    ATF_REQUIRE_MSG(fd >= 0, "consume errno=%d (%s)", errno, strerror(errno));
    return fd;
}
ATF_TC_WITHOUT_HEAD(full_range);
ATF_TC_BODY(full_range, tc)
{
    (void)tc; alarm(30); struct area a=area(16); int fd=consume(a);
    missing(a.data); missing(a.data+a.size-a.page); check(fd,a.size,0x73);
    destroy(a); check(fd,a.size,0x73); close(fd);
}
ATF_TC_WITHOUT_HEAD(subrange_neighbors);
ATF_TC_BODY(subrange_neighbors, tc)
{
    (void)tc; struct area a=area(8);
    int fd=door_ool_create_consume(a.data+2*a.page,3*a.page); ATF_REQUIRE(fd>=0);
    missing(a.data+2*a.page); missing(a.data+4*a.page);
    ATF_REQUIRE(a.data[0]==0x73 && a.data[5*a.page]==0x73);
    memset(a.data,0x19,2*a.page); memset(a.data+5*a.page,0x19,3*a.page);
    check(fd,3*a.page,0x73); destroy(a); close(fd);
}
ATF_TC_WITHOUT_HEAD(remap_does_not_change_snapshot);
ATF_TC_BODY(remap_does_not_change_snapshot, tc)
{
    (void)tc; struct area a=area(4); int fd=consume(a);
    ATF_REQUIRE(mmap(a.data,a.size,PROT_READ|PROT_WRITE,
        MAP_PRIVATE|MAP_ANON|MAP_FIXED,-1,0)==a.data);
    memset(a.data,0x19,a.size); check(fd,a.size,0x73); destroy(a); close(fd);
}
ATF_TC_WITHOUT_HEAD(empty_and_flags);
ATF_TC_BODY(empty_and_flags, tc)
{
    (void)tc; int fd=door_ool_create_consume(NULL,0); size_t size=99;
    ATF_REQUIRE(fd>=0 && door_ool_size(fd,&size)==0 && size==0); close(fd);
    struct area a=area(2);
    ATF_REQUIRE_ERRNO(EINVAL,door_ool_create_flags(a.data,a.size,
        DOOR_OOL_CREATE_CONSUME|DOOR_OOL_CREATE_FORCE_COPY)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_ool_create_flags(a.data,a.size,
        DOOR_OOL_CREATE_CONSUME|DOOR_OOL_CREATE_REQUIRE_COW|DOOR_OOL_CREATE_FORCE_COPY)==-1);
    ATF_REQUIRE(a.data[0]==0x73);
    fd=door_ool_create_flags(a.data,a.size,DOOR_OOL_CREATE_CONSUME|DOOR_OOL_CREATE_REQUIRE_COW);
    ATF_REQUIRE(fd>=0); missing(a.data); check(fd,a.size,0x73); destroy(a); close(fd);
}
ATF_TC_WITHOUT_HEAD(alignment_preserves_source);
ATF_TC_BODY(alignment_preserves_source, tc)
{
    (void)tc; struct area a=area(2);
    ATF_REQUIRE_ERRNO(EINVAL,door_ool_create_consume(a.data+1,a.page)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_ool_create_consume(a.data,a.page-1)==-1);
    ATF_REQUIRE_ERRNO(EMSGSIZE,door_ool_create_consume(a.data,DOOR_OOL_MAX_SIZE+a.page)==-1);
    memset(a.data,0x19,a.size); ATF_REQUIRE(a.data[a.size-1]==0x19); destroy(a);
}
ATF_TC_WITHOUT_HEAD(unreadable_preserves_source);
ATF_TC_BODY(unreadable_preserves_source, tc)
{
    (void)tc; struct area a=area(2);
    ATF_REQUIRE(mprotect(a.data,a.size,PROT_NONE)==0);
    ATF_REQUIRE_ERRNO(ENOTSUP,door_ool_create_consume(a.data,a.size)==-1);
    ATF_REQUIRE(mprotect(a.data,a.size,PROT_READ|PROT_WRITE)==0);
    ATF_REQUIRE(a.data[0]==0x73); destroy(a);
}
ATF_TC_WITHOUT_HEAD(readonly_private);
ATF_TC_BODY(readonly_private, tc)
{
    (void)tc; struct area a=area(2); ATF_REQUIRE(mprotect(a.data,a.size,PROT_READ)==0);
    int fd=consume(a); missing(a.data); check(fd,a.size,0x73); destroy(a); close(fd);
}
ATF_TC_WITHOUT_HEAD(shared_and_file_rejected);
ATF_TC_BODY(shared_and_file_rejected, tc)
{
    (void)tc; size_t size=(size_t)getpagesize();
    void *shared=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON,-1,0);
    ATF_REQUIRE(shared!=MAP_FAILED); memset(shared,0x73,size);
    ATF_REQUIRE_ERRNO(ENOTSUP,door_ool_create_consume(shared,size)==-1);
    ATF_REQUIRE(((unsigned char *)shared)[0]==0x73); ATF_REQUIRE(munmap(shared,size)==0);
    int file=test_make_regular_fd(); ATF_REQUIRE(ftruncate(file,(off_t)size)==0);
    void *mapping=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_PRIVATE,file,0);
    ATF_REQUIRE(mapping!=MAP_FAILED);
    /* No private write fault: the VNODE backing is deliberately ineligible. */
    volatile unsigned char byte=((const unsigned char *)mapping)[0]; (void)byte;
    ATF_REQUIRE_ERRNO(ENOTSUP,door_ool_create_consume(mapping,size)==-1);
    ATF_REQUIRE(((const unsigned char *)mapping)[0]==byte);
    ATF_REQUIRE(munmap(mapping,size)==0); close(file);
}
ATF_TC_WITHOUT_HEAD(wired_preserves_source);
ATF_TC_BODY(wired_preserves_source, tc)
{
    (void)tc; struct area a=area(2);
    if (mlock(a.data,a.size)!=0) atf_tc_skip("mlock unavailable: %s",strerror(errno));
    ATF_REQUIRE_ERRNO(ENOTSUP,door_ool_create_consume(a.data,a.size)==-1);
    ATF_REQUIRE(a.data[0]==0x73 && munlock(a.data,a.size)==0); destroy(a);
}
ATF_TC_WITHOUT_HEAD(fd_limit_preserves_source);
ATF_TC_BODY(fd_limit_preserves_source, tc)
{
    (void)tc; struct area a=area(2); struct rlimit saved,limited;
    ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0); limited=saved;
    if(limited.rlim_cur>64)limited.rlim_cur=64;
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&limited)==0);
    int held[64];unsigned count=0;
    while(count<64){int fd=open("/dev/null",O_RDONLY);if(fd==-1)break;held[count++]=fd;}
    ATF_REQUIRE_ERRNO(EMFILE,door_ool_create_consume(a.data,a.size)==-1);
    ATF_REQUIRE(a.data[0]==0x73);memset(a.data,0x19,a.size);
    while(count)close(held[--count]);
    ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);
    int fd=consume(a);check(fd,a.size,0x19);missing(a.data);destroy(a);close(fd);
}
ATF_TC_WITHOUT_HEAD(existing_snapshot);
ATF_TC_BODY(existing_snapshot, tc)
{
    (void)tc; struct area a=area(4);
    int original=door_ool_create_flags(a.data,a.size,DOOR_OOL_CREATE_REQUIRE_COW);
    ATF_REQUIRE(original>=0);int fd=consume(a);missing(a.data);
    check(original,a.size,0x73);check(fd,a.size,0x73);destroy(a);close(original);close(fd);
}
ATF_TC_WITHOUT_HEAD(private_view_version);
ATF_TC_BODY(private_view_version, tc)
{
    (void)tc; struct area a=area(4);
    int original=door_ool_create_flags(a.data,a.size,DOOR_OOL_CREATE_REQUIRE_COW);
    ATF_REQUIRE(original>=0);door_ool_private_t view;
    ATF_REQUIRE(door_ool_map_private(original,&view)==0);memset(view.dop_addr,0x19,view.dop_size);
    int fd=door_ool_create_consume(view.dop_addr,view.dop_size);ATF_REQUIRE(fd>=0);
    missing(view.dop_addr);
    /* Consume already removed this mapping; release only its owned base FD. */
    close(view.dop_fd);check(original,a.size,0x73);check(fd,a.size,0x19);
    destroy(a);close(original);close(fd);
}
ATF_TC_WITHOUT_HEAD(fork_capability_lifetime);
ATF_TC_BODY(fork_capability_lifetime, tc)
{
    (void)tc;struct area a=area(4);int fd=consume(a);destroy(a);
    pid_t child=fork();ATF_REQUIRE(child>=0);
    if(child==0){check(fd,a.size,0x73);_exit(0);}wait_ok(child);
    check(fd,a.size,0x73);close(fd);
}
ATF_TC_WITHOUT_HEAD(raw_readonly_record);
ATF_TC_BODY(raw_readonly_record, tc)
{
    (void)tc;struct area a=area(2);
    struct door_ioc_ool_create *arg=mmap(NULL,a.page,PROT_READ|PROT_WRITE,MAP_ANON|MAP_PRIVATE,-1,0);
    ATF_REQUIRE(arg!=MAP_FAILED);*arg=(struct door_ioc_ool_create){.dioc_version=DOOR_ABI_VERSION,
        .dioc_flags=DOOR_OOL_CREATE_CONSUME,.dioc_data_ptr=(uintptr_t)a.data,.dioc_size=a.size};
    ATF_REQUIRE(mprotect(arg,a.page,PROT_READ)==0);
    int fd=(int)__syscall((quad_t)SYS_door,DOOR_SC_OOL_CREATE,(long)(uintptr_t)arg,0,0,0,0);
    ATF_REQUIRE(fd>=0);missing(a.data);check(fd,a.size,0x73);
    ATF_REQUIRE(munmap(arg,a.page)==0);destroy(a);close(fd);
}
ATF_TC_WITHOUT_HEAD(raw_record_in_source);
ATF_TC_BODY(raw_record_in_source, tc)
{
    (void)tc;struct area a=area(2);
    struct door_ioc_ool_create *arg=(void *)a.data;
    *arg=(struct door_ioc_ool_create){.dioc_version=DOOR_ABI_VERSION,
        .dioc_flags=DOOR_OOL_CREATE_CONSUME,.dioc_data_ptr=(uintptr_t)a.data,.dioc_size=a.size};
    int fd=(int)__syscall((quad_t)SYS_door,DOOR_SC_OOL_CREATE,(long)(uintptr_t)arg,0,0,0,0);
    ATF_REQUIRE(fd>=0);missing(a.data);door_ool_t view;ATF_REQUIRE(door_ool_map(fd,&view)==0);
    const struct door_ioc_ool_create *saved=view.dol_addr;
    ATF_REQUIRE(saved->dioc_version==DOOR_ABI_VERSION && saved->dioc_flags==DOOR_OOL_CREATE_CONSUME &&
        saved->dioc_size==a.size && saved->dioc_data_ptr==(uintptr_t)a.data);
    ATF_REQUIRE(door_ool_release(&view)==0);destroy(a);close(fd);
}

ATF_TC_WITHOUT_HEAD(vfork_rejected);
ATF_TC_BODY(vfork_rejected, tc)
{
    (void)tc;struct area a=area(2);
    struct door_ioc_ool_create arg={.dioc_version=DOOR_ABI_VERSION,
        .dioc_flags=DOOR_OOL_CREATE_CONSUME,.dioc_data_ptr=(uintptr_t)a.data,.dioc_size=a.size};
    pid_t child=vfork();
    if(child==0){
        long result=__syscall((quad_t)SYS_door,DOOR_SC_OOL_CREATE,(long)(uintptr_t)&arg,0,0,0,0);
        _exit(result==-1 && errno==EBUSY ? 0 : 22);
    }
    ATF_REQUIRE(child>=0);wait_ok(child);ATF_REQUIRE(a.data[0]==0x73);destroy(a);
}
ATF_TC_WITHOUT_HEAD(sender_exit);
ATF_TC_BODY(sender_exit, tc)
{
    (void)tc;int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);
    pid_t child=fork();ATF_REQUIRE(child>=0);
    char byte='x';struct iovec iov={.iov_base=&byte,.iov_len=1};
    union {struct cmsghdr align;char bytes[CMSG_SPACE(sizeof(int))];}control;
    memset(&control,0,sizeof(control));struct msghdr message={.msg_iov=&iov,.msg_iovlen=1,
        .msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
    if(child==0){
        close(sockets[0]);struct area a=area(4);int fd=consume(a);
        struct cmsghdr *c=CMSG_FIRSTHDR(&message);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;
        c->cmsg_len=CMSG_LEN(sizeof(fd));memcpy(CMSG_DATA(c),&fd,sizeof(fd));
        ATF_REQUIRE(sendmsg(sockets[1],&message,0)==1);_exit(0);
    }
    close(sockets[1]);ATF_REQUIRE(recvmsg(sockets[0],&message,0)==1 && !(message.msg_flags&MSG_CTRUNC));
    struct cmsghdr *c=CMSG_FIRSTHDR(&message);
    ATF_REQUIRE(c && c->cmsg_level==SOL_SOCKET && c->cmsg_type==SCM_RIGHTS && c->cmsg_len==CMSG_LEN(sizeof(int)));
    int fd;memcpy(&fd,CMSG_DATA(c),sizeof(fd));wait_ok(child);
    ATF_REQUIRE(fcntl(fd,F_SETFD,FD_CLOEXEC)==0);check(fd,4*(size_t)getpagesize(),0x73);
    close(fd);close(sockets[0]);
}
ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp, full_range);
    ATF_TP_ADD_TC(tp, subrange_neighbors);
    ATF_TP_ADD_TC(tp, remap_does_not_change_snapshot);
    ATF_TP_ADD_TC(tp, empty_and_flags);
    ATF_TP_ADD_TC(tp, alignment_preserves_source);
    ATF_TP_ADD_TC(tp, unreadable_preserves_source);
    ATF_TP_ADD_TC(tp, readonly_private);
    ATF_TP_ADD_TC(tp, shared_and_file_rejected);
    ATF_TP_ADD_TC(tp, wired_preserves_source);
    ATF_TP_ADD_TC(tp, fd_limit_preserves_source);
    ATF_TP_ADD_TC(tp, existing_snapshot);
    ATF_TP_ADD_TC(tp, private_view_version);
    ATF_TP_ADD_TC(tp, fork_capability_lifetime);
    ATF_TP_ADD_TC(tp, raw_readonly_record);
    ATF_TP_ADD_TC(tp, raw_record_in_source);
    ATF_TP_ADD_TC(tp, vfork_rejected);
    ATF_TP_ADD_TC(tp, sender_exit);
    return atf_no_error();
}
