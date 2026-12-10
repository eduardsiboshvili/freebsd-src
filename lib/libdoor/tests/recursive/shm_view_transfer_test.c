/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
struct gate {atomic_int tag;};
static void byte(int fd,char b){ATF_REQUIRE(write(fd,&b,1)==1);}
static char take(int fd){struct pollfd p={.fd=fd,.events=POLLIN};char b;ATF_REQUIRE(poll(&p,1,10000)==1&&read(fd,&b,1)==1);return b;}
static void wait_value(atomic_int *p,int value){for(unsigned n=0;n<10000;n++){if(atomic_load(p)==value)return;usleep(1000);}atf_tc_fail("callback gate did not reach %d",value);}
static void send_files(int socket,const int *files,unsigned count){
    char b='f';struct iovec io={.iov_base=&b,.iov_len=1};union {struct cmsghdr align;char bytes[CMSG_SPACE(3*sizeof(int))];} control;memset(&control,0,sizeof(control));struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=CMSG_SPACE(count*sizeof(int))};struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(count*sizeof(int));memcpy(CMSG_DATA(c),files,count*sizeof(int));ATF_REQUIRE(sendmsg(socket,&m,0)==1);
}
static void get_files(int socket,int *files,unsigned count){
    char b;struct iovec io={.iov_base=&b,.iov_len=1};union {struct cmsghdr align;char bytes[CMSG_SPACE(3*sizeof(int))];} control;memset(&control,0,sizeof(control));struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};ATF_REQUIRE(recvmsg(socket,&m,0)==1&&!(m.msg_flags&MSG_CTRUNC));struct cmsghdr *c=CMSG_FIRSTHDR(&m);ATF_REQUIRE(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(count*sizeof(int)));memcpy(files,CMSG_DATA(c),count*sizeof(int));
}



#ifdef TEST_MOVE_RECEIVE
/* Move a duplicate service slot; all retained aliases still lose ownership. */
static int move_receive_token(int service)
{
    int moving=dup(service);ATF_REQUIRE(moving>=0);
    door_cap_array_entry_t entry={moving,DOOR_CAP_MOVE_RECEIVE},out;
    int array=door_cap_array_create(&entry,1);
    ATF_REQUIRE_MSG(array>=0,"MOVE_RECEIVE array errno=%d",errno);
    uint_t count;ATF_REQUIRE(door_cap_array_unpack(array,&out,1,&count)==0&&count==1);
    ATF_REQUIRE(out.dca_disposition==DOOR_CAP_MOVE_RECEIVE);
    close(array);return out.dca_fd;
}
static int claim_transfer(int token,bool backup)
{
    (void)backup;return door_callback_backup_claim(token);
}
#else
static int claim_transfer(int token,bool backup)
{
    return backup?door_callback_backup_claim(token):door_callback_claim(token);
}
#endif
/* Children own the original receiver. The parent owns loan sources unless the
 * case explicitly exercises a server-created publisher. No page aliases are
 * made or inheritance changed while a view is live. */
struct context { struct gate *gate; atomic_int active, stopping; char tag; };
struct peer { pid_t pid; int socket, service, token; struct gate *gate; };
struct settings {
    unsigned count, published, released, server_source;
    uint64_t id[2], token[2];
};
static void handler(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t n)
{
    struct context *c=cookie;
    (void)data;(void)fds;
    atomic_fetch_add(&c->active,1);
    ATF_REQUIRE(size==0&&n==0);
    atomic_store(&c->gate->tag,c->tag);
    int rc=door_return(NULL,0,NULL,0),error=rc==-1?errno:0;
    ATF_REQUIRE_MSG(rc==0||(error==EBADF&&atomic_load(&c->stopping)),
        "RETURN rc=%d errno=%d",rc,error);
    atomic_fetch_sub(&c->active,1);
}
static atomic_int factories;
static int fail_factory;
static int factory(door_info_t *info,void *(*start)(void *),void *arg,void *cookie)
{
    (void)cookie;
    if(info->di_attributes&DOOR_DEPLETION_CB)return 0;
    int n=atomic_fetch_add(&factories,1)+1;
    if(n==fail_factory){errno=EAGAIN;return -1;}
    pthread_t thread;int e=pthread_create(&thread,NULL,start,arg);
    if(e){errno=e;return -1;}
    (void)pthread_detach(thread);return 1;
}
static int attach(int fd,struct context *c,bool pool)
{
    return pool?door_callback_xattach(fd,handler,c,factory,NULL,NULL,2):
        door_callback_attach(fd,handler,c);
}
static void check(const door_shm_view_t *v,unsigned index)
{
    size_t page=(size_t)getpagesize();
    const unsigned char *p=v->dsv_addr;
    ATF_REQUIRE(v->dsv_size==(index?1:2)*page);
    for(size_t n=0;n<v->dsv_size;n++)
        ATF_REQUIRE(p[n]==(index?'A':n<page?'D':'B'));
    ATF_REQUIRE(mprotect(v->dsv_addr,v->dsv_size,PROT_READ|PROT_WRITE)==-1);
    ATF_REQUIRE(errno==EACCES||errno==EPERM);
}
static void publish(int fd,unsigned count,door_shm_t *source,
    door_shm_view_t views[2],struct settings *cfg)
{
    size_t page=(size_t)getpagesize();
    ATF_REQUIRE(door_shm_create(fd,4*page,DOOR_SHM_RW,source)==0);
    for(unsigned n=0;n<4;n++)memset((char *)source->dsh_addr+n*page,'A'+(int)n,page);
    door_shm_ref_t refs[2];
    ATF_REQUIRE(door_shm_ref_init(source,3*page,page,&refs[0])==0);
    ATF_REQUIRE(door_shm_ref_init(source,page,page,&refs[1])==0);
    ATF_REQUIRE(door_shm_view_publish(fd,refs,2,&views[0])==0);
    if(count==2){
        ATF_REQUIRE(door_shm_ref_init(source,0,page,&refs[0])==0);
        ATF_REQUIRE(door_shm_view_publish(fd,refs,1,&views[1])==0);
    }
    for(unsigned n=0;n<count;n++){cfg->id[n]=views[n].dsv_id;cfg->token[n]=views[n].dsv_token;}
}
static struct peer spawn(bool backup,bool pool)
{
    (void)backup;
    alarm(40);
    struct gate *gate=mmap(NULL,sizeof(*gate),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON,-1,0);
    ATF_REQUIRE(gate!=MAP_FAILED);atomic_init(&gate->tag,0);
    int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);
    pid_t pid=fork();ATF_REQUIRE(pid>=0);
    if(!pid){
        close(sockets[0]);struct context c={.gate=gate,.tag='A'};
        int service=pool?door_xcreate(handler,&c,0,factory,NULL,NULL,2):door_create(handler,&c,0);
        ATF_REQUIRE(service>=0);send_files(sockets[1],&service,1);
        struct settings cfg={0};door_shm_view_t readers[2],producers[2];door_shm_t source;void *old_addr=NULL;
        for(;;){
            char command=take(sockets[1]);
            if(command=='x')_exit(0);
            if(command=='e'){execl("/usr/bin/true","true",(char *)NULL);_exit(99);}
            if(command=='a'){
                ATF_REQUIRE(read(sockets[1],&cfg,sizeof(cfg))==sizeof(cfg));
                if(cfg.server_source)publish(service,cfg.count,&source,producers,&cfg);
                for(unsigned n=0;n<cfg.count;n++){
                    if(!cfg.published){
                        ATF_REQUIRE(door_shm_view_attach(service,cfg.id[n],cfg.token[n],&readers[n])==0);
                        check(&readers[n],n);if(n==0)old_addr=readers[n].dsv_addr;
                        if(cfg.released){ATF_REQUIRE(door_shm_view_release(&readers[n])==0);ATF_REQUIRE(door_shm_view_close(&readers[n])==0);}
                    }
                }
                ATF_REQUIRE(write(sockets[1],&cfg,sizeof(cfg))==sizeof(cfg));
            }
            if(command=='o'){
                int token;
#ifdef TEST_MOVE_RECEIVE
                token=move_receive_token(service);
#else
                token=backup?door_callback_backup_create(service):door_callback_offer(service);
                ATF_REQUIRE_MSG(token>=0,"offer/backup errno=%d",errno);
                if(backup){int pause=door_callback_offer(service);ATF_REQUIRE(pause>=0);close(pause);}
#endif
                send_files(sockets[1],&token,1);close(token);
            }
            if(command=='l'){
                ATF_REQUIRE_ERRNO(EPERM,door_shm_view_release(&readers[0])==-1);
                byte(sockets[1],'a');
            }
            if(command=='q'){
                uint_t state;
                ATF_REQUIRE_ERRNO(EPERM,door_shm_view_query(&readers[0],&state)==-1);
                byte(sockets[1],'a');
            }
            if(command=='c'){ATF_REQUIRE(door_shm_view_close(&readers[0])==0);ATF_REQUIRE(readers[0].dsv_fd==-1);byte(sockets[1],'a');}
            if(command=='v'){
                char resident;
                ATF_REQUIRE_ERRNO(ENOMEM,mincore(old_addr,(size_t)getpagesize(),(void *)&resident)==-1);
                byte(sockets[1],'a');
            }
            if(command=='r'){
                int token;get_files(sockets[1],&token,1);
                int fd=claim_transfer(token,false);ATF_REQUIRE(fd>=0);close(token);
                for(unsigned n=0;n<cfg.count;n++){
                    door_shm_view_t fresh;ATF_REQUIRE(door_shm_view_recover(fd,cfg.id[n],&fresh)==0);
                    check(&fresh,n);
                    ATF_REQUIRE_ERRNO(ESTALE,door_shm_view_release(&readers[n])==-1);
                    ATF_REQUIRE(door_shm_view_release(&fresh)==0);
                    ATF_REQUIRE(door_shm_view_close(&fresh)==0);
                }
                struct context next={.gate=gate,.tag='C'};ATF_REQUIRE(attach(fd,&next,pool)==0);
                byte(sockets[1],'a');
                ATF_REQUIRE(take(sockets[1])=='d');
                atomic_store(&next.stopping,1);ATF_REQUIRE(door_revoke(fd)==0);
                wait_value(&next.active,0);close(fd);_exit(0);
            }
        }
    }
    close(sockets[1]);int service;get_files(sockets[0],&service,1);
    return (struct peer){pid,sockets[0],service,-1,gate};
}
static void leave(struct peer *p,unsigned how)
{
    if(how==1)ATF_REQUIRE(kill(p->pid,SIGKILL)==0);
    else byte(p->socket,how==2?'e':'x');
    int status;ATF_REQUIRE(waitpid(p->pid,&status,0)==p->pid);
    ATF_REQUIRE(how==1?(WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL):
        (WIFEXITED(status)&&WEXITSTATUS(status)==0));p->pid=-1;
}
static void ping(int fd,struct gate *gate,char tag)
{
    door_arg_t arg={0};ATF_REQUIRE_MSG(door_call(fd,&arg)==0,"CALL errno=%d",errno);
    ATF_REQUIRE(atomic_load(&gate->tag)==tag);
}
static void run(unsigned mode)
{
    bool backup=mode==4||mode==5||mode==7||mode==22||mode==23;
    bool pool=mode==6||mode==7||mode==8;
    struct peer p=spawn(backup,pool);
    struct settings cfg={.count=mode==9||mode==10?2:1,.published=mode==1||mode==23,
        .released=mode==2,.server_source=mode==21||mode==22||mode==23};
    door_shm_t source;door_shm_view_t producer[2],consumer[2];
    if(!cfg.server_source)publish(p.service,cfg.count,&source,producer,&cfg);
    byte(p.socket,'a');ATF_REQUIRE(write(p.socket,&cfg,sizeof(cfg))==sizeof(cfg));
    ATF_REQUIRE(read(p.socket,&cfg,sizeof(cfg))==sizeof(cfg));
    if(mode==16){door_shm_view_t out={.dsv_id=123};ATF_REQUIRE_ERRNO(EPERM,door_shm_view_recover(p.service,cfg.id[0],&out)==-1);ATF_REQUIRE(out.dsv_id==123);}
    byte(p.socket,'o');get_files(p.socket,&p.token,1);
    if(mode==25){close(p.token);p.token=-1;
#ifdef TEST_MOVE_RECEIVE
        door_arg_t arg={0};ATF_REQUIRE_ERRNO(EBADF,door_call(p.service,&arg)==-1);
#else
        ping(p.service,p.gate,'A');
#endif
        leave(&p,0);goto cleanup_old;
    }
    if(backup)leave(&p,mode==5?1:0);
    int fd=claim_transfer(p.token,backup);
    ATF_REQUIRE_MSG(fd>=0,"claim errno=%d",errno);
    if(mode==3||mode==21)leave(&p,0);
    if(mode==24)leave(&p,2);
    struct context c={.gate=p.gate,.tag='B'};
    if(!cfg.published&&!cfg.released)ATF_REQUIRE_ERRNO(EBUSY,attach(fd,&c,pool)==-1);
    if(mode==29){ATF_REQUIRE(door_revoke(fd)==0);byte(p.socket,'v');ATF_REQUIRE(take(p.socket)=='a');close(fd);goto cleanup_old;}
    if(mode==11){byte(p.socket,'l');ATF_REQUIRE(take(p.socket)=='a');}
    if(mode==12){byte(p.socket,'q');ATF_REQUIRE(take(p.socket)=='a');}
    if(mode==17){
        cap_rights_t rights;int alias=dup(fd);ATF_REQUIRE(alias>=0);
        cap_rights_init(&rights,CAP_FSTAT);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);
        door_shm_view_t out;ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_shm_view_recover(alias,cfg.id[0],&out)==-1);close(alias);
    }
    if(mode==18){
        struct rlimit saved,small;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);small=saved;small.rlim_cur=64;
        ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);int files[128];unsigned count=0;
        while(count<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;files[count++]=f;}
        ATF_REQUIRE(count<128&&errno==EMFILE);door_shm_view_t out={.dsv_id=123};
        ATF_REQUIRE_ERRNO(EMFILE,door_shm_view_recover(fd,cfg.id[0],&out)==-1);ATF_REQUIRE(out.dsv_id==123);
        while(count){close(files[--count]);}
        ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);
    }
    if(mode==13){
        size_t page=(size_t)getpagesize();struct door_ioc_shm_view *raw=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
        ATF_REQUIRE(raw!=MAP_FAILED);*raw=(struct door_ioc_shm_view){.disv_version=DOOR_ABI_VERSION,
            .disv_flags=DOOR_SHM_VIEW_RECOVER,.disv_id=cfg.id[0]};
        ATF_REQUIRE(mprotect(raw,page,PROT_READ)==0);
        ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_SHM_VIEW_ATTACH,fd,(long)(uintptr_t)raw,0,0,0)==-1);
        ATF_REQUIRE(munmap(raw,page)==0);uint_t state;
        ATF_REQUIRE(door_shm_view_query(&producer[0],&state)==0&&state==DOOR_SHM_VIEW_ATTACHED);
    }
    if(mode==15){door_shm_view_t out;ATF_REQUIRE_ERRNO(ESTALE,door_shm_view_attach(fd,cfg.id[0],cfg.token[0]^1,&out)==-1);}
    unsigned views=0,loans=0;uint64_t after=0;door_shm_region_info_t info;
    for(;;){int rc=door_shm_region_next(fd,after,&info);if(rc==-1){ATF_REQUIRE(errno==ENOENT);break;}
        after=info.dsri_id;
        if(info.dsri_flags&DOOR_SHM_REGION_VIEW){
            views++;
            ATF_REQUIRE(DOOR_SHM_REGION_VIEW_STATE(info.dsri_flags)==
                (cfg.published?DOOR_SHM_VIEW_PUBLISHED:cfg.released?DOOR_SHM_VIEW_RELEASED:DOOR_SHM_VIEW_ATTACHED));
        }
        else if(info.dsri_flags&DOOR_SHM_REGION_LOAN_SOURCE)loans++;
        else atf_tc_fail("unexpected ordinary region in loan fixture");
    }
    ATF_REQUIRE(views==cfg.count);if(!cfg.server_source)ATF_REQUIRE(loans==1);
    if(mode==2){
        ATF_REQUIRE(attach(fd,&c,pool)==0);ping(p.service,p.gate,'B');
        atomic_store(&c.stopping,1);ATF_REQUIRE(door_revoke(fd)==0);wait_value(&c.active,0);close(fd);goto cleanup_old;
    }
    for(unsigned n=0;n<cfg.count;n++){
        if(mode==19)ATF_REQUIRE(door_shm_view_attach(fd,cfg.id[n],cfg.token[n],&consumer[n])==0);
        else ATF_REQUIRE_MSG(door_shm_view_recover(fd,cfg.id[n],&consumer[n])==0,"recover errno=%d",errno);
        ATF_REQUIRE(consumer[n].dsv_token==cfg.token[n]);check(&consumer[n],n);
        if(mode==10&&n==0)ATF_REQUIRE_ERRNO(EBUSY,attach(fd,&c,pool)==-1);
    }
    if(mode==30){byte(p.socket,'c');ATF_REQUIRE(take(p.socket)=='a');}
    if(mode==14){door_shm_view_t out={.dsv_id=123};ATF_REQUIRE_ERRNO(EBUSY,door_shm_view_recover(fd,cfg.id[0],&out)==-1);ATF_REQUIRE(out.dsv_id==123);}
    if(mode==8){atomic_store(&factories,0);fail_factory=2;ATF_REQUIRE_ERRNO(EPIPE,attach(fd,&c,true)==-1);fail_factory=0;atomic_store(&factories,0);check(&consumer[0],0);}
    ATF_REQUIRE(attach(fd,&c,pool)==0);ping(p.service,p.gate,'B');
    if(mode==20){
        int token;
#ifdef TEST_MOVE_RECEIVE
        token=move_receive_token(fd);
#else
        token=door_callback_offer(fd);ATF_REQUIRE(token>=0);
#endif
        byte(p.socket,'r');send_files(p.socket,&token,1);close(token);ATF_REQUIRE(take(p.socket)=='a');
        ping(p.service,p.gate,'C');byte(p.socket,'d');int status;
        ATF_REQUIRE(waitpid(p.pid,&status,0)==p.pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);p.pid=-1;
        for(unsigned n=0;n<cfg.count;n++)close(consumer[n].dsv_fd);
        close(fd);goto cleanup_old;
    }
    if(mode==26)for(unsigned n=0;n<32;n++)ping(p.service,p.gate,'B');
    if(mode==27){atomic_store(&c.stopping,1);ATF_REQUIRE(door_revoke(fd)==0);}
    for(unsigned n=0;n<cfg.count;n++){
        ATF_REQUIRE(door_shm_view_release(&consumer[n])==0);
        if(!cfg.server_source)ATF_REQUIRE(door_shm_view_release(&consumer[n])==0);
        ATF_REQUIRE(door_shm_view_close(&consumer[n])==0);
    }
    if(mode==28||mode==30){byte(p.socket,'v');ATF_REQUIRE(take(p.socket)=='a');}
    if(!cfg.server_source){uint_t state;ATF_REQUIRE(door_shm_view_query(&producer[0],&state)==0&&state==DOOR_SHM_VIEW_RELEASED);}
    atomic_store(&c.stopping,1);if(mode!=27)ATF_REQUIRE(door_revoke(fd)==0);wait_value(&c.active,0);close(fd);
cleanup_old:
    if(!cfg.server_source){
        for(unsigned n=0;n<cfg.count;n++)ATF_REQUIRE(door_shm_view_destroy(&producer[n])==0);
        ATF_REQUIRE(door_shm_unmap(&source)==0);
    }
    if(p.pid>0)leave(&p,0);
    if(p.token>=0){close(p.token);}
    close(p.service);close(p.socket);
    ATF_REQUIRE(munmap(p.gate,sizeof(*p.gate))==0);
}
#define CASE(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;run(mode);}
CASE(live_attached,0)
CASE(published_view,1)
CASE(released_view,2)
CASE(old_owner_exit,3)
CASE(backup_exit,4)
CASE(backup_sigkill,5)
CASE(xcreate_transfer,6)
CASE(xcreate_backup,7)
CASE(xattach_abort_retry,8)
CASE(two_views,9)
CASE(partial_mapping_gate,10)
CASE(old_release_before_remap,11)
CASE(old_query_after_claim,12)
CASE(recover_copyout_retry,13)
CASE(duplicate_recover,14)
CASE(bad_token_retry,15)
CASE(non_owner_recover,16)
CASE(capsicum_recover,17)
CASE(recover_emfile,18)
CASE(explicit_token_remap,19)
CASE(roundtrip_release_barrier,20)
CASE(server_publisher_exit,21)
CASE(server_publisher_backup,22)
CASE(server_published_backup,23)
CASE(old_owner_exec,24)
#ifdef TEST_MOVE_RECEIVE
CASE(discarded_move_revokes,25)
#else
CASE(abort_offer,25)
#endif
CASE(repeated_calls,26)
CASE(release_after_revoke,27)
CASE(old_alias_removed,28)
CASE(revoke_before_remap,29)
CASE(stale_handle_close,30)

ATF_TC_WITHOUT_HEAD(public_validation);
ATF_TC_BODY(public_validation,tc){(void)tc;door_shm_view_t out={.dsv_id=123};
    ATF_REQUIRE_ERRNO(EINVAL,door_shm_view_recover(-1,1,&out)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_shm_view_recover(0,0,&out)==-1);
    ATF_REQUIRE_ERRNO(EINVAL,door_shm_view_recover(0,1,NULL)==-1);
    ATF_REQUIRE(out.dsv_id==123);
}
ATF_TC_WITHOUT_HEAD(wrong_object_kind);
ATF_TC_BODY(wrong_object_kind,tc){(void)tc;struct context c={0};int fd=door_create(handler,&c,0);ATF_REQUIRE(fd>=0);
    door_shm_t source;ATF_REQUIRE(door_shm_create(fd,(size_t)getpagesize(),DOOR_SHM_RW,&source)==0);
    door_shm_view_t out={.dsv_id=123};ATF_REQUIRE_ERRNO(ENOENT,door_shm_view_recover(fd,source.dsh_region,&out)==-1);ATF_REQUIRE(out.dsv_id==123);
    ATF_REQUIRE(door_shm_destroy_handle(&source)==0);ATF_REQUIRE(door_shm_unmap(&source)==0);ATF_REQUIRE(door_revoke(fd)==0);close(fd);
}
ATF_TC_WITHOUT_HEAD(raw_flags_validation);
ATF_TC_BODY(raw_flags_validation,tc){(void)tc;struct context c={0};int fd=door_create(handler,&c,0);ATF_REQUIRE(fd>=0);
    struct door_ioc_shm_view raw={.disv_version=DOOR_ABI_VERSION,.disv_flags=2,.disv_id=1};
    ATF_REQUIRE_ERRNO(EINVAL,raw_op(DOOR_SC_SHM_VIEW_ATTACH,fd,(long)(uintptr_t)&raw,0,0,0)==-1);
    raw.disv_flags=DOOR_SHM_VIEW_RECOVER;
    ATF_REQUIRE_ERRNO(EINVAL,raw_op(DOOR_SC_SHM_VIEW_QUERY,fd,(long)(uintptr_t)&raw,0,0,0)==-1);
    ATF_REQUIRE(door_revoke(fd)==0);close(fd);
}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,live_attached);
    ATF_TP_ADD_TC(tp,published_view);
    ATF_TP_ADD_TC(tp,released_view);
    ATF_TP_ADD_TC(tp,old_owner_exit);
    ATF_TP_ADD_TC(tp,backup_exit);
    ATF_TP_ADD_TC(tp,backup_sigkill);
    ATF_TP_ADD_TC(tp,xcreate_transfer);
    ATF_TP_ADD_TC(tp,xcreate_backup);
    ATF_TP_ADD_TC(tp,xattach_abort_retry);
    ATF_TP_ADD_TC(tp,two_views);
    ATF_TP_ADD_TC(tp,partial_mapping_gate);
    ATF_TP_ADD_TC(tp,old_release_before_remap);
    ATF_TP_ADD_TC(tp,old_query_after_claim);
    ATF_TP_ADD_TC(tp,recover_copyout_retry);
    ATF_TP_ADD_TC(tp,duplicate_recover);
    ATF_TP_ADD_TC(tp,bad_token_retry);
    ATF_TP_ADD_TC(tp,non_owner_recover);
    ATF_TP_ADD_TC(tp,capsicum_recover);
    ATF_TP_ADD_TC(tp,recover_emfile);
    ATF_TP_ADD_TC(tp,explicit_token_remap);
    ATF_TP_ADD_TC(tp,roundtrip_release_barrier);
    ATF_TP_ADD_TC(tp,server_publisher_exit);
    ATF_TP_ADD_TC(tp,server_publisher_backup);
    ATF_TP_ADD_TC(tp,server_published_backup);
    ATF_TP_ADD_TC(tp,old_owner_exec);
#ifdef TEST_MOVE_RECEIVE
    ATF_TP_ADD_TC(tp,discarded_move_revokes);
#else
    ATF_TP_ADD_TC(tp,abort_offer);
#endif
    ATF_TP_ADD_TC(tp,repeated_calls);
    ATF_TP_ADD_TC(tp,release_after_revoke);
    ATF_TP_ADD_TC(tp,old_alias_removed);
    ATF_TP_ADD_TC(tp,revoke_before_remap);
    ATF_TP_ADD_TC(tp,stale_handle_close);
    ATF_TP_ADD_TC(tp,public_validation);
    ATF_TP_ADD_TC(tp,wrong_object_kind);
    ATF_TP_ADD_TC(tp,raw_flags_validation);
    return atf_no_error();
}
