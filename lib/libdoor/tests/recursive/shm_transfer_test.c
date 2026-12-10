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
struct context {struct gate *gate;door_shm_t maps[4];unsigned count;bool readonly;char tag;atomic_int active,stopping;};
struct peer {pid_t pid;int socket,service,token;struct gate *gate;};
struct settings {unsigned count,flags;uint64_t ids[4];};
static void handler(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){struct context *c=cookie;(void)fds;atomic_fetch_add(&c->active,1);ATF_REQUIRE(size==16&&count==0);bool found=false;for(unsigned i=0;i<c->count;i++){uintptr_t base=(uintptr_t)c->maps[i].dsh_addr,address=(uintptr_t)data;if(address>=base&&address-base<=c->maps[i].dsh_size&&size<=c->maps[i].dsh_size-(address-base))found=true;}ATF_REQUIRE(found);door_cred_t cred;ATF_REQUIRE(door_cred(&cred)==0&&cred.dc_pid>0);ATF_REQUIRE((unsigned char)data[1]==0x5a);if(!c->readonly)data[0]=c->tag;atomic_store(&c->gate->tag,c->tag);int rc=door_return(NULL,0,NULL,0),error=rc==-1?errno:0;ATF_REQUIRE_MSG(rc==0||(rc==-1&&error==EBADF&&atomic_load(&c->stopping)),"RETURN rc=%d errno=%d",rc,error);atomic_fetch_sub(&c->active,1);}
static atomic_int factories;static int fail_factory;
static int factory(door_info_t *info,void *(*start)(void *),void *arg,void *cookie){(void)cookie;if(info->di_attributes&DOOR_DEPLETION_CB)return 0;int n=atomic_fetch_add(&factories,1)+1;if(n==fail_factory){errno=EAGAIN;return -1;}pthread_t t;int error=pthread_create(&t,NULL,start,arg);if(error){errno=error;return -1;}(void)pthread_detach(t);return 1;}
static int attach(int fd,struct context *c,bool xcreate){return xcreate?door_callback_xattach(fd,handler,c,factory,NULL,NULL,2):door_callback_attach(fd,handler,c);}
static struct peer spawn(bool backup,bool xcreate,bool rejected){(void)backup;alarm(30);struct gate *gate=mmap(NULL,sizeof(*gate),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON,-1,0);ATF_REQUIRE(gate!=MAP_FAILED);atomic_init(&gate->tag,0);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);pid_t pid=fork();ATF_REQUIRE(pid>=0);if(!pid){close(sockets[0]);struct context c={.gate=gate,.tag='A'};int service=xcreate?door_xcreate(handler,&c,0,factory,NULL,NULL,2):door_create(handler,&c,0);ATF_REQUIRE(service>=0);send_files(sockets[1],&service,1);for(;;){char command=take(sockets[1]);if(command=='x')_exit(0);if(command=='a'){struct settings cfg;ATF_REQUIRE(read(sockets[1],&cfg,sizeof(cfg))==sizeof(cfg));c.count=cfg.count;c.readonly=(cfg.flags&DOOR_SHM_CONSUMER_RO)!=0;for(unsigned i=0;i<c.count;i++)ATF_REQUIRE(door_shm_attach(service,cfg.ids[i],c.readonly?DOOR_SHM_READ:DOOR_SHM_RW,&c.maps[i])==0);byte(sockets[1],'a');}if(command=='o'){if(rejected){ATF_REQUIRE_ERRNO(EBUSY,door_callback_offer(service)==-1);ATF_REQUIRE_ERRNO(EBUSY,door_callback_backup_create(service)==-1);byte(sockets[1],'r');continue;}int token;
#ifdef TEST_MOVE_RECEIVE
 token=move_receive_token(service);
#else
 token=backup?door_callback_backup_create(service):door_callback_offer(service);ATF_REQUIRE(token>=0);if(backup)ATF_REQUIRE(door_callback_offer(service)>=0);
#endif
send_files(sockets[1],&token,1);close(token);byte(sockets[1],'a');}if(command=='p'){door_shm_t wrong;ATF_REQUIRE_ERRNO(EPERM,door_shm_attach(service,c.maps[0].dsh_region,DOOR_SHM_READ,&wrong)==-1);byte(sockets[1],'a');}}}close(sockets[1]);int service;get_files(sockets[0],&service,1);return (struct peer){pid,sockets[0],service,-1,gate};}
static void leave(struct peer *p,bool killed){if(killed)ATF_REQUIRE(kill(p->pid,SIGKILL)==0);else byte(p->socket,'x');int status;ATF_REQUIRE(waitpid(p->pid,&status,0)==p->pid);ATF_REQUIRE(killed?(WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL):(WIFEXITED(status)&&WEXITSTATUS(status)==0));p->pid=-1;}
static void dispose(struct peer *p){if(p->pid>0)leave(p,false);close(p->token);close(p->service);close(p->socket);ATF_REQUIRE(munmap(p->gate,sizeof(*p->gate))==0);}
static void stop(int fd,struct context *c){atomic_store(&c->stopping,1);ATF_REQUIRE(door_revoke(fd)==0);wait_value(&c->active,0);for(unsigned i=0;i<c->count;i++)ATF_REQUIRE(door_shm_unmap(&c->maps[i])==0);close(fd);}
struct job {int fd,result,error;door_shm_ref_t ref;pthread_t thread;};
static void *caller(void *arg){struct job *j=arg;j->result=door_call_shm(j->fd,&j->ref);j->error=errno;return NULL;}
static void call(int fd,door_shm_t *shm,struct gate *gate,char tag,size_t offset){memset(shm->dsh_addr,0x5a,shm->dsh_size);door_shm_ref_t ref;ATF_REQUIRE(door_shm_ref_init(shm,offset,16,&ref)==0);int result=door_call_shm(fd,&ref);ATF_REQUIRE_MSG(result==0,"SHM CALL errno=%d",errno);ATF_REQUIRE(atomic_load(&gate->tag)==tag);}
static void map_all(int fd,struct context *c){door_shm_region_info_t info;uint64_t after=0;c->count=0;for(;;){int rc=door_shm_region_next(fd,after,&info);if(rc==-1){ATF_REQUIRE(errno==ENOENT);break;}ATF_REQUIRE(c->count<4&&info.dsri_id>after&&info.dsri_reserved==0);ATF_REQUIRE(door_shm_attach(fd,info.dsri_id,(info.dsri_flags&DOOR_SHM_CONSUMER_RO)?DOOR_SHM_READ:DOOR_SHM_RW,&c->maps[c->count])==0);c->count++;after=info.dsri_id;}}
static void recovery(unsigned mode){
 bool backup=mode==3||mode==4||mode==9;bool xcreate=mode==8||mode==9||mode==10;unsigned count=mode==6||mode==7||mode==19?2:1;struct peer p=spawn(backup,xcreate,false);door_shm_t originals[2];uint_t flags=DOOR_SHM_RW|(mode==5?DOOR_SHM_CONSUMER_RO:0);struct settings cfg={.count=mode==19?1:count,.flags=flags};for(unsigned i=0;i<count;i++){ATF_REQUIRE(door_shm_create(p.service,4097,flags,&originals[i])==0);cfg.ids[i]=originals[i].dsh_region;}byte(p.socket,'a');ATF_REQUIRE(write(p.socket,&cfg,sizeof(cfg))==sizeof(cfg)&&take(p.socket)=='a');call(p.service,&originals[0],p.gate,'A',9);byte(p.socket,'o');get_files(p.socket,&p.token,1);ATF_REQUIRE(take(p.socket)=='a');struct job pending={.fd=p.service};if(mode==1){memset(originals[0].dsh_addr,0x5a,originals[0].dsh_size);ATF_REQUIRE(door_shm_ref_init(&originals[0],9,16,&pending.ref)==0);ATF_REQUIRE(pthread_create(&pending.thread,NULL,caller,&pending)==0);raw_wait_pending(p.service,1);}
 if(backup){leave(&p,mode==4);}
 int fd=claim_transfer(p.token,backup);ATF_REQUIRE_MSG(fd>=0,"claim errno=%d",errno);if(mode==2)leave(&p,false);
 struct context c={.gate=p.gate,.tag='B',.readonly=mode==5};ATF_REQUIRE_ERRNO(EBUSY,attach(fd,&c,xcreate)==-1);
 if(mode==16){byte(p.socket,'p');ATF_REQUIRE(take(p.socket)=='a');}
 if(mode==11){size_t page=(size_t)getpagesize();struct door_ioc_shm_next *q=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(q!=MAP_FAILED);*q=(struct door_ioc_shm_next){.disn_version=DOOR_ABI_VERSION};ATF_REQUIRE(mprotect(q,page,PROT_READ)==0);ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_SHM_NEXT,fd,(long)(uintptr_t)q,0,0,0)==-1);ATF_REQUIRE(munmap(q,page)==0);}
 if(mode==12){size_t page=(size_t)getpagesize();struct door_ioc_shm_attach *q=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(q!=MAP_FAILED);*q=(struct door_ioc_shm_attach){.disa_version=DOOR_ABI_VERSION,.disa_region=originals[0].dsh_region,.disa_flags=DOOR_SHM_F_RW};ATF_REQUIRE(mprotect(q,page,PROT_READ)==0);ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_SHM_ATTACH,fd,(long)(uintptr_t)q,0,0,0)==-1);ATF_REQUIRE(munmap(q,page)==0);}
 if(mode==13){struct rlimit saved;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);int files[128];unsigned n=0;while(n<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;files[n++]=f;}ATF_REQUIRE(n<128&&errno==EMFILE);door_shm_t fail;ATF_REQUIRE_ERRNO(EMFILE,door_shm_attach(fd,originals[0].dsh_region,DOOR_SHM_RW,&fail)==-1);while(n)close(files[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);}
 if(mode==18){ATF_REQUIRE(door_shm_destroy(p.service,originals[0].dsh_region)==0);count=0;}
 if(mode==7){ATF_REQUIRE(door_shm_attach(fd,originals[0].dsh_region,DOOR_SHM_RW,&c.maps[0])==0);c.count=1;ATF_REQUIRE_ERRNO(EBUSY,attach(fd,&c,xcreate)==-1);ATF_REQUIRE(door_shm_attach(fd,originals[1].dsh_region,DOOR_SHM_RW,&c.maps[1])==0);c.count=2;}

 if(mode!=7){map_all(fd,&c);}
 ATF_REQUIRE(c.count==count);for(unsigned i=0;i<count;i++)ATF_REQUIRE(c.maps[i].dsh_region==originals[i].dsh_region&&c.maps[i].dsh_addr!=originals[i].dsh_addr);if(mode==5){door_shm_t forbidden;ATF_REQUIRE_ERRNO(EACCES,door_shm_attach(fd,originals[0].dsh_region,DOOR_SHM_RW,&forbidden)==-1);}
 if(mode==10){atomic_store(&factories,0);fail_factory=2;ATF_REQUIRE_ERRNO(EPIPE,attach(fd,&c,true)==-1);fail_factory=0;atomic_store(&factories,0);}
 ATF_REQUIRE_MSG(attach(fd,&c,xcreate)==0,"attach errno=%d",errno);
 if(mode==1){ATF_REQUIRE(pthread_join(pending.thread,NULL)==0);ATF_REQUIRE_MSG(pending.result==0,"queued SHM errno=%d",pending.error);ATF_REQUIRE(atomic_load(&p.gate->tag)=='B');}
 if(count){call(p.service,&originals[0],p.gate,'B',mode==15?4081:9);}
 if(count==2){call(p.service,&originals[1],p.gate,'B',9);}
 if(mode==14){for(unsigned n=0;n<32;n++)call(p.service,&originals[0],p.gate,'B',9);}
 if(mode==17){close(fd);fd=dup(p.service);ATF_REQUIRE(fd>=0);}
 stop(fd,&c);for(unsigned i=0;i<(mode==18?1:count);i++)ATF_REQUIRE(door_shm_unmap(&originals[i])==0);dispose(&p);
}
#define CASE(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;recovery(mode);}
CASE(live_transfer,0)
CASE(queued_shm_call,1)
CASE(old_owner_exit,2)
CASE(backup_exit,3)
CASE(backup_sigkill,4)
CASE(readonly_consumer,5)
CASE(two_regions,6)
CASE(partial_mapping_blocks_attach,7)
CASE(xcreate_transfer,8)
CASE(xcreate_backup,9)
CASE(xcreate_abort_preserves_mappings,10)
CASE(enumeration_copyout_retry,11)
CASE(attach_copyout_retry,12)
CASE(attach_emfile_retry,13)
CASE(repeated_calls,14)
CASE(subrange_exact_bounds,15)
CASE(old_owner_attach_denied,16)
CASE(mapping_outlives_claim_fd,17)
CASE(destroy_before_remap,18)
CASE(unattached_region_in_catalog,19)
ATF_TC_WITHOUT_HEAD(pair_transfer_requires_remap);ATF_TC_BODY(pair_transfer_requires_remap,tc){(void)tc;struct peer p=spawn(false,false,false);door_shm_t pair;ATF_REQUIRE(door_shm_pair_create(p.service,(size_t)getpagesize(),&pair)==0);struct settings cfg={.count=1,.flags=DOOR_SHM_RW,.ids={pair.dsh_region}};byte(p.socket,'a');ATF_REQUIRE(write(p.socket,&cfg,sizeof(cfg))==sizeof(cfg)&&take(p.socket)=='a');byte(p.socket,'o');get_files(p.socket,&p.token,1);ATF_REQUIRE(take(p.socket)=='a');int fd=claim_transfer(p.token,false);ATF_REQUIRE(fd>=0);struct context c={.gate=p.gate,.tag='B'};ATF_REQUIRE_ERRNO(EBUSY,attach(fd,&c,false)==-1);ATF_REQUIRE(door_shm_pair_attach(fd,pair.dsh_region,&c.maps[0])==0);c.count=1;ATF_REQUIRE(attach(fd,&c,false)==0);stop(fd,&c);ATF_REQUIRE(door_shm_unmap(&pair)==0);dispose(&p);}
ATF_TC_WITHOUT_HEAD(enumeration_owner_required);ATF_TC_BODY(enumeration_owner_required,tc){(void)tc;struct peer p=spawn(false,false,false);door_shm_region_info_t info={.dsri_id=123};ATF_REQUIRE_ERRNO(EPERM,door_shm_region_next(p.service,0,&info)==-1);ATF_REQUIRE(info.dsri_id==123);dispose(&p);}
ATF_TC_WITHOUT_HEAD(enumeration_validation);ATF_TC_BODY(enumeration_validation,tc){(void)tc;ATF_REQUIRE_ERRNO(EINVAL,door_shm_region_next(-1,0,NULL)==-1);struct context c={0};int fd=door_create(handler,&c,0);ATF_REQUIRE(fd>=0);door_shm_region_info_t info={.dsri_id=123};ATF_REQUIRE_ERRNO(ENOENT,door_shm_region_next(fd,UINT64_MAX,&info)==-1);ATF_REQUIRE(info.dsri_id==123);struct door_ioc_shm_next raw={.disn_version=DOOR_ABI_VERSION,.disn_reserved=1};ATF_REQUIRE_ERRNO(EINVAL,raw_op(DOOR_SC_SHM_NEXT,fd,(long)(uintptr_t)&raw,0,0,0)==-1);stop(fd,&c);}
ATF_TC_WITHOUT_HEAD(enumeration_capsicum);ATF_TC_BODY(enumeration_capsicum,tc){(void)tc;struct context c={0};int fd=door_create(handler,&c,0);ATF_REQUIRE(fd>=0);int alias=dup(fd);ATF_REQUIRE(alias>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_FSTAT);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);door_shm_region_info_t info;ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_shm_region_next(alias,0,&info)==-1);close(alias);stop(fd,&c);}

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,live_transfer);
    ATF_TP_ADD_TC(tp,queued_shm_call);
    ATF_TP_ADD_TC(tp,old_owner_exit);
    ATF_TP_ADD_TC(tp,backup_exit);
    ATF_TP_ADD_TC(tp,backup_sigkill);
    ATF_TP_ADD_TC(tp,readonly_consumer);
    ATF_TP_ADD_TC(tp,two_regions);
    ATF_TP_ADD_TC(tp,partial_mapping_blocks_attach);
    ATF_TP_ADD_TC(tp,xcreate_transfer);
    ATF_TP_ADD_TC(tp,xcreate_backup);
    ATF_TP_ADD_TC(tp,xcreate_abort_preserves_mappings);
    ATF_TP_ADD_TC(tp,enumeration_copyout_retry);
    ATF_TP_ADD_TC(tp,attach_copyout_retry);
    ATF_TP_ADD_TC(tp,attach_emfile_retry);
    ATF_TP_ADD_TC(tp,repeated_calls);
    ATF_TP_ADD_TC(tp,subrange_exact_bounds);
    ATF_TP_ADD_TC(tp,old_owner_attach_denied);
    ATF_TP_ADD_TC(tp,mapping_outlives_claim_fd);
    ATF_TP_ADD_TC(tp,destroy_before_remap);
    ATF_TP_ADD_TC(tp,unattached_region_in_catalog);
    ATF_TP_ADD_TC(tp,pair_transfer_requires_remap);
    ATF_TP_ADD_TC(tp,enumeration_owner_required);
    ATF_TP_ADD_TC(tp,enumeration_validation);
    ATF_TP_ADD_TC(tp,enumeration_capsicum);
    return atf_no_error();
}
