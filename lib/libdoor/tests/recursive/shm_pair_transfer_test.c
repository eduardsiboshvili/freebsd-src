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
struct gate {atomic_int tag,started;};
static void byte(int fd,char b){ATF_REQUIRE(write(fd,&b,1)==1);}
static char take(int fd){struct pollfd p={.fd=fd,.events=POLLIN};char b;ATF_REQUIRE(poll(&p,1,10000)==1&&read(fd,&b,1)==1);return b;}
static void wait_value(atomic_int *p,int value){for(unsigned n=0;n<10000;n++){if(atomic_load(p)==value)return;usleep(1000);}atf_tc_fail("callback gate did not reach %d",value);}
static void send_files(int socket,const int *files,unsigned count){
    char b='f';struct iovec io={.iov_base=&b,.iov_len=1};union {struct cmsghdr align;char bytes[CMSG_SPACE(3*sizeof(int))];} control;memset(&control,0,sizeof(control));struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=CMSG_SPACE(count*sizeof(int))};struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(count*sizeof(int));memcpy(CMSG_DATA(c),files,count*sizeof(int));ATF_REQUIRE(sendmsg(socket,&m,0)==1);
}
static void get_files(int socket,int *files,unsigned count){
    char b;struct iovec io={.iov_base=&b,.iov_len=1};union {struct cmsghdr align;char bytes[CMSG_SPACE(3*sizeof(int))];} control;memset(&control,0,sizeof(control));struct msghdr m={.msg_iov=&io,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};ATF_REQUIRE(recvmsg(socket,&m,0)==1&&!(m.msg_flags&MSG_CTRUNC));struct cmsghdr *c=CMSG_FIRSTHDR(&m);ATF_REQUIRE(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(count*sizeof(int)));memcpy(files,CMSG_DATA(c),count*sizeof(int));
}

struct context {struct gate *gate;door_shm_t maps[4];unsigned count;bool readonly;char tag;atomic_int active,stopping;};
struct peer {pid_t pid;int socket,service,token;struct gate *gate;uint64_t region;};
struct settings {unsigned count,flags;uint64_t ids[4];};
static void handler(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t count){struct context *c=cookie;(void)fds;atomic_fetch_add(&c->active,1);ATF_REQUIRE(size==16&&count==0);bool found=false;for(unsigned i=0;i<c->count;i++){uintptr_t base=(uintptr_t)c->maps[i].dsh_addr,address=(uintptr_t)data;if(address>=base&&address-base<=c->maps[i].dsh_size&&size<=c->maps[i].dsh_size-(address-base))found=true;}ATF_REQUIRE(found);door_cred_t cred;ATF_REQUIRE(door_cred(&cred)==0&&cred.dc_pid>0);ATF_REQUIRE((unsigned char)data[1]==0x5a);if(!c->readonly)data[0]=c->tag;atomic_store(&c->gate->tag,c->tag);int rc=door_return(NULL,0,NULL,0),error=rc==-1?errno:0;ATF_REQUIRE_MSG(rc==0||(rc==-1&&error==EBADF&&atomic_load(&c->stopping)),"RETURN rc=%d errno=%d",rc,error);atomic_fetch_sub(&c->active,1);}
static atomic_int factories;static int fail_factory;
static int factory(door_info_t *info,void *(*start)(void *),void *arg,void *cookie){(void)cookie;if(info->di_attributes&DOOR_DEPLETION_CB)return 0;int n=atomic_fetch_add(&factories,1)+1;if(n==fail_factory){errno=EAGAIN;return -1;}pthread_t t;int error=pthread_create(&t,NULL,start,arg);if(error){errno=error;return -1;}(void)pthread_detach(t);return 1;}
static int attach(int fd,struct context *c,bool xcreate){return xcreate?door_callback_xattach(fd,handler,c,factory,NULL,NULL,2):door_callback_attach(fd,handler,c);}

struct wait_job {door_shm_t *pair;struct gate *gate;uint_t lane;int rc,error;uint32_t expected;pthread_t thread;};
struct wait_result {int rc,error;};
static void *waiter(void *cookie){struct wait_job *j=cookie;if(j->gate)atomic_store(&j->gate->started,1);j->rc=door_shm_pair_wait(j->pair,j->lane,j->expected,DOOR_SHM_PAIR_FOREVER);j->error=errno;return NULL;}
static void wait_start(struct wait_job *j,door_shm_t *pair,uint_t lane,struct gate *gate){memset(j,0,sizeof(*j));j->pair=pair;j->lane=lane;j->gate=gate;ATF_REQUIRE(door_shm_pair_load(pair,lane,&j->expected)==0);ATF_REQUIRE(pthread_create(&j->thread,NULL,waiter,j)==0);if(gate)wait_value(&gate->started,1);}
static void wait_finish(struct wait_job *j,int expected){ATF_REQUIRE(pthread_join(j->thread,NULL)==0);ATF_REQUIRE_MSG(j->rc==(expected? -1:0)&&(!expected||j->error==expected),"PAIR WAIT rc=%d errno=%d expected=%d",j->rc,j->error,expected);}
static struct peer spawn(bool backup,bool xcreate,bool server_creator){alarm(30);struct gate *gate=mmap(NULL,sizeof(*gate),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANON,-1,0);ATF_REQUIRE(gate!=MAP_FAILED);atomic_init(&gate->tag,0);atomic_init(&gate->started,0);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);pid_t pid=fork();ATF_REQUIRE(pid>=0);if(!pid){close(sockets[0]);struct context c={.gate=gate,.tag='A'};int service=xcreate?door_xcreate(handler,&c,0,factory,NULL,NULL,2):door_create(handler,&c,0);ATF_REQUIRE(service>=0);send_files(sockets[1],&service,1);if(server_creator){c.count=1;ATF_REQUIRE(door_shm_pair_create(service,(size_t)getpagesize(),&c.maps[0])==0);door_shm_t consumer;ATF_REQUIRE(door_shm_pair_attach(service,c.maps[0].dsh_region,&consumer)==0);uint64_t id=c.maps[0].dsh_region;ATF_REQUIRE(write(sockets[1],&id,sizeof(id))==sizeof(id));for(unsigned n=0;n<3;n++)ATF_REQUIRE(door_shm_pair_notify(&c.maps[0],0)==0);for(unsigned n=0;n<7;n++)ATF_REQUIRE(door_shm_pair_notify(&c.maps[0],1)==0);byte(sockets[1],'a');}
 struct wait_job waiting={0};for(;;){char command=take(sockets[1]);if(command=='x')_exit(0);if(command=='e'){execl("/usr/bin/true","true",(char *)NULL);_exit(99);}if(command=='a'){struct settings cfg;ATF_REQUIRE(read(sockets[1],&cfg,sizeof(cfg))==sizeof(cfg));c.count=cfg.count;for(unsigned i=0;i<c.count;i++)ATF_REQUIRE(door_shm_pair_attach(service,cfg.ids[i],&c.maps[i])==0);byte(sockets[1],'a');}if(command=='o'){int token=backup?door_callback_backup_create(service):door_callback_offer(service);ATF_REQUIRE(token>=0);if(backup)ATF_REQUIRE(door_callback_offer(service)>=0);send_files(sockets[1],&token,1);close(token);byte(sockets[1],'a');}if(command=='w'){wait_start(&waiting,&c.maps[0],1,gate);byte(sockets[1],'a');}if(command=='j'){ATF_REQUIRE(pthread_join(waiting.thread,NULL)==0);struct wait_result result={waiting.rc,waiting.error};ATF_REQUIRE(write(sockets[1],&result,sizeof(result))==sizeof(result));}if(command=='b'){int token;get_files(sockets[1],&token,1);int next=door_callback_claim(token);ATF_REQUIRE(next>=0);wait_value(&c.active,0);for(unsigned i=0;i<c.count;i++)ATF_REQUIRE(door_shm_unmap(&c.maps[i])==0);c=(struct context){.gate=gate,.tag='C'};door_shm_region_info_t info;uint64_t after=0;while(door_shm_region_next(next,after,&info)==0){ATF_REQUIRE(c.count<4&&door_shm_pair_attach(next,info.dsri_id,&c.maps[c.count])==0);c.count++;after=info.dsri_id;}ATF_REQUIRE(errno==ENOENT&&attach(next,&c,xcreate)==0);byte(sockets[1],'a');ATF_REQUIRE(take(sockets[1])=='x');_exit(0);}if(command=='p'){struct door_ioc_shm_pair raw={.disp_version=DOOR_ABI_VERSION,.disp_region=c.maps[0].dsh_region};ATF_REQUIRE_ERRNO(EPERM,raw_op(DOOR_SC_SHM_PAIR_WAKE,service,(long)(uintptr_t)&raw,0,0,0)==-1);ATF_REQUIRE_ERRNO(EPERM,door_shm_destroy(service,c.maps[0].dsh_region)==-1);byte(sockets[1],'a');}}
 }close(sockets[1]);int service;get_files(sockets[0],&service,1);uint64_t region=0;if(server_creator){ATF_REQUIRE(read(sockets[0],&region,sizeof(region))==sizeof(region));ATF_REQUIRE(take(sockets[0])=='a');}return (struct peer){pid,sockets[0],service,-1,gate,region};}
static void leave(struct peer *p,bool killed){if(killed)ATF_REQUIRE(kill(p->pid,SIGKILL)==0);else byte(p->socket,'x');int status;ATF_REQUIRE(waitpid(p->pid,&status,0)==p->pid);ATF_REQUIRE(killed?(WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL):(WIFEXITED(status)&&WEXITSTATUS(status)==0));p->pid=-1;}
static void dispose(struct peer *p){if(p->pid>0)leave(p,false);close(p->token);close(p->service);close(p->socket);ATF_REQUIRE(munmap(p->gate,sizeof(*p->gate))==0);}
static void stop(int fd,struct context *c){atomic_store(&c->stopping,1);ATF_REQUIRE(door_revoke(fd)==0);wait_value(&c->active,0);for(unsigned i=0;i<c->count;i++)ATF_REQUIRE(door_shm_unmap(&c->maps[i])==0);close(fd);}
static void call(int fd,door_shm_t *shm,struct gate *gate,char tag,size_t offset){memset((char *)shm->dsh_addr+offset,0x5a,16);door_shm_ref_t ref;ATF_REQUIRE(door_shm_ref_init(shm,offset,16,&ref)==0);int result=door_call_shm(fd,&ref);ATF_REQUIRE_MSG(result==0,"SHM CALL errno=%d",errno);ATF_REQUIRE(atomic_load(&gate->tag)==tag);}
static void map_all(int fd,struct context *c){door_shm_region_info_t info;uint64_t after=0;c->count=0;for(;;){int rc=door_shm_region_next(fd,after,&info);if(rc==-1){ATF_REQUIRE(errno==ENOENT);break;}ATF_REQUIRE(c->count<4&&info.dsri_id>after&&info.dsri_reserved==0);ATF_REQUIRE(door_shm_pair_attach(fd,info.dsri_id,&c->maps[c->count])==0);c->count++;after=info.dsri_id;}}

static void counters(door_shm_t *pair,uint32_t first,uint32_t second){uint32_t value;ATF_REQUIRE(door_shm_pair_load(pair,0,&value)==0&&value==first);ATF_REQUIRE(door_shm_pair_load(pair,1,&value)==0&&value==second);}
static void old_wait_start(struct peer *p){byte(p->socket,'w');ATF_REQUIRE(take(p->socket)=='a');}
static void old_wait_finish(struct peer *p,int expected){byte(p->socket,'j');struct wait_result result;ATF_REQUIRE(read(p->socket,&result,sizeof(result))==sizeof(result));ATF_REQUIRE_MSG(result.rc==(expected?-1:0)&&(!expected||result.error==expected),"old PAIR WAIT rc=%d errno=%d expected=%d",result.rc,result.error,expected);}
static void recovery(unsigned mode){
 bool backup=mode==2||mode==3||mode==5||mode==11||mode==17||mode==26||mode==28;bool server_creator=mode==8||mode==9||mode==10||mode==11||mode==29||mode==30;bool xcreate=mode==4||mode==5||mode==17||mode==30;struct peer p=spawn(backup,xcreate,server_creator);door_shm_t original={0},extra={0};unsigned count=mode==12?2:1;
 if(!server_creator){ATF_REQUIRE(door_shm_pair_create(p.service,(size_t)getpagesize(),&original)==0);struct settings cfg={.count=1,.ids={original.dsh_region}};if(count==2){ATF_REQUIRE(door_shm_pair_create(p.service,(size_t)getpagesize(),&extra)==0);cfg.count=2;cfg.ids[1]=extra.dsh_region;}
 byte(p.socket,'a');ATF_REQUIRE(write(p.socket,&cfg,sizeof(cfg))==sizeof(cfg)&&take(p.socket)=='a');p.region=original.dsh_region;for(unsigned n=0;n<3;n++)ATF_REQUIRE(door_shm_pair_notify(&original,0)==0);for(unsigned n=0;n<7;n++)ATF_REQUIRE(door_shm_pair_notify(&original,1)==0);call(p.service,&original,p.gate,'A',DOOR_SHM_PAIR_CONTROL_SIZE+16);}
 struct wait_job creator_wait={0};if(mode==6)wait_start(&creator_wait,&original,0,NULL);
 byte(p.socket,'o');get_files(p.socket,&p.token,1);ATF_REQUIRE(take(p.socket)=='a');
 if(mode==7||mode==9||mode==23)old_wait_start(&p);
 if(mode==24){close(p.token);p.token=-1;ATF_REQUIRE(door_shm_pair_notify(&original,1)==0);call(p.service,&original,p.gate,'A',DOOR_SHM_PAIR_CONTROL_SIZE+16);ATF_REQUIRE(door_shm_unmap(&original)==0);dispose(&p);return;}
 if(backup)leave(&p,mode==3||mode==11);
 int fd=backup?door_callback_backup_claim(p.token):door_callback_claim(p.token);ATF_REQUIRE_MSG(fd>=0,"PAIR claim errno=%d",errno);
 if(mode==1||mode==10)leave(&p,false);
 if(mode==25){byte(p.socket,'e');int status;ATF_REQUIRE(waitpid(p.pid,&status,0)==p.pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);p.pid=-1;}
 struct context c={.gate=p.gate,.tag='B'};ATF_REQUIRE_ERRNO(EBUSY,attach(fd,&c,xcreate)==-1);
 if(mode==7||mode==9||mode==23)old_wait_finish(&p,EPERM);
 if(mode==22||mode==29){byte(p.socket,'p');ATF_REQUIRE(take(p.socket)=='a');}
 if(mode==15){struct rlimit saved;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);int files[128];unsigned n=0;while(n<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;files[n++]=f;}ATF_REQUIRE(n<128&&errno==EMFILE);door_shm_t fail;ATF_REQUIRE_ERRNO(EMFILE,door_shm_pair_attach(fd,p.region,&fail)==-1);while(n)close(files[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);}
 if(mode==16){size_t page=(size_t)getpagesize();struct door_ioc_shm_attach *raw=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(raw!=MAP_FAILED);*raw=(struct door_ioc_shm_attach){.disa_version=DOOR_ABI_VERSION,.disa_region=p.region,.disa_flags=DOOR_SHM_F_RW|DOOR_SHM_F_PAIR};ATF_REQUIRE(mprotect(raw,page,PROT_READ)==0);ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_SHM_ATTACH,fd,(long)(uintptr_t)raw,0,0,0)==-1);ATF_REQUIRE(munmap(raw,page)==0);}
 if(mode==14){ATF_REQUIRE(door_shm_pair_attach(fd,p.region,&c.maps[0])==0);c.count=1;door_shm_t cached;ATF_REQUIRE(door_shm_pair_attach(fd,p.region,&cached)==0&&cached.dsh_addr==c.maps[0].dsh_addr);close(cached.dsh_fd);}else map_all(fd,&c);
 ATF_REQUIRE(c.count==count);counters(&c.maps[0],3,7);
 if(mode==27){door_shm_t denied;ATF_REQUIRE_ERRNO(EACCES,door_shm_attach(fd,p.region,DOOR_SHM_READ|DOOR_SHM_PAIR,&denied)==-1);}
 if(mode==30)wait_start(&creator_wait,&c.maps[0],0,NULL);
 if(mode==17||mode==30){atomic_store(&factories,0);fail_factory=2;ATF_REQUIRE_ERRNO(EPIPE,attach(fd,&c,true)==-1);fail_factory=0;atomic_store(&factories,0);counters(&c.maps[0],3,7);}
 ATF_REQUIRE_MSG(attach(fd,&c,xcreate)==0,"PAIR attach errno=%d",errno);
 if(!server_creator)call(p.service,&original,p.gate,'B',DOOR_SHM_PAIR_CONTROL_SIZE+16);
 if(mode==6||mode==30){ATF_REQUIRE(door_shm_pair_notify(&c.maps[0],0)==0);wait_finish(&creator_wait,0);counters(&c.maps[0],4,7);}
 if(mode==13){int token=door_callback_offer(fd);ATF_REQUIRE(token>=0);byte(p.socket,'b');send_files(p.socket,&token,1);close(token);ATF_REQUIRE(take(p.socket)=='a');call(p.service,&original,p.gate,'C',DOOR_SHM_PAIR_CONTROL_SIZE+16);counters(&original,3,7);wait_value(&c.active,0);leave(&p,false);for(unsigned i=0;i<c.count;i++)ATF_REQUIRE(door_shm_unmap(&c.maps[i])==0);close(fd);ATF_REQUIRE(door_shm_unmap(&original)==0);dispose(&p);return;}
 if(mode==18){uint32_t value;ATF_REQUIRE(door_shm_pair_load(&c.maps[0],0,&value)==0);ATF_REQUIRE(door_shm_pair_wait(&c.maps[0],0,value-1,0)==0);}
 if(mode==19){ATF_REQUIRE_ERRNO(ETIMEDOUT,door_shm_pair_wait(&c.maps[0],0,3,0)==-1);}
 if(mode==20){for(unsigned n=0;n<100;n++)ATF_REQUIRE(door_shm_pair_notify(&c.maps[0],1)==0);counters(&c.maps[0],3,107);}
 if(mode==21){ATF_REQUIRE(door_shm_pair_notify(&c.maps[0],0)==0);ATF_REQUIRE(door_shm_pair_notify(&c.maps[0],1)==0);counters(&c.maps[0],4,8);}
 if(mode==28){int next=door_callback_backup_create(fd);ATF_REQUIRE(next>=0);close(next);}
 if(mode==31||mode==29){ATF_REQUIRE(door_shm_destroy(fd,p.region)==0);}
 stop(fd,&c);if(!server_creator)ATF_REQUIRE(door_shm_unmap(&original)==0);if(count==2)ATF_REQUIRE(door_shm_unmap(&extra)==0);dispose(&p);
}
#define CASE(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;recovery(mode);}
CASE(live_transfer,0)
CASE(old_owner_exit,1)
CASE(backup_exit,2)
CASE(backup_sigkill,3)
CASE(xcreate_transfer,4)
CASE(xcreate_backup,5)
CASE(creator_wait_survives,6)
CASE(old_consumer_wait_loses_role,7)
CASE(server_created_pair,8)
CASE(old_creator_wait_loses_role,9)
CASE(server_creator_exit,10)
CASE(server_creator_backup,11)
CASE(two_pairs,12)
CASE(roundtrip_preserves_pair,13)
CASE(mapping_cache,14)
CASE(mapping_emfile_retry,15)
CASE(mapping_copyout_retry,16)
CASE(xcreate_abort_preserves_pair,17)
CASE(memory_only_mismatch,18)
CASE(zero_timeout,19)
CASE(repeated_notify,20)
CASE(both_lanes_preserved,21)
CASE(old_owner_operations_denied,22)
CASE(old_wait_before_remap,23)
CASE(aborted_offer_preserves_pair,24)
CASE(old_owner_exec,25)
CASE(backup_mapping_gate,26)
CASE(readonly_pair_rejected,27)
ATF_TC_WITHOUT_HEAD(backup_second_recovery);ATF_TC_BODY(backup_second_recovery,tc){(void)tc;struct peer p=spawn(true,false,false);door_shm_t original;ATF_REQUIRE(door_shm_pair_create(p.service,(size_t)getpagesize(),&original)==0);struct settings cfg={.count=1,.ids={original.dsh_region}};byte(p.socket,'a');ATF_REQUIRE(write(p.socket,&cfg,sizeof(cfg))==sizeof(cfg)&&take(p.socket)=='a');for(unsigned i=0;i<3;i++)ATF_REQUIRE(door_shm_pair_notify(&original,0)==0);byte(p.socket,'o');get_files(p.socket,&p.token,1);ATF_REQUIRE(take(p.socket)=='a');leave(&p,false);int sockets[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_SEQPACKET,0,sockets)==0);pid_t pid=fork();ATF_REQUIRE(pid>=0);if(!pid){close(sockets[0]);int fd=door_callback_backup_claim(p.token);ATF_REQUIRE(fd>=0);struct context c={.gate=p.gate,.tag='B'};map_all(fd,&c);ATF_REQUIRE(attach(fd,&c,false)==0);int backup=door_callback_backup_create(fd);ATF_REQUIRE(backup>=0);send_files(sockets[1],&backup,1);close(backup);byte(sockets[1],'a');ATF_REQUIRE(take(sockets[1])=='x');_exit(0);}close(sockets[1]);int backup;get_files(sockets[0],&backup,1);ATF_REQUIRE(take(sockets[0])=='a');byte(sockets[0],'x');int status;ATF_REQUIRE(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);int fd=door_callback_backup_claim(backup);ATF_REQUIRE(fd>=0);struct context c={.gate=p.gate,.tag='C'};map_all(fd,&c);ATF_REQUIRE(attach(fd,&c,false)==0);counters(&c.maps[0],3,0);ATF_REQUIRE(door_shm_pair_notify(&original,0)==0);counters(&c.maps[0],4,0);call(p.service,&original,p.gate,'C',DOOR_SHM_PAIR_CONTROL_SIZE+16);stop(fd,&c);ATF_REQUIRE(door_shm_unmap(&original)==0);close(backup);close(sockets[0]);dispose(&p);}
CASE(server_creator_destroy_authority,29)
CASE(consumer_wait_survives_xabort,30)
CASE(client_creator_destroy_authority,31)

ATF_TP_ADD_TCS(tp){
    ATF_TP_ADD_TC(tp,live_transfer);
    ATF_TP_ADD_TC(tp,old_owner_exit);
    ATF_TP_ADD_TC(tp,backup_exit);
    ATF_TP_ADD_TC(tp,backup_sigkill);
    ATF_TP_ADD_TC(tp,xcreate_transfer);
    ATF_TP_ADD_TC(tp,xcreate_backup);
    ATF_TP_ADD_TC(tp,creator_wait_survives);
    ATF_TP_ADD_TC(tp,old_consumer_wait_loses_role);
    ATF_TP_ADD_TC(tp,server_created_pair);
    ATF_TP_ADD_TC(tp,old_creator_wait_loses_role);
    ATF_TP_ADD_TC(tp,server_creator_exit);
    ATF_TP_ADD_TC(tp,server_creator_backup);
    ATF_TP_ADD_TC(tp,two_pairs);
    ATF_TP_ADD_TC(tp,roundtrip_preserves_pair);
    ATF_TP_ADD_TC(tp,mapping_cache);
    ATF_TP_ADD_TC(tp,mapping_emfile_retry);
    ATF_TP_ADD_TC(tp,mapping_copyout_retry);
    ATF_TP_ADD_TC(tp,xcreate_abort_preserves_pair);
    ATF_TP_ADD_TC(tp,memory_only_mismatch);
    ATF_TP_ADD_TC(tp,zero_timeout);
    ATF_TP_ADD_TC(tp,repeated_notify);
    ATF_TP_ADD_TC(tp,both_lanes_preserved);
    ATF_TP_ADD_TC(tp,old_owner_operations_denied);
    ATF_TP_ADD_TC(tp,old_wait_before_remap);
    ATF_TP_ADD_TC(tp,aborted_offer_preserves_pair);
    ATF_TP_ADD_TC(tp,old_owner_exec);
    ATF_TP_ADD_TC(tp,backup_mapping_gate);
    ATF_TP_ADD_TC(tp,readonly_pair_rejected);
    ATF_TP_ADD_TC(tp,backup_second_recovery);
    ATF_TP_ADD_TC(tp,server_creator_destroy_authority);
    ATF_TP_ADD_TC(tp,consumer_wait_survives_xabort);
    ATF_TP_ADD_TC(tp,client_creator_destroy_authority);
    return atf_no_error();
}
