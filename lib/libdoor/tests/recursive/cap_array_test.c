/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int service(unsigned flags){alarm(30);int s=door_receive_create_desc(flags);ATF_REQUIRE(s>=0);return s;}
static int client(int s){int c=door_client_export(s,0);ATF_REQUIRE(c>=0);return c;}
static void stop(int s){ATF_REQUIRE(door_revoke(s)==0);close(s);}
static void closed(int fd){ATF_REQUIRE_ERRNO(EBADF,fcntl(fd,F_GETFD)==-1);}
static int array_of(int fd,unsigned disposition){door_cap_array_entry_t e={fd,disposition};int a=door_cap_array_create(&e,1);ATF_REQUIRE_MSG(a>=0,"create errno=%d",errno);ATF_REQUIRE(fcntl(a,F_GETFD)&FD_CLOEXEC);return a;}
static door_cap_array_entry_t unpack_one(int a){door_cap_array_entry_t e;uint_t n=99;ATF_REQUIRE(door_cap_array_unpack(a,&e,1,&n)==0&&n==1);ATF_REQUIRE(fcntl(e.dca_fd,F_GETFD)&FD_CLOEXEC);return e;}
/* These are ordinary manual RPC endpoints, not DOOR_ONEWAY services.
 * Probe an exported client with CALL and finish its detached reply in receive_q.
 * A direct send-once message still has no reply FD. */
static struct {
    pthread_t thread;
    bool running;
    int fd, result, error;
    char request, reply[8];
    door_arg_t arg;
} probe;
static void *probe_call(void *cookie)
{
    (void)cookie;
    probe.result=door_call(probe.fd,&probe.arg);
    probe.error=errno;
    return NULL;
}
static void start_call_q(int fd)
{
    ATF_REQUIRE(!probe.running);
    memset(&probe,0,sizeof(probe));
    probe.fd=fd;
    probe.request='q';
    probe.arg=(door_arg_t){.data_ptr=&probe.request,.data_size=1,
        .rbuf=probe.reply,.rsize=sizeof(probe.reply)};
    ATF_REQUIRE(pthread_create(&probe.thread,NULL,probe_call,NULL)==0);
    probe.running=true;
}
static void receive_q(int s)
{
    char q;
    door_received_t r;
    ATF_REQUIRE(door_receive(s,&q,1,&r,0)==0&&q=='q'&&r.dr_size==1);
    if(r.dr_reply_fd>=0){
        ATF_REQUIRE(probe.running);
        ATF_REQUIRE(door_reply_send(r.dr_reply_fd,0,"ok",2)==0);
        close(r.dr_reply_fd);
        ATF_REQUIRE(pthread_join(probe.thread,NULL)==0);
        probe.running=false;
        ATF_REQUIRE_MSG(probe.result==0&&probe.arg.data_size==2&&
            memcmp(probe.arg.data_ptr,"ok",2)==0,
            "capability CALL result=%d errno=%d",probe.result,probe.error);
    }else{
        ATF_REQUIRE(r.dr_reply_fd==-1&&!probe.running);
    }
}
static int free_slot(int fd){int n=dup(fd);ATF_REQUIRE(n>=0);close(n);return n;}
static void wait_child(pid_t child){int status;ATF_REQUIRE(waitpid(child,&status,0)==child);ATF_REQUIRE_MSG(WIFEXITED(status)&&WEXITSTATUS(status)==0,"child status=%d",status);}
static void pass(int socket,int fd){char q='q';struct iovec v={.iov_base=&q,.iov_len=1};union{struct cmsghdr align;char data[CMSG_SPACE(sizeof(int))];} u;memset(&u,0,sizeof(u));struct msghdr m={.msg_iov=&v,.msg_iovlen=1,.msg_control=u.data,.msg_controllen=sizeof(u)};struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(fd));memcpy(CMSG_DATA(c),&fd,sizeof(fd));ATF_REQUIRE(sendmsg(socket,&m,0)==1);}
static int take(int socket){struct pollfd p={.fd=socket,.events=POLLIN};ATF_REQUIRE(poll(&p,1,10000)==1);char q;struct iovec v={.iov_base=&q,.iov_len=1};union{struct cmsghdr align;char data[CMSG_SPACE(sizeof(int))];}u;memset(&u,0,sizeof(u));struct msghdr m={.msg_iov=&v,.msg_iovlen=1,.msg_control=u.data,.msg_controllen=sizeof(u)};ATF_REQUIRE(recvmsg(socket,&m,0)==1&&!(m.msg_flags&MSG_CTRUNC));struct cmsghdr *c=CMSG_FIRSTHDR(&m);ATF_REQUIRE(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(sizeof(int)));int fd;memcpy(&fd,CMSG_DATA(c),sizeof(fd));return fd;}

ATF_TC_WITHOUT_HEAD(copy_send);ATF_TC_BODY(copy_send,tc){(void)tc;int s=service(0),c=client(s),a=array_of(c,DOOR_CAP_COPY_SEND);door_cap_array_entry_t e=unpack_one(a);ATF_REQUIRE(e.dca_disposition==DOOR_CAP_COPY_SEND&&fcntl(c,F_GETFD)>=0);start_call_q(e.dca_fd);receive_q(s);close(e.dca_fd);close(a);close(c);stop(s);}
ATF_TC_WITHOUT_HEAD(move_send);ATF_TC_BODY(move_send,tc){(void)tc;int s=service(0),c=client(s),a=array_of(c,DOOR_CAP_MOVE_SEND);closed(c);door_cap_array_entry_t e=unpack_one(a);ATF_REQUIRE(e.dca_disposition==DOOR_CAP_MOVE_SEND);close(a);start_call_q(e.dca_fd);receive_q(s);close(e.dca_fd);stop(s);}
ATF_TC_WITHOUT_HEAD(send_once_budget);ATF_TC_BODY(send_once_budget,tc){(void)tc;int s=service(0),c=door_send_once_create(s,0);ATF_REQUIRE(c>=0);int a=array_of(c,DOOR_CAP_MOVE_SEND_ONCE);closed(c);door_cap_array_entry_t x=unpack_one(a),y=unpack_one(a);close(a);ATF_REQUIRE(door_send_once_send(x.dca_fd,"q",1)==0);ATF_REQUIRE_ERRNO(EALREADY,door_send_once_send(y.dca_fd,"q",1)==-1);receive_q(s);close(x.dca_fd);close(y.dca_fd);stop(s);}
ATF_TC_WITHOUT_HEAD(mixed);ATF_TC_BODY(mixed,tc){(void)tc;int s=service(0),x=client(s),y=client(s),z=door_send_once_create(s,0);ATF_REQUIRE(z>=0);door_cap_array_entry_t in[3]={{x,1},{y,2},{z,3}},out[3];int a=door_cap_array_create(in,3);ATF_REQUIRE(a>=0);closed(y);closed(z);uint_t n;ATF_REQUIRE(door_cap_array_unpack(a,out,3,&n)==0&&n==3);for(unsigned i=0;i<3;i++){ATF_REQUIRE(out[i].dca_disposition==i+1&&(fcntl(out[i].dca_fd,F_GETFD)&FD_CLOEXEC));if(i==2)ATF_REQUIRE(door_send_once_send(out[i].dca_fd,"q",1)==0);else start_call_q(out[i].dca_fd);receive_q(s);close(out[i].dca_fd);}close(a);close(x);stop(s);}
ATF_TC_WITHOUT_HEAD(empty);ATF_TC_BODY(empty,tc){(void)tc;int a=door_cap_array_create(NULL,0);ATF_REQUIRE(a>=0);uint_t n=99;ATF_REQUIRE(door_cap_array_count(a,&n)==0&&n==0);ATF_REQUIRE(door_cap_array_unpack(a,NULL,0,&n)==0&&n==0);close(a);}
ATF_TC_WITHOUT_HEAD(capacity_retry);ATF_TC_BODY(capacity_retry,tc){(void)tc;int s=service(0),c=client(s),a=array_of(c,1);uint_t n=99;ATF_REQUIRE_ERRNO(EMSGSIZE,door_cap_array_unpack(a,NULL,0,&n)==-1);ATF_REQUIRE(n==1);door_cap_array_entry_t e=unpack_one(a);close(e.dca_fd);close(a);close(c);stop(s);}
ATF_TC_WITHOUT_HEAD(vector_fault_retry);ATF_TC_BODY(vector_fault_retry,tc){(void)tc;int s=service(0),c=client(s),a=array_of(c,1),slot=free_slot(a);uint_t n=99;ATF_REQUIRE_ERRNO(EFAULT,door_cap_array_unpack(a,(void *)1,1,&n)==-1);ATF_REQUIRE(n==99&&free_slot(a)==slot);door_cap_array_entry_t e=unpack_one(a);close(e.dca_fd);close(a);close(c);stop(s);}
ATF_TC_WITHOUT_HEAD(record_fault_retry);ATF_TC_BODY(record_fault_retry,tc){(void)tc;int s=service(0),c=client(s),a=array_of(c,1),slot=free_slot(a);size_t page=(size_t)getpagesize();struct door_ioc_cap_array *r=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(r!=MAP_FAILED);door_cap_array_entry_t e;*r=(struct door_ioc_cap_array){.dica_version=DOOR_ABI_VERSION,.dica_operation=DOOR_CAP_ARRAY_UNPACK,.dica_entries=(uintptr_t)&e,.dica_capacity=1};ATF_REQUIRE(mprotect(r,page,PROT_READ)==0);ATF_REQUIRE_ERRNO(EFAULT,raw_op(DOOR_SC_CAP_ARRAY,a,(long)(uintptr_t)r,0,0,0)==-1);ATF_REQUIRE(free_slot(a)==slot);e=unpack_one(a);close(e.dca_fd);ATF_REQUIRE(munmap(r,page)==0);close(a);close(c);stop(s);}
static void rejected(unsigned mode){int s=service(0),c=client(s),other=mode==4?open("/dev/null",O_RDONLY):mode==5?door_send_once_create(s,0):-1;if(mode>=4)ATF_REQUIRE(other>=0);door_cap_array_entry_t e[2]={{c,DOOR_CAP_MOVE_SEND},{65535,DOOR_CAP_COPY_SEND}};int expected=EBADF;if(mode==1){e[1]=(door_cap_array_entry_t){c,1};expected=EINVAL;}if(mode==2){e[1]=(door_cap_array_entry_t){c,99};expected=EINVAL;}if(mode==3){e[1]=(door_cap_array_entry_t){s,1};expected=EINVAL;}if(mode==4||mode==5){e[1]=(door_cap_array_entry_t){other,1};expected=EINVAL;}int rc=door_cap_array_create(e,2),error=errno;ATF_REQUIRE_MSG(rc==-1&&error==expected,"mode=%u result=%d errno=%d",mode,rc,error);ATF_REQUIRE(fcntl(c,F_GETFD)>=0);start_call_q(c);receive_q(s);if(other>=0)close(other);close(c);stop(s);}
#define REJECT(name,mode) ATF_TC_WITHOUT_HEAD(name);ATF_TC_BODY(name,tc){(void)tc;rejected(mode);}
REJECT(bad_fd_preserves_move,0)
REJECT(duplicate_move,1)
REJECT(bad_disposition,2)
REJECT(service_authority_rejected,3)
REJECT(opaque_file_rejected,4)
REJECT(copy_send_once_rejected,5)
ATF_TC_WITHOUT_HEAD(duplicate_copy);ATF_TC_BODY(duplicate_copy,tc){(void)tc;int s=service(0),c=client(s);door_cap_array_entry_t e[2]={{c,1},{c,1}},out[2];int a=door_cap_array_create(e,2);ATF_REQUIRE(a>=0);uint_t n;ATF_REQUIRE(door_cap_array_unpack(a,out,2,&n)==0&&n==2);for(unsigned i=0;i<2;i++){start_call_q(out[i].dca_fd);receive_q(s);close(out[i].dca_fd);}close(a);close(c);stop(s);}
ATF_TC_WITHOUT_HEAD(nopass_rejected);ATF_TC_BODY(nopass_rejected,tc){(void)tc;int s=service(0),c=door_client_export(s,DOOR_CLIENT_NO_PASS);ATF_REQUIRE(c>=0);door_cap_array_entry_t e={c,2};ATF_REQUIRE_ERRNO(EOPNOTSUPP,door_cap_array_create(&e,1)==-1);ATF_REQUIRE(fcntl(c,F_GETFD)>=0);close(c);stop(s);}
ATF_TC_WITHOUT_HEAD(capsicum_source);ATF_TC_BODY(capsicum_source,tc){(void)tc;int s=service(0),c=client(s);cap_rights_t rights;cap_rights_init(&rights,CAP_EVENT);ATF_REQUIRE(cap_rights_limit(c,&rights)==0);door_cap_array_entry_t e={c,2};ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_cap_array_create(&e,1)==-1);ATF_REQUIRE(fcntl(c,F_GETFD)>=0);close(c);stop(s);}
ATF_TC_WITHOUT_HEAD(capsicum_snapshot);ATF_TC_BODY(capsicum_snapshot,tc){(void)tc;int s=service(0),c=client(s);cap_rights_t rights,actual;cap_rights_init(&rights,CAP_DOOR_CALL);ATF_REQUIRE(cap_rights_limit(c,&rights)==0);int a=array_of(c,1);door_cap_array_entry_t e=unpack_one(a);ATF_REQUIRE(cap_rights_get(e.dca_fd,&actual)==0&&cap_rights_contains(&rights,&actual)&&cap_rights_contains(&actual,&rights));start_call_q(e.dca_fd);receive_q(s);close(e.dca_fd);int alias=dup(a);ATF_REQUIRE(alias>=0);cap_rights_init(&rights,CAP_FSTAT);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);uint_t n=99;ATF_REQUIRE(door_cap_array_count(alias,&n)==0&&n==1);ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_cap_array_unpack(alias,&e,1,&n)==-1);close(alias);alias=dup(a);ATF_REQUIRE(alias>=0);cap_rights_init(&rights,CAP_READ);ATF_REQUIRE(cap_rights_limit(alias,&rights)==0);n=99;ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_cap_array_count(alias,&n)==-1);ATF_REQUIRE(n==99);e=unpack_one(alias);close(e.dca_fd);close(alias);close(a);close(c);stop(s);}
static void fd_limit(bool unpack){int s=service(0),c=client(s);door_cap_array_entry_t e[2]={{c,1},{c,1}},out[2];int a=unpack?door_cap_array_create(e,2):-1;if(unpack)ATF_REQUIRE(a>=0);struct rlimit saved;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&saved)==0);struct rlimit small=saved;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);int fds[128];unsigned n=0;while(n<128){int f=open("/dev/null",O_RDONLY);if(f<0)break;fds[n++]=f;}ATF_REQUIRE(n<128&&errno==EMFILE);if(unpack){ATF_REQUIRE(n>0);close(fds[--n]);}uint_t count=99;int rc=unpack?door_cap_array_unpack(a,out,2,&count):door_cap_array_create((door_cap_array_entry_t[]){{c,2}},1),error=errno;while(n)close(fds[--n]);ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&saved)==0);ATF_REQUIRE_MSG(rc==-1&&error==EMFILE,"result=%d errno=%d",rc,error);ATF_REQUIRE(fcntl(c,F_GETFD)>=0);if(unpack){ATF_REQUIRE(count==99);ATF_REQUIRE(door_cap_array_unpack(a,out,2,&count)==0&&count==2);close(out[0].dca_fd);close(out[1].dca_fd);close(a);}close(c);stop(s);}
ATF_TC_WITHOUT_HEAD(create_fd_limit);ATF_TC_BODY(create_fd_limit,tc){(void)tc;fd_limit(false);}
ATF_TC_WITHOUT_HEAD(unpack_partial_fd_limit);ATF_TC_BODY(unpack_partial_fd_limit,tc){(void)tc;fd_limit(true);}
ATF_TC_WITHOUT_HEAD(scm_sender_exit);ATF_TC_BODY(scm_sender_exit,tc){(void)tc;int s=service(0),c=client(s),pair[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0);pid_t child=fork();ATF_REQUIRE(child>=0);if(!child){close(pair[0]);int a=array_of(c,2);closed(c);pass(pair[1],a);close(a);_exit(0);}close(pair[1]);close(c);int a=take(pair[0]);wait_child(child);door_cap_array_entry_t e=unpack_one(a);close(a);start_call_q(e.dca_fd);receive_q(s);close(e.dca_fd);close(pair[0]);stop(s);}
ATF_TC_WITHOUT_HEAD(owner_exit);ATF_TC_BODY(owner_exit,tc){(void)tc;alarm(30);int pair[2];ATF_REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0);pid_t child=fork();ATF_REQUIRE(child>=0);if(!child){close(pair[0]);int s=service(0),c=client(s),a=array_of(c,2);pass(pair[1],a);_exit(0);}close(pair[1]);int a=take(pair[0]);wait_child(child);door_cap_array_entry_t e=unpack_one(a);char request='q',reply[8];door_arg_t arg={.data_ptr=&request,.data_size=1,.rbuf=reply,.rsize=sizeof(reply)};ATF_REQUIRE_ERRNO(EBADF,door_call(e.dca_fd,&arg)==-1);close(e.dca_fd);close(a);close(pair[0]);}
ATF_TC_WITHOUT_HEAD(no_senders_lifetime);ATF_TC_BODY(no_senders_lifetime,tc){(void)tc;int s=service(0),c=client(s),w=door_no_senders_watch(s);ATF_REQUIRE(w>=0);int a=array_of(c,2);closed(c);door_no_senders_status_t st;ATF_REQUIRE(door_no_senders_status(w,&st)==0&&st.dns_state==DOOR_NO_SENDERS_WAITING);close(a);ATF_REQUIRE(door_no_senders_status(w,&st)==0&&st.dns_state==DOOR_NO_SENDERS_FIRED);close(w);stop(s);}
ATF_TC_WITHOUT_HEAD(unpack_outlives_array);ATF_TC_BODY(unpack_outlives_array,tc){(void)tc;int s=service(0),c=client(s),a=array_of(c,2);closed(c);door_cap_array_entry_t x=unpack_one(a),y=unpack_one(a);close(a);start_call_q(x.dca_fd);receive_q(s);close(x.dca_fd);start_call_q(y.dca_fd);receive_q(s);close(y.dca_fd);stop(s);}
ATF_TC_WITHOUT_HEAD(raw_validation);ATF_TC_BODY(raw_validation,tc){(void)tc;for(unsigned i=0;i<7;i++){struct door_ioc_cap_array a={.dica_version=DOOR_ABI_VERSION,.dica_operation=DOOR_CAP_ARRAY_CREATE};int expected=EINVAL;if(i==0)a.dica_version++;if(i==1)a.dica_operation=99;if(i==2)a.dica_reserved=1;if(i==3)a.dica_capacity=1;if(i==4)a.dica_entries=1;if(i==5){a.dica_count=DOOR_CAP_ARRAY_MAX+1;expected=E2BIG;}if(i==6){a.dica_operation=DOOR_CAP_ARRAY_INFO;a.dica_count=1;}ATF_REQUIRE_ERRNO(expected,raw_op(DOOR_SC_CAP_ARRAY,-1,(long)(uintptr_t)&a,0,0,0)==-1);}uint_t n=99;ATF_REQUIRE_ERRNO(EINVAL,door_cap_array_count(-1,&n)==-1);ATF_REQUIRE(n==99);ATF_REQUIRE_ERRNO(EINVAL,door_cap_array_create(NULL,1)==-1);}
ATF_TC_WITHOUT_HEAD(record_overlap);ATF_TC_BODY(record_overlap,tc){(void)tc;int s=service(0),c=client(s),a=array_of(c,1),slot=free_slot(a);struct door_ioc_cap_array r={.dica_version=DOOR_ABI_VERSION,.dica_operation=DOOR_CAP_ARRAY_UNPACK,.dica_capacity=1};r.dica_entries=(uintptr_t)&r;ATF_REQUIRE_ERRNO(EINVAL,raw_op(DOOR_SC_CAP_ARRAY,a,(long)(uintptr_t)&r,0,0,0)==-1);ATF_REQUIRE(free_slot(a)==slot);close(a);close(c);stop(s);}
ATF_TC_WITHOUT_HEAD(readonly_create);ATF_TC_BODY(readonly_create,tc){(void)tc;int s=service(0),c=client(s);door_cap_array_entry_t e={c,2};size_t page=(size_t)getpagesize();struct door_ioc_cap_array *r=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(r!=MAP_FAILED);*r=(struct door_ioc_cap_array){.dica_version=DOOR_ABI_VERSION,.dica_operation=DOOR_CAP_ARRAY_CREATE,.dica_entries=(uintptr_t)&e,.dica_count=1};ATF_REQUIRE(mprotect(r,page,PROT_READ)==0);int a=(int)raw_op(DOOR_SC_CAP_ARRAY,-1,(long)(uintptr_t)r,0,0,0);ATF_REQUIRE(a>=0);closed(c);e=unpack_one(a);close(e.dca_fd);close(a);ATF_REQUIRE(munmap(r,page)==0);stop(s);}
ATF_TC_WITHOUT_HEAD(maximum);ATF_TC_BODY(maximum,tc){(void)tc;int s=service(0),c=client(s);door_cap_array_entry_t *e=calloc(DOOR_CAP_ARRAY_MAX,sizeof(*e));ATF_REQUIRE(e!=NULL);for(unsigned i=0;i<DOOR_CAP_ARRAY_MAX;i++)e[i]=(door_cap_array_entry_t){c,1};int a=door_cap_array_create(e,DOOR_CAP_ARRAY_MAX);ATF_REQUIRE(a>=0);uint_t n;ATF_REQUIRE(door_cap_array_count(a,&n)==0&&n==DOOR_CAP_ARRAY_MAX);close(a);free(e);close(c);stop(s);}

struct call_job{int service,result,error;door_arg_t arg;char data[8];door_desc_t desc;pthread_t thread;};
static void *call_thread(void *p){struct call_job *j=p;j->result=door_call(j->service,&j->arg);j->error=errno;return NULL;}
struct relay{int target;bool forged;};
static void relay_callback(void *cookie,char *data,size_t size,door_desc_t *fds,uint_t n){struct relay *r=cookie;ATF_REQUIRE(n==1&&size==1&&data[0]=='q');door_forward_resource_t e={fds[0].d_descriptor,DOOR_FORWARD_RESOURCE_CAP_ARRAY|DOOR_FORWARD_RESOURCE_MOVE};int rc=door_forward_resources(r->target,data,size,&e,1),error=errno;if(r->forged){ATF_REQUIRE_MSG(rc==-1&&error==EINVAL,"forward result=%d errno=%d",rc,error);ATF_REQUIRE(fcntl(e.dfr_fd,F_GETFD)>=0);close(e.dfr_fd);char reply[]="ok";(void)door_return(reply,2,NULL,0);}else ATF_REQUIRE_MSG(rc==0,"forward errno=%d",error);}
static void forward(bool forged){int base=service(0),c=client(base),a=forged?open("/dev/null",O_RDONLY):array_of(c,1),target=service(DOOR_ALLOW_FORWARD);ATF_REQUIRE(a>=0);struct relay relay={target,forged};int source=door_create(relay_callback,&relay,DOOR_ALLOW_FORWARD);ATF_REQUIRE(source>=0);struct call_job j={.service=source,.desc={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=a}};j.data[0]='q';j.arg=(door_arg_t){.data_ptr=j.data,.data_size=1,.desc_ptr=&j.desc,.desc_num=1,.rbuf=j.data,.rsize=sizeof(j.data)};ATF_REQUIRE(pthread_create(&j.thread,NULL,call_thread,&j)==0);if(!forged){char data[8];door_received_t req;door_desc_t fd;uint_t n;ATF_REQUIRE(door_receive_desc(target,data,sizeof(data),&req,&fd,1,&n,0)==0&&n==1);door_cap_array_entry_t e=unpack_one(fd.d_descriptor);start_call_q(e.dca_fd);receive_q(base);close(e.dca_fd);ATF_REQUIRE(door_reply_send_fds(req.dr_reply_fd,0,"ok",2,&fd,1)==0);close(fd.d_descriptor);close(req.dr_reply_fd);}ATF_REQUIRE(pthread_join(j.thread,NULL)==0);ATF_REQUIRE_MSG(j.result==0&&j.arg.data_size==2&&!memcmp(j.arg.data_ptr,"ok",2),"call result=%d errno=%d",j.result,j.error);if(!forged){ATF_REQUIRE(j.arg.desc_num==1);door_cap_array_entry_t e=unpack_one(j.arg.desc_ptr[0].d_descriptor);start_call_q(e.dca_fd);receive_q(base);close(e.dca_fd);close(j.arg.desc_ptr[0].d_descriptor);free(j.arg.desc_ptr);}close(a);close(c);stop(source);stop(target);stop(base);}
ATF_TC_WITHOUT_HEAD(forward_and_reply);ATF_TC_BODY(forward_and_reply,tc){(void)tc;forward(false);}
ATF_TC_WITHOUT_HEAD(forged_forward_preserves_callback);ATF_TC_BODY(forged_forward_preserves_callback,tc){(void)tc;forward(true);}

ATF_TP_ADD_TCS(tp){
#define ADD(n) ATF_TP_ADD_TC(tp,n)
    ADD(copy_send);ADD(move_send);ADD(send_once_budget);ADD(mixed);ADD(empty);
    ADD(capacity_retry);ADD(vector_fault_retry);ADD(record_fault_retry);
    ADD(bad_fd_preserves_move);ADD(duplicate_move);ADD(bad_disposition);
    ADD(service_authority_rejected);ADD(opaque_file_rejected);ADD(copy_send_once_rejected);
    ADD(duplicate_copy);ADD(nopass_rejected);ADD(capsicum_source);ADD(capsicum_snapshot);
    ADD(create_fd_limit);ADD(unpack_partial_fd_limit);ADD(scm_sender_exit);ADD(owner_exit);
    ADD(no_senders_lifetime);ADD(unpack_outlives_array);ADD(raw_validation);
    ADD(record_overlap);ADD(readonly_create);ADD(maximum);
    ADD(forward_and_reply);ADD(forged_forward_preserves_callback);
#undef ADD
    return atf_no_error();
}
