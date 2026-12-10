/* SPDX-License-Identifier: BSD-2-Clause */
#include "test_common.h"
#include "door_raw.h"
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

struct receiver { unsigned kind; int fd, set; door_receive_selection_t selection; door_receive_set_source_t source; };
struct source { int alias, array, token, original; bool callback, waiting; };
static void echo(void *c,char *d,size_t n,door_desc_t *f,uint_t count)
{ (void)c;(void)d;(void)n;(void)f;(void)count;char reply[]="ok";(void)door_return(reply,2,NULL,0); }
static struct receiver setup(unsigned kind)
{
    alarm(40);
    struct receiver r={.kind=kind,.set=-1};
    r.fd=door_receive_create_desc(DOOR_ALLOW_FORWARD);ATF_REQUIRE(r.fd>=0);
    if(kind==2){r.set=door_receive_set_create(0);ATF_REQUIRE(r.set>=0&&door_receive_set_add(r.set,r.fd,1001)==0);}
    return r;
}
static void teardown(struct receiver *r)
{ if(r->set>=0)close(r->set);ATF_REQUIRE(door_revoke(r->fd)==0);close(r->fd); }
static struct source source(bool waiting,bool callback,bool restricted)
{
    int fd=callback?door_create(echo,NULL,0):door_receive_create_desc(DOOR_ALLOW_FORWARD);
    ATF_REQUIRE(fd>=0);
    struct source s={.alias=dup(fd),.array=-1,.token=-1,.original=-1,.callback=callback,.waiting=waiting};
    ATF_REQUIRE(s.alias>=0);
    int once=door_send_once_create(fd,0);ATF_REQUIRE(once>=0);
    if(restricted){cap_rights_t rights;cap_rights_init(&rights,CAP_DOOR_ADMIN,CAP_DOOR_SERVICE,CAP_EVENT,CAP_FSTAT);ATF_REQUIRE(cap_rights_limit(fd,&rights)==0);}
    if(waiting){s.token=door_receive_backup_create(fd);s.original=fd;ATF_REQUIRE(s.token>=0);}
    else {
        door_cap_array_entry_t in={fd,DOOR_CAP_MOVE_RECEIVE},out;uint_t count;
        s.array=door_cap_array_create(&in,1);ATF_REQUIRE(s.array>=0);
        ATF_REQUIRE(door_cap_array_unpack(s.array,&out,1,&count)==0&&count==1);
        s.token=out.dca_fd;
    }
    ATF_REQUIRE(door_send_once_send(once,"p",1)==0);close(once);
    return s;
}
static void unchanged(struct source *s)
{
    door_receive_backup_status_t status;
    ATF_REQUIRE(door_receive_backup_query(s->token,&status)==0);
    ATF_REQUIRE(status.drb_state==(s->waiting?DOOR_RECEIVE_BACKUP_WAITING:DOOR_RECEIVE_BACKUP_READY));
    if(!s->waiting&&!s->callback){door_received_t request;char data;ATF_REQUIRE_ERRNO(EPERM,door_receive(s->alias,&data,1,&request,DOOR_RECEIVE_NONBLOCK)==-1);}
}
static void probe(int fd)
{
    char data;door_received_t request;
    ATF_REQUIRE((fcntl(fd,F_GETFD)&FD_CLOEXEC)!=0);
    ATF_REQUIRE(door_receive(fd,&data,1,&request,DOOR_RECEIVE_NONBLOCK)==0&&data=='p'&&request.dr_reply_fd==-1);
}
static void dispose(struct source *s,int owned)
{
    if(owned>=0){ATF_REQUIRE(door_revoke(owned)==0);close(owned);}
    if(s->original>=0){ATF_REQUIRE(door_revoke(s->original)==0);close(s->original);}
    close(s->token);if(s->array>=0)close(s->array);close(s->alias);
}
static void enqueue(struct receiver *r,const door_desc_t *fds,uint_t n)
{
    int once=door_send_once_create(r->fd,0);ATF_REQUIRE(once>=0);
    ATF_REQUIRE(door_send_once_send_desc(once,"q",1,fds,n)==0);close(once);
}
static int receive(struct receiver *r,char *data,door_received_t *request,door_desc_t *fds,
    uint_t capacity,uint_t *count,door_receive_ool_t *maps,uint_t *map_count,uint_t flags)
{
    if(maps!=NULL){
        door_receive_trailer_t trailer;
        if(r->kind==0)return door_receive_desc_ool(r->fd,data,8,request,fds,capacity,count,maps,2,map_count,&trailer,flags);
        if(r->kind==1)return door_receive_set_desc_ool(&r->fd,1,data,8,request,fds,capacity,count,&r->selection,maps,2,map_count,&trailer,flags);
        return door_receive_set_wait_desc_ool(r->set,data,8,request,fds,capacity,count,&r->source,maps,2,map_count,&trailer,flags);
    }
    if(r->kind==0)return door_receive_desc(r->fd,data,8,request,fds,capacity,count,flags);
    if(r->kind==1)return door_receive_set_desc(&r->fd,1,data,8,request,fds,capacity,count,&r->selection,flags);
    return door_receive_set_wait_desc(r->set,data,8,request,fds,capacity,count,&r->source,flags);
}
static int free_slot(int fd)
{ int slot=fcntl(fd,F_DUPFD_CLOEXEC,0);ATF_REQUIRE(slot>=0);close(slot);return slot; }
static void raw_fault(struct receiver *r,unsigned mode,bool ool)
{
    union {struct door_ioc_receive_desc_ool direct;struct door_ioc_receive_set_ool vector;struct door_ioc_receive_set_wait_ool persistent;} a;
    memset(&a,0,sizeof(a));
    struct door_ioc_receive_desc *base=&a.direct.diro_receive.dirt_receive;
    struct door_receive_ool_ctl *ctl=r->kind==0?&a.direct.diro_ool:r->kind==1?&a.vector.dirso_ool:&a.persistent.dirswo_ool;
    char data[8];struct door_kdesc fds[3];door_receive_ool_t maps[2];memset(maps,0,sizeof(maps));
    *base=(struct door_ioc_receive_desc){.dird_receive={.direc_version=DOOR_ABI_VERSION,
        .direc_flags=DOOR_RECEIVE_NONBLOCK|DOOR_RECEIVE_CLAIM_RIGHTS|(ool?(DOOR_RECEIVE_MAP_OOL|DOOR_RECEIVE_WITH_TRAILER):0),
        .direc_ptr=mode==3?1:(uintptr_t)data,.direc_capacity=sizeof(data)},
        .dird_desc_ptr=mode==4?1:(uintptr_t)fds,.dird_capacity=3};
    *ctl=(struct door_receive_ool_ctl){.droc_ptr=(uintptr_t)maps,.droc_capacity=2};
    if(r->kind==1){a.vector.dirso_receive.dirst_receive.dirs_fds=(uintptr_t)&r->fd;a.vector.dirso_receive.dirst_receive.dirs_count=1;}
    size_t length=ool?(r->kind==0?sizeof(a.direct):r->kind==1?sizeof(a.vector):sizeof(a.persistent)):
        (r->kind==0?sizeof(struct door_ioc_receive_desc):r->kind==1?sizeof(struct door_ioc_receive_set):sizeof(struct door_ioc_receive_set_wait));
    size_t page=(size_t)getpagesize();void *record=mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);ATF_REQUIRE(record!=MAP_FAILED);
    memcpy(record,&a,length);if(mode==5)ATF_REQUIRE(mprotect(record,page,PROT_READ)==0);
    int before=free_slot(r->fd);long result;
    if(r->kind==0)result=raw_op(DOOR_SC_RECEIVE_DESC,r->fd,(long)(uintptr_t)record,0,0,0);
    else if(r->kind==1)result=raw_op(DOOR_SC_RECEIVE_SET,(long)(uintptr_t)record,0,0,0,0);
    else result=raw_op(DOOR_SC_RECEIVE_SET_WAIT,r->set,(long)(uintptr_t)record,0,0,0);
    int error=errno;
    ATF_REQUIRE_MSG(result==-1&&error==EFAULT,"raw result=%ld errno=%d mode=%u",result,error,mode);
    ATF_REQUIRE(free_slot(r->fd)==before);
    if(ool){char state;ATF_REQUIRE(maps[0].dro_length>0);ATF_REQUIRE_ERRNO(ENOMEM,mincore((void *)(uintptr_t)maps[0].dro_address,page,&state)==-1);}
    ATF_REQUIRE(munmap(record,page)==0);
}
static void run(unsigned kind,unsigned mode)
{
    struct receiver r=setup(kind);
    struct source sources[2];unsigned ns=mode==1?2:1;
    for(unsigned i=0;i<ns;i++)sources[i]=source(mode==8,mode==9,false);
    door_desc_t send[3],out[3];uint_t nsend=ns;
    for(unsigned i=0;i<ns;i++)test_init_desc(&send[i],sources[i].token,DOOR_DESCRIPTOR);
    int limited=-1,ool_fd=-1;
    if(mode==6){limited=dup(sources[0].token);ATF_REQUIRE(limited>=0);cap_rights_t rights;cap_rights_init(&rights,CAP_FSTAT,CAP_EVENT);ATF_REQUIRE(cap_rights_limit(limited,&rights)==0);send[0].d_descriptor=limited;}
    if(mode==7){send[1]=send[0];nsend=2;}
    bool ool=mode==10||mode==11;
    if(ool){ool_fd=door_ool_create("snapshot",8);ATF_REQUIRE(ool_fd>=0);test_init_desc(&send[nsend++],ool_fd,DOOR_DESCRIPTOR);}
    enqueue(&r,send,nsend);if(limited>=0)close(limited);if(ool_fd>=0)close(ool_fd);
    char data[8];door_received_t request;uint_t count=0,map_count=0;door_receive_ool_t maps[2];
    unsigned flags=DOOR_RECEIVE_CLAIM_RIGHTS|DOOR_RECEIVE_NONBLOCK;
    if(mode>=3&&mode<=5){raw_fault(&r,mode,false);for(unsigned i=0;i<ns;i++)unchanged(&sources[i]);}
    if(mode==11){raw_fault(&r,5,true);unchanged(&sources[0]);}
    if(mode==2){ATF_REQUIRE_ERRNO(EMSGSIZE,receive(&r,data,&request,NULL,0,&count,NULL,NULL,flags)==-1);ATF_REQUIRE(count==nsend);unchanged(&sources[0]);}
    if(mode==12){
        struct rlimit old;ATF_REQUIRE(getrlimit(RLIMIT_NOFILE,&old)==0);struct rlimit small=old;small.rlim_cur=64;ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&small)==0);
        int fillers[128];unsigned n=0;while(n<128){int fd=open("/dev/null",O_RDONLY);if(fd<0)break;fillers[n++]=fd;}
        ATF_REQUIRE(n<128&&errno==EMFILE);
        int rc=receive(&r,data,&request,out,3,&count,NULL,NULL,flags),error=errno;
        while(n)
            close(fillers[--n]);
        ATF_REQUIRE(setrlimit(RLIMIT_NOFILE,&old)==0);
        ATF_REQUIRE(rc==-1&&error==EMFILE);unchanged(&sources[0]);
    }
    bool reject=mode>=6&&mode<=9;
    if(reject){
        int expected=mode==6?ENOTCAPABLE:mode==7?EINVAL:mode==8?EBUSY:EOPNOTSUPP;
        int rc=receive(&r,data,&request,out,3,&count,NULL,NULL,flags),error=errno;
        ATF_REQUIRE_MSG(rc==-1&&error==expected,"kind=%u mode=%u result=%d errno=%d expected=%d",kind,mode,rc,error,expected);
        unchanged(&sources[0]);flags=DOOR_RECEIVE_NONBLOCK;
    }
    ATF_REQUIRE_MSG(receive(&r,data,&request,out,3,&count,ool?maps:NULL,ool?&map_count:NULL,flags)==0,"receive kind=%u mode=%u errno=%d",kind,mode,errno);
    ATF_REQUIRE(count==nsend&&request.dr_size==1&&data[0]=='q'&&request.dr_reply_fd==-1);
    if(kind==1)ATF_REQUIRE(r.selection.drs_index==0&&r.selection.drs_endpoint_id!=0);
    if(kind==2)ATF_REQUIRE(r.source.drss_cookie==1001&&r.source.drss_endpoint_id!=0);
    if(reject){
        for(uint_t i=0;i<count;i++)close(out[i].d_descriptor);
        if(!sources[0].waiting){int owned=sources[0].callback?door_callback_backup_claim(sources[0].token):door_receive_backup_claim(sources[0].token);ATF_REQUIRE(owned>=0);if(!sources[0].callback)probe(owned);dispose(&sources[0],owned);}
        else dispose(&sources[0],-1);
    }else{
        for(unsigned i=0;i<ns;i++){
            door_receive_backup_status_t status;ATF_REQUIRE(door_receive_backup_query(sources[i].token,&status)==0&&status.drb_state==DOOR_RECEIVE_BACKUP_CLAIMED);
            ATF_REQUIRE_ERRNO(EALREADY,door_receive_backup_claim(sources[i].token)==-1);
            probe(out[i].d_descriptor);dispose(&sources[i],out[i].d_descriptor);
        }
        if(ool){ATF_REQUIRE(map_count==1&&maps[0].dro_index==1&&maps[0].dro_size==8&&memcmp((void *)(uintptr_t)maps[0].dro_address,"snapshot",8)==0);ATF_REQUIRE(munmap((void *)(uintptr_t)maps[0].dro_address,(size_t)maps[0].dro_length)==0);close(out[1].d_descriptor);}
    }
    teardown(&r);
}

static void limit_case(bool overflow)
{
    struct receiver r=setup(0);unsigned n=DOOR_RECEIVE_CLAIM_MAX+(overflow?1:0);
    struct source sources[DOOR_RECEIVE_CLAIM_MAX+1];door_desc_t send[DOOR_RECEIVE_CLAIM_MAX+1],out[DOOR_RECEIVE_CLAIM_MAX+1];
    for(unsigned i=0;i<n;i++){sources[i]=source(false,false,false);test_init_desc(&send[i],sources[i].token,DOOR_DESCRIPTOR);}
    enqueue(&r,send,n);char data[8];door_received_t request;uint_t count;
    unsigned flags=DOOR_RECEIVE_CLAIM_RIGHTS|DOOR_RECEIVE_NONBLOCK;
    if(overflow){ATF_REQUIRE_ERRNO(E2BIG,receive(&r,data,&request,out,n,&count,NULL,NULL,flags)==-1);for(unsigned i=0;i<n;i++)unchanged(&sources[i]);flags=DOOR_RECEIVE_NONBLOCK;}
    ATF_REQUIRE(receive(&r,data,&request,out,n,&count,NULL,NULL,flags)==0&&count==n);
    for(unsigned i=0;i<n;i++){int owned=out[i].d_descriptor;if(overflow){close(owned);owned=door_receive_backup_claim(sources[i].token);ATF_REQUIRE(owned>=0);}probe(owned);dispose(&sources[i],owned);}
    teardown(&r);
}
static void policy_case(void)
{
    struct receiver r=setup(0);struct source s=source(false,false,true);door_desc_t input,output;test_init_desc(&input,s.token,DOOR_DESCRIPTOR);enqueue(&r,&input,1);
    char data[8];door_received_t request;uint_t count;
    ATF_REQUIRE(receive(&r,data,&request,&output,1,&count,NULL,NULL,DOOR_RECEIVE_CLAIM_RIGHTS|DOOR_RECEIVE_NONBLOCK)==0&&count==1);
    ATF_REQUIRE_ERRNO(ENOTCAPABLE,door_send_once_create(output.d_descriptor,0)==-1);
    probe(output.d_descriptor);dispose(&s,output.d_descriptor);teardown(&r);
}
static void empty_case(void)
{
    struct receiver r=setup(0);char data[8];door_received_t request;uint_t count;
    ATF_REQUIRE_ERRNO(EINVAL,door_receive(r.fd,data,sizeof(data),&request,DOOR_RECEIVE_CLAIM_RIGHTS)==-1);
    enqueue(&r,NULL,0);
    ATF_REQUIRE(receive(&r,data,&request,NULL,0,&count,NULL,NULL,DOOR_RECEIVE_CLAIM_RIGHTS|DOOR_RECEIVE_NONBLOCK)==0&&count==0&&request.dr_reply_fd==-1);
    teardown(&r);
}
static void array_case(void)
{
    struct receiver r=setup(0);struct source s=source(false,false,false);door_desc_t input,output;test_init_desc(&input,s.array,DOOR_DESCRIPTOR);enqueue(&r,&input,1);
    char data[8];door_received_t request;uint_t count;
    ATF_REQUIRE(receive(&r,data,&request,&output,1,&count,NULL,NULL,DOOR_RECEIVE_CLAIM_RIGHTS|DOOR_RECEIVE_NONBLOCK)==0&&count==1);
    unchanged(&s);door_cap_array_entry_t token;
    ATF_REQUIRE(door_cap_array_unpack(output.d_descriptor,&token,1,&count)==0&&count==1);
    int owned=door_receive_backup_claim(token.dca_fd);ATF_REQUIRE(owned>=0);probe(owned);
    close(token.dca_fd);close(output.d_descriptor);dispose(&s,owned);teardown(&r);
}
struct claim_race {
    int receiver,token,receive_result,receive_error,explicit_fd,explicit_error;
    uint_t count;door_desc_t output;door_received_t request;char data[8];atomic_bool go;
};
static void *auto_racer(void *cookie)
{
    struct claim_race *r=cookie;while(!atomic_load_explicit(&r->go,memory_order_acquire))sched_yield();
    r->receive_result=door_receive_desc(r->receiver,r->data,sizeof(r->data),&r->request,&r->output,1,&r->count,DOOR_RECEIVE_CLAIM_RIGHTS|DOOR_RECEIVE_NONBLOCK);
    r->receive_error=r->receive_result==-1?errno:0;return NULL;
}
static void *explicit_racer(void *cookie)
{
    struct claim_race *r=cookie;while(!atomic_load_explicit(&r->go,memory_order_acquire))sched_yield();
    r->explicit_fd=door_receive_backup_claim(r->token);r->explicit_error=r->explicit_fd==-1?errno:0;return NULL;
}
static void race_case(void)
{
    for(unsigned i=0;i<16;i++){
        struct receiver r=setup(0);struct source s=source(false,false,false);door_desc_t desc;test_init_desc(&desc,s.token,DOOR_DESCRIPTOR);enqueue(&r,&desc,1);
        struct claim_race race={.receiver=r.fd,.token=s.token,.explicit_fd=-1};atomic_init(&race.go,false);pthread_t a,b;
        ATF_REQUIRE(pthread_create(&a,NULL,auto_racer,&race)==0&&pthread_create(&b,NULL,explicit_racer,&race)==0);
        atomic_store_explicit(&race.go,true,memory_order_release);ATF_REQUIRE(pthread_join(a,NULL)==0&&pthread_join(b,NULL)==0);
        int owned;
        if(race.receive_result==0){ATF_REQUIRE(race.count==1&&race.explicit_fd==-1&&race.explicit_error==EALREADY);owned=race.output.d_descriptor;}
        else {ATF_REQUIRE_MSG(race.receive_error==EALREADY&&race.explicit_fd>=0,"auto=%d/%d explicit=%d/%d",race.receive_result,race.receive_error,race.explicit_fd,race.explicit_error);door_received_t request;char data[8];uint_t count;ATF_REQUIRE(receive(&r,data,&request,&desc,1,&count,NULL,NULL,DOOR_RECEIVE_NONBLOCK)==0&&count==1);close(desc.d_descriptor);owned=race.explicit_fd;}
        probe(owned);dispose(&s,owned);teardown(&r);
    }
}
static void child_case(void)
{
    struct receiver r=setup(0);int once=door_send_once_create(r.fd,0),channel[2];ATF_REQUIRE(once>=0&&pipe(channel)==0);
    pid_t pid=fork();ATF_REQUIRE(pid>=0);
    if(pid==0){
        close(channel[0]);struct {int result,error;} report={-1,0};
        int fd=door_receive_create_desc(DOOR_ALLOW_FORWARD),probe_fd=-1,array=-1;door_cap_array_entry_t out;uint_t count;
        if(fd<0)goto report;
        probe_fd=door_send_once_create(fd,0);if(probe_fd<0)goto report;
        door_cap_array_entry_t in={fd,DOOR_CAP_MOVE_RECEIVE};array=door_cap_array_create(&in,1);if(array<0)goto report;
        if(door_cap_array_unpack(array,&out,1,&count)!=0||count!=1)goto report;
        if(door_send_once_send(probe_fd,"p",1)!=0)goto report;
        door_desc_t desc={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=out.dca_fd};
        report.result=door_send_once_send_desc(once,"q",1,&desc,1);
report:
        report.error=report.result==-1?errno:0;ssize_t n;
        do{n=write(channel[1],&report,sizeof(report));}while(n==-1&&errno==EINTR);
        _exit(n==(ssize_t)sizeof(report)&&report.result==0?0:1);
    }
    close(channel[1]);close(once);struct {int result,error;} report;ATF_REQUIRE(read(channel[0],&report,sizeof(report))==(ssize_t)sizeof(report));close(channel[0]);
    int status;ATF_REQUIRE(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    ATF_REQUIRE_MSG(report.result==0,"child submit errno=%d",report.error);
    char data[8];door_received_t request;door_desc_t out;uint_t count;
    ATF_REQUIRE(receive(&r,data,&request,&out,1,&count,NULL,NULL,DOOR_RECEIVE_CLAIM_RIGHTS|DOOR_RECEIVE_NONBLOCK)==0&&count==1);
    door_info_t info;ATF_REQUIRE(door_info(out.d_descriptor,&info)==0&&info.di_target==getpid());
    probe(out.d_descriptor);ATF_REQUIRE(door_revoke(out.d_descriptor)==0);close(out.d_descriptor);teardown(&r);
}
struct call_job {int fd,token,result,error;size_t size;char data[8];};
static void *caller(void *cookie)
{
    struct call_job *j=cookie;char q='q';door_desc_t descriptor={.d_attributes=DOOR_DESCRIPTOR,.d_descriptor=j->token};
    door_arg_t arg={.data_ptr=&q,.data_size=1,.desc_ptr=&descriptor,.desc_num=1,.rbuf=j->data,.rsize=sizeof(j->data)};
    j->result=door_call(j->fd,&arg);j->error=j->result==-1?errno:0;j->size=arg.data_size;return NULL;
}
static void rpc_case(bool async)
{
    struct receiver r=setup(0);struct source s=source(false,false,false);int completion=-1;pthread_t thread;
    struct call_job job={.fd=r.fd,.token=s.token};
    if(async){
        completion=(int)raw_op(DOOR_SC_CREATE,DOOR_ONEWAY|DOOR_PRIVATE|DOOR_NO_DEPLETION_CB,0,DOOR_CREATE_F_COMPLETION,0,0);ATF_REQUIRE(completion>=0);
        struct door_kdesc desc={.dd_fd=s.token};struct door_ioc_async_call_desc arg={.diacd_call={.diac_version=DOOR_ABI_VERSION,.diac_call_id=777,.diac_request_ptr=(uintptr_t)"q",.diac_request_size=1,.diac_completion_fd=completion},.diacd_desc_ptr=(uintptr_t)&desc,.diacd_count=1};
        ATF_REQUIRE(raw_op(DOOR_SC_ASYNC_CALL_DESC,r.fd,(long)(uintptr_t)&arg,0,0,0)==0);
    }else ATF_REQUIRE(pthread_create(&thread,NULL,caller,&job)==0);
    raw_wait_pending(r.fd,1);char data[8];door_received_t request;door_desc_t output;uint_t count;
    ATF_REQUIRE(receive(&r,data,&request,&output,1,&count,NULL,NULL,DOOR_RECEIVE_CLAIM_RIGHTS|DOOR_RECEIVE_NONBLOCK)==0&&count==1&&request.dr_reply_fd>=0);
    probe(output.d_descriptor);ATF_REQUIRE(door_reply_send(request.dr_reply_fd,0,"ok",2)==0);close(request.dr_reply_fd);
    if(async){raw_wait_pending(completion,1);char buffer[sizeof(struct door_async_completion)+8];ssize_t n=read(completion,buffer,sizeof(buffer));struct door_async_completion event;ATF_REQUIRE(n>=(ssize_t)sizeof(event));memcpy(&event,buffer,sizeof(event));ATF_REQUIRE(n==(ssize_t)sizeof(event)+2&&event.dac_status==0&&event.dac_call_id==777&&memcmp(buffer+sizeof(event),"ok",2)==0);ATF_REQUIRE(door_revoke(completion)==0);close(completion);}
    else {ATF_REQUIRE(pthread_join(thread,NULL)==0);ATF_REQUIRE_MSG(job.result==0&&job.size==2&&memcmp(job.data,"ok",2)==0,"CALL=%d errno=%d",job.result,job.error);}
    dispose(&s,output.d_descriptor);teardown(&r);
}

#define CASE(name,kind,mode) ATF_TC_WITHOUT_HEAD(name); ATF_TC_BODY(name,tc) { (void)tc;run(kind,mode); }
CASE(single_basic,0,0)
CASE(single_multiple,0,1)
CASE(single_capacity_retry,0,2)
CASE(single_data_fault,0,3)
CASE(single_descriptor_fault,0,4)
CASE(single_record_fault,0,5)
CASE(single_rights_preserve,0,6)
CASE(single_duplicate_preserve,0,7)
CASE(single_waiting_preserve,0,8)
CASE(single_callback_preserve,0,9)
CASE(single_mixed_ool,0,10)
CASE(single_ool_rollback,0,11)
CASE(single_fd_limit_retry,0,12)
CASE(vector_basic,1,0)
CASE(vector_multiple,1,1)
CASE(vector_capacity_retry,1,2)
CASE(vector_data_fault,1,3)
CASE(vector_descriptor_fault,1,4)
CASE(vector_record_fault,1,5)
CASE(vector_rights_preserve,1,6)
CASE(vector_duplicate_preserve,1,7)
CASE(vector_waiting_preserve,1,8)
CASE(vector_callback_preserve,1,9)
CASE(vector_mixed_ool,1,10)
CASE(vector_ool_rollback,1,11)
CASE(vector_fd_limit_retry,1,12)
CASE(persistent_basic,2,0)
CASE(persistent_multiple,2,1)
CASE(persistent_capacity_retry,2,2)
CASE(persistent_data_fault,2,3)
CASE(persistent_descriptor_fault,2,4)
CASE(persistent_record_fault,2,5)
CASE(persistent_rights_preserve,2,6)
CASE(persistent_duplicate_preserve,2,7)
CASE(persistent_waiting_preserve,2,8)
CASE(persistent_callback_preserve,2,9)
CASE(persistent_mixed_ool,2,10)
CASE(persistent_ool_rollback,2,11)
CASE(persistent_fd_limit_retry,2,12)

ATF_TC_WITHOUT_HEAD(maximum_claims); ATF_TC_BODY(maximum_claims,tc) { (void)tc;limit_case(false); }
ATF_TC_WITHOUT_HEAD(too_many_claims); ATF_TC_BODY(too_many_claims,tc) { (void)tc;limit_case(true); }
ATF_TC_WITHOUT_HEAD(source_policy); ATF_TC_BODY(source_policy,tc) { (void)tc;policy_case(); }
ATF_TC_WITHOUT_HEAD(empty_and_validation); ATF_TC_BODY(empty_and_validation,tc) { (void)tc;empty_case(); }
ATF_TC_WITHOUT_HEAD(array_is_opaque); ATF_TC_BODY(array_is_opaque,tc) { (void)tc;array_case(); }
ATF_TC_WITHOUT_HEAD(competing_claim); ATF_TC_BODY(competing_claim,tc) { (void)tc;race_case(); }
ATF_TC_WITHOUT_HEAD(sender_exit); ATF_TC_BODY(sender_exit,tc) { (void)tc;child_case(); }
ATF_TC_WITHOUT_HEAD(sync_call); ATF_TC_BODY(sync_call,tc) { (void)tc;rpc_case(false); }
ATF_TC_WITHOUT_HEAD(async_call); ATF_TC_BODY(async_call,tc) { (void)tc;rpc_case(true); }

ATF_TP_ADD_TCS(tp)
{
    ATF_TP_ADD_TC(tp,single_basic);
    ATF_TP_ADD_TC(tp,single_multiple);
    ATF_TP_ADD_TC(tp,single_capacity_retry);
    ATF_TP_ADD_TC(tp,single_data_fault);
    ATF_TP_ADD_TC(tp,single_descriptor_fault);
    ATF_TP_ADD_TC(tp,single_record_fault);
    ATF_TP_ADD_TC(tp,single_rights_preserve);
    ATF_TP_ADD_TC(tp,single_duplicate_preserve);
    ATF_TP_ADD_TC(tp,single_waiting_preserve);
    ATF_TP_ADD_TC(tp,single_callback_preserve);
    ATF_TP_ADD_TC(tp,single_mixed_ool);
    ATF_TP_ADD_TC(tp,single_ool_rollback);
    ATF_TP_ADD_TC(tp,single_fd_limit_retry);
    ATF_TP_ADD_TC(tp,vector_basic);
    ATF_TP_ADD_TC(tp,vector_multiple);
    ATF_TP_ADD_TC(tp,vector_capacity_retry);
    ATF_TP_ADD_TC(tp,vector_data_fault);
    ATF_TP_ADD_TC(tp,vector_descriptor_fault);
    ATF_TP_ADD_TC(tp,vector_record_fault);
    ATF_TP_ADD_TC(tp,vector_rights_preserve);
    ATF_TP_ADD_TC(tp,vector_duplicate_preserve);
    ATF_TP_ADD_TC(tp,vector_waiting_preserve);
    ATF_TP_ADD_TC(tp,vector_callback_preserve);
    ATF_TP_ADD_TC(tp,vector_mixed_ool);
    ATF_TP_ADD_TC(tp,vector_ool_rollback);
    ATF_TP_ADD_TC(tp,vector_fd_limit_retry);
    ATF_TP_ADD_TC(tp,persistent_basic);
    ATF_TP_ADD_TC(tp,persistent_multiple);
    ATF_TP_ADD_TC(tp,persistent_capacity_retry);
    ATF_TP_ADD_TC(tp,persistent_data_fault);
    ATF_TP_ADD_TC(tp,persistent_descriptor_fault);
    ATF_TP_ADD_TC(tp,persistent_record_fault);
    ATF_TP_ADD_TC(tp,persistent_rights_preserve);
    ATF_TP_ADD_TC(tp,persistent_duplicate_preserve);
    ATF_TP_ADD_TC(tp,persistent_waiting_preserve);
    ATF_TP_ADD_TC(tp,persistent_callback_preserve);
    ATF_TP_ADD_TC(tp,persistent_mixed_ool);
    ATF_TP_ADD_TC(tp,persistent_ool_rollback);
    ATF_TP_ADD_TC(tp,persistent_fd_limit_retry);
    ATF_TP_ADD_TC(tp,maximum_claims);
    ATF_TP_ADD_TC(tp,too_many_claims);
    ATF_TP_ADD_TC(tp,source_policy);
    ATF_TP_ADD_TC(tp,empty_and_validation);
    ATF_TP_ADD_TC(tp,array_is_opaque);
    ATF_TP_ADD_TC(tp,competing_claim);
    ATF_TP_ADD_TC(tp,sender_exit);
    ATF_TP_ADD_TC(tp,sync_call);
    ATF_TP_ADD_TC(tp,async_call);
    return atf_no_error();
}
