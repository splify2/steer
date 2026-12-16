/* SPDX-License-Identifier: GPL-3.0-only
 * Isolated Linux management profile. Browser input never chooses a source
 * path, resolver address, environment variable, executable or CLI action. */
#define _GNU_SOURCE
#include "management_job.h"
#include "prototype_config.h"
#include "dns_wire.h"
#include "ynode.h"
#include "jsonw.h"
#include "wipe.h"
#include "vless.h"
#include "sublink.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *text(const struct ynode *n){
    return n&&n->kind==YN_SCALAR&&!n->tag&&n->len&&n->len==strlen(n->str)?n->str:NULL;
}
static int dns(FILE *f,const char *name,int v6,struct steer_job_route *q){
    uint8_t packet[STEER_DNS_PACKET_MAX];
    size_t n;
    uint16_t id;
    struct steer_dns_answer answer;
    struct steer_dns_question question;
    const char *port=getenv("STEER_UI_DNS_PORT");
    char *end;
    if(!name)return 422;
    if(!port||!*port)return 503;
    long pn=strtol(port,&end,10);
    if(*end||pn<=0||pn>65535||getrandom(&id,sizeof id,0)!=sizeof id)return 503;
    if(steer_dns_query(name,v6?28:1,id,packet,sizeof packet,&n)||
       steer_dns_question_read(packet,n,&question))return 422;
    struct sockaddr_in upstream={.sin_family=AF_INET,.sin_port=htons((uint16_t)pn),
                                  .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<0)return 503;
    struct pollfd p={fd,POLLIN,0};
    ssize_t got=-1;
    if(!connect(fd,(struct sockaddr *)&upstream,sizeof upstream)&&
        send(fd,packet,n,0)==(ssize_t)n&&poll(&p,1,700)>0)got=recv(fd,packet,sizeof packet,MSG_TRUNC);
    close(fd);
    if(got<0)return 408;
    if((size_t)got>sizeof packet||steer_dns_answer_read(packet,(size_t)got,&question,0,&answer))return 502;
    fprintf(f,"\"rcode\":%u,\"ttl\":%u,\"addresses\":[",answer.rcode,answer.ttl);
    q->operation=JOB_DNS_RESULT;
    q->rcode=answer.rcode;q->ttl=answer.ttl;q->ipv6=(unsigned)v6;
    for(unsigned i=0;i<answer.count;i++){
        char addr[INET6_ADDRSTRLEN];
        if(!inet_ntop(answer.addresses[i].family==4?AF_INET:AF_INET6,
                      answer.addresses[i].bytes,addr,sizeof addr))return 502;
        fprintf(f,"%s\"%s\"",i?",":"",addr);
    }
    fputc(']',f);return 0;
}

/* Source is operator-owned and replaced by rename. Only the canonical plain
 * numeric IPv4 VLESS subset has an exact mapping to the linked named outbound.
 * IDs come from the source, credentials from pre-provisioned env references. */
static int nodes(FILE *f,char *source){
    char ids[16][33];
    unsigned count=0;
    fputs("\"nodes\":[",f);
    while(source&&*source){
        char *line=strsep(&source,"\n");
        size_t len=strlen(line);
        if(len&&line[len-1]=='\r')line[--len]=0;
        if(len<55||len>256||count==16||strncmp(line,"vless://",8)||line[44]!='@'||
           strspn(line+8,"0123456789ABCDEFabcdef-")!=36||
           strspn(line+45,"0123456789.:#ABCDEFGHIJKLMNOPQRSTUVWXYZ_")!=len-45)return 422;
        struct vless_node node={0};
        unsigned char uuid[16],ip[4];
        if(vless_parse_url(line,&node)||inet_pton(AF_INET,node.host,ip)!=1||!ip[0]||ip[0]>=224||!node.port||
           strlen(node.uuid)!=36||sl_uuid_parse(node.uuid,uuid)||!node.name[0]||
           strlen(node.name)>32||strspn(node.name,"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")!=strlen(node.name))
            return 422;
        char expected[257],ref[64];
        int n=snprintf(expected,sizeof expected,"vless://%s@%s:%u#%s",node.uuid,node.host,node.port,node.name);
        int valid=n>0&&(size_t)n==len&&!memcmp(line,expected,len);
        steer_wipe(expected,sizeof expected);
        if(!valid)return 422;
        for(unsigned j=0;j<count;j++)if(!strcmp(ids[j],node.name))return 422;
        strcpy(ids[count],node.name);
        snprintf(ref,sizeof ref,"STEER_NODE_%.32s",node.name);
        const char *secret=getenv(ref);
        if(!secret||strcmp(node.uuid,secret))return 422;
        fprintf(f,"%s{\"id\":\"sub-%s\",\"address\":\"%s\",\"port\":%u,\"reference\":\"%s\"}",
                count?",":"",node.name,node.host,node.port,ref);
        count++;
        steer_wipe(&node,sizeof node);
    }
    fputc(']',f);return count?0:422;
}
/* splify2 backup v3 represents the default subscription as literal lines.
 * Only accept a complete, single-section archive. A mixed backup could
 * otherwise lose routing, provider data or private keys during migration. */
static int subscription_input(FILE *f,char *data){
    if(strncmp(data,"splify2-backup ",15))return nodes(f,data);
    char *cursor=data;
    if(strcmp(strsep(&cursor,"\n"),"splify2-backup 3"))return 422;
    while(cursor&&cursor[0]=='#')strsep(&cursor,"\n");
    if(!cursor||strcmp(strsep(&cursor,"\n"),"[sub]")||!cursor)return 422;
    fputs("\"source\":\"splify2-backup-3\",",f);
    return nodes(f,cursor);
}
static int subscription(FILE *f){
    const char *path=getenv("STEER_UI_SUBSCRIPTION");
    if(!path||*path!='/')return 503;
    int fd=open(path,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return 503;
    struct stat st;
    char data[4097];
    int ok=!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&!(st.st_mode&077)&&
           st.st_size>0&&st.st_size<=4096;
    ssize_t n=ok?read(fd,data,sizeof data):-1;
    close(fd);
    int rc=422;
    if(ok&&n==st.st_size&&!memchr(data,0,(size_t)n)){
        data[n]=0;
        fprintf(f,"\"info\":{\"name\":\"main\",\"present\":true,\"bytes\":%zu,\"mtime\":%lld},",
                (size_t)n,(long long)st.st_mtime);
        rc=subscription_input(f,data);
    }
    steer_wipe(data,sizeof data);
    return rc;
}

/* Run only the existing list command, against a separate offline inventory.
 * File descriptors above stderr are closed before exec. The child has no
 * inherited provider credentials. Its diagnostics and raw JSON stay private. */
static int catalog(char *out,size_t cap,size_t *len){
    const char *dir=getenv("STEER_UI_MANAGER_DIR"),*root=getenv("STEER_UI_CATALOG");
    if(!dir||*dir!='/'||strlen(dir)>512||!root||*root!='/'||strlen(root)>512)return 503;
    char exe[600],libs[600],envs[6][600];
    snprintf(exe,sizeof exe,"%s/steerd",dir);
    snprintf(libs,sizeof libs,"LD_LIBRARY_PATH=%s",dir);
    char *args[]={exe,"plugin","list","--json",NULL};
    char *env[]={libs,envs[0],envs[1],envs[2],envs[3],envs[4],envs[5],NULL};
    const char *names[]={"DIR","ETC","RUN","TMP","KEYS","SEED"};
    for(unsigned i=0;i<6;i++)snprintf(envs[i],sizeof envs[i],"STEER_PLUGIN_%s=%s/%s",names[i],root,names[i]);
    int pipes[2];
    if(pipe2(pipes,O_CLOEXEC))return 503;
    posix_spawn_file_actions_t acts;
    int rc=503;
    if(posix_spawn_file_actions_init(&acts))goto done;
    pid_t pid;
    int failed=posix_spawn_file_actions_adddup2(&acts,pipes[1],STDOUT_FILENO)||
        posix_spawn_file_actions_addopen(&acts,STDIN_FILENO,"/dev/null",O_RDONLY,0)||
        posix_spawn_file_actions_addopen(&acts,STDERR_FILENO,"/dev/null",O_WRONLY,0)||
        posix_spawn_file_actions_addclosefrom_np(&acts,3)||posix_spawn(&pid,exe,&acts,NULL,args,env);
    posix_spawn_file_actions_destroy(&acts);
    if(failed)goto done;
    close(pipes[1]);pipes[1]=-1;
    *len=0;
    struct pollfd p={pipes[0],POLLIN,0};
    for(unsigned i=0;i<40&&*len<cap;i++){
        int ready=poll(&p,1,25);
        if(!ready)continue;
        if(ready<0)break;
        ssize_t n=read(p.fd,out+*len,cap-*len);
        if(n<0)break;
        if(n==0){
            int status;
            pid_t ended=waitpid(pid,&status,WNOHANG);
            if(ended==pid){
                if(WIFEXITED(status)&&!WEXITSTATUS(status))rc=0;
                goto done;
            }
            if(ended<0&&errno==ECHILD)goto done;
            usleep(1000);
        }else *len+=(size_t)n;
    }
    kill(pid,SIGKILL);
    while(waitpid(pid,NULL,0)<0&&errno==EINTR){}
done:
    close(pipes[0]);if(pipes[1]>=0)close(pipes[1]);
    return rc;
}
static int inventory(FILE *f){
    char buf[65536];
    size_t len;
    int rc=catalog(buf,sizeof buf,&len);
    if(rc)return rc;
    struct err err={0};
    struct ydoc *doc=ydoc_parse_buf(buf,len,"inventory",&err);
    if(!doc)return 502;
    const struct ynode *root=ydoc_root(doc),*plugins=ynode_get(root,"plugins");
    rc=502;
    int ok;
    if(!plugins||plugins->kind!=YN_SEQ||plugins->len>32||
       ynode_bool(ynode_get(root,"ok"),&ok)||!ok)goto done;
    fputs("\"plugins\":[",f);
    for(size_t i=0;i<plugins->len;i++){
        const struct ynode *p=ynode_at(plugins,i);
        const char *id=text(ynode_get(p,"id")),*version=text(ynode_get(p,"version"));
        int enabled;
        if(!id||strlen(id)>64||!version||strlen(version)>64||ynode_bool(ynode_get(p,"enabled"),&enabled))goto done;
        fprintf(f,"%s{\"id\":",i?",":"");jsonw_str(f,id);
        fputs(",\"version\":",f);jsonw_str(f,version);
        fprintf(f,",\"enabled\":%s}",enabled?"true":"false");
    }
    fputc(']',f);rc=0;
done:
    ydoc_free(doc);steer_wipe(buf,sizeof buf);return rc;
}
static int route_query(const struct ynode *root,struct steer_job_route *q){
    const char *id=text(ynode_get(root,"inbound")),*target=text(ynode_get(root,"target"));
    const char *port=text(ynode_get(root,"port"));
    if(!id||strlen(id)>=sizeof q->inbound||!target||strlen(target)>=sizeof q->target||
       !port||strlen(port)>5||strspn(port,"0123456789")!=strlen(port))return 422;
    long pn=strtol(port,NULL,10);
    if(pn<1||pn>65535)return 422;
    strcpy(q->inbound,id);strcpy(q->target,target);q->port=(uint16_t)pn;
    return 0;
}
static struct steer_pv1_span span(const char *s){
    return (struct steer_pv1_span){(const uint8_t *)s,(uint32_t)strlen(s)};
}
int steer_management_explain(const struct steer_prototype_config *cfg,const struct steer_policy *policy,
    const struct steer_job_route *q,uint64_t revision,char *out,size_t cap){
    if(!cfg||!policy||cfg->generation!=revision)return 409;
    const struct steer_prototype_listener *entry=NULL;
    for(uint32_t i=0;i<cfg->listener_count;i++){
        const struct steer_prototype_listener *l=&cfg->listeners[i];
        if(l->enabled&&!strcmp(l->id,q->inbound)){entry=l;break;}
    }
    if(!entry)return 422;
    uint8_t address[16];
    struct steer_pv1_endpoint dest={.size=sizeof dest,.version=STEER_PV1_DRAFT_LAYOUT,.port=q->port};
    if(inet_pton(AF_INET,q->target,address)==1){
        dest.tag=STEER_PV1_ENDPOINT_IPV4;
        dest.address=(struct steer_pv1_span){address,4};
    }else if(inet_pton(AF_INET6,q->target,address)==1){
        dest.tag=STEER_PV1_ENDPOINT_IPV6;
        dest.address=(struct steer_pv1_span){address,16};
    }else{
        dest.tag=STEER_PV1_ENDPOINT_DOMAIN;
        dest.address=span(q->target);
    }
    struct steer_policy_input in={revision,span(entry->id),span(entry->principal_id),&dest};
    struct steer_policy_decision decision;
    if(steer_policy_evaluate(policy,&in,&decision).code)return 422;
    const char *action="block",*outbound="";
    if(decision.action==STEER_POLICY_DIRECT)action="direct";
    else if(decision.action!=STEER_POLICY_BLOCK){
        unsigned index=decision.action-STEER_POLICY_STREAM_BINDING_BASE;
        if(index>=cfg->stream_outbound_count)return 503;
        action="route";
        outbound=cfg->stream_outbounds[index].id;
        if(strspn(outbound,"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_.-")!=strlen(outbound))
            return 503;
    }
    int n=snprintf(out,cap,"{\"revision\":\"%llu\",\"action\":\"%s\",\"outbound\":\"%s\",\"position\":%u}",
                   (unsigned long long)revision,action,outbound,
                   decision.rule_index==UINT32_MAX?0:decision.rule_index+1);
    return n<0||(size_t)n>=cap?503:0;
}
int steer_management_job(const char *data,size_t len,uint64_t revision,char *out,size_t cap,struct steer_job_route *q){
    memset(q,0,sizeof *q);
    if(len>512)return 422;
    struct err err={0};
    struct ydoc *doc=ydoc_parse_buf(data,len,"job",&err);
    if(!doc)return 422;
    const struct ynode *root=ydoc_root(doc);
    const char *kind=text(ynode_get(root,"kind"));
    if(kind&&root->kind==YN_MAP&&!root->tag&&root->len==4&&!strcmp(kind,"explain")){
        int status=route_query(root,q);
        ydoc_free(doc);
        return status;
    }
    FILE *f=fmemopen(out,cap,"w");
    int rc=422;
    if(!f){ydoc_free(doc);return 503;}
    fprintf(f,"{\"revision\":\"%llu\",",(unsigned long long)revision);
    if(kind&&root->kind==YN_MAP&&!root->tag){
        if(root->len==1&&!strcmp(kind,"plugins"))rc=inventory(f);
        else if(root->len==1&&!strcmp(kind,"network"))rc=steer_management_network(f);
        else if(root->len==1&&(!strcmp(kind,"conns")||!strcmp(kind,"dns_log"))){
            q->operation=!strcmp(kind,"conns")?JOB_CONNECTIONS:JOB_DNS_LOG;
            rc=0; /* The owner generates the entire snapshot after CAS. */
        }
        else if(root->len==1&&!strcmp(kind,"subscriptions"))rc=subscription(f);
        else if(root->len==2&&(!strcmp(kind,"A")||!strcmp(kind,"AAAA")))
            rc=dns(f,text(ynode_get(root,"name")),!strcmp(kind,"AAAA"),q);
    }
    fputc('}',f);
    if(fflush(f)||ferror(f)||ftell(f)<0||(size_t)ftell(f)>=cap)rc=503;
    fclose(f);ydoc_free(doc);
    return rc;
}
