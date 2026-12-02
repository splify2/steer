/* Linked ONLY in the guard gate. Pause the first verifier before touching its
 * copied input/trust. No crypto bypass: report its real result to the test. */
#include "certverify.h"
#include "vless_stream_backend.h"
#include <poll.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <unistd.h>
int __real_cert_verify_server_prepared(const unsigned char *,size_t,const unsigned char *,size_t,
    const unsigned char *,size_t,const char *,const struct cert_trust *,const struct cert_policy *);
int __wrap_cert_verify_server_prepared(const unsigned char *cert,size_t cn,const unsigned char *proof,size_t pn,
    const unsigned char *transcript,size_t tn,const char *name,const struct cert_trust *roots,const struct cert_policy *policy){
    static atomic_int used;
    const char *fd_env=getenv("STEER_TEST_VERIFIER_FD");
    int fd=-1;
    if(fd_env&&!atomic_exchange(&used,1)){
        fd=atoi(fd_env);
        char c;struct pollfd p={fd,POLLIN,0};
        if(write(fd,"V",1)!=1||poll(&p,1,20000)!=1||read(fd,&c,1)!=1||c!='R')abort();
    }
    int rc=__real_cert_verify_server_prepared(cert,cn,proof,pn,transcript,tn,name,roots,policy);
    if(fd>=0 && write(fd,rc?"F":"S",1)!=1)abort();
    return rc;
}

/* Owner-only rejection at the awkward boundary: prepared trust has transferred
 * to TLS but prepared_outbounds has not advanced. The next Apply is genuine. */
struct steer_pv1_error __real_steer_draft_vless_stream_backend_create(struct loop *,struct steer_pv1_host *,
    const struct steer_draft_stream_binding *,const struct steer_pv1_endpoint *,const uint8_t *,uint64_t,uint64_t,
    uint32_t,uint32_t,uint64_t,uint32_t,void (*)(void *),void *,struct steer_draft_vless_stream_backend **);
struct steer_pv1_error __wrap_steer_draft_vless_stream_backend_create(struct loop *l,struct steer_pv1_host *h,
    const struct steer_draft_stream_binding *lower,const struct steer_pv1_endpoint *peer,const uint8_t *id,
    uint64_t gen,uint64_t token,uint32_t n,uint32_t ops,uint64_t bytes,uint32_t refs,void (*cb)(void *),
    void *user,struct steer_draft_vless_stream_backend **out){
    static int refused;
    const char *fd_env=getenv("STEER_TEST_VERIFIER_FD");
    if(fd_env && gen==2 && !refused){
        if(write(atoi(fd_env),"U",1)!=1)abort();
        refused=1;*out=NULL;return (struct steer_pv1_error){STEER_PV1_RESOURCE_EXHAUSTED,0};
    }
    return __real_steer_draft_vless_stream_backend_create(l,h,lower,peer,id,gen,token,n,ops,bytes,refs,cb,user,out);
}
