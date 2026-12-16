#ifndef STEER_XSMESH_H
#define STEER_XSMESH_H
#include "xspath.h"
struct xp_path { struct in_addr addr; uint16_t port; uint8_t transport, key[32]; char name[254]; };
int xp_same_path(const struct xp_path *,const struct xp_path *);
int xp_allowed(const struct xs_conf *,const struct xp_list *,const struct xp_path *home,
               const struct xp_path *,int live);
/* При восстановлении current=NULL, прямые варианты уже в списке. */
unsigned xp_alternatives(const struct xs_conf *,const struct xp_list *,const struct xp_path *home,
                         const struct xp_path *current,unsigned round,uint32_t demand,struct xp_path paths[3]);
struct xp_dial {
    const struct xs_conf *conf;
    const struct xs_secrets *sec;
    uint32_t mark;
    int required;
};
int xp_dial_tun(const struct xp_dial *d, const struct xp_path *p, int *dg, int *tcp);
int xp_dial(const struct xp_dial *d, const struct xp_path *p);
int xp_probe(const struct xp_dial *d, const struct xp_path *p, int mesh,
             const struct xp_report *r, struct xp_quality *q);
int xp_serve_report(struct xs_session *, const struct xs_conf *, const struct xs_secrets *, int, struct xp_report *);
int xp_serve(struct xs_session *s, const struct xs_conf *c, const struct xs_secrets *sec, int nested);
struct xp_stats xp_stats(int fd);
void *xp_mesh_loop(void *arg);
void xp_links(FILE *out, int comma);
void xp_status(FILE *f, const struct xp_report *r, struct xp_cap remote);
void xp_reply(struct xs_session *s, const struct xs_conf *c, struct xp_meter *m, struct xp_report *peer,
              uint32_t id);
#endif
