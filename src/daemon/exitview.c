/* Общий снимок для решения сторожа и отчёта. Никаких сетевых запросов. */
#include <stdlib.h>
#include "exitview.h"
#include "plugin.h"
#include "ynode.h"
static const char *scalar(const struct ynode *n) { return n && n->kind == YN_SCALAR ? n->str : NULL; }
static void append_exit(struct exit_view *v, const char *node, const struct exit_sample *value) {
    struct exit_row *rows = realloc(v->rows, (v->n+1)*sizeof(*rows));
    if (!rows) return;
    v->rows=rows; rows[v->n++]=(struct exit_row){node,*value};
}
static void read_exit(struct exit_view *v, const char *node, const struct ynode *obj, int warp) {
    const char *ip=scalar(ynode_get(obj,"ip"));
    const char *cc=scalar(ynode_get(obj,warp ? "seen_country" : "cc"));
    long at; unsigned char addr[16];
    if (!node || !ip || !cc || strlen(cc)!=2 || strspn(cc,"ABCDEFGHIJKLMNOPQRSTUVWXYZ")!=2 ||
        (inet_pton(AF_INET,ip,addr)!=1 && inet_pton(AF_INET6,ip,addr)!=1) ||
        ynode_long(ynode_get(obj,warp ? "observed_at" : "at"),&at) || at<=0) return;
    struct exit_sample value={.at=at};
    strcpy(value.ip,ip); strcpy(value.cc,cc); append_exit(v,node,&value);
}
struct exit_view *exit_views(const struct spec *sp) {
    struct exit_view *v=calloc(sp->out_n,sizeof *v);
    if (!v) return NULL;
    for (size_t i=0;i<sp->out_n;i++) {
        const struct output *o=&sp->out[i];
        struct exit_sample s;
        if (exitwatch_sample(o,&s)) append_exit(&v[i],o->name,&s);
        char *txt=plugin_out_state(o);
        if (!txt) continue;
        struct err e={0};
        v[i].doc=ydoc_parse_buf(txt,strlen(txt),o->name,&e); free(txt);
        if (!v[i].doc) continue;
        const struct ynode *root=ydoc_root(v[i].doc), *rows=ynode_get(root,"exits");
        for (size_t j=0;j<ynode_len(rows);j++) {
            const struct ynode *row=ynode_at(rows,j);
            read_exit(v+i,scalar(ynode_get(row,"node")),row,0);
        }
        if (!out_owned_by(o,NULL,o->name)) continue;
        rows=ynode_get(root,"members");
        for (size_t j=0;j<ynode_len(rows);j++) {
            const struct ynode *row=ynode_at(rows,j);
            const char *name=scalar(ynode_get(row,"out"));
            const struct output *child=name ? out_by_name(sp,name) : NULL;
            if (child && out_owned_by(child,out_owner_plugin(o),o->name))
                read_exit(v+(child-sp->out),child->name,ynode_get(row,"geo"),1);
        }
    }
    return v;
}

void exit_views_free(struct exit_view *v, size_t n) {
    if (!v) return;
    for (size_t i=0;i<n;i++) { free(v[i].rows); if (v[i].doc) ydoc_free(v[i].doc); }
    free(v);
}
struct exit_view *exit_country_views(const struct spec *sp) {
    for (size_t i=0;i<sp->out_n;i++) {
        const struct group_cfg *g=out_group(&sp->out[i]);
        if (g && (g->ccsel.only_n || g->ccsel.cc_n)) return exit_views(sp);
    }
    return NULL;
}
const struct exit_view *exit_leaf(const struct spec *sp,const struct exit_view *v,
                                  const struct output *m,const int *cur) {
    for (size_t d=0;v && d<sp->out_n;d++) {
        size_t i=spec_out_idx(sp,m);
        if (i>=sp->out_n) break;
        const struct group_cfg *g=out_group(m);
        if (!g || g->shown) return v+i;
        int k=cur ? cur[i] : g->cur;
        if (k<0 || (size_t)k>=g->members_n || (!cur && !g->alive[k]) || !spec_is_named(g->members[k])) break;
        m=spec_out(sp,g->members[k]);
    }
    return NULL;
}
const char *exit_node(const struct exit_view *v) {
    if (!v) return NULL;
    const char *node=scalar(ynode_get(ydoc_root(v->doc),"node"));
    return node ? node : v->n ? v->rows[0].node : NULL;
}
const char *exit_country(const struct exit_view *v,const char **source) {
    if (!v) return NULL;
    *source="exit";
    if (v->n) return v->rows[0].value.cc;
    const struct ynode *root=ydoc_root(v->doc);
    const char *keys[]={"exit_cc","geo_cc","node_cc"};
    for (size_t i=0;i<3;i++) {
        const char *cc=scalar(ynode_get(root,keys[i]));
        if (cc && strlen(cc)==2 && strspn(cc,"ABCDEFGHIJKLMNOPQRSTUVWXYZ")==2) {
            if (i==2) *source="node";
            return cc;
        }
    }
    return NULL;
}
