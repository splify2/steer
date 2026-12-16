#ifndef STEER_WBCANDIDATE_H
#define STEER_WBCANDIDATE_H
#include <stdint.h>
#include <stdio.h>
#define WB_POINTS 64
#define WB_TTL 600
enum wb_verdict { WB_ELIGIBLE, WB_UNREACHABLE, WB_REJECTED, WB_BAD_HTTPS, WB_UNKNOWN };
struct wb_binding {
    char out[32], rev[33], over[32];
    unsigned slot, mark, transport;
    uint64_t generation, session_generation;
    unsigned char profile[32]; /* private profile digest; never serialized */
};
struct wb_candidate {
    char token[33], ip[48], colo[4], cc[3], seen[3], city[40];
    unsigned port;
    int verdict, loss, rtt, warp, seen_rank, ru_fallback;
};
struct wb_candidates {
    struct wb_binding bind;
    char id[33];
    int n, filtered, torn, truncated, country_miss;
    int64_t until, expires;
    struct wb_candidate pt[WB_POINTS];
};
int wb_random_id(char id[33]);
int wb_candidates_add(struct wb_candidates *s, const struct wb_candidate *p);
int wb_candidates_finish(struct wb_candidates *s, const struct wb_binding *b, int64_t mono, int64_t wall);
const struct wb_candidate *wb_candidate_find(const struct wb_candidates *s, const struct wb_binding *b, int64_t mono,
                                             const char *id);
void wb_candidates_json(FILE *f, const struct wb_candidates *s);
#endif
