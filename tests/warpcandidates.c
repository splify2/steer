#include "wbcandidate.h"
#include <assert.h>
#include <string.h>
int main(void) {
    struct wb_binding b = {.out = "cf", .rev = "abcd", .slot = 1, .generation = 1};
    struct wb_candidates s = {0};
    struct wb_candidate p = {
        .ip = "2001:0DB8:0::1", .port = 443, .verdict = WB_UNREACHABLE, .rtt = -1, .loss = -1, .warp = -1};
    assert(!wb_candidates_add(&s, &p));
    assert(!strcmp(s.pt[0].ip, "2001:db8::1"));
    for (int i = 1; i <= 70; i++) {
        sprintf(p.ip, "192.0.2.%d", i);
        p.verdict = WB_ELIGIBLE;
        p.rtt = 100 - i;
        assert(!wb_candidates_add(&s, &p));
    }
    assert(s.n == 64 && s.truncated);
    assert(!wb_candidates_finish(&s, &b, 10, 100));
    assert(s.pt[0].rtt == 30);
    char id[33];
    strcpy(id, s.pt[0].token);
    assert(wb_candidate_find(&s, &b, 609, id));
    assert(!wb_candidate_find(&s, &b, 610, id));
    b.session_generation++;
    assert(!wb_candidate_find(&s, &b, 12, id));
    b.session_generation--;
    b.mark++;
    assert(!wb_candidate_find(&s, &b, 12, id));
    b.mark--;
    b.slot++;
    assert(!wb_candidate_find(&s, &b, 12, id));
    b.slot--;
    b.generation++;
    assert(!wb_candidate_find(&s, &b, 12, id));
    b.generation--;
    assert(!wb_candidates_finish(&s, &b, 11, 101));
    assert(!wb_candidate_find(&s, &b, 12, id));
    strcpy(p.ip, "[2001:db8::1]");
    assert(wb_candidates_add(&s, &p) < 0);
    puts("bounded candidate cache: OK");
}
