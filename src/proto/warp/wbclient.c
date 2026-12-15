#define _GNU_SOURCE
#include "wbclient.h"
#include "wbtask.h"
#include "wbpolicy.h"
#include "ctlcall.h"
#include "jsonw.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
void wb_print_json(FILE *f, const struct pkj *j) {
    if (!j || j->t == PKJ_NULL)
        fputs("null", f);
    else if (j->t == PKJ_NUM)
        fputs(j->s, f);
    else if (j->t == PKJ_BOOL)
        fputs(j->b ? "true" : "false", f);
    else if (j->t == PKJ_STR)
        jsonw_str(f, j->s);
    else {
        int obj = j->t == PKJ_OBJ;
        fputc(obj ? '{' : '[', f);
        for (size_t i = 0; i < j->n; i++) {
            if (i)
                fputc(',', f);
            if (obj) {
                jsonw_str(f, j->k[i]);
                fputc(':', f);
            }
            wb_print_json(f, j->v[i]);
        }
        fputc(obj ? '}' : ']', f);
    }
}
static struct pkj *rpc(const char *line, const char *body) {
    char why[100];
    struct ctlcall_resp r;
    struct pkj *doc = NULL;
    char *raw = ctlcall_roundtrip(line, body, body ? strlen(body) : 0, body ? 15 : 5);
    if (!raw)
        return NULL;
    if (!ctlcall_parse(raw, &r) && !r.truncated && r.out.p)
        doc = pkj_parse(r.out.p, r.out.n, why, sizeof why);
    ctlcall_resp_free(&r);
    free(raw);
    return doc;
}
int wb_cli_scan(const struct pk_out *po) {
    const char *out = po->tun.name;
    int mq = !strcmp(pk_key_str(po, "transport") ?: "awg", "masque");
    char line[180], body[240], id[33];
    if (!ctlcall_same_daemon(getenv("STEER_COMMAND_SPEC"), po->state, 5) || wb_random_id(id))
        goto unavailable;
    snprintf(line, sizeof line, "warp-status %s\n", out);
    struct pkj *j = rpc(line, NULL);
    const char *rev = pkj_str(pkj_get(j, "config_rev"));
    long slot = 1;
    pkj_long(pkj_get(j, "selected"), &slot);
    if (!rev || strlen(rev) != 32 || strspn(rev, "0123456789abcdef") != 32) {
        pkj_free(j);
        goto unavailable;
    }
    snprintf(body, sizeof body, "{\"request_id\":\"%s\",\"config_rev\":\"%s\",\"action\":\"scan\",\"member\":%ld}", id,
             rev, slot);
    pkj_free(j);
    snprintf(line, sizeof line, "warp-action %s %zu\n", out, strlen(body));
    j = rpc(line, body);
    int ok = 0;
    if (pkj_bool(pkj_get(j, "ok"), &ok) || !ok) {
        if (j) {
            wb_print_json(stdout, j);
            putchar('\n');
            pkj_free(j);
            return 1;
        }
        goto unavailable;
    }
    pkj_free(j);
    snprintf(line, sizeof line, "warp-job %s %s\n", out, id);
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    do {
        j = rpc(line, NULL);
        const struct pkj *scan = pkj_get(j, "scan");
        const char *state = pkj_str(pkj_get(j, "state"));
        if (scan && scan->t == PKJ_OBJ) {
            int good = state && !strcmp(state, "succeeded");
            printf("{\"ok\":%s,%s\"points\":[", good ? "true" : "false", mq ? "\"transport\":\"masque\"," : "");
            const struct pkj *a = pkj_get(scan, "points");
            for (size_t i = 0; i < pkj_len(a); i++) {
                const struct pkj *p = a->v[i];
                if (i)
                    putchar(',');
                fputs("{\"ip\":", stdout);
                wb_print_json(stdout, pkj_path(p, "endpoint.ip"));
                fputs(",\"port\":", stdout);
                wb_print_json(stdout, pkj_path(p, "endpoint.port"));
                int eligible = !strcmp(pkj_str(pkj_get(p, "verdict")) ?: "", "eligible");
                printf(",\"ok\":%s,\"class\":%d,\"rtt\":", eligible ? "true" : "false", eligible ? 0 : 2);
                wb_print_json(stdout, pkj_get(p, "rtt_ms"));
                fputs(",\"loss\":", stdout);
                wb_print_json(stdout, pkj_get(p, "loss_pct"));
                for (int k = 0; k < 4; k++) {
                    static const char *src[] = {"colo", "colo_country", "seen_country", "warp"},
                                      *dst[] = {"colo", "cc", "seen", "warp"};
                    printf(",\"%s\":", dst[k]);
                    wb_print_json(stdout, pkj_get(p, src[k]));
                }
                if (!strcmp(pkj_str(pkj_get(p, "fallback")) ?: "", WB_COUNTRY_RESERVE))
                    fputs(",\"fallback\":\"" WB_COUNTRY_RESERVE "\"", stdout);
                if (mq && !eligible) {
                    fputs(",\"error\":", stdout);
                    wb_print_json(stdout, pkj_get(p, "verdict"));
                }
                putchar('}');
            }
            fputs("],\"torn\":", stdout);
            wb_print_json(stdout, pkj_get(scan, "torn"));
            fputs(",\"filtered\":", stdout);
            wb_print_json(stdout, pkj_get(scan, "filtered"));
            puts("}");
            pkj_free(j);
            return good ? 0 : 1;
        }
        if (!state || !strcmp(state, "failed")) {
            const struct pkj *error = pkj_get(pkj_at(pkj_get(j, "results"), 0), "error");
            if (pkj_str(pkj_get(error, "code"))) {
                printf("{\"ok\":false,\"job_id\":\"%s\",\"error\":", id);
                wb_print_json(stdout, pkj_get(error, "code"));
                puts("}");
                pkj_free(j);
                return 1;
            }
            pkj_free(j);
            break;
        }
        pkj_free(j);
        sleep(1);
        clock_gettime(CLOCK_MONOTONIC, &now);
    } while (now.tv_sec - start.tv_sec < 310);
    printf("{\"ok\":false,\"job_id\":\"%s\",\"error\":\"scan_unavailable\"}\n", id);
    return 1;
unavailable:
    puts("{\"ok\":false,\"error\":\"helper_unavailable\"}");
    return 1;
}
