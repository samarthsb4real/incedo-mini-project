#define _POSIX_C_SOURCE 200809L
#include "calllog.h"

#include <ctype.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_NODES 256
#define MAX_CODES 128
#define MAX_HOURS 512
#define MAX_ROUTES 1024

typedef struct {
    char name[64];
    size_t total, answered, dropped, failed, busy, no_answer, media_degraded;
    double sum_pdd, sum_mos, sum_jitter, sum_rtp_lost;
    size_t mos_cnt;
    double problem_rate, media_degraded_rate, avg_pdd, avg_mos, z_score;
    int is_anomalous;
    char top_code[64];
} NodeStat;

typedef struct {
    char ingress[64], egress[64], orig_trunk[64], term_trunk[64];
    size_t calls, routing_errors, media_degraded, mos_cnt;
    double sum_pdd, sum_mos, sum_rtp_lost;
} RouteStat;

typedef struct {
    char code[64];
    size_t count;
} CodeStat;

typedef struct {
    char hour[20];
    size_t total, problem;
} HourStat;

typedef struct {
    char *buf;
    size_t len, cap;
} StrBuf;

static void sb_append_raw(StrBuf *sb, const char *s, size_t add) {
    if (!s || add == 0) return;
    if (sb->len + add + 1 > sb->cap) {
        size_t ncap = (sb->cap ? sb->cap * 2 : 8192);
        while (ncap < sb->len + add + 1) ncap *= 2;
        char *nb = realloc(sb->buf, ncap);
        if (!nb) return;
        sb->buf = nb;
        sb->cap = ncap;
    }
    memcpy(sb->buf + sb->len, s, add);
    sb->len += add;
    sb->buf[sb->len] = '\0';
}

static void sb_appendf(StrBuf *sb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void sb_appendf(StrBuf *sb, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n <= 0) { va_end(ap2); return; }
    size_t add = (size_t)n;
    if (sb->len + add + 1 > sb->cap) {
        size_t ncap = (sb->cap ? sb->cap * 2 : 8192);
        while (ncap < sb->len + add + 1) ncap *= 2;
        char *nb = realloc(sb->buf, ncap);
        if (!nb) { va_end(ap2); return; }
        sb->buf = nb;
        sb->cap = ncap;
    }
    vsnprintf(sb->buf + sb->len, add + 1, fmt, ap2);
    va_end(ap2);
    sb->len += add;
}

static void sb_append_json_str(StrBuf *sb, const char *s) {
    sb_appendf(sb, "\"");
    for (const char *p = s ? s : ""; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') sb_appendf(sb, "\\%c", c);
        else if (c == '\n') sb_appendf(sb, "\\n");
        else if (c == '\r' || c == '\t') sb_appendf(sb, " ");
        else if (c >= 32) sb_appendf(sb, "%c", c);
    }
    sb_appendf(sb, "\"");
}

static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
}

static int split_csv(char *line, char **out, int max_f) {
    int n = 0;
    char *p = line;
    while (p && n < max_f) {
        char *start = p;
        int q = 0, comma = 0;
        while (*p) {
            if (*p == '"') q = !q;
            else if (*p == ',' && !q) { *p = '\0'; p++; comma = 1; break; }
            p++;
        }
        char *tok = trim(start);
        size_t l = strlen(tok);
        if (l >= 2 && tok[0] == '"' && tok[l - 1] == '"') { tok[l - 1] = '\0'; tok++; }
        out[n++] = tok;
        if (!comma) break;
    }
    return n;
}

static double to_d(const char *s) { return (s && *s) ? strtod(s, NULL) : 0.0; }
static int to_i(const char *s) { return (s && *s) ? (int)strtol(s, NULL, 10) : 0; }

static NodeStat *get_node(NodeStat *arr, size_t *cnt, const char *name) {
    for (size_t i = 0; i < *cnt; i++) {
        if (strcmp(arr[i].name, name) == 0) return &arr[i];
    }
    if (*cnt >= MAX_NODES) return NULL;
    NodeStat *ns = &arr[(*cnt)++];
    memset(ns, 0, sizeof(*ns));
    snprintf(ns->name, sizeof(ns->name), "%s", name);
    snprintf(ns->top_code, sizeof(ns->top_code), "NONE");
    return ns;
}

static RouteStat *get_route(RouteStat *arr, size_t *cnt, const char *ing, const char *egr, const char *otg, const char *ttg) {
    for (size_t i = 0; i < *cnt; i++) {
        if (!strcmp(arr[i].ingress, ing) && !strcmp(arr[i].egress, egr) &&
            !strcmp(arr[i].orig_trunk, otg) && !strcmp(arr[i].term_trunk, ttg)) {
            return &arr[i];
        }
    }
    if (*cnt >= MAX_ROUTES) return NULL;
    RouteStat *rs = &arr[(*cnt)++];
    memset(rs, 0, sizeof(*rs));
    snprintf(rs->ingress, sizeof(rs->ingress), "%s", ing);
    snprintf(rs->egress, sizeof(rs->egress), "%s", egr);
    snprintf(rs->orig_trunk, sizeof(rs->orig_trunk), "%s", otg);
    snprintf(rs->term_trunk, sizeof(rs->term_trunk), "%s", ttg);
    return rs;
}

static void inc_code(CodeStat *arr, size_t *cnt, const char *code) {
    if (!code || !*code || strcmp(code, "NONE") == 0) return;
    for (size_t i = 0; i < *cnt; i++) {
        if (strcmp(arr[i].code, code) == 0) { arr[i].count++; return; }
    }
    if (*cnt < MAX_CODES) {
        snprintf(arr[*cnt].code, sizeof(arr[*cnt].code), "%s", code);
        arr[*cnt].count = 1;
        (*cnt)++;
    }
}

static void inc_hour(HourStat *arr, size_t *cnt, const char *ts, int is_prob) {
    char h[20] = "unknown";
    if (ts && strlen(ts) >= 13) snprintf(h, sizeof(h), "%.13s:00", ts);
    for (size_t i = 0; i < *cnt; i++) {
        if (strcmp(arr[i].hour, h) == 0) {
            arr[i].total++;
            if (is_prob) arr[i].problem++;
            return;
        }
    }
    if (*cnt < MAX_HOURS) {
        snprintf(arr[*cnt].hour, sizeof(arr[*cnt].hour), "%s", h);
        arr[*cnt].total = 1;
        arr[*cnt].problem = is_prob ? 1 : 0;
        (*cnt)++;
    }
}

static int cmp_node_desc(const void *a, const void *b) {
    const NodeStat *x = (const NodeStat *)a, *y = (const NodeStat *)b;
    double sx = x->problem_rate + x->media_degraded_rate;
    double sy = y->problem_rate + y->media_degraded_rate;
    return (sy > sx) - (sy < sx);
}

static int cmp_route_desc(const void *a, const void *b) {
    const RouteStat *x = (const RouteStat *)a, *y = (const RouteStat *)b;
    return (y->calls > x->calls) - (y->calls < x->calls);
}

static int cmp_code_desc(const void *a, const void *b) {
    const CodeStat *x = (const CodeStat *)a, *y = (const CodeStat *)b;
    return (y->count > x->count) - (y->count < x->count);
}

static int cmp_hour_asc(const void *a, const void *b) {
    return strcmp(((const HourStat *)a)->hour, ((const HourStat *)b)->hour);
}

static const char *cause_hint(const char *code) {
    if (strstr(code, "404") || strstr(code, "484") || strstr(code, "ADDR_ROUTE"))
        return "SIP/Q.850 routing or dial-plan lookup failure on SBC trunk egress.";
    if (strstr(code, "487") || strstr(code, "21"))
        return "Elevated SIP 487 / Q.850 Cause 21 premature call cancellations due to setup latency.";
    if (strstr(code, "480") || strstr(code, "NO_ANSWER"))
        return "Terminating endpoint timeouts (SIP 480 / Q.850 no user responding).";
    if (strstr(code, "500") || strstr(code, "503") || strstr(code, "TIMER"))
        return "SBC/proxy internal 5xx error or signaling timer expiry.";
    return "Media packet loss / high Post-Dial Delay degrading call completion.";
}

static const char *action_hint(const char *code) {
    if (strstr(code, "404") || strstr(code, "484") || strstr(code, "ADDR_ROUTE"))
        return "Audit SBC trunk digit manipulation and ENUM/SIP route tables.";
    if (strstr(code, "487") || strstr(code, "21"))
        return "Reduce Post-Dial Delay on upstream SIP proxies and check trunk ACLs.";
    if (strstr(code, "480") || strstr(code, "NO_ANSWER"))
        return "Check terminating trunk registration state and INVITE ring timers.";
    return "Inspect SBC trunk latency, QoS DSCP markings, and RTP packet-loss counters.";
}

void calllog_free_str(char *s) { free(s); }

char *calllog_analyze_csv_json(const char *csv_path, const char *node_filter) {
    FILE *fp = fopen(csv_path, "r");
    if (!fp) return NULL;

    char *line = NULL;
    size_t line_cap = 0;
    if (getline(&line, &line_cap, fp) <= 0) { free(line); fclose(fp); return NULL; }

    char *hdr[64];
    int nh = split_csv(line, hdr, 64);
    int i_node = -1, i_egr = -1, i_otg = -1, i_ttg = -1;
    int i_ts = -1, i_date = -1, i_time = -1, i_pdd = -1, i_dc = -1, i_sip = -1;
    int i_disp = -1, i_status = -1, i_code = -1, i_rtp1 = -1, i_rtp2 = -1, i_j1 = -1, i_j2 = -1, i_m1 = -1, i_m2 = -1, i_rf1 = -1, i_rf2 = -1;

    for (int i = 0; i < nh; i++) {
        char *c = hdr[i];
        if (!strcmp(c, "Ingress-SBC") || !strcmp(c, "cell_tower_id") || !strcmp(c, "node_id")) i_node = i;
        else if (!strcmp(c, "Egress-SBC")) i_egr = i;
        else if (!strcmp(c, "Originating-Trunk-Group") || !strcmp(c, "source")) i_otg = i;
        else if (!strcmp(c, "Terminating-Trunk-Group") || !strcmp(c, "destination")) i_ttg = i;
        else if (!strcmp(c, "timestamp")) i_ts = i;
        else if (!strcmp(c, "Date")) i_date = i;
        else if (!strcmp(c, "Time")) i_time = i;
        else if (!strcmp(c, "PostDialDelay") || !strcmp(c, "call_duration")) i_pdd = i;
        else if (!strcmp(c, "Disconnect-Cause")) i_dc = i;
        else if (!strcmp(c, "Sip-Status")) i_sip = i;
        else if (!strcmp(c, "Session-Disposition")) i_disp = i;
        else if (!strcmp(c, "call_status")) i_status = i;
        else if (!strcmp(c, "failure_code")) i_code = i;
        else if (!strcmp(c, "Calling-RTP-Packets-Lost")) i_rtp1 = i;
        else if (!strcmp(c, "Called-RTP-Packets-Lost")) i_rtp2 = i;
        else if (!strcmp(c, "Calling-RTP-Avg-Jitter")) i_j1 = i;
        else if (!strcmp(c, "Called-RTP-Avg-Jitter")) i_j2 = i;
        else if (!strcmp(c, "Calling-MOS")) i_m1 = i;
        else if (!strcmp(c, "Called-MOS")) i_m2 = i;
        else if (!strcmp(c, "Calling-R-Factor")) i_rf1 = i;
        else if (!strcmp(c, "Called-R-Factor")) i_rf2 = i;
    }

    if (i_node < 0 || (i_disp < 0 && i_status < 0)) { free(line); fclose(fp); return NULL; }

    NodeStat *nodes = calloc(MAX_NODES, sizeof(NodeStat));
    RouteStat *routes = calloc(MAX_ROUTES, sizeof(RouteStat));
    CodeStat *codes = calloc(MAX_CODES, sizeof(CodeStat));
    CodeStat (*node_codes)[16] = calloc(MAX_NODES, sizeof(*node_codes));
    size_t *node_code_cnt = calloc(MAX_NODES, sizeof(size_t));
    HourStat *hours = calloc(MAX_HOURS, sizeof(HourStat));
    if (!nodes || !routes || !codes || !node_codes || !node_code_cnt || !hours) {
        free(nodes); free(routes); free(codes); free(node_codes); free(node_code_cnt); free(hours);
        free(line); fclose(fp); return NULL;
    }
    size_t n_nodes = 0, n_routes = 0, n_codes = 0, n_hours = 0;

    size_t total = 0, answered = 0, dropped = 0, failed = 0, busy = 0, no_ans = 0, med_deg = 0, mos_cnt = 0;
    size_t rf_cnt = 0, time_missing = 0, raw_disp_answered = 0, conflicts = 0, sentinel_mos_zeros = 0;
    size_t triage_routing = 0, triage_media_deg = 0, triage_sub_unans = 0, triage_healthy = 0, notg_orig = 0;
    double sum_pdd = 0, sum_mos = 0, sum_rf = 0, sum_rtp = 0, sum_jit = 0;

    while (getline(&line, &line_cap, fp) > 0) {
        char *t = trim(line);
        if (!*t) continue;
        char *f[64];
        int nf = split_csv(t, f, 64);
        if (i_node >= nf || !*f[i_node]) continue;
        const char *node = f[i_node];
        if (node_filter && *node_filter && strcmp(node, node_filter) != 0) continue;

        const char *egr = (i_egr >= 0 && i_egr < nf && *f[i_egr]) ? f[i_egr] : node;
        const char *otg_raw = (i_otg >= 0 && i_otg < nf && *f[i_otg]) ? f[i_otg] : "NoTG";
        const char *ttg_raw = (i_ttg >= 0 && i_ttg < nf && *f[i_ttg]) ? f[i_ttg] : "NoTG";
        const char *otg = (!strcmp(otg_raw, "NoTG")) ? (notg_orig++, "UNMAPPED") : otg_raw;
        const char *ttg = (!strcmp(ttg_raw, "NoTG")) ? "UNMAPPED" : ttg_raw;

        char ts[32] = "unknown";
        int has_valid_time = 1;
        if (i_date >= 0 && i_date < nf && i_time >= 0 && i_time < nf) {
            int H = 0, M = 0, S = 0;
            if (sscanf(f[i_time], "%d:%d:%d", &H, &M, &S) == 3) {
                snprintf(ts, sizeof(ts), "%.10sT%02d:%02d:%02dZ", f[i_date], H, M, S);
            } else {
                time_missing++;
                has_valid_time = 0;
                snprintf(ts, sizeof(ts), "%.10sT00:00:00Z", f[i_date]);
            }
        } else if (i_ts >= 0 && i_ts < nf) {
            snprintf(ts, sizeof(ts), "%s", f[i_ts]);
        }

        double pdd = (i_pdd >= 0 && i_pdd < nf) ? to_d(f[i_pdd]) : 0.0;
        if (pdd < 0.0) pdd = 0.0;
        int sip = (i_sip >= 0 && i_sip < nf) ? to_i(f[i_sip]) : 0;
        int q850 = (i_dc >= 0 && i_dc < nf) ? to_i(f[i_dc]) : 0;
        double rtp = ((i_rtp1 >= 0 && i_rtp1 < nf) ? to_d(f[i_rtp1]) : 0.0) +
                     ((i_rtp2 >= 0 && i_rtp2 < nf) ? to_d(f[i_rtp2]) : 0.0);
        double j1 = (i_j1 >= 0 && i_j1 < nf) ? to_d(f[i_j1]) : 0.0;
        double j2 = (i_j2 >= 0 && i_j2 < nf) ? to_d(f[i_j2]) : 0.0;
        double jit = j1 > j2 ? j1 : j2;
        double m1 = (i_m1 >= 0 && i_m1 < nf) ? to_d(f[i_m1]) : 0.0;
        double m2 = (i_m2 >= 0 && i_m2 < nf) ? to_d(f[i_m2]) : 0.0;
        double m = (m1 > 0 && m2 > 0) ? (m1 < m2 ? m1 : m2) : (m1 > 0 ? m1 : m2);
        if (m > 10.0) m /= 100.0;
        if (m <= 0.0) sentinel_mos_zeros++;

        double rf1 = (i_rf1 >= 0 && i_rf1 < nf) ? to_d(f[i_rf1]) : 0.0;
        double rf2 = (i_rf2 >= 0 && i_rf2 < nf) ? to_d(f[i_rf2]) : 0.0;
        double rf = (rf1 > 0 && rf2 > 0) ? (rf1 < rf2 ? rf1 : rf2) : (rf1 > 0 ? rf1 : rf2);
        if (rf > 100.0) rf /= 100.0;

        char code[64] = "NONE";
        int status = 0; /* 0=ok, 1=drop, 2=fail, 3=busy, 4=no_ans */
        if (i_disp >= 0 && i_disp < nf) {
            const char *d = f[i_disp];
            int is_raw_ans = (!strcasecmp(d, "answered"));
            if (is_raw_ans) raw_disp_answered++;
            if (sip == 486 || q850 == 17) { status = 3; snprintf(code, 64, "SIP_486_BUSY"); }
            else if (sip == 480 || q850 == 18 || q850 == 19 || q850 == 20) { status = 4; snprintf(code, 64, "SIP_480_NO_ANSWER"); }
            else if (sip >= 500 || q850 == 102 || q850 == 127) {
                status = 2;
                if (sip >= 500) snprintf(code, 64, "SIP_%d_SERVER_ERR", sip);
                else snprintf(code, 64, "Q850_%d_TIMER_ERR", q850);
            } else if (sip == 404 || sip == 484 || q850 == 1 || q850 == 3 || q850 == 28) {
                status = 2;
                if (sip == 404 || sip == 484) snprintf(code, 64, "SIP_%d_NO_ROUTE", sip);
                else snprintf(code, 64, "Q850_%d_ADDR_ROUTE", q850);
            } else if (sip == 487 || q850 == 21) {
                status = 1;
                snprintf(code, 64, sip == 487 ? "SIP_487_TERMINATED" : "Q850_21_REJECTED");
            } else if (is_raw_ans) { status = 0; }
            else if (!strcasecmp(d, "ringing")) { status = 4; snprintf(code, 64, "RINGING_UNANSWERED"); }
            else { status = 2; snprintf(code, 64, "CALL_ATTEMPT_INCOMPLETE"); }
            if (is_raw_ans && status != 0) conflicts++;
        } else if (i_status >= 0 && i_status < nf) {
            const char *st = f[i_status];
            if (!strcasecmp(st, "COMPLETED") || !strcasecmp(st, "ANSWERED")) status = 0;
            else if (!strcasecmp(st, "DROPPED")) status = 1;
            else if (!strcasecmp(st, "BUSY")) status = 3;
            else if (!strcasecmp(st, "NO_ANSWER")) status = 4;
            else status = 2;
            if (i_code >= 0 && i_code < nf && *f[i_code]) snprintf(code, 64, "%s", f[i_code]);
        }

        int deg = ((m > 0.0 && m < 3.6) || rtp >= 10.0 || jit >= 8.0) ? 1 : 0;
        int is_prob = (status == 1 || status == 2);

        if (is_prob) triage_routing++;
        else if (status == 3 || status == 4) triage_sub_unans++;
        else if (deg) triage_media_deg++;
        else triage_healthy++;

        total++;
        if (status == 0) answered++;
        else if (status == 1) dropped++;
        else if (status == 2) failed++;
        else if (status == 3) busy++;
        else no_ans++;
        if (deg) med_deg++;
        sum_pdd += pdd;
        sum_rtp += rtp;
        sum_jit += jit;
        if (m > 0.0) { sum_mos += m; mos_cnt++; }
        if (rf > 0.0) { sum_rf += rf; rf_cnt++; }

        NodeStat *ns = get_node(nodes, &n_nodes, node);
        if (ns) {
            size_t ni = (size_t)(ns - nodes);
            ns->total++;
            if (status == 0) ns->answered++;
            else if (status == 1) ns->dropped++;
            else if (status == 2) ns->failed++;
            else if (status == 3) ns->busy++;
            else ns->no_answer++;
            if (deg) ns->media_degraded++;
            ns->sum_pdd += pdd;
            ns->sum_rtp_lost += rtp;
            ns->sum_jitter += jit;
            if (m > 0.0) { ns->sum_mos += m; ns->mos_cnt++; }
            if (is_prob && strcmp(code, "NONE") != 0) inc_code(node_codes[ni], &node_code_cnt[ni], code);
        }

        RouteStat *rs = get_route(routes, &n_routes, node, egr, otg, ttg);
        if (rs) {
            rs->calls++;
            if (is_prob) rs->routing_errors++;
            if (status == 0 && deg) rs->media_degraded++;
            rs->sum_pdd += pdd;
            rs->sum_rtp_lost += rtp;
            if (m > 0.0) { rs->sum_mos += m; rs->mos_cnt++; }
        }

        inc_code(codes, &n_codes, code);
        if (has_valid_time) inc_hour(hours, &n_hours, ts, is_prob);
    }
    free(line);
    fclose(fp);

    double mean_prob = 0.0;
    for (size_t i = 0; i < n_nodes; i++) {
        NodeStat *ns = &nodes[i];
        double tn = ns->total ? (double)ns->total : 1.0;
        ns->problem_rate = ((double)(ns->dropped + ns->failed) / tn) * 100.0;
        ns->media_degraded_rate = ((double)ns->media_degraded / tn) * 100.0;
        ns->avg_pdd = ns->sum_pdd / tn;
        ns->avg_mos = ns->mos_cnt ? (ns->sum_mos / (double)ns->mos_cnt) : 0.0;
        if (node_code_cnt[i] > 0) {
            qsort(node_codes[i], node_code_cnt[i], sizeof(CodeStat), cmp_code_desc);
            memcpy(ns->top_code, node_codes[i][0].code, sizeof(ns->top_code));
            ns->top_code[sizeof(ns->top_code) - 1] = '\0';
        }
        mean_prob += ns->problem_rate;
    }
    if (n_nodes) mean_prob /= (double)n_nodes;
    double var = 0.0;
    for (size_t i = 0; i < n_nodes; i++) {
        double d = nodes[i].problem_rate - mean_prob;
        var += d * d;
    }
    double sd = n_nodes > 1 ? sqrt(var / (double)(n_nodes - 1)) : 0.0;
    for (size_t i = 0; i < n_nodes; i++) {
        nodes[i].z_score = sd > 1e-6 ? (nodes[i].problem_rate - mean_prob) / sd : 0.0;
        if (nodes[i].total >= 5 && (nodes[i].z_score >= 1.5 || nodes[i].problem_rate >= 15.0 ||
                                    nodes[i].media_degraded_rate >= 12.0 || nodes[i].avg_pdd >= 500.0)) {
            nodes[i].is_anomalous = 1;
        }
    }

    qsort(nodes, n_nodes, sizeof(NodeStat), cmp_node_desc);
    qsort(routes, n_routes, sizeof(RouteStat), cmp_route_desc);
    qsort(codes, n_codes, sizeof(CodeStat), cmp_code_desc);
    qsort(hours, n_hours, sizeof(HourStat), cmp_hour_asc);

    double dn = total ? (double)total : 1.0;
    size_t est = answered + dropped;
    StrBuf sb = {0};
    sb_appendf(&sb,
        "{\"kpis\":{\"total_calls\":%zu,\"completed_calls\":%zu,\"dropped_calls\":%zu,"
        "\"failed_calls\":%zu,\"busy_calls\":%zu,\"no_answer_calls\":%zu,\"media_degraded_calls\":%zu,"
        "\"success_rate\":%.2f,\"raw_answered_rate\":%.2f,\"drop_rate\":%.2f,\"failure_rate\":%.2f,\"media_degraded_rate\":%.2f,"
        "\"avg_pdd_ms\":%.2f,\"avg_mos\":%.2f,\"raw_mos_with_zeros\":%.2f,\"avg_r_factor\":%.2f,"
        "\"total_rtp_lost\":%.0f,\"avg_jitter_ms\":%.2f,"
        "\"time_missing_rows\":%zu,\"disposition_conflicts\":%zu,\"sentinel_zero_mos\":%zu,\"notg_unmapped_rows\":%zu},"
        "\"triage\":{\"routing_signaling_errors\":%zu,\"media_degraded_answered\":%zu,\"subscriber_unanswered_busy\":%zu,\"healthy_calls\":%zu},"
        "\"nodes\":[",
        total, answered, dropped, failed, busy, no_ans, med_deg,
        (answered / dn) * 100.0, (raw_disp_answered / dn) * 100.0,
        est ? ((double)dropped / (double)est) * 100.0 : 0.0,
        (failed / dn) * 100.0, (med_deg / dn) * 100.0,
        sum_pdd / dn, mos_cnt ? (sum_mos / (double)mos_cnt) : 0.0, sum_mos / dn,
        rf_cnt ? (sum_rf / (double)rf_cnt) : 0.0,
        sum_rtp, sum_jit / dn, time_missing, conflicts, sentinel_mos_zeros, notg_orig,
        triage_routing, triage_media_deg, triage_sub_unans, triage_healthy
    );
    for (size_t i = 0; i < n_nodes; i++) {
        NodeStat *ns = &nodes[i];
        double tn = ns->total ? (double)ns->total : 1.0;
        sb_appendf(&sb, "%s{\"node_id\":", i ? "," : "");
        sb_append_json_str(&sb, ns->name);
        sb_appendf(&sb,
            ",\"total_calls\":%zu,\"problem_calls\":%zu,\"media_degraded_calls\":%zu,"
            "\"success_rate\":%.2f,\"problem_rate\":%.2f,\"media_degraded_rate\":%.2f,"
            "\"avg_pdd_ms\":%.2f,\"avg_mos\":%.2f,\"total_rtp_lost\":%.0f,"
            "\"z_score\":%.2f,\"is_anomalous\":%s,\"top_code\":",
            ns->total, ns->dropped + ns->failed, ns->media_degraded,
            (ns->answered / tn) * 100.0, ns->problem_rate, ns->media_degraded_rate,
            ns->avg_pdd, ns->avg_mos, ns->sum_rtp_lost, ns->z_score, ns->is_anomalous ? "true" : "false"
        );
        sb_append_json_str(&sb, ns->top_code);
        sb_appendf(&sb, "}");
    }
    sb_appendf(&sb, "],\"routes\":[");
    for (size_t i = 0; i < n_routes && i < 12; i++) {
        RouteStat *rs = &routes[i];
        double rc = rs->calls ? (double)rs->calls : 1.0;
        sb_appendf(&sb, "%s{\"Ingress-SBC\":", i ? "," : "");
        sb_append_json_str(&sb, rs->ingress);
        sb_appendf(&sb, ",\"Egress-SBC\":");
        sb_append_json_str(&sb, rs->egress);
        sb_appendf(&sb, ",\"orig_trunk\":");
        sb_append_json_str(&sb, rs->orig_trunk);
        sb_appendf(&sb, ",\"term_trunk\":");
        sb_append_json_str(&sb, rs->term_trunk);
        sb_appendf(&sb,
            ",\"calls\":%zu,\"routing_errors\":%zu,\"media_degraded\":%zu,"
            "\"routing_fail_pct\":%.1f,\"p50_pdd_ms\":%.1f,\"avg_mos\":%.2f,\"rtp_lost\":%.0f}",
            rs->calls, rs->routing_errors, rs->media_degraded,
            ((double)rs->routing_errors / rc) * 100.0,
            rs->sum_pdd / rc,
            rs->mos_cnt ? (rs->sum_mos / (double)rs->mos_cnt) : 0.0,
            rs->sum_rtp_lost
        );
    }
    sb_appendf(&sb, "],\"failure_codes\":[");
    for (size_t i = 0; i < n_codes && i < 15; i++) {
        sb_appendf(&sb, "%s{\"code\":", i ? "," : "");
        sb_append_json_str(&sb, codes[i].code);
        sb_appendf(&sb, ",\"count\":%zu}", codes[i].count);
    }
    sb_appendf(&sb, "],\"hourly\":[");
    for (size_t i = 0; i < n_hours; i++) {
        double hr = hours[i].total ? ((double)hours[i].problem / (double)hours[i].total) * 100.0 : 0.0;
        sb_appendf(&sb, "%s{\"hour\":", i ? "," : "");
        sb_append_json_str(&sb, hours[i].hour);
        sb_appendf(&sb, ",\"total\":%zu,\"problem\":%zu,\"problem_rate\":%.2f}", hours[i].total, hours[i].problem, hr);
    }
    sb_appendf(&sb, "],\"findings\":[");
    size_t fc = 0;
    for (size_t i = 0; i < n_nodes; i++) {
        if (!nodes[i].is_anomalous) continue;
        NodeStat *ns = &nodes[i];
        sb_appendf(&sb, "%s{\"node_id\":", fc++ ? "," : "");
        sb_append_json_str(&sb, ns->name);
        sb_appendf(&sb, ",\"severity\":\"%s\",\"top_code\":", ns->problem_rate >= 25.0 ? "CRITICAL" : "HIGH");
        sb_append_json_str(&sb, ns->top_code);
        sb_appendf(&sb, ",\"probable_cause\":");
        sb_append_json_str(&sb, cause_hint(ns->top_code));
        sb_appendf(&sb, ",\"recommended_action\":");
        sb_append_json_str(&sb, action_hint(ns->top_code));
        sb_appendf(&sb, "}");
    }
    sb_appendf(&sb, "]}");
    free(nodes);
    free(routes);
    free(codes);
    free(node_codes);
    free(node_code_cnt);
    free(hours);
    return sb.buf;
}

static void extract_gemini_text(const char *resp, StrBuf *out) {
    const char *p = resp;
    while ((p = strstr(p, "\"text\":")) != NULL) {
        const char *k = p + 7;
        while (*k && (*k == ' ' || *k == '\n' || *k == '\r' || *k == '\t')) k++;
        if (*k != '"') { p = k; continue; }
        k++;
        StrBuf cand = {0};
        for (; *k; k++) {
            if (*k == '\\' && *(k + 1)) {
                k++;
                if (*k == 'n') sb_appendf(&cand, "\n");
                else if (*k == 't') sb_appendf(&cand, " ");
                else sb_appendf(&cand, "%c", *k);
            } else if (*k == '"') {
                break;
            } else {
                sb_appendf(&cand, "%c", *k);
            }
        }
        /* Skip Gemini thinking part if annotated right after closing quote */
        const char *after = (*k == '"') ? k + 1 : k;
        while (*after && (*after == ' ' || *after == '\n' || *after == '\r' || *after == '\t' || *after == ',')) after++;
        if (strncmp(after, "\"thought\":true", 14) == 0 || strncmp(after, "\"thought\": true", 15) == 0) {
            free(cand.buf);
            p = after;
            continue;
        }
        if (cand.len > 0 && cand.buf) {
            sb_append_raw(out, cand.buf, cand.len);
            free(cand.buf);
            return;
        }
        free(cand.buf);
        p = after;
    }
}

static int is_safe_cli_token(const char *s) {
    if (!s || !*s) return 0;
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if (!(isalnum(ch) || ch == '.' || ch == '_' || ch == '-')) return 0;
    }
    return 1;
}

char *calllog_investigate_csv_json(
    const char *csv_path,
    const char *node_filter,
    const char *gemini_api_key,
    const char *model
) {
    char *summary_json = calllog_analyze_csv_json(csv_path, node_filter);
    if (!summary_json) return NULL;

    const char *key = (gemini_api_key && *gemini_api_key) ? gemini_api_key : NULL;
    const char *mdl = (model && *model) ? model : "gemini-2.5-flash";
    int used_ai = 0;
    StrBuf ai_text = {0};

    if (key && is_safe_cli_token(key) && is_safe_cli_token(mdl)) {
        char tmp_path[] = "/tmp/calllog_gemini_XXXXXX";
        int fd = mkstemp(tmp_path);
        if (fd >= 0) {
            FILE *tf = fdopen(fd, "w");
            if (tf) {
                fprintf(tf, "{\"contents\":[{\"parts\":[{\"text\":\"Analyze this VoIP CDR JSON summary and state the root causes, affected SBCs/trunks, and fixes concisely: ");
                for (const char *c = summary_json; *c; c++) {
                    if (*c == '"' || *c == '\\') fprintf(tf, "\\%c", *c);
                    else if (*c >= 32) fputc(*c, tf);
                }
                fprintf(tf, "\"}]}]}");
                fclose(tf);

                char url[256], key_hdr[256], data_arg[128];
                snprintf(url, sizeof(url), "https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent", mdl);
                snprintf(key_hdr, sizeof(key_hdr), "x-goog-api-key: %s", key);
                snprintf(data_arg, sizeof(data_arg), "@%s", tmp_path);

                int pipefd[2];
                if (pipe(pipefd) == 0) {
                    pid_t pid = fork();
                    if (pid == 0) {
                        int devnull = open("/dev/null", O_RDWR);
                        if (devnull >= 0) {
                            dup2(devnull, STDIN_FILENO);
                            dup2(devnull, STDERR_FILENO);
                            if (devnull > STDERR_FILENO) close(devnull);
                        }
                        close(pipefd[0]);
                        dup2(pipefd[1], STDOUT_FILENO);
                        close(pipefd[1]);
                        execlp("curl", "curl", "-sf", "--max-time", "20", "-X", "POST", url,
                               "-H", "Content-Type: application/json", "-H", key_hdr,
                               "--data-binary", data_arg, (char *)NULL);
                        _exit(127);
                    } else if (pid > 0) {
                        close(pipefd[1]);
                        char rbuf[4096];
                        StrBuf raw = {0};
                        ssize_t nread;
                        while ((nread = read(pipefd[0], rbuf, sizeof(rbuf))) > 0) {
                            sb_append_raw(&raw, rbuf, (size_t)nread);
                        }
                        close(pipefd[0]);
                        int wstatus = 0;
                        waitpid(pid, &wstatus, 0);
                        if (WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0 && raw.buf) {
                            extract_gemini_text(raw.buf, &ai_text);
                            if (ai_text.len > 0) used_ai = 1;
                        }
                        free(raw.buf);
                    } else {
                        close(pipefd[0]);
                        close(pipefd[1]);
                    }
                }
            }
            remove(tmp_path);
        }
    }

    StrBuf out = {0};
    sb_appendf(&out, "{\"used_ai_backend\":%s,\"ai_provider\":\"%s\",\"ai_narrative\":",
               used_ai ? "true" : "false", used_ai ? mdl : "c99-deterministic");
    sb_append_json_str(&out, used_ai && ai_text.buf ? ai_text.buf : "C99 deterministic RCA completed from VoIP SBC telemetry.");
    sb_appendf(&out, ",\"analysis\":");
    sb_append_raw(&out, summary_json, strlen(summary_json));
    sb_appendf(&out, "}");
    free(ai_text.buf);
    free(summary_json);
    return out.buf;
}
