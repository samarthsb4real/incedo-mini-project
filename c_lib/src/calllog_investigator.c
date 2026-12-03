#define _POSIX_C_SOURCE 200809L
#include "calllog.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static void determine_tower_top_code(
    const CallDataset *ds,
    const char *tower_id,
    char *out_code,
    size_t cap
) {
    typedef struct {
        char code[CALLLOG_MAX_STR];
        size_t cnt;
    } CodeCount;
    CodeCount counts[32];
    size_t n_codes = 0;

    for (size_t i = 0; i < ds->count; i++) {
        const CallRecord *r = &ds->records[i];
        if (strcmp(r->cell_tower_id, tower_id) != 0) continue;
        if (r->status != CALL_STATUS_DROPPED && r->status != CALL_STATUS_FAILED) continue;
        const char *c = (r->failure_code[0] != '\0' && strcmp(r->failure_code, "NONE") != 0)
                            ? r->failure_code
                            : "ERR_UNSPECIFIED";
        size_t found = 0;
        for (size_t j = 0; j < n_codes; j++) {
            if (strcmp(counts[j].code, c) == 0) {
                counts[j].cnt++;
                found = 1;
                break;
            }
        }
        if (!found && n_codes < 32) {
            snprintf(counts[n_codes].code, CALLLOG_MAX_STR, "%s", c);
            counts[n_codes].cnt = 1;
            n_codes++;
        }
    }

    size_t best_idx = 0;
    for (size_t j = 1; j < n_codes; j++) {
        if (counts[j].cnt > counts[best_idx].cnt) best_idx = j;
    }
    if (n_codes > 0) {
        snprintf(out_code, cap, "%s", counts[best_idx].code);
    } else {
        snprintf(out_code, cap, "NONE");
    }
}

static void map_cause_and_action(const char *code, char *cause, size_t c_cap, char *action, size_t a_cap) {
    if (strstr(code, "RTP_TIMEOUT") || strstr(code, "CONGESTION")) {
        snprintf(cause, c_cap, "Backhaul link saturation or packet loss causing media RTP stream timeouts and bearer drops.");
        snprintf(action, a_cap, "Inspect S1-U/backhaul interface packet loss, QoS DSCP queuing, and reroute or expand backhaul bandwidth.");
    } else if (strstr(code, "408") || strstr(code, "SIGNALING")) {
        snprintf(cause, c_cap, "Control-plane SIP/Diameter signaling timeouts between eNodeB/gNodeB and core IMS/EPC gateway.");
        snprintf(action, a_cap, "Verify SCTP/SIP trunk health, check core SBC/MME latency, and inspect signaling plane retransmissions.");
    } else if (strstr(code, "HANDOVER")) {
        snprintf(cause, c_cap, "Inter-cell X2/Xn handover failures or radio-link coverage gap during active mobility.");
        snprintf(action, a_cap, "Audit neighbor cell relations (ANR), X2 link state, and radio tilt/interference KPIs.");
    } else if (strstr(code, "503") || strstr(code, "OVERLOAD") || strstr(code, "RESOURCE")) {
        snprintf(cause, c_cap, "Baseband/DU resource exhaustion (CPU/memory saturation) triggering SIP 503 admission rejections.");
        snprintf(action, a_cap, "Check DU CPU/memory utilization trends, restart leaking worker processes, and enable load balancing.");
    } else {
        snprintf(cause, c_cap, "Elevated abnormal call termination rate exceeding baseline tower distribution.");
        snprintf(action, a_cap, "Correlate interval logs with tower CPU, latency, and packet-loss counters to isolate failing subsystem.");
    }
}

static void build_deterministic_narrative(const RcaReport *report, char *out, size_t cap) {
    if (report->finding_count == 0) {
        snprintf(out, cap, "Auto-Investigation Complete: No statistically anomalous cell towers detected in the analyzed call log dataset.");
        return;
    }
    int off = snprintf(out, cap, "C-Engine Automated Call Log RCA Summary (%zu anomalous tower(s) identified):\n", report->finding_count);
    for (size_t i = 0; i < report->finding_count && off > 0 && (size_t)off < cap; i++) {
        const RcaFinding *f = &report->findings[i];
        int n = snprintf(
            out + off, cap - (size_t)off,
            "- [%s] %s: problem_rate=%.2f%% (drop=%.2f%%, fail=%.2f%%, z=%.2f), top_code=%s. Cause: %s Action: %s\n",
            f->severity, f->cell_tower_id, f->failure_rate + f->drop_rate, f->drop_rate, f->failure_rate,
            f->z_score, f->primary_failure_code, f->probable_cause, f->recommended_action
        );
        if (n < 0) break;
        off += n;
    }
}

int calllog_investigate(
    const CallDataset *ds,
    const CallSummary *summary,
    CallLogAiCallback ai_cb,
    void *user_data,
    RcaReport *out_report
) {
    if (!ds || !summary || !out_report) return -1;
    memset(out_report, 0, sizeof(*out_report));

    for (size_t i = 0; i < summary->tower_count && out_report->finding_count < CALLLOG_MAX_FINDINGS; i++) {
        const TowerStats *t = &summary->towers[i];
        if (!t->is_anomalous) continue;

        RcaFinding *f = &out_report->findings[out_report->finding_count++];
        memset(f, 0, sizeof(*f));
        snprintf(f->cell_tower_id, sizeof(f->cell_tower_id), "%s", t->cell_tower_id);
        f->total_calls = t->total_calls;
        f->problem_calls = t->dropped_calls + t->failed_calls;
        f->failure_rate = t->failure_rate;
        f->drop_rate = t->drop_rate;
        f->z_score = t->z_score_anomaly;
        snprintf(f->severity, sizeof(f->severity), "%s",
                 (t->problem_rate >= 30.0 || t->z_score_anomaly >= 2.2) ? "CRITICAL" : "HIGH");
        determine_tower_top_code(ds, t->cell_tower_id, f->primary_failure_code, sizeof(f->primary_failure_code));
        map_cause_and_action(f->primary_failure_code, f->probable_cause, sizeof(f->probable_cause),
                             f->recommended_action, sizeof(f->recommended_action));
    }

    if (calllog_export_summary_json(summary, out_report->evidence_json, sizeof(out_report->evidence_json)) != 0) {
        snprintf(out_report->evidence_json, sizeof(out_report->evidence_json), "{}");
    }

    if (ai_cb && ai_cb(out_report->evidence_json, out_report->ai_narrative, sizeof(out_report->ai_narrative), user_data) == 0 &&
        out_report->ai_narrative[0] != '\0') {
        out_report->used_ai_backend = 1;
    } else {
        out_report->used_ai_backend = 0;
        build_deterministic_narrative(out_report, out_report->ai_narrative, sizeof(out_report->ai_narrative));
    }
    return 0;
}

typedef struct {
    const char *host;
    int port;
    const char *model;
} OllamaCfg;

static void json_escape_append(const char *src, char *dst, size_t cap) {
    size_t di = strlen(dst);
    for (size_t i = 0; src[i] && di + 3 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[di++] = '\\';
            dst[di++] = (char)c;
        } else if (c == '\n') {
            dst[di++] = '\\';
            dst[di++] = 'n';
        } else if (c == '\r' || c == '\t') {
            dst[di++] = ' ';
        } else if (c >= 32) {
            dst[di++] = (char)c;
        }
    }
    dst[di] = '\0';
}

static int extract_json_response_field(const char *http_resp, char *out, size_t cap) {
    const char *body = strstr(http_resp, "\r\n\r\n");
    if (!body) return -1;
    body += 4;
    const char *key = strstr(body, "\"response\":\"");
    if (!key) return -1;
    const char *p = key + strlen("\"response\":\"");
    size_t di = 0;
    while (*p && di + 1 < cap) {
        if (*p == '\\' && *(p + 1)) {
            p++;
            if (*p == 'n') out[di++] = '\n';
            else if (*p == 't') out[di++] = '\t';
            else if (*p == '"' || *p == '\\' || *p == '/') out[di++] = *p;
            else out[di++] = *p;
        } else if (*p == '"') {
            break;
        } else {
            out[di++] = *p;
        }
        p++;
    }
    out[di] = '\0';
    return di > 0 ? 0 : -1;
}

static int ollama_ai_callback(const char *evidence_json, char *out_narrative, size_t out_cap, void *user_data) {
    const OllamaCfg *cfg = (const OllamaCfg *)user_data;
    if (!cfg || !cfg->host || !cfg->model) return -1;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", cfg->port > 0 ? cfg->port : 11434);
    if (getaddrinfo(cfg->host, port_str, &hints, &res) != 0 || !res) {
        return -1;
    }

    int sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock < 0) {
        freeaddrinfo(res);
        return -1;
    }

    struct timeval tv = {.tv_sec = 8, .tv_usec = 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(sock, res->ai_addr, res->ai_addrlen) != 0) {
        close(sock);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);

    char *payload = calloc(1, CALLLOG_JSON_CAP + 2048);
    if (!payload) {
        close(sock);
        return -1;
    }
    snprintf(
        payload, CALLLOG_JSON_CAP + 2048,
        "{\"model\":\"%s\",\"stream\":false,\"prompt\":\"You are a TelecomOps AI Root Cause Analyst. "
        "Analyze this CDR summary JSON, identify the root causes of tower anomalies, affected components, and corrective actions concisely:\\n",
        cfg->model
    );
    json_escape_append(evidence_json, payload, CALLLOG_JSON_CAP + 1900);
    strncat(payload, "\"}", (CALLLOG_JSON_CAP + 2048) - strlen(payload) - 1);

    char req_hdr[512];
    int hdr_len = snprintf(
        req_hdr, sizeof(req_hdr),
        "POST /api/generate HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
        cfg->host, cfg->port, strlen(payload)
    );

    if (send(sock, req_hdr, (size_t)hdr_len, 0) < 0 || send(sock, payload, strlen(payload), 0) < 0) {
        free(payload);
        close(sock);
        return -1;
    }
    free(payload);

    char *resp = calloc(1, 65536);
    if (!resp) {
        close(sock);
        return -1;
    }
    size_t total = 0;
    ssize_t n;
    while (total + 1 < 65536 && (n = recv(sock, resp + total, 65535 - total, 0)) > 0) {
        total += (size_t)n;
    }
    close(sock);

    int rc = extract_json_response_field(resp, out_narrative, out_cap);
    free(resp);
    return rc;
}

int calllog_investigate_ollama(
    const CallDataset *ds,
    const CallSummary *summary,
    const char *host,
    int port,
    const char *model,
    RcaReport *out_report
) {
    OllamaCfg cfg = {
        .host = host ? host : "127.0.0.1",
        .port = port > 0 ? port : 11434,
        .model = model ? model : "llama3.2"
    };
    return calllog_investigate(ds, summary, ollama_ai_callback, &cfg, out_report);
}

int calllog_export_rca_json(const RcaReport *report, char *buf, size_t cap) {
    if (!report || !buf || cap == 0) return -1;
    int off = snprintf(
        buf, cap,
        "{\"used_ai_backend\":%s,\"finding_count\":%zu,\"findings\":[",
        report->used_ai_backend ? "true" : "false",
        report->finding_count
    );
    if (off < 0 || (size_t)off >= cap) return -2;

    for (size_t i = 0; i < report->finding_count; i++) {
        const RcaFinding *f = &report->findings[i];
        int n = snprintf(
            buf + off, cap - (size_t)off,
            "%s{\"cell_tower_id\":\"%s\",\"severity\":\"%s\",\"primary_failure_code\":\"%s\","
            "\"total_calls\":%zu,\"problem_calls\":%zu,\"failure_rate\":%.2f,\"drop_rate\":%.2f,"
            "\"z_score\":%.2f,\"probable_cause\":\"%s\",\"recommended_action\":\"%s\"}",
            i > 0 ? "," : "",
            f->cell_tower_id, f->severity, f->primary_failure_code,
            f->total_calls, f->problem_calls, f->failure_rate, f->drop_rate,
            f->z_score, f->probable_cause, f->recommended_action
        );
        if (n < 0 || (size_t)(off + n) >= cap) return -2;
        off += n;
    }

    int tail = snprintf(buf + off, cap - (size_t)off, "],\"ai_narrative\":\"");
    if (tail < 0 || (size_t)(off + tail) >= cap) return -2;
    json_escape_append(report->ai_narrative, buf, cap - 4);
    strncat(buf, "\"}", cap - strlen(buf) - 1);
    return 0;
}
