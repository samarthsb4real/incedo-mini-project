#include "calllog.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int cmp_tower_desc(const void *a, const void *b) {
    const TowerStats *ta = (const TowerStats *)a;
    const TowerStats *tb = (const TowerStats *)b;
    if (tb->problem_rate > ta->problem_rate) return 1;
    if (tb->problem_rate < ta->problem_rate) return -1;
    return (tb->total_calls > ta->total_calls) - (tb->total_calls < ta->total_calls);
}

static int cmp_code_desc(const void *a, const void *b) {
    const FailureCodeStat *ca = (const FailureCodeStat *)a;
    const FailureCodeStat *cb = (const FailureCodeStat *)b;
    if (cb->count > ca->count) return 1;
    if (cb->count < ca->count) return -1;
    return strcmp(ca->failure_code, cb->failure_code);
}

static int cmp_hour_asc(const void *a, const void *b) {
    const HourlyBucket *ha = (const HourlyBucket *)a;
    const HourlyBucket *hb = (const HourlyBucket *)b;
    return strcmp(ha->hour_label, hb->hour_label);
}

static TowerStats *find_or_add_tower(CallSummary *s, const char *tower_id) {
    for (size_t i = 0; i < s->tower_count; i++) {
        if (strcmp(s->towers[i].cell_tower_id, tower_id) == 0) {
            return &s->towers[i];
        }
    }
    if (s->tower_count >= CALLLOG_MAX_TOWERS) return NULL;
    TowerStats *t = &s->towers[s->tower_count++];
    memset(t, 0, sizeof(*t));
    snprintf(t->cell_tower_id, sizeof(t->cell_tower_id), "%s", tower_id);
    return t;
}

static FailureCodeStat *find_or_add_code(CallSummary *s, const char *code) {
    for (size_t i = 0; i < s->failure_code_count; i++) {
        if (strcmp(s->failure_codes[i].failure_code, code) == 0) {
            return &s->failure_codes[i];
        }
    }
    if (s->failure_code_count >= CALLLOG_MAX_CODES) return NULL;
    FailureCodeStat *fc = &s->failure_codes[s->failure_code_count++];
    memset(fc, 0, sizeof(*fc));
    snprintf(fc->failure_code, sizeof(fc->failure_code), "%s", code);
    return fc;
}

static HourlyBucket *find_or_add_hour(CallSummary *s, const char *ts) {
    char label[20];
    if (strlen(ts) >= 13) {
        snprintf(label, sizeof(label), "%.13s:00", ts);
    } else {
        snprintf(label, sizeof(label), "unknown");
    }
    for (size_t i = 0; i < s->hour_count; i++) {
        if (strcmp(s->hourly[i].hour_label, label) == 0) {
            return &s->hourly[i];
        }
    }
    if (s->hour_count >= CALLLOG_MAX_HOURS) return NULL;
    HourlyBucket *hb = &s->hourly[s->hour_count++];
    memset(hb, 0, sizeof(*hb));
    snprintf(hb->hour_label, sizeof(hb->hour_label), "%s", label);
    return hb;
}

int calllog_analyze(const CallDataset *ds, CallSummary *out_summary) {
    if (!ds || !out_summary) return -1;
    memset(out_summary, 0, sizeof(*out_summary));

    double total_dur_active = 0.0;
    size_t active_calls = 0;
    size_t total_problem_calls = 0;

    for (size_t i = 0; i < ds->count; i++) {
        const CallRecord *r = &ds->records[i];
        out_summary->total_calls++;

        TowerStats *tw = find_or_add_tower(out_summary, r->cell_tower_id);
        HourlyBucket *hb = find_or_add_hour(out_summary, r->timestamp);
        if (tw) tw->total_calls++;
        if (hb) hb->total_calls++;

        int is_problem = 0;
        switch (r->status) {
            case CALL_STATUS_COMPLETED:
                out_summary->completed_calls++;
                if (tw) tw->completed_calls++;
                total_dur_active += r->call_duration;
                active_calls++;
                if (tw) tw->total_duration += r->call_duration;
                break;
            case CALL_STATUS_DROPPED:
                out_summary->dropped_calls++;
                if (tw) tw->dropped_calls++;
                total_dur_active += r->call_duration;
                active_calls++;
                if (tw) tw->total_duration += r->call_duration;
                is_problem = 1;
                break;
            case CALL_STATUS_FAILED:
                out_summary->failed_calls++;
                if (tw) tw->failed_calls++;
                is_problem = 1;
                break;
            case CALL_STATUS_BUSY:
                out_summary->busy_calls++;
                if (tw) tw->busy_calls++;
                break;
            case CALL_STATUS_NO_ANSWER:
                out_summary->no_answer_calls++;
                if (tw) tw->no_answer_calls++;
                break;
            default:
                break;
        }

        if (is_problem) {
            total_problem_calls++;
            if (hb) hb->problem_calls++;
            const char *code = (r->failure_code[0] != '\0' && strcmp(r->failure_code, "NONE") != 0)
                                   ? r->failure_code
                                   : "ERR_UNSPECIFIED";
            FailureCodeStat *fc = find_or_add_code(out_summary, code);
            if (fc) fc->count++;
        }
    }

    if (out_summary->total_calls > 0) {
        double n = (double)out_summary->total_calls;
        out_summary->success_rate = (out_summary->completed_calls / n) * 100.0;
        out_summary->failure_rate = (out_summary->failed_calls / n) * 100.0;
        size_t established = out_summary->completed_calls + out_summary->dropped_calls;
        out_summary->drop_rate = established > 0 ? ((double)out_summary->dropped_calls / (double)established) * 100.0 : 0.0;
        out_summary->avg_duration = active_calls > 0 ? (total_dur_active / (double)active_calls) : 0.0;
    }

    /* Compute per-tower rates and z-score anomaly detection across towers */
    double mean_prob = 0.0;
    for (size_t i = 0; i < out_summary->tower_count; i++) {
        TowerStats *t = &out_summary->towers[i];
        double tn = t->total_calls > 0 ? (double)t->total_calls : 1.0;
        size_t t_est = t->completed_calls + t->dropped_calls;
        size_t t_prob = t->dropped_calls + t->failed_calls;
        t->success_rate = (t->completed_calls / tn) * 100.0;
        t->failure_rate = (t->failed_calls / tn) * 100.0;
        t->drop_rate = t_est > 0 ? ((double)t->dropped_calls / (double)t_est) * 100.0 : 0.0;
        t->problem_rate = ((double)t_prob / tn) * 100.0;
        t->avg_duration = t_est > 0 ? (t->total_duration / (double)t_est) : 0.0;
        mean_prob += t->problem_rate;
    }
    if (out_summary->tower_count > 0) {
        mean_prob /= (double)out_summary->tower_count;
    }

    double var = 0.0;
    for (size_t i = 0; i < out_summary->tower_count; i++) {
        double diff = out_summary->towers[i].problem_rate - mean_prob;
        var += diff * diff;
    }
    double std_dev = out_summary->tower_count > 1 ? sqrt(var / (double)(out_summary->tower_count - 1)) : 0.0;

    for (size_t i = 0; i < out_summary->tower_count; i++) {
        TowerStats *t = &out_summary->towers[i];
        t->z_score_anomaly = std_dev > 1e-6 ? (t->problem_rate - mean_prob) / std_dev : 0.0;
        if ((t->z_score_anomaly >= 1.5 || t->problem_rate >= 15.0) && t->total_calls >= 5) {
            t->is_anomalous = 1;
        }
    }

    for (size_t i = 0; i < out_summary->failure_code_count; i++) {
        out_summary->failure_codes[i].pct_of_failures =
            total_problem_calls > 0 ? ((double)out_summary->failure_codes[i].count / (double)total_problem_calls) * 100.0 : 0.0;
    }

    for (size_t i = 0; i < out_summary->hour_count; i++) {
        HourlyBucket *hb = &out_summary->hourly[i];
        hb->problem_rate = hb->total_calls > 0 ? ((double)hb->problem_calls / (double)hb->total_calls) * 100.0 : 0.0;
    }

    qsort(out_summary->towers, out_summary->tower_count, sizeof(TowerStats), cmp_tower_desc);
    qsort(out_summary->failure_codes, out_summary->failure_code_count, sizeof(FailureCodeStat), cmp_code_desc);
    qsort(out_summary->hourly, out_summary->hour_count, sizeof(HourlyBucket), cmp_hour_asc);
    return 0;
}

int calllog_export_summary_json(const CallSummary *summary, char *buf, size_t cap) {
    if (!summary || !buf || cap == 0) return -1;
    int off = snprintf(
        buf, cap,
        "{\"total_calls\":%zu,\"completed_calls\":%zu,\"dropped_calls\":%zu,"
        "\"failed_calls\":%zu,\"busy_calls\":%zu,\"no_answer_calls\":%zu,"
        "\"success_rate\":%.2f,\"drop_rate\":%.2f,\"failure_rate\":%.2f,"
        "\"avg_duration\":%.2f,\"towers\":[",
        summary->total_calls, summary->completed_calls, summary->dropped_calls,
        summary->failed_calls, summary->busy_calls, summary->no_answer_calls,
        summary->success_rate, summary->drop_rate, summary->failure_rate,
        summary->avg_duration
    );
    if (off < 0 || (size_t)off >= cap) return -2;

    for (size_t i = 0; i < summary->tower_count; i++) {
        const TowerStats *t = &summary->towers[i];
        int n = snprintf(
            buf + off, cap - (size_t)off,
            "%s{\"cell_tower_id\":\"%s\",\"total_calls\":%zu,\"completed_calls\":%zu,"
            "\"dropped_calls\":%zu,\"failed_calls\":%zu,\"success_rate\":%.2f,"
            "\"drop_rate\":%.2f,\"failure_rate\":%.2f,\"problem_rate\":%.2f,"
            "\"avg_duration\":%.2f,\"z_score\":%.2f,\"is_anomalous\":%s}",
            i > 0 ? "," : "",
            t->cell_tower_id, t->total_calls, t->completed_calls,
            t->dropped_calls, t->failed_calls, t->success_rate,
            t->drop_rate, t->failure_rate, t->problem_rate,
            t->avg_duration, t->z_score_anomaly, t->is_anomalous ? "true" : "false"
        );
        if (n < 0 || (size_t)(off + n) >= cap) return -2;
        off += n;
    }

    int n2 = snprintf(buf + off, cap - (size_t)off, "],\"failure_codes\":[");
    if (n2 < 0 || (size_t)(off + n2) >= cap) return -2;
    off += n2;

    for (size_t i = 0; i < summary->failure_code_count; i++) {
        const FailureCodeStat *fc = &summary->failure_codes[i];
        int n = snprintf(
            buf + off, cap - (size_t)off,
            "%s{\"failure_code\":\"%s\",\"count\":%zu,\"pct_of_failures\":%.2f}",
            i > 0 ? "," : "", fc->failure_code, fc->count, fc->pct_of_failures
        );
        if (n < 0 || (size_t)(off + n) >= cap) return -2;
        off += n;
    }

    int n3 = snprintf(buf + off, cap - (size_t)off, "]}");
    if (n3 < 0 || (size_t)(off + n3) >= cap) return -2;
    return 0;
}
