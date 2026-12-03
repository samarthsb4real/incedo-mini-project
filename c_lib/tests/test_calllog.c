#include "calllog.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int mock_ai_cb(const char *evidence_json, char *out_narrative, size_t out_cap, void *user_data) {
    (void)user_data;
    assert(evidence_json != NULL && strlen(evidence_json) > 10);
    snprintf(out_narrative, out_cap, "Mock AI RCA: TOWER-A suffered backhaul RTP timeouts.");
    return 0;
}

static void test_in_memory_analysis_and_rca(void) {
    CallDataset *ds = calllog_dataset_create(32);
    assert(ds != NULL);

    const char *healthy_towers[] = {"TOWER-B", "TOWER-C", "TOWER-D", "TOWER-E"};
    for (int t = 0; t < 4; t++) {
        for (int i = 0; i < 20; i++) {
            CallRecord rec;
            memset(&rec, 0, sizeof(rec));
            snprintf(rec.call_id, sizeof(rec.call_id), "ID-%d-%d", t, i);
            snprintf(rec.timestamp, sizeof(rec.timestamp), "2026-12-02T14:05:00Z");
            snprintf(rec.cell_tower_id, sizeof(rec.cell_tower_id), "%s", healthy_towers[t]);
            rec.call_duration = 120.0;
            rec.status = CALL_STATUS_COMPLETED;
            snprintf(rec.failure_code, sizeof(rec.failure_code), "NONE");
            assert(calllog_dataset_append(ds, &rec) == 0);
        }
    }

    /* Inject outage on TOWER-A */
    for (int i = 0; i < 20; i++) {
        CallRecord rec;
        memset(&rec, 0, sizeof(rec));
        snprintf(rec.call_id, sizeof(rec.call_id), "ID-A-%d", i);
        snprintf(rec.timestamp, sizeof(rec.timestamp), "2026-12-02T14:15:00Z");
        snprintf(rec.cell_tower_id, sizeof(rec.cell_tower_id), "TOWER-A");
        if (i < 12) {
            rec.status = CALL_STATUS_DROPPED;
            rec.call_duration = 18.0;
            snprintf(rec.failure_code, sizeof(rec.failure_code), "ERR_RTP_TIMEOUT");
        } else {
            rec.status = CALL_STATUS_COMPLETED;
            rec.call_duration = 95.0;
            snprintf(rec.failure_code, sizeof(rec.failure_code), "NONE");
        }
        assert(calllog_dataset_append(ds, &rec) == 0);
    }

    CallSummary summary;
    assert(calllog_analyze(ds, &summary) == 0);
    assert(summary.total_calls == 100);
    assert(summary.completed_calls == 88);
    assert(summary.dropped_calls == 12);
    assert(summary.tower_count == 5);
    assert(strcmp(summary.towers[0].cell_tower_id, "TOWER-A") == 0);
    assert(summary.towers[0].is_anomalous == 1);
    assert(summary.towers[0].z_score_anomaly > 1.5);

    RcaReport report;
    assert(calllog_investigate(ds, &summary, mock_ai_cb, NULL, &report) == 0);
    assert(report.used_ai_backend == 1);
    assert(report.finding_count == 1);
    assert(strcmp(report.findings[0].cell_tower_id, "TOWER-A") == 0);
    assert(strcmp(report.findings[0].primary_failure_code, "ERR_RTP_TIMEOUT") == 0);
    assert(strstr(report.ai_narrative, "Mock AI RCA") != NULL);

    /* Also test deterministic fallback (ai_cb = NULL) */
    RcaReport fallback;
    assert(calllog_investigate(ds, &summary, NULL, NULL, &fallback) == 0);
    assert(fallback.used_ai_backend == 0);
    assert(fallback.finding_count == 1);
    assert(strstr(fallback.ai_narrative, "TOWER-A") != NULL);

    char json[CALLLOG_JSON_CAP];
    assert(calllog_export_summary_json(&summary, json, sizeof(json)) == 0);
    assert(strstr(json, "\"total_calls\":100") != NULL);
    assert(calllog_export_rca_json(&fallback, json, sizeof(json)) == 0);
    assert(strstr(json, "\"finding_count\":1") != NULL);

    calllog_dataset_free(ds);
}

static void test_sample_csv_loading(void) {
    CallDataset *ds = NULL;
    int rc = calllog_load_csv("../data/samples/cdr_sample.csv", &ds);
    assert(rc == 0);
    assert(ds != NULL);
    assert(ds->count == 3600);

    CallSummary summary;
    assert(calllog_analyze(ds, &summary) == 0);
    assert(summary.total_calls == 3600);
    assert(summary.tower_count == 12);

    RcaReport report;
    assert(calllog_investigate(ds, &summary, NULL, NULL, &report) == 0);
    assert(report.finding_count >= 1);

    calllog_dataset_free(ds);
}

int main(void) {
    test_in_memory_analysis_and_rca();
    test_sample_csv_loading();
    printf("All C calllog tests passed!\n");
    return 0;
}
