#ifndef CALLLOG_H
#define CALLLOG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CALLLOG_MAX_STR 64
#define CALLLOG_MAX_TOWERS 128
#define CALLLOG_MAX_CODES 64
#define CALLLOG_MAX_HOURS 72
#define CALLLOG_MAX_FINDINGS 32
#define CALLLOG_JSON_CAP 32768
#define CALLLOG_TEXT_CAP 16384

typedef enum {
    CALL_STATUS_COMPLETED = 0,
    CALL_STATUS_DROPPED = 1,
    CALL_STATUS_FAILED = 2,
    CALL_STATUS_BUSY = 3,
    CALL_STATUS_NO_ANSWER = 4,
    CALL_STATUS_UNKNOWN = 5
} CallStatus;

typedef struct {
    char call_id[CALLLOG_MAX_STR];
    char timestamp[32];
    int64_t epoch_sec;
    char source[CALLLOG_MAX_STR];
    char destination[CALLLOG_MAX_STR];
    char cell_tower_id[CALLLOG_MAX_STR];
    double call_duration;
    CallStatus status;
    char failure_code[CALLLOG_MAX_STR];
} CallRecord;

typedef struct {
    CallRecord *records;
    size_t count;
    size_t capacity;
    size_t invalid_rows;
} CallDataset;

typedef struct {
    char cell_tower_id[CALLLOG_MAX_STR];
    size_t total_calls;
    size_t completed_calls;
    size_t dropped_calls;
    size_t failed_calls;
    size_t busy_calls;
    size_t no_answer_calls;
    double total_duration;
    double avg_duration;
    double success_rate;
    double drop_rate;
    double failure_rate;
    double problem_rate;
    double z_score_anomaly;
    int is_anomalous;
} TowerStats;

typedef struct {
    char failure_code[CALLLOG_MAX_STR];
    size_t count;
    double pct_of_failures;
} FailureCodeStat;

typedef struct {
    char hour_label[20];
    size_t total_calls;
    size_t problem_calls;
    double problem_rate;
} HourlyBucket;

typedef struct {
    size_t total_calls;
    size_t completed_calls;
    size_t dropped_calls;
    size_t failed_calls;
    size_t busy_calls;
    size_t no_answer_calls;
    double success_rate;
    double drop_rate;
    double failure_rate;
    double avg_duration;
    TowerStats towers[CALLLOG_MAX_TOWERS];
    size_t tower_count;
    FailureCodeStat failure_codes[CALLLOG_MAX_CODES];
    size_t failure_code_count;
    HourlyBucket hourly[CALLLOG_MAX_HOURS];
    size_t hour_count;
} CallSummary;

typedef struct {
    char cell_tower_id[CALLLOG_MAX_STR];
    char severity[16];
    char primary_failure_code[CALLLOG_MAX_STR];
    size_t total_calls;
    size_t problem_calls;
    double failure_rate;
    double drop_rate;
    double z_score;
    char probable_cause[512];
    char recommended_action[512];
} RcaFinding;

typedef struct {
    RcaFinding findings[CALLLOG_MAX_FINDINGS];
    size_t finding_count;
    char evidence_json[CALLLOG_JSON_CAP];
    char ai_narrative[CALLLOG_TEXT_CAP];
    int used_ai_backend;
} RcaReport;

typedef int (*CallLogAiCallback)(
    const char *evidence_json,
    char *out_narrative,
    size_t out_cap,
    void *user_data
);

CallDataset *calllog_dataset_create(size_t initial_capacity);
void calllog_dataset_free(CallDataset *ds);
int calllog_dataset_append(CallDataset *ds, const CallRecord *rec);
int calllog_load_csv(const char *path, CallDataset **out_ds);
int calllog_analyze(const CallDataset *ds, CallSummary *out_summary);
int calllog_investigate(
    const CallDataset *ds,
    const CallSummary *summary,
    CallLogAiCallback ai_cb,
    void *user_data,
    RcaReport *out_report
);
int calllog_investigate_ollama(
    const CallDataset *ds,
    const CallSummary *summary,
    const char *host,
    int port,
    const char *model,
    RcaReport *out_report
);
int calllog_export_summary_json(const CallSummary *summary, char *buf, size_t cap);
int calllog_export_rca_json(const RcaReport *report, char *buf, size_t cap);
const char *calllog_status_name(CallStatus status);
CallStatus calllog_parse_status(const char *str);

#ifdef __cplusplus
}
#endif

#endif /* CALLLOG_H */
