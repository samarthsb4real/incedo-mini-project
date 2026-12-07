#ifndef CALLLOG_H
#define CALLLOG_H

#ifdef __cplusplus
extern "C" {
#endif

/* Analyze a CDR CSV (VoIP SBC or normalized schema) and return a heap-allocated JSON report
 * containing KPIs, 3-bucket triage, node stats, route matrix, failure codes, hourly trends,
 * and deterministic RCA findings. Caller must free with calllog_free_str(). */
char *calllog_analyze_csv_json(const char *csv_path, const char *node_filter);

/* Analyze CDRs and run AI-powered investigation using Google Gemini free-tier REST API
 * (if gemini_api_key or GEMINI_API_KEY env var is present), or deterministic C RCA fallback.
 * Caller must free with calllog_free_str(). */
char *calllog_investigate_csv_json(
    const char *csv_path,
    const char *node_filter,
    const char *gemini_api_key,
    const char *model
);

void calllog_free_str(char *s);

#ifdef __cplusplus
}
#endif

#endif /* CALLLOG_H */
