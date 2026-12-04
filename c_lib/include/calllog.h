#ifndef CALLLOG_H
#define CALLLOG_H

#ifdef __cplusplus
extern "C" {
#endif

/* Analyze a CDR CSV (VoIP SBC or normalized schema) and return a heap-allocated JSON report.
 * Pass node_filter = NULL or "" for all nodes. Caller must free with calllog_free_str(). */
char *calllog_analyze_csv_json(const char *csv_path, const char *node_filter);

/* Analyze CDRs and run auto-investigation (calls local Ollama if ollama_url is non-NULL and reachable,
 * otherwise returns deterministic C RCA findings + narrative). Caller must free with calllog_free_str(). */
char *calllog_investigate_csv_json(
    const char *csv_path,
    const char *node_filter,
    const char *ollama_url,
    const char *model
);

void calllog_free_str(char *s);

#ifdef __cplusplus
}
#endif

#endif /* CALLLOG_H */
