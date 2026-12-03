#include "calllog.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <cdr_csv_path> [--ai]\n", argv[0]);
        return 1;
    }
    const char *csv_path = argv[1];
    int use_ai = (argc >= 3 && strcmp(argv[2], "--ai") == 0);

    CallDataset *ds = NULL;
    int rc = calllog_load_csv(csv_path, &ds);
    if (rc != 0 || !ds) {
        fprintf(stderr, "Failed to load CDR CSV '%s' (err=%d)\n", csv_path, rc);
        return 2;
    }

    CallSummary *summary = calloc(1, sizeof(CallSummary));
    RcaReport *report = calloc(1, sizeof(RcaReport));
    char *json_buf = calloc(1, CALLLOG_JSON_CAP);
    if (!summary || !report || !json_buf) {
        calllog_dataset_free(ds);
        free(summary);
        free(report);
        free(json_buf);
        return 3;
    }

    calllog_analyze(ds, summary);
    if (use_ai) {
        calllog_investigate_ollama(ds, summary, "127.0.0.1", 11434, "llama3.2", report);
    } else {
        calllog_investigate(ds, summary, NULL, NULL, report);
    }

    calllog_export_rca_json(report, json_buf, CALLLOG_JSON_CAP);
    printf("%s\n", json_buf);

    free(json_buf);
    free(report);
    free(summary);
    calllog_dataset_free(ds);
    return 0;
}
