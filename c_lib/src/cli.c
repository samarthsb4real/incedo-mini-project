#include "calllog.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *csv_path = NULL;
    int use_ai = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ai") == 0) {
            use_ai = 1;
        } else if (!csv_path) {
            csv_path = argv[i];
        }
    }
    if (!csv_path) {
        fprintf(stderr, "Usage: %s <cdr.csv> [--ai]\n", argv[0]);
        return 1;
    }
    const char *key = use_ai ? getenv("GEMINI_API_KEY") : NULL;
    if (use_ai && (!key || !*key)) {
        fprintf(stderr, "GEMINI_API_KEY is required when --ai is enabled (fallback disabled).\n");
        return 3;
    }
    char *json = calllog_investigate_csv_json(csv_path, NULL, key, "gemini-2.5-flash");
    if (!json) {
        fprintf(stderr, "Failed to analyze '%s'\n", csv_path);
        return 2;
    }
    if (use_ai && strstr(json, "\"used_ai_backend\":true") == NULL) {
        fprintf(stderr, "Gemini AI request failed during --ai analysis (fallback disabled).\n");
        calllog_free_str(json);
        return 3;
    }
    printf("%s\n", json);
    calllog_free_str(json);
    return 0;
}
