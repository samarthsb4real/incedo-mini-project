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
    char *json = calllog_investigate_csv_json(csv_path, NULL, key, "gemini-2.5-flash");
    if (!json) {
        fprintf(stderr, "Failed to analyze '%s'\n", csv_path);
        return 2;
    }
    printf("%s\n", json);
    calllog_free_str(json);
    return 0;
}
