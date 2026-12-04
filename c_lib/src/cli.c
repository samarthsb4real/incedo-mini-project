#include "calllog.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <cdr.csv> [--ai]\n", argv[0]);
        return 1;
    }
    int use_ai = (argc >= 3 && strcmp(argv[2], "--ai") == 0);
    char *json = calllog_investigate_csv_json(
        argv[1],
        NULL,
        use_ai ? "http://127.0.0.1:11434" : NULL,
        "llama3.2"
    );
    if (!json) {
        fprintf(stderr, "Failed to analyze '%s'\n", argv[1]);
        return 2;
    }
    printf("%s\n", json);
    calllog_free_str(json);
    return 0;
}
