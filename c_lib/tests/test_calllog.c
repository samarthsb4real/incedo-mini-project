#include "calllog.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    char *json = calllog_investigate_csv_json("../data/public/voip_cdr_public.csv", NULL, NULL, NULL);
    assert(json != NULL);
    assert(strstr(json, "\"total_calls\":5000") != NULL);
    assert(strstr(json, "\"routes\":[") != NULL);
    assert(strstr(json, "\"triage\":{") != NULL);
    assert(strstr(json, "Lon-Site") != NULL);
    assert(strstr(json, "\"findings\":[") != NULL);
    calllog_free_str(json);

    char *filtered = calllog_analyze_csv_json("../data/public/voip_cdr_public.csv", "Mia-Site");
    assert(filtered != NULL);
    assert(strstr(filtered, "\"total_calls\":70") != NULL);
    calllog_free_str(filtered);

    assert(calllog_analyze_csv_json("/tmp/nonexistent_cdr_xyz.csv", NULL) == NULL);

    FILE *tf = fopen("/tmp/test_escape_cdr.csv", "w");
    assert(tf != NULL);
    fprintf(tf, "Ingress-SBC,Session-Disposition,Sip-Status,PostDialDelay,Originating-Trunk-Group\n");
    fprintf(tf, "Site\\\"A,call-attempt,404,900,tg\\\\1\n");
    fclose(tf);
    char *esc_json = calllog_analyze_csv_json("/tmp/test_escape_cdr.csv", NULL);
    assert(esc_json != NULL);
    assert(strstr(esc_json, "\"total_calls\":1") != NULL);
    calllog_free_str(esc_json);
    remove("/tmp/test_escape_cdr.csv");

    printf("All C calllog tests passed!\n");
    return 0;
}
