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

    printf("All C calllog tests passed!\n");
    return 0;
}
