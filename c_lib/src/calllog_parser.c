#define _POSIX_C_SOURCE 200809L
#include "calllog.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void safe_copy(char *dst, size_t cap, const char *src) {
    if (cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, cap, "%s", src);
}

static char *trim_inplace(char *s) {
    if (!s) return s;
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static void strip_quotes(char *s) {
    size_t len = strlen(s);
    if (len >= 2 && ((s[0] == '"' && s[len - 1] == '"') || (s[0] == '\'' && s[len - 1] == '\''))) {
        memmove(s, s + 1, len - 2);
        s[len - 2] = '\0';
    }
}

static int64_t parse_iso8601_utc(const char *ts) {
    if (!ts || strlen(ts) < 19) return 0;
    struct tm tm_val;
    memset(&tm_val, 0, sizeof(tm_val));
    int y = 0, m = 0, d = 0, H = 0, M = 0, S = 0;
    if (sscanf(ts, "%d-%d-%dT%d:%d:%d", &y, &m, &d, &H, &M, &S) != 6 &&
        sscanf(ts, "%d-%d-%d %d:%d:%d", &y, &m, &d, &H, &M, &S) != 6) {
        return 0;
    }
    tm_val.tm_year = y - 1900;
    tm_val.tm_mon = m - 1;
    tm_val.tm_mday = d;
    tm_val.tm_hour = H;
    tm_val.tm_min = M;
    tm_val.tm_sec = S;
    /* Portable UTC epoch calculation (avoiding timegm non-standard issues) */
    int64_t days = 0;
    for (int yr = 1970; yr < y; yr++) {
        int leap = (yr % 4 == 0 && (yr % 100 != 0 || yr % 400 == 0));
        days += leap ? 366 : 365;
    }
    static const int mdays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int leap_cur = (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
    for (int mo = 1; mo < m && mo <= 12; mo++) {
        days += mdays[mo - 1];
        if (mo == 2 && leap_cur) days += 1;
    }
    days += (d - 1);
    return days * 86400LL + H * 3600LL + M * 60LL + S;
}

const char *calllog_status_name(CallStatus status) {
    switch (status) {
        case CALL_STATUS_COMPLETED: return "COMPLETED";
        case CALL_STATUS_DROPPED: return "DROPPED";
        case CALL_STATUS_FAILED: return "FAILED";
        case CALL_STATUS_BUSY: return "BUSY";
        case CALL_STATUS_NO_ANSWER: return "NO_ANSWER";
        default: return "UNKNOWN";
    }
}

CallStatus calllog_parse_status(const char *str) {
    if (!str) return CALL_STATUS_UNKNOWN;
    char buf[32];
    size_t i = 0;
    for (; str[i] && i < sizeof(buf) - 1; i++) {
        buf[i] = (char)toupper((unsigned char)str[i]);
    }
    buf[i] = '\0';
    if (strcmp(buf, "COMPLETED") == 0 || strcmp(buf, "ANSWERED") == 0 || strcmp(buf, "SUCCESS") == 0) {
        return CALL_STATUS_COMPLETED;
    }
    if (strcmp(buf, "DROPPED") == 0 || strcmp(buf, "DROP") == 0) {
        return CALL_STATUS_DROPPED;
    }
    if (strcmp(buf, "FAILED") == 0 || strcmp(buf, "FAIL") == 0 || strcmp(buf, "ERROR") == 0) {
        return CALL_STATUS_FAILED;
    }
    if (strcmp(buf, "BUSY") == 0) {
        return CALL_STATUS_BUSY;
    }
    if (strcmp(buf, "NO_ANSWER") == 0 || strcmp(buf, "NOANSWER") == 0) {
        return CALL_STATUS_NO_ANSWER;
    }
    return CALL_STATUS_UNKNOWN;
}

CallDataset *calllog_dataset_create(size_t initial_capacity) {
    if (initial_capacity == 0) initial_capacity = 256;
    CallDataset *ds = calloc(1, sizeof(CallDataset));
    if (!ds) return NULL;
    ds->records = calloc(initial_capacity, sizeof(CallRecord));
    if (!ds->records) {
        free(ds);
        return NULL;
    }
    ds->capacity = initial_capacity;
    return ds;
}

void calllog_dataset_free(CallDataset *ds) {
    if (!ds) return;
    free(ds->records);
    free(ds);
}

int calllog_dataset_append(CallDataset *ds, const CallRecord *rec) {
    if (!ds || !rec) return -1;
    if (ds->count >= ds->capacity) {
        size_t new_cap = ds->capacity * 2;
        CallRecord *grown = realloc(ds->records, new_cap * sizeof(CallRecord));
        if (!grown) return -1;
        ds->records = grown;
        ds->capacity = new_cap;
    }
    ds->records[ds->count++] = *rec;
    return 0;
}

static int split_csv_line(char *line, char **fields, int max_fields) {
    int count = 0;
    char *p = line;
    while (p && *p && count < max_fields) {
        char *start = p;
        int in_quotes = 0;
        while (*p) {
            if (*p == '"') {
                in_quotes = !in_quotes;
            } else if (*p == ',' && !in_quotes) {
                *p = '\0';
                p++;
                break;
            }
            p++;
        }
        char *tok = trim_inplace(start);
        strip_quotes(tok);
        fields[count++] = tok;
        if (!*p && p > start && *(p - 1) == '\0') {
            /* handled comma separator */
        }
    }
    return count;
}

int calllog_load_csv(const char *path, CallDataset **out_ds) {
    if (!path || !out_ds) return -1;
    FILE *fp = fopen(path, "r");
    if (!fp) return -2;

    CallDataset *ds = calllog_dataset_create(1024);
    if (!ds) {
        fclose(fp);
        return -3;
    }

    char line[4096];
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        *out_ds = ds;
        return 0;
    }

    /* Map header column indices dynamically */
    char *hdr_fields[32];
    int n_hdr = split_csv_line(line, hdr_fields, 32);
    int idx_id = -1, idx_ts = -1, idx_src = -1, idx_dst = -1;
    int idx_tower = -1, idx_dur = -1, idx_status = -1, idx_code = -1;

    for (int i = 0; i < n_hdr; i++) {
        char *col = trim_inplace(hdr_fields[i]);
        if (strcmp(col, "call_id") == 0) idx_id = i;
        else if (strcmp(col, "timestamp") == 0) idx_ts = i;
        else if (strcmp(col, "source") == 0) idx_src = i;
        else if (strcmp(col, "destination") == 0) idx_dst = i;
        else if (strcmp(col, "cell_tower_id") == 0) idx_tower = i;
        else if (strcmp(col, "call_duration") == 0) idx_dur = i;
        else if (strcmp(col, "call_status") == 0) idx_status = i;
        else if (strcmp(col, "failure_code") == 0) idx_code = i;
    }

    if (idx_id < 0 || idx_ts < 0 || idx_tower < 0 || idx_status < 0) {
        calllog_dataset_free(ds);
        fclose(fp);
        return -4;
    }

    while (fgets(line, sizeof(line), fp)) {
        char *trimmed = trim_inplace(line);
        if (*trimmed == '\0') continue;

        char *fields[32];
        int nf = split_csv_line(trimmed, fields, 32);
        if (nf <= idx_status || nf <= idx_tower) {
            ds->invalid_rows++;
            continue;
        }

        CallRecord rec;
        memset(&rec, 0, sizeof(rec));
        safe_copy(rec.call_id, sizeof(rec.call_id), (idx_id < nf) ? fields[idx_id] : "");
        safe_copy(rec.timestamp, sizeof(rec.timestamp), (idx_ts < nf) ? fields[idx_ts] : "");
        rec.epoch_sec = parse_iso8601_utc(rec.timestamp);
        safe_copy(rec.source, sizeof(rec.source), (idx_src >= 0 && idx_src < nf) ? fields[idx_src] : "");
        safe_copy(rec.destination, sizeof(rec.destination), (idx_dst >= 0 && idx_dst < nf) ? fields[idx_dst] : "");
        safe_copy(rec.cell_tower_id, sizeof(rec.cell_tower_id), (idx_tower < nf) ? fields[idx_tower] : "UNKNOWN");

        if (idx_dur >= 0 && idx_dur < nf && fields[idx_dur][0] != '\0') {
            double d = strtod(fields[idx_dur], NULL);
            rec.call_duration = d < 0.0 ? 0.0 : d;
        }
        rec.status = calllog_parse_status(fields[idx_status]);
        if (idx_code >= 0 && idx_code < nf && fields[idx_code][0] != '\0') {
            safe_copy(rec.failure_code, sizeof(rec.failure_code), fields[idx_code]);
        } else {
            safe_copy(rec.failure_code, sizeof(rec.failure_code),
                      rec.status == CALL_STATUS_COMPLETED ? "NONE" : "ERR_UNSPECIFIED");
        }

        if (rec.call_id[0] == '\0' || rec.cell_tower_id[0] == '\0') {
            ds->invalid_rows++;
            continue;
        }
        if (calllog_dataset_append(ds, &rec) != 0) {
            calllog_dataset_free(ds);
            fclose(fp);
            return -5;
        }
    }

    fclose(fp);
    *out_ds = ds;
    return 0;
}
