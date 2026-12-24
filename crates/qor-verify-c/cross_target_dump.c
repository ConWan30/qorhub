/*
 * Cross-target differential leg: C99 ABI (libqor_core).
 * Usage: cross_target_dump <v2_corpus> <v0_corpus> <jobs_dir>
 * Prints `<id> <canonical-json>` lines matching the other legs byte-for-byte.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "qor_core.h"

static char* slurp(const char* path, size_t* len) {
    FILE* f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "open %s failed\n", path); exit(2); }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char* b = malloc((size_t)n + 1);
    if (fread(b, 1, (size_t)n, f) != (size_t)n) { exit(2); }
    fclose(f);
    b[n] = 0;
    *len = (size_t)n;
    return b;
}

static void emit_line(const char* id, qor_status_t st, char* json, size_t len) {
    fputs(id, stdout);
    putchar(' ');
    if (json == NULL) {
        printf("{\"code\":\"QOR_STATUS_%d\",\"ok\":false}\n", st);
        return;
    }
    fwrite(json, 1, len, stdout);
    putchar('\n');
}

static void job(const char* id, qor_status_t (*fn)(const uint8_t*, size_t, char**, size_t*),
                const char* arg, size_t arg_len) {
    char* j = NULL;
    size_t n = 0;
    qor_status_t st = fn((const uint8_t*)arg, arg_len, &j, &n);
    emit_line(id, st, j, n);
    qor_core_free_string(j);
}

int main(int argc, char** argv) {
    if (argc < 4) return 2;
    size_t v2n, v0n;
    char* v2 = slurp(argv[1], &v2n);
    char* v0 = slurp(argv[2], &v0n);
    char jobs[4096];

    snprintf(jobs, sizeof jobs, "%s/canon.txt", argv[3]);
    size_t cn;
    char* canon_in = slurp(jobs, &cn);
    job("canonicalize", qor_canonicalize_jcs_v2, canon_in, cn);
    free(canon_in);

    snprintf(jobs, sizeof jobs, "%s/sigvecs.txt", argv[3]);
    size_t sn;
    char* sig = slurp(jobs, &sn);
    int i = 0;
    for (char* line = strtok(sig, "\n"); line; line = strtok(NULL, "\n")) {
        char* f[5];
        char* p = line;
        for (int k = 0; k < 5; k++) {
            f[k] = p;
            if (k < 4) { p = strchr(p, '|'); if (!p) { exit(2); } *p++ = 0; }
        }
        char* j = NULL;
        size_t n = 0;
        char id[32];
        snprintf(id, sizeof id, "verify%d", i++);
        qor_status_t st = qor_verify_signature_v2(
            (uint16_t)strtoul(f[0], NULL, 10),
            (const uint8_t*)f[1], strlen(f[1]),
            (const uint8_t*)f[2], strlen(f[2]),
            (const uint8_t*)f[3], strlen(f[3]),
            (const uint8_t*)f[4], strlen(f[4]),
            &j, &n);
        emit_line(id, st, j, n);
        qor_core_free_string(j);
    }
    free(sig);

    snprintf(jobs, sizeof jobs, "%s/verdict.json", argv[3]);
    size_t vn;
    char* rec = slurp(jobs, &vn);
    job("verdict", qor_derive_verdict_v2, rec, vn);
    free(rec);

    snprintf(jobs, sizeof jobs, "%s/leaves.json", argv[3]);
    size_t ln;
    char* lv = slurp(jobs, &ln);
    job("merkle", qor_merkle_root_v2, lv, ln);
    free(lv);

    snprintf(jobs, sizeof jobs, "%s/names.txt", argv[3]);
    size_t nn;
    char* names = slurp(jobs, &nn);
    for (char* name = strtok(names, "\n"); name; name = strtok(NULL, "\n")) {
        char id[512];
        snprintf(id, sizeof id, "eval:%s", name);
        char* j = NULL;
        size_t n = 0;
        qor_status_t st = qor_evaluate_vector_v2(
            (const uint8_t*)name, strlen(name),
            (const uint8_t*)v2, v2n, &j, &n);
        emit_line(id, st, j, n);
        qor_core_free_string(j);
    }
    free(names);

    char* j = NULL;
    size_t n = 0;
    qor_status_t st = qor_run_conformance_vectors_v2((const uint8_t*)v2, v2n, &j, &n);
    emit_line("run_v2", st, j, n);
    qor_core_free_string(j);

    j = NULL;
    n = 0;
    st = qor_run_conformance_vectors((const uint8_t*)v0, v0n, &j, &n);
    emit_line("run_v0", st, j, n);
    qor_core_free_string(j);

    free(v2);
    free(v0);
    return 0;
}
