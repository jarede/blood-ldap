/* blood_ldap.c - Thin C11 dynamic-loading shim over OpenLDAP libldap.
 *
 * The opaque types, option numbers, scope values, and RFC 4511 result codes
 * below mirror the public OpenLDAP C API ABI (The OpenLDAP Project /
 * The OpenLDAP Foundation, OpenLDAP Public License v2.8).
 * This file does not include or vendor OpenLDAP source code.
 */
#define _POSIX_C_SOURCE 200809L

#include "blood_ldap.h"

#ifndef BLOOD_LDAP_USE_FAKE_DL
#include <dlfcn.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

/* ---- Public OpenLDAP C API ABI definitions ---- */

typedef struct blood_openldap_handle blood_openldap_t;
typedef struct blood_openldap_msg blood_openldap_msg_t;
typedef struct blood_openldap_berelement blood_openldap_ber_t;

typedef struct {
    size_t bv_len;
    char *bv_val;
} blood_berval_t;

typedef struct {
    int ldc_oid_unused;
} blood_ldapcontrol_t;

/* Protocol & option constants from OpenLDAP <ldap.h> */
enum {
    BLOOD_LDAP_VERSION3 = 3,
    BLOOD_LDAP_SUCCESS = 0,
    BLOOD_LDAP_OPT_REFERRALS = 0x0008,
    BLOOD_LDAP_OPT_PROTOCOL_VERSION = 0x0011,
    BLOOD_LDAP_OPT_TIMEOUT = 0x5002,
    BLOOD_LDAP_OPT_NETWORK_TIMEOUT = 0x5005,
    BLOOD_LDAP_OPT_X_TLS_CACERTFILE = 0x6002,
    BLOOD_LDAP_OPT_X_TLS_REQUIRE_CERT = 0x6006,
    BLOOD_LDAP_OPT_X_TLS_NEWCTX = 0x600f,

    BLOOD_LDAP_OPT_X_TLS_NEVER = 0,
    BLOOD_LDAP_OPT_X_TLS_ALLOW = 3,
    BLOOD_LDAP_OPT_X_TLS_DEMAND = 2,

    BLOOD_LDAP_SCOPE_BASE = 0x0000,
    BLOOD_LDAP_SCOPE_ONELEVEL = 0x0001,
    BLOOD_LDAP_SCOPE_SUBTREE = 0x0002,

    BLOOD_LDAP_MSG_ALL = 0x01
};

#define BLOOD_LDAP_OPT_OFF ((void *)0)
#define BLOOD_LDAP_SASL_SIMPLE ((const char *)0)

/* ---- Function pointer table for OpenLDAP symbols ---- */

typedef int (*fn_ldap_initialize)(blood_openldap_t **ldp, const char *url);
typedef int (*fn_ldap_set_option)(blood_openldap_t *ld, int option, const void *invalue);
typedef int (*fn_ldap_start_tls_s)(blood_openldap_t *ld, blood_ldapcontrol_t **serverctrls,
                                   blood_ldapcontrol_t **clientctrls);
typedef int (*fn_ldap_sasl_bind_s)(blood_openldap_t *ld, const char *who, const char *mechanism,
                                   blood_berval_t *cred, blood_ldapcontrol_t **sctrls,
                                   blood_ldapcontrol_t **cctrls, blood_berval_t **servercredp);
typedef int (*fn_ldap_search_ext_s)(blood_openldap_t *ld, const char *base, int scope,
                                    const char *filter, char **attrs, int attrsonly,
                                    blood_ldapcontrol_t **sctrls, blood_ldapcontrol_t **cctrls,
                                    struct timeval *timeout, int sizelimit,
                                    blood_openldap_msg_t **res);
typedef int (*fn_ldap_unbind_ext_s)(blood_openldap_t *ld, blood_ldapcontrol_t **sctrls,
                                    blood_ldapcontrol_t **cctrls);
typedef int (*fn_ldap_msgfree)(blood_openldap_msg_t *lm);
typedef blood_openldap_msg_t *(*fn_ldap_first_entry)(blood_openldap_t *ld,
                                                     blood_openldap_msg_t *chain);
typedef blood_openldap_msg_t *(*fn_ldap_next_entry)(blood_openldap_t *ld,
                                                    blood_openldap_msg_t *entry);
typedef char *(*fn_ldap_get_dn)(blood_openldap_t *ld, blood_openldap_msg_t *entry);
typedef char *(*fn_ldap_first_attribute)(blood_openldap_t *ld, blood_openldap_msg_t *entry,
                                         blood_openldap_ber_t **berp);
typedef char *(*fn_ldap_next_attribute)(blood_openldap_t *ld, blood_openldap_msg_t *entry,
                                        blood_openldap_ber_t *ber);
typedef blood_berval_t **(*fn_ldap_get_values_len)(blood_openldap_t *ld,
                                                   blood_openldap_msg_t *entry,
                                                   const char *target);
typedef void (*fn_ldap_value_free_len)(blood_berval_t **vals);
typedef void (*fn_ldap_memfree)(void *p);
typedef void (*fn_ldap_ber_free)(blood_openldap_ber_t *ber, int freebuf);
typedef const char *(*fn_ldap_err2string)(int err);

typedef struct {
    void *dl_handle;
    char *lib_path;
    fn_ldap_initialize initialize;
    fn_ldap_set_option set_option;
    fn_ldap_start_tls_s start_tls_s;
    fn_ldap_sasl_bind_s sasl_bind_s;
    fn_ldap_search_ext_s search_ext_s;
    fn_ldap_unbind_ext_s unbind_ext_s;
    fn_ldap_msgfree msgfree;
    fn_ldap_first_entry first_entry;
    fn_ldap_next_entry next_entry;
    fn_ldap_get_dn get_dn;
    fn_ldap_first_attribute first_attribute;
    fn_ldap_next_attribute next_attribute;
    fn_ldap_get_values_len get_values_len;
    fn_ldap_value_free_len value_free_len;
    fn_ldap_memfree memfree;
    fn_ldap_ber_free ber_free;
    fn_ldap_err2string err2string;
} blood_ldap_ctx_t;

typedef struct {
    blood_ldap_ctx_t *ctx;
    blood_openldap_t *ld;
    int closed;
} blood_ldap_conn_t;

typedef struct {
    char *name;
    size_t name_len;
    blood_berval_t *vals;
    size_t val_count;
} blood_ldap_attr_t;

typedef struct {
    char *dn;
    size_t dn_len;
    blood_ldap_attr_t *attrs;
    size_t attr_count;
} blood_ldap_entry_t;

typedef struct {
    blood_ldap_entry_t *entries;
    size_t entry_count;
} blood_ldap_result_t;

#ifdef BLOOD_LDAP_USE_FAKE_DL
static int blood_ldap_fake_load_symbols(blood_ldap_ctx_t *ctx, const char *requested,
                                        uint8_t *err_buf, size_t err_buf_len,
                                        uint64_t *out_err_len);
#endif

/* ---- Thread-local error state & helpers ---- */

static _Thread_local int32_t g_last_err_code = 0;

static void scrub_memory(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

static void write_err(int32_t code, const char *msg, uint8_t *err_buf,
                      size_t err_buf_len, uint64_t *out_err_len) {
    g_last_err_code = code;
    if (msg == NULL) {
        msg = "unknown LDAP error";
    }
    size_t n = strlen(msg);
    if (out_err_len != NULL) {
        *out_err_len = 0;
    }
    if (err_buf != NULL && err_buf_len > 0) {
        size_t copy_n = n < err_buf_len ? n : err_buf_len;
        memcpy(err_buf, msg, copy_n);
        if (out_err_len != NULL) {
            *out_err_len = (uint64_t)copy_n;
        }
    }
}

static void clear_err(uint64_t *out_err_len) {
    g_last_err_code = 0;
    if (out_err_len != NULL) {
        *out_err_len = 0;
    }
}

static int32_t copy_slice_out(const uint8_t *src, size_t src_len,
                              uint8_t *out_buf, size_t out_buf_len,
                              uint64_t *out_len,
                              uint8_t *err_buf, size_t err_buf_len,
                              uint64_t *out_err_len) {
    if (out_len == NULL) {
        write_err(0, "null out_len pointer", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    *out_len = (uint64_t)src_len;
    if (src_len > out_buf_len) {
        write_err(0, "buffer_too_small", err_buf, err_buf_len, out_err_len);
        return -2;
    }
    if (src_len > 0 && out_buf != NULL && src != NULL) {
        memcpy(out_buf, src, src_len);
    }
    clear_err(out_err_len);
    return 0;
}

static char *dup_cstr(const uint8_t *ptr, size_t len) {
    char *s = (char *)malloc(len + 1);
    if (s == NULL) {
        return NULL;
    }
    if (len > 0 && ptr != NULL) {
        memcpy(s, ptr, len);
    }
    s[len] = '\0';
    return s;
}

static void free_result_struct(blood_ldap_result_t *res) {
    if (res == NULL) {
        return;
    }
    for (size_t i = 0; i < res->entry_count; i++) {
        blood_ldap_entry_t *e = &res->entries[i];
        free(e->dn);
        for (size_t j = 0; j < e->attr_count; j++) {
            blood_ldap_attr_t *a = &e->attrs[j];
            free(a->name);
            for (size_t k = 0; k < a->val_count; k++) {
                free(a->vals[k].bv_val);
            }
            free(a->vals);
        }
        free(e->attrs);
    }
    free(res->entries);
    free(res);
}

/* ---- Dynamic loading ---- */

#ifndef BLOOD_LDAP_USE_FAKE_DL
static int load_sym(void *dl, const char *name, void **out) {
    dlerror();
    void *sym = dlsym(dl, name);
    if (sym == NULL) {
        return -1;
    }
    *out = sym;
    return 0;
}

static int bind_symbols(blood_ldap_ctx_t *ctx, void *dl,
                        uint8_t *err_buf, size_t err_buf_len, uint64_t *out_err_len) {
    if (load_sym(dl, "ldap_initialize", (void **)&ctx->initialize) != 0 ||
        load_sym(dl, "ldap_set_option", (void **)&ctx->set_option) != 0 ||
        load_sym(dl, "ldap_start_tls_s", (void **)&ctx->start_tls_s) != 0 ||
        load_sym(dl, "ldap_sasl_bind_s", (void **)&ctx->sasl_bind_s) != 0 ||
        load_sym(dl, "ldap_search_ext_s", (void **)&ctx->search_ext_s) != 0 ||
        load_sym(dl, "ldap_unbind_ext_s", (void **)&ctx->unbind_ext_s) != 0 ||
        load_sym(dl, "ldap_msgfree", (void **)&ctx->msgfree) != 0 ||
        load_sym(dl, "ldap_first_entry", (void **)&ctx->first_entry) != 0 ||
        load_sym(dl, "ldap_next_entry", (void **)&ctx->next_entry) != 0 ||
        load_sym(dl, "ldap_get_dn", (void **)&ctx->get_dn) != 0 ||
        load_sym(dl, "ldap_first_attribute", (void **)&ctx->first_attribute) != 0 ||
        load_sym(dl, "ldap_next_attribute", (void **)&ctx->next_attribute) != 0 ||
        load_sym(dl, "ldap_get_values_len", (void **)&ctx->get_values_len) != 0 ||
        load_sym(dl, "ldap_value_free_len", (void **)&ctx->value_free_len) != 0 ||
        load_sym(dl, "ldap_memfree", (void **)&ctx->memfree) != 0 ||
        load_sym(dl, "ber_free", (void **)&ctx->ber_free) != 0 ||
        load_sym(dl, "ldap_err2string", (void **)&ctx->err2string) != 0) {
        write_err(0, "loaded library is missing required OpenLDAP symbols",
                  err_buf, err_buf_len, out_err_len);
        return -1;
    }
    return 0;
}

static int try_open_lib(blood_ldap_ctx_t *ctx, const char *path,
                        uint8_t *err_buf, size_t err_buf_len, uint64_t *out_err_len) {
    void *dl = dlopen(path, RTLD_LAZY | RTLD_LOCAL);
    if (dl == NULL) {
        const char *msg = dlerror();
        write_err(0, msg != NULL ? msg : "dlopen failed", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    if (bind_symbols(ctx, dl, err_buf, err_buf_len, out_err_len) != 0) {
        dlclose(dl);
        return -1;
    }
    ctx->dl_handle = dl;
    ctx->lib_path = dup_cstr((const uint8_t *)path, strlen(path));
    if (ctx->lib_path == NULL) {
        dlclose(dl);
        ctx->dl_handle = NULL;
        write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    return 0;
}
#endif

/* ---- Exported API ---- */

int32_t blood_ldap_last_err_code(void) {
    return g_last_err_code;
}

uint64_t blood_ldap_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

uint64_t blood_ldap_unix_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int32_t blood_ldap_context_create(
    const uint8_t *lib_path,
    size_t lib_path_len,
    uint64_t *out_ctx,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
) {
    if (out_ctx == NULL) {
        write_err(0, "null out_ctx pointer", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    *out_ctx = 0;

    blood_ldap_ctx_t *ctx = (blood_ldap_ctx_t *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
        return -1;
    }

#ifdef BLOOD_LDAP_USE_FAKE_DL
    char *requested = dup_cstr(lib_path, lib_path_len);
    if (requested == NULL) {
        free(ctx);
        write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    int rc = blood_ldap_fake_load_symbols(ctx, requested, err_buf, err_buf_len, out_err_len);
    free(requested);
    if (rc != 0) {
        free(ctx->lib_path);
        free(ctx);
        return -1;
    }
    *out_ctx = (uint64_t)(uintptr_t)ctx;
    clear_err(out_err_len);
    return 0;
#else
    if (lib_path != NULL && lib_path_len > 0) {
        char *explicit_path = dup_cstr(lib_path, lib_path_len);
        if (explicit_path == NULL) {
            free(ctx);
            write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
            return -1;
        }
        int rc = try_open_lib(ctx, explicit_path, err_buf, err_buf_len, out_err_len);
        free(explicit_path);
        if (rc != 0) {
            free(ctx);
            return -1;
        }
        *out_ctx = (uint64_t)(uintptr_t)ctx;
        clear_err(out_err_len);
        return 0;
    }

    const char *env_path = getenv("BLOOD_LDAP_LIB_PATH");
    if (env_path != NULL && env_path[0] != '\0') {
        if (try_open_lib(ctx, env_path, err_buf, err_buf_len, out_err_len) != 0) {
            free(ctx);
            return -1;
        }
        *out_ctx = (uint64_t)(uintptr_t)ctx;
        clear_err(out_err_len);
        return 0;
    }

    static const char *const candidates[] = {
#if defined(__APPLE__)
        "/opt/homebrew/opt/openldap/lib/libldap.dylib",
        "/usr/local/opt/openldap/lib/libldap.dylib",
        "libldap.dylib",
        "/System/Library/Frameworks/LDAP.framework/LDAP",
#else
        "libldap.so.2",
        "libldap-2.6.so.0",
        "libldap-2.5.so.0",
        "libldap-2.4.so.2",
        "libldap.so",
#endif
        NULL
    };

    for (size_t i = 0; candidates[i] != NULL; i++) {
        if (try_open_lib(ctx, candidates[i], err_buf, err_buf_len, out_err_len) == 0) {
            *out_ctx = (uint64_t)(uintptr_t)ctx;
            clear_err(out_err_len);
            return 0;
        }
    }

    free(ctx);
    write_err(0, "could not load OpenLDAP libldap shared library; install openldap or set BLOOD_LDAP_LIB_PATH",
              err_buf, err_buf_len, out_err_len);
    return -1;
#endif
}

int32_t blood_ldap_context_lib_path(
    uint64_t ctx_raw,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_len,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
) {
    blood_ldap_ctx_t *ctx = (blood_ldap_ctx_t *)(uintptr_t)ctx_raw;
    if (ctx == NULL || ctx->lib_path == NULL) {
        write_err(0, "invalid LDAP context", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    return copy_slice_out((const uint8_t *)ctx->lib_path, strlen(ctx->lib_path),
                          out_buf, out_buf_len, out_len,
                          err_buf, err_buf_len, out_err_len);
}

void blood_ldap_context_destroy(uint64_t ctx_raw) {
    blood_ldap_ctx_t *ctx = (blood_ldap_ctx_t *)(uintptr_t)ctx_raw;
    if (ctx == NULL) {
        return;
    }
#ifndef BLOOD_LDAP_USE_FAKE_DL
    if (ctx->dl_handle != NULL) {
        dlclose(ctx->dl_handle);
    }
#endif
    free(ctx->lib_path);
    free(ctx);
}

static struct timeval ms_to_timeval(uint32_t ms) {
    struct timeval tv;
    tv.tv_sec = (time_t)(ms / 1000u);
    tv.tv_usec = (suseconds_t)((ms % 1000u) * 1000u);
    return tv;
}

static int map_tls_verify(uint32_t tls_verify) {
    if (tls_verify == 1u) {
        return BLOOD_LDAP_OPT_X_TLS_ALLOW;
    }
    if (tls_verify == 2u) {
        return BLOOD_LDAP_OPT_X_TLS_NEVER;
    }
    return BLOOD_LDAP_OPT_X_TLS_DEMAND;
}

static int map_scope(uint32_t scope) {
    if (scope == 0u) {
        return BLOOD_LDAP_SCOPE_BASE;
    }
    if (scope == 1u) {
        return BLOOD_LDAP_SCOPE_ONELEVEL;
    }
    return BLOOD_LDAP_SCOPE_SUBTREE;
}

int32_t blood_ldap_conn_open(
    uint64_t ctx_raw,
    const uint8_t *uri,
    size_t uri_len,
    uint32_t network_timeout_ms,
    uint32_t op_timeout_ms,
    uint32_t tls_verify,
    const uint8_t *ca_cert_file,
    size_t ca_cert_file_len,
    uint64_t *out_conn,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
) {
    blood_ldap_ctx_t *ctx = (blood_ldap_ctx_t *)(uintptr_t)ctx_raw;
    if (ctx == NULL || out_conn == NULL) {
        write_err(0, "invalid LDAP context or output pointer", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    *out_conn = 0;

    if (uri == NULL || uri_len == 0) {
        write_err(0, "LDAP URI must not be empty", err_buf, err_buf_len, out_err_len);
        return -1;
    }

    char *uri_c = dup_cstr(uri, uri_len);
    if (uri_c == NULL) {
        write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
        return -1;
    }

    blood_openldap_t *ld = NULL;
    int rc = ctx->initialize(&ld, uri_c);
    free(uri_c);
    if (rc != BLOOD_LDAP_SUCCESS || ld == NULL) {
        write_err(rc, ctx->err2string(rc), err_buf, err_buf_len, out_err_len);
        return rc != 0 ? rc : -1;
    }

    int version = BLOOD_LDAP_VERSION3;
    rc = ctx->set_option(ld, BLOOD_LDAP_OPT_PROTOCOL_VERSION, &version);
    if (rc != BLOOD_LDAP_SUCCESS) {
        ctx->unbind_ext_s(ld, NULL, NULL);
        write_err(rc, ctx->err2string(rc), err_buf, err_buf_len, out_err_len);
        return rc;
    }

    /* Disable automatic referral chasing (prevents hangs and unintended hops). */
    ctx->set_option(ld, BLOOD_LDAP_OPT_REFERRALS, BLOOD_LDAP_OPT_OFF);

    if (network_timeout_ms > 0) {
        struct timeval tv = ms_to_timeval(network_timeout_ms);
        ctx->set_option(ld, BLOOD_LDAP_OPT_NETWORK_TIMEOUT, &tv);
    }
    if (op_timeout_ms > 0) {
        struct timeval tv = ms_to_timeval(op_timeout_ms);
        ctx->set_option(ld, BLOOD_LDAP_OPT_TIMEOUT, &tv);
    }

    int req_cert = map_tls_verify(tls_verify);
    ctx->set_option(ld, BLOOD_LDAP_OPT_X_TLS_REQUIRE_CERT, &req_cert);

    if (ca_cert_file != NULL && ca_cert_file_len > 0) {
        char *ca_c = dup_cstr(ca_cert_file, ca_cert_file_len);
        if (ca_c == NULL) {
            ctx->unbind_ext_s(ld, NULL, NULL);
            write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
            return -1;
        }
        rc = ctx->set_option(ld, BLOOD_LDAP_OPT_X_TLS_CACERTFILE, ca_c);
        free(ca_c);
        if (rc != BLOOD_LDAP_SUCCESS) {
            ctx->unbind_ext_s(ld, NULL, NULL);
            write_err(rc, ctx->err2string(rc), err_buf, err_buf_len, out_err_len);
            return rc;
        }
    }

    /* Rebuild TLS context on this handle after applying TLS options. */
    int new_ctx = 0;
    ctx->set_option(ld, BLOOD_LDAP_OPT_X_TLS_NEWCTX, &new_ctx);

    blood_ldap_conn_t *conn = (blood_ldap_conn_t *)calloc(1, sizeof(*conn));
    if (conn == NULL) {
        ctx->unbind_ext_s(ld, NULL, NULL);
        write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    conn->ctx = ctx;
    conn->ld = ld;
    conn->closed = 0;
    *out_conn = (uint64_t)(uintptr_t)conn;
    clear_err(out_err_len);
    return 0;
}

int32_t blood_ldap_conn_start_tls(
    uint64_t conn_raw,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
) {
    blood_ldap_conn_t *conn = (blood_ldap_conn_t *)(uintptr_t)conn_raw;
    if (conn == NULL || conn->closed || conn->ctx == NULL || conn->ld == NULL) {
        write_err(0, "invalid or closed LDAP connection", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    int rc = conn->ctx->start_tls_s(conn->ld, NULL, NULL);
    if (rc != BLOOD_LDAP_SUCCESS) {
        write_err(rc, conn->ctx->err2string(rc), err_buf, err_buf_len, out_err_len);
        return rc;
    }
    clear_err(out_err_len);
    return 0;
}

int32_t blood_ldap_conn_bind_simple(
    uint64_t conn_raw,
    const uint8_t *bind_dn,
    size_t bind_dn_len,
    const uint8_t *password,
    size_t password_len,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
) {
    blood_ldap_conn_t *conn = (blood_ldap_conn_t *)(uintptr_t)conn_raw;
    if (conn == NULL || conn->closed || conn->ctx == NULL || conn->ld == NULL) {
        write_err(0, "invalid or closed LDAP connection", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    /* RFC 4513 safeguard: reject empty bind DN or password before calling OpenLDAP
     * to prevent accidental unauthenticated/anonymous simple binds. */
    if (bind_dn == NULL || bind_dn_len == 0 || password == NULL || password_len == 0) {
        write_err(0, "bind DN and password must not be empty", err_buf, err_buf_len, out_err_len);
        return -1;
    }

    char *dn_c = dup_cstr(bind_dn, bind_dn_len);
    char *pw_c = dup_cstr(password, password_len);
    if (dn_c == NULL || pw_c == NULL) {
        free(dn_c);
        scrub_memory(pw_c, password_len);
        free(pw_c);
        write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
        return -1;
    }

    blood_berval_t cred;
    cred.bv_len = password_len;
    cred.bv_val = pw_c;

    int rc = conn->ctx->sasl_bind_s(conn->ld, dn_c, BLOOD_LDAP_SASL_SIMPLE,
                                    &cred, NULL, NULL, NULL);
    free(dn_c);
    scrub_memory(pw_c, password_len);
    free(pw_c);

    if (rc != BLOOD_LDAP_SUCCESS) {
        write_err(rc, conn->ctx->err2string(rc), err_buf, err_buf_len, out_err_len);
        return rc;
    }
    clear_err(out_err_len);
    return 0;
}

static char **split_attrs_nul(const uint8_t *buf, size_t len) {
    if (buf == NULL || len == 0) {
        return NULL;
    }
    size_t count = 0;
    size_t pos = 0;
    while (pos < len) {
        while (pos < len && buf[pos] == 0) {
            pos++;
        }
        if (pos >= len) {
            break;
        }
        count++;
        while (pos < len && buf[pos] != 0) {
            pos++;
        }
    }
    if (count == 0) {
        return NULL;
    }
    char **attrs = (char **)calloc(count + 1, sizeof(char *));
    if (attrs == NULL) {
        return NULL;
    }
    size_t idx = 0;
    pos = 0;
    while (pos < len && idx < count) {
        while (pos < len && buf[pos] == 0) {
            pos++;
        }
        if (pos >= len) {
            break;
        }
        size_t start = pos;
        while (pos < len && buf[pos] != 0) {
            pos++;
        }
        attrs[idx] = dup_cstr(buf + start, pos - start);
        if (attrs[idx] == NULL) {
            for (size_t i = 0; i < idx; i++) {
                free(attrs[i]);
            }
            free(attrs);
            return NULL;
        }
        idx++;
    }
    attrs[idx] = NULL;
    return attrs;
}

static void free_attrs_array(char **attrs) {
    if (attrs == NULL) {
        return;
    }
    for (size_t i = 0; attrs[i] != NULL; i++) {
        free(attrs[i]);
    }
    free(attrs);
}

int32_t blood_ldap_conn_search(
    uint64_t conn_raw,
    const uint8_t *base_dn,
    size_t base_dn_len,
    uint32_t scope,
    const uint8_t *filter,
    size_t filter_len,
    const uint8_t *attrs_nul_sep,
    size_t attrs_nul_sep_len,
    uint32_t size_limit,
    uint32_t time_limit_secs,
    uint64_t *out_res,
    uint64_t *out_entry_count,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
) {
    blood_ldap_conn_t *conn = (blood_ldap_conn_t *)(uintptr_t)conn_raw;
    if (conn == NULL || conn->closed || conn->ctx == NULL || conn->ld == NULL ||
        out_res == NULL || out_entry_count == NULL) {
        write_err(0, "invalid or closed LDAP connection", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    *out_res = 0;
    *out_entry_count = 0;

    char *base_c = dup_cstr(base_dn, base_dn_len);
    char *filter_c = (filter != NULL && filter_len > 0) ? dup_cstr(filter, filter_len) : NULL;
    char **attrs = split_attrs_nul(attrs_nul_sep, attrs_nul_sep_len);
    if (base_c == NULL || (filter != NULL && filter_len > 0 && filter_c == NULL)) {
        free(base_c);
        free(filter_c);
        free_attrs_array(attrs);
        write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
        return -1;
    }

    struct timeval tv;
    struct timeval *tv_ptr = NULL;
    if (time_limit_secs > 0) {
        tv.tv_sec = (time_t)time_limit_secs;
        tv.tv_usec = 0;
        tv_ptr = &tv;
    }

    blood_openldap_msg_t *msg = NULL;
    int rc = conn->ctx->search_ext_s(
        conn->ld,
        base_c,
        map_scope(scope),
        filter_c != NULL ? filter_c : "(objectClass=*)",
        attrs,
        0,
        NULL,
        NULL,
        tv_ptr,
        (int)size_limit,
        &msg
    );
    free(base_c);
    free(filter_c);
    free_attrs_array(attrs);

    if (rc != BLOOD_LDAP_SUCCESS) {
        if (msg != NULL) {
            conn->ctx->msgfree(msg);
        }
        write_err(rc, conn->ctx->err2string(rc), err_buf, err_buf_len, out_err_len);
        return rc;
    }

    blood_ldap_result_t *res = (blood_ldap_result_t *)calloc(1, sizeof(*res));
    if (res == NULL) {
        if (msg != NULL) {
            conn->ctx->msgfree(msg);
        }
        write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
        return -1;
    }

    size_t entry_cap = 0;
    for (blood_openldap_msg_t *e = msg != NULL ? conn->ctx->first_entry(conn->ld, msg) : NULL;
         e != NULL;
         e = conn->ctx->next_entry(conn->ld, e)) {
        if (res->entry_count == entry_cap) {
            size_t new_cap = entry_cap == 0 ? 8 : entry_cap * 2;
            blood_ldap_entry_t *tmp = (blood_ldap_entry_t *)realloc(
                res->entries, new_cap * sizeof(*tmp));
            if (tmp == NULL) {
                free_result_struct(res);
                conn->ctx->msgfree(msg);
                write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
                return -1;
            }
            res->entries = tmp;
            entry_cap = new_cap;
        }
        blood_ldap_entry_t *dst = &res->entries[res->entry_count];
        memset(dst, 0, sizeof(*dst));

        char *dn = conn->ctx->get_dn(conn->ld, e);
        if (dn != NULL) {
            dst->dn_len = strlen(dn);
            dst->dn = dup_cstr((const uint8_t *)dn, dst->dn_len);
            conn->ctx->memfree(dn);
            if (dst->dn == NULL) {
                free_result_struct(res);
                conn->ctx->msgfree(msg);
                write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
                return -1;
            }
        }

        size_t attr_cap = 0;
        blood_openldap_ber_t *ber = NULL;
        for (char *attr_name = conn->ctx->first_attribute(conn->ld, e, &ber);
             attr_name != NULL;
             attr_name = conn->ctx->next_attribute(conn->ld, e, ber)) {
            if (dst->attr_count == attr_cap) {
                size_t new_cap = attr_cap == 0 ? 8 : attr_cap * 2;
                blood_ldap_attr_t *tmp = (blood_ldap_attr_t *)realloc(
                    dst->attrs, new_cap * sizeof(*tmp));
                if (tmp == NULL) {
                    conn->ctx->memfree(attr_name);
                    if (ber != NULL) {
                        conn->ctx->ber_free(ber, 0);
                    }
                    res->entry_count++;
                    free_result_struct(res);
                    conn->ctx->msgfree(msg);
                    write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
                    return -1;
                }
                dst->attrs = tmp;
                attr_cap = new_cap;
            }
            blood_ldap_attr_t *adst = &dst->attrs[dst->attr_count];
            memset(adst, 0, sizeof(*adst));
            adst->name_len = strlen(attr_name);
            adst->name = dup_cstr((const uint8_t *)attr_name, adst->name_len);

            blood_berval_t **vals = conn->ctx->get_values_len(conn->ld, e, attr_name);
            conn->ctx->memfree(attr_name);
            if (adst->name == NULL) {
                if (vals != NULL) {
                    conn->ctx->value_free_len(vals);
                }
                if (ber != NULL) {
                    conn->ctx->ber_free(ber, 0);
                }
                res->entry_count++;
                free_result_struct(res);
                conn->ctx->msgfree(msg);
                write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
                return -1;
            }
            if (vals != NULL) {
                size_t vc = 0;
                while (vals[vc] != NULL) {
                    vc++;
                }
                if (vc > 0) {
                    adst->vals = (blood_berval_t *)calloc(vc, sizeof(blood_berval_t));
                    if (adst->vals == NULL) {
                        conn->ctx->value_free_len(vals);
                        if (ber != NULL) {
                            conn->ctx->ber_free(ber, 0);
                        }
                        dst->attr_count++;
                        res->entry_count++;
                        free_result_struct(res);
                        conn->ctx->msgfree(msg);
                        write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
                        return -1;
                    }
                    for (size_t k = 0; k < vc; k++) {
                        adst->vals[k].bv_len = vals[k]->bv_len;
                        adst->vals[k].bv_val = dup_cstr(
                            (const uint8_t *)vals[k]->bv_val, vals[k]->bv_len);
                        if (adst->vals[k].bv_val == NULL) {
                            adst->val_count = k;
                            conn->ctx->value_free_len(vals);
                            if (ber != NULL) {
                                conn->ctx->ber_free(ber, 0);
                            }
                            dst->attr_count++;
                            res->entry_count++;
                            free_result_struct(res);
                            conn->ctx->msgfree(msg);
                            write_err(0, "out of memory", err_buf, err_buf_len, out_err_len);
                            return -1;
                        }
                    }
                    adst->val_count = vc;
                }
                conn->ctx->value_free_len(vals);
            }
            dst->attr_count++;
        }
        if (ber != NULL) {
            conn->ctx->ber_free(ber, 0);
        }
        res->entry_count++;
    }

    if (msg != NULL) {
        conn->ctx->msgfree(msg);
    }

    *out_res = (uint64_t)(uintptr_t)res;
    *out_entry_count = (uint64_t)res->entry_count;
    clear_err(out_err_len);
    return 0;
}

int32_t blood_ldap_result_entry_dn(
    uint64_t res_raw,
    uint64_t entry_idx,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_len,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
) {
    blood_ldap_result_t *res = (blood_ldap_result_t *)(uintptr_t)res_raw;
    if (res == NULL || entry_idx >= res->entry_count) {
        write_err(0, "LDAP entry index out of bounds", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    const blood_ldap_entry_t *e = &res->entries[entry_idx];
    return copy_slice_out((const uint8_t *)e->dn, e->dn_len,
                          out_buf, out_buf_len, out_len,
                          err_buf, err_buf_len, out_err_len);
}

int32_t blood_ldap_result_entry_attr_count(
    uint64_t res_raw,
    uint64_t entry_idx,
    uint64_t *out_count,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
) {
    blood_ldap_result_t *res = (blood_ldap_result_t *)(uintptr_t)res_raw;
    if (res == NULL || out_count == NULL || entry_idx >= res->entry_count) {
        write_err(0, "LDAP entry index out of bounds", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    *out_count = (uint64_t)res->entries[entry_idx].attr_count;
    clear_err(out_err_len);
    return 0;
}

int32_t blood_ldap_result_entry_attr_name(
    uint64_t res_raw,
    uint64_t entry_idx,
    uint64_t attr_idx,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_len,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
) {
    blood_ldap_result_t *res = (blood_ldap_result_t *)(uintptr_t)res_raw;
    if (res == NULL || entry_idx >= res->entry_count ||
        attr_idx >= res->entries[entry_idx].attr_count) {
        write_err(0, "LDAP attribute index out of bounds", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    const blood_ldap_attr_t *a = &res->entries[entry_idx].attrs[attr_idx];
    return copy_slice_out((const uint8_t *)a->name, a->name_len,
                          out_buf, out_buf_len, out_len,
                          err_buf, err_buf_len, out_err_len);
}

int32_t blood_ldap_result_entry_attr_val_count(
    uint64_t res_raw,
    uint64_t entry_idx,
    uint64_t attr_idx,
    uint64_t *out_count,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
) {
    blood_ldap_result_t *res = (blood_ldap_result_t *)(uintptr_t)res_raw;
    if (res == NULL || out_count == NULL || entry_idx >= res->entry_count ||
        attr_idx >= res->entries[entry_idx].attr_count) {
        write_err(0, "LDAP attribute index out of bounds", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    *out_count = (uint64_t)res->entries[entry_idx].attrs[attr_idx].val_count;
    clear_err(out_err_len);
    return 0;
}

int32_t blood_ldap_result_entry_attr_val(
    uint64_t res_raw,
    uint64_t entry_idx,
    uint64_t attr_idx,
    uint64_t val_idx,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_len,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
) {
    blood_ldap_result_t *res = (blood_ldap_result_t *)(uintptr_t)res_raw;
    if (res == NULL || entry_idx >= res->entry_count ||
        attr_idx >= res->entries[entry_idx].attr_count ||
        val_idx >= res->entries[entry_idx].attrs[attr_idx].val_count) {
        write_err(0, "LDAP value index out of bounds", err_buf, err_buf_len, out_err_len);
        return -1;
    }
    const blood_berval_t *v = &res->entries[entry_idx].attrs[attr_idx].vals[val_idx];
    return copy_slice_out((const uint8_t *)v->bv_val, v->bv_len,
                          out_buf, out_buf_len, out_len,
                          err_buf, err_buf_len, out_err_len);
}

void blood_ldap_result_free(uint64_t res_raw) {
    blood_ldap_result_t *res = (blood_ldap_result_t *)(uintptr_t)res_raw;
    free_result_struct(res);
}

void blood_ldap_conn_unbind(uint64_t conn_raw) {
    blood_ldap_conn_t *conn = (blood_ldap_conn_t *)(uintptr_t)conn_raw;
    if (conn == NULL) {
        return;
    }
    if (!conn->closed && conn->ctx != NULL && conn->ld != NULL) {
        conn->ctx->unbind_ext_s(conn->ld, NULL, NULL);
        conn->closed = 1;
    }
    free(conn);
}
