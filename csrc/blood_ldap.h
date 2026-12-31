#ifndef BLOOD_LDAP_H
#define BLOOD_LDAP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* All fallible functions return 0 on success and non-zero on failure.
 * String inputs are (ptr, len) UTF-8 slices (not required to be NUL-terminated).
 * Opaque handles (ctx, conn, res) are passed as uint64_t.
 * On failure, err_buf receives a UTF-8 message and *out_err_len its byte length.
 *
 * Buffer getters (result_entry_dn, result_entry_attr_name, result_entry_attr_val):
 *   Always write the required byte length to *out_len.
 *   If *out_len > out_buf_len, return non-zero with err_buf="buffer_too_small"
 *   (caller allocates a larger buffer and retries).
 */

int32_t blood_ldap_context_create(
    const uint8_t *lib_path,
    size_t lib_path_len,
    uint64_t *out_ctx,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
);

int32_t blood_ldap_context_lib_path(
    uint64_t ctx,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_len,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
);

void blood_ldap_context_destroy(uint64_t ctx);

int32_t blood_ldap_last_err_code(void);
uint64_t blood_ldap_now_ns(void);
uint64_t blood_ldap_unix_now_ns(void);

/* tls_verify: 0 = demand, 1 = allow, 2 = never */
int32_t blood_ldap_conn_open(
    uint64_t ctx,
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
);

int32_t blood_ldap_conn_start_tls(
    uint64_t conn,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
);

int32_t blood_ldap_conn_bind_simple(
    uint64_t conn,
    const uint8_t *bind_dn,
    size_t bind_dn_len,
    const uint8_t *password,
    size_t password_len,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
);

/* scope: 0 = base, 1 = onelevel, 2 = subtree
 * attrs_nul_sep: UTF-8 attribute names separated by '\0' bytes (empty = all user attrs). */
int32_t blood_ldap_conn_search(
    uint64_t conn,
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
);

int32_t blood_ldap_result_entry_dn(
    uint64_t res,
    uint64_t entry_idx,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_len,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
);

int32_t blood_ldap_result_entry_attr_count(
    uint64_t res,
    uint64_t entry_idx,
    uint64_t *out_count,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
);

int32_t blood_ldap_result_entry_attr_name(
    uint64_t res,
    uint64_t entry_idx,
    uint64_t attr_idx,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_len,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
);

int32_t blood_ldap_result_entry_attr_val_count(
    uint64_t res,
    uint64_t entry_idx,
    uint64_t attr_idx,
    uint64_t *out_count,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
);

int32_t blood_ldap_result_entry_attr_val(
    uint64_t res,
    uint64_t entry_idx,
    uint64_t attr_idx,
    uint64_t val_idx,
    uint8_t *out_buf,
    size_t out_buf_len,
    uint64_t *out_len,
    uint8_t *err_buf,
    size_t err_buf_len,
    uint64_t *out_err_len
);

void blood_ldap_result_free(uint64_t res);

void blood_ldap_conn_unbind(uint64_t conn);

#ifdef __cplusplus
}
#endif

#endif /* BLOOD_LDAP_H */
