/* Offline build of the shim: csrc/blood_ldap.c compiled unmodified with
 * BLOOD_LDAP_USE_FAKE_DL so OpenLDAP calls are redirected to deterministic fakes.
 *
 * Conventions used by offline_tests.blood:
 * - URI containing "fail-open" fails ldap_initialize with LDAP_SERVER_DOWN (-1).
 * - URI containing "fail-tls" fails ldap_start_tls_s with -11 (connect error).
 * - Bind with password "wrong" fails ldap_sasl_bind_s with 49 (invalidCredentials).
 * - Search with base_dn "ou=missing,dc=example,dc=org" fails with 32 (noSuchObject).
 * - Search with base_dn "ou=empty,dc=example,dc=org" returns 0 entries.
 * - Any other search returns 2 entries, including a long attribute value (> 256 B)
 *   to exercise dynamic buffer resizing in Blood.
 */
#define BLOOD_LDAP_USE_FAKE_DL 1
#include "blood_ldap.c"

struct blood_openldap_handle {
    int fail_tls;
    int bind_calls;
    int tls_calls;
    int unbind_calls;
};

typedef struct {
    const char *dn;
    const char *attr_names[3];
    const char *attr_vals[3][3];
} fake_entry_def_t;

struct blood_openldap_msg {
    size_t idx;
    size_t count;
    fake_entry_def_t *items;
};

struct blood_openldap_berelement {
    size_t attr_idx;
};

static char g_long_note[400];
static fake_entry_def_t g_fake_entries[2];
static int g_fake_inited = 0;

static void init_fake_data(void) {
    if (g_fake_inited) {
        return;
    }
    memset(g_long_note, 'A', sizeof(g_long_note) - 1);
    g_long_note[sizeof(g_long_note) - 1] = '\0';

    g_fake_entries[0].dn = "uid=alice,ou=people,dc=example,dc=org";
    g_fake_entries[0].attr_names[0] = "cn";
    g_fake_entries[0].attr_vals[0][0] = "Alice Example";
    g_fake_entries[0].attr_vals[0][1] = NULL;
    g_fake_entries[0].attr_names[1] = "memberOf";
    g_fake_entries[0].attr_vals[1][0] = "cn=admins,ou=groups,dc=example,dc=org";
    g_fake_entries[0].attr_vals[1][1] = "cn=devs,ou=groups,dc=example,dc=org";
    g_fake_entries[0].attr_vals[1][2] = NULL;
    g_fake_entries[0].attr_names[2] = "description";
    g_fake_entries[0].attr_vals[2][0] = g_long_note;
    g_fake_entries[0].attr_vals[2][1] = NULL;

    g_fake_entries[1].dn = "uid=bob,ou=people,dc=example,dc=org";
    g_fake_entries[1].attr_names[0] = "cn";
    g_fake_entries[1].attr_vals[0][0] = "Bob Example";
    g_fake_entries[1].attr_vals[0][1] = NULL;
    g_fake_entries[1].attr_names[1] = "mail";
    g_fake_entries[1].attr_vals[1][0] = "bob@example.org";
    g_fake_entries[1].attr_vals[1][1] = NULL;
    g_fake_entries[1].attr_names[2] = NULL;

    g_fake_inited = 1;
}

static int fake_initialize(blood_openldap_t **ldp, const char *url) {
    if (url == NULL || strstr(url, "fail-open") != NULL) {
        *ldp = NULL;
        return -1;
    }
    blood_openldap_t *ld = (blood_openldap_t *)calloc(1, sizeof(*ld));
    if (ld == NULL) {
        return -1;
    }
    ld->fail_tls = strstr(url, "fail-tls") != NULL;
    *ldp = ld;
    return BLOOD_LDAP_SUCCESS;
}

static int fake_set_option(blood_openldap_t *ld, int option, const void *invalue) {
    (void)ld;
    (void)option;
    (void)invalue;
    return BLOOD_LDAP_SUCCESS;
}

static int fake_start_tls_s(blood_openldap_t *ld, blood_ldapcontrol_t **s, blood_ldapcontrol_t **c) {
    (void)s;
    (void)c;
    ld->tls_calls++;
    if (ld->fail_tls) {
        return -11;
    }
    return BLOOD_LDAP_SUCCESS;
}

static int fake_sasl_bind_s(blood_openldap_t *ld, const char *who, const char *mech,
                            blood_berval_t *cred, blood_ldapcontrol_t **s,
                            blood_ldapcontrol_t **c, blood_berval_t **sc) {
    (void)mech;
    (void)s;
    (void)c;
    (void)sc;
    ld->bind_calls++;
    if (who == NULL || who[0] == '\0' || cred == NULL || cred->bv_len == 0) {
        return 48; /* inappropriateAuthentication */
    }
    if (cred->bv_len == 5 && memcmp(cred->bv_val, "wrong", 5) == 0) {
        return 49; /* invalidCredentials */
    }
    return BLOOD_LDAP_SUCCESS;
}

static int fake_search_ext_s(blood_openldap_t *ld, const char *base, int scope,
                             const char *filter, char **attrs, int attrsonly,
                             blood_ldapcontrol_t **s, blood_ldapcontrol_t **c,
                             struct timeval *timeout, int sizelimit,
                             blood_openldap_msg_t **res) {
    (void)ld;
    (void)scope;
    (void)filter;
    (void)attrs;
    (void)attrsonly;
    (void)s;
    (void)c;
    (void)timeout;
    (void)sizelimit;
    init_fake_data();

    if (base != NULL && strcmp(base, "ou=missing,dc=example,dc=org") == 0) {
        *res = NULL;
        return 32; /* noSuchObject */
    }
    blood_openldap_msg_t *msg = (blood_openldap_msg_t *)calloc(1, sizeof(*msg));
    if (msg == NULL) {
        return -1;
    }
    if (base != NULL && strcmp(base, "ou=empty,dc=example,dc=org") == 0) {
        msg->count = 0;
        msg->items = NULL;
    } else {
        msg->count = 2;
        msg->items = g_fake_entries;
    }
    msg->idx = 0;
    *res = msg;
    return BLOOD_LDAP_SUCCESS;
}

static int fake_unbind_ext_s(blood_openldap_t *ld, blood_ldapcontrol_t **s, blood_ldapcontrol_t **c) {
    (void)s;
    (void)c;
    if (ld != NULL) {
        ld->unbind_calls++;
        free(ld);
    }
    return BLOOD_LDAP_SUCCESS;
}

static int fake_msgfree(blood_openldap_msg_t *lm) {
    free(lm);
    return 0;
}

static blood_openldap_msg_t *fake_first_entry(blood_openldap_t *ld, blood_openldap_msg_t *chain) {
    (void)ld;
    if (chain == NULL || chain->count == 0) {
        return NULL;
    }
    chain->idx = 0;
    return chain;
}

static blood_openldap_msg_t *fake_next_entry(blood_openldap_t *ld, blood_openldap_msg_t *entry) {
    (void)ld;
    if (entry == NULL) {
        return NULL;
    }
    entry->idx++;
    if (entry->idx >= entry->count) {
        return NULL;
    }
    return entry;
}

static char *fake_get_dn(blood_openldap_t *ld, blood_openldap_msg_t *entry) {
    (void)ld;
    const char *dn = entry->items[entry->idx].dn;
    return dup_cstr((const uint8_t *)dn, strlen(dn));
}

static char *fake_first_attribute(blood_openldap_t *ld, blood_openldap_msg_t *entry,
                                  blood_openldap_ber_t **berp) {
    (void)ld;
    blood_openldap_ber_t *ber = (blood_openldap_ber_t *)calloc(1, sizeof(*ber));
    if (ber == NULL) {
        return NULL;
    }
    *berp = ber;
    const char *name = entry->items[entry->idx].attr_names[0];
    if (name == NULL) {
        return NULL;
    }
    ber->attr_idx = 1;
    return dup_cstr((const uint8_t *)name, strlen(name));
}

static char *fake_next_attribute(blood_openldap_t *ld, blood_openldap_msg_t *entry,
                                 blood_openldap_ber_t *ber) {
    (void)ld;
    if (ber == NULL || ber->attr_idx >= 3) {
        return NULL;
    }
    const char *name = entry->items[entry->idx].attr_names[ber->attr_idx];
    if (name == NULL) {
        return NULL;
    }
    ber->attr_idx++;
    return dup_cstr((const uint8_t *)name, strlen(name));
}

static blood_berval_t **fake_get_values_len(blood_openldap_t *ld, blood_openldap_msg_t *entry,
                                            const char *target) {
    (void)ld;
    fake_entry_def_t *def = &entry->items[entry->idx];
    for (size_t i = 0; i < 3 && def->attr_names[i] != NULL; i++) {
        if (strcmp(def->attr_names[i], target) == 0) {
            size_t count = 0;
            while (count < 3 && def->attr_vals[i][count] != NULL) {
                count++;
            }
            blood_berval_t **out = (blood_berval_t **)calloc(count + 1, sizeof(*out));
            for (size_t k = 0; k < count; k++) {
                const char *v = def->attr_vals[i][k];
                blood_berval_t *bv = (blood_berval_t *)calloc(1, sizeof(*bv));
                bv->bv_len = strlen(v);
                bv->bv_val = dup_cstr((const uint8_t *)v, bv->bv_len);
                out[k] = bv;
            }
            out[count] = NULL;
            return out;
        }
    }
    return NULL;
}

static void fake_value_free_len(blood_berval_t **vals) {
    if (vals == NULL) {
        return;
    }
    for (size_t i = 0; vals[i] != NULL; i++) {
        free(vals[i]->bv_val);
        free(vals[i]);
    }
    free(vals);
}

static void fake_memfree(void *p) {
    free(p);
}

static void fake_ber_free(blood_openldap_ber_t *ber, int freebuf) {
    (void)freebuf;
    free(ber);
}

static const char *fake_err2string(int err) {
    switch (err) {
        case 0: return "Success";
        case -1: return "Can't contact LDAP server";
        case -11: return "Connect error";
        case 32: return "No such object";
        case 49: return "Invalid credentials";
        default: return "LDAP error";
    }
}

static int blood_ldap_fake_load_symbols(blood_ldap_ctx_t *ctx, const char *requested,
                                        uint8_t *err_buf, size_t err_buf_len,
                                        uint64_t *out_err_len) {
    (void)err_buf;
    (void)err_buf_len;
    (void)out_err_len;
    const char *label = (requested != NULL && requested[0] != '\0') ? requested : "fake://libldap";
    ctx->lib_path = dup_cstr((const uint8_t *)label, strlen(label));
    ctx->initialize = fake_initialize;
    ctx->set_option = fake_set_option;
    ctx->start_tls_s = fake_start_tls_s;
    ctx->sasl_bind_s = fake_sasl_bind_s;
    ctx->search_ext_s = fake_search_ext_s;
    ctx->unbind_ext_s = fake_unbind_ext_s;
    ctx->msgfree = fake_msgfree;
    ctx->first_entry = fake_first_entry;
    ctx->next_entry = fake_next_entry;
    ctx->get_dn = fake_get_dn;
    ctx->first_attribute = fake_first_attribute;
    ctx->next_attribute = fake_next_attribute;
    ctx->get_values_len = fake_get_values_len;
    ctx->value_free_len = fake_value_free_len;
    ctx->memfree = fake_memfree;
    ctx->ber_free = fake_ber_free;
    ctx->err2string = fake_err2string;
    return 0;
}
