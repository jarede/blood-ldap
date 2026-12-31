# AGENTS.md

Guidelines for contributing to `blood-ldap` (public repository). Keep all code, comments, commit messages, documentation, and test schemas in **English** and strictly generic.

## Architecture & FFI Invariants

- **Layout:** `csrc/blood_ldap.{h,c}` (flat C11 shim loading OpenLDAP `libldap` dynamically via `dlopen`), `src/ffi.blood` (`shareable extern service LdapSys` bound to `blood_ldap_*`), `src/observer.blood` (`LdapObserver` telemetry service), `src/ldap.blood` (Blood API: `Context`, `Conn`, `ConnConfig`, `TlsVerify`, `SearchScope`, `SearchRequest`, `Entry`, `Attr`, `LdapError`, `escape_filter_value`, `escape_dn_value`), `runner/` (smoke test & `.env` loader), `tests/offline/` (offline suite over fake OpenLDAP calls).
- **C ABI:**
  - Prefix C symbols with `blood_ldap_` (required by `package.blood` `ffi.symbols`) and keep `@target(os: "linux", os: "macos")` on `src/ffi.blood` declarations.
  - Pass slices (`[T]` / `mut [T]`) as `(ptr, size_t len)` — UTF-8 `[u8]` for strings (no NUL-termination required).
  - Fallible functions return `i32` (`0` = ok, non-zero = error), writing UTF-8 details via `(mut err_buf: [u8], mut out_err_len: u64)` → `(uint8_t *err_buf, size_t err_buf_len, uint64_t *out_err_len)`. Destructors return `void`; clock helpers return `u64`.
- **Handle lifetime:** Handles are raw C pointers exposed as `uint64_t`. Close each handle **exactly once** in strict LIFO order (`result` → `Conn` → `Context`, via `defer` right after creation). Never use a handle after closing it or its parent.
- **OpenLDAP / security invariants:**
  - Always set `LDAP_OPT_PROTOCOL_VERSION = LDAP_VERSION3` and `LDAP_OPT_REFERRALS = LDAP_OPT_OFF` on every opened handle.
  - Reject empty `bind_dn` or empty `password` before calling `ldap_sasl_bind_s` (prevents RFC 4513 unauthenticated binds).
  - Scrub temporary password buffers before freeing them.
  - Never vendor OpenLDAP source or binaries; keep attribution to The OpenLDAP Foundation / OpenLDAP Project in `THIRD-PARTY-NOTICES.md` and `README.md`.
- **Observer:** never put bind DNs, passwords, search filters, URIs, or error messages in an `LdapEvent`.
- **Dynamic buffers:** `result_entry_dn`, `result_entry_attr_name`, and `result_entry_attr_val` report the required length and retry dynamically in Blood when the initial buffer is too small.

## Blood Toolchain

Blood is pre-1.0 and evolves quickly. Treat the installed toolchain as the source of truth:

- `blood guide <topic>` (`std`, `ffi`, `effects`, `traps`)
- `blood show --sig <symbol>`

## Verification

Offline checks (no `.env` or OpenLDAP server required):

```sh
blood check
blood test
tests/offline/run.sh
blood build blood_ldap_runner.main --release -o build/blood_ldap
```

> **FFI warning:** `blood check` does **not** compile C, and nothing automatically checks that `src/ffi.blood` matches `csrc/blood_ldap.h`. For any FFI change, update `.h`, `.c`, `src/ffi.blood`, and `src/ldap.blood` together and verify types and argument order manually.

`tests/offline/run.sh` compiles the real C shim with OpenLDAP calls redirected to fakes in `fake_ldap.c` via `BLOOD_LDAP_USE_FAKE_DL`, because an `extern service` cannot be replaced by a test layer. Extend `fake_ldap.c` when a test needs another call.

## Upstream Blood Feedback (`anomalyco/blood`)

1. Search existing issues first (`gh issue list -R anomalyco/blood --state all --search "..."`) to avoid duplicates.
2. Read `.github/ISSUE_TEMPLATE/` in `anomalyco/blood` (`compiler_bug.md` for compiler/`std`/`pkg`, `bug_report.md` for `apps/`, `feature_request.md` for enhancements) and follow its sections. Report security issues privately via GitHub Security Advisories, never as public issues.
3. Include a minimal, self-contained reproduction verified locally whenever possible.
4. Present an English draft and **wait for explicit approval** before opening the issue.
5. Reference `https://github.com/jarede/blood-ldap` as context, and add the attribution footer: `_Clanked with <agent> (<exact model>, <effort>) — reviewed by @jarede._`

## Secrets & Hygiene

- Never commit `.env`, `.env.*` (except `.env.example`), `build/`, `.blood/`, or key/certificate files.
- Never include private credentials, hostnames, or internal/company-specific names anywhere in files or git metadata.
- Always commit with a personal or GitHub noreply address (verify `git config user.email` before committing).
