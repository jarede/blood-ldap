# blood-ldap

Unofficial native [OpenLDAP](https://www.openldap.org/) (`libldap`) LDAPv3 client for the [Blood](https://github.com/anomalyco/blood) programming language.

> [!NOTE]
> `blood-ldap` is an independent, unofficial community project and is not affiliated with, endorsed by, or sponsored by The OpenLDAP Foundation or The OpenLDAP Project. OpenLDAP is a trademark of The OpenLDAP Foundation.

> [!WARNING]
> Early work-in-progress. Both Blood (`0.0.x`) and this client are pre-1.0 and APIs may change.

## Why `libldap`?

- **Security:** Delegates LDAPv3 wire framing, BER decoding, TLS / StartTLS, and certificate verification to the audited, distro-maintained OpenLDAP `libldap` library rather than pure-Blood pre-alpha TLS stacks.
- **No build-time headers:** Loads `libldap` dynamically at runtime via `dlopen` (`libldap.so.2` on Linux, `libldap.dylib` on macOS). You do not need `openldap-devel` to compile.
- **RFC 4513 safeguard:** Rejects empty bind DNs and empty passwords before calling `ldap_sasl_bind_s`, preventing accidental unauthenticated binds.
- **Observable and testable:** Emits structured `LdapObserver` telemetry events with no DNs, passwords, filters, URIs, or error messages.

## Prerequisites

- [Blood](https://github.com/anomalyco/blood) `>= 0.0.28`
- A C11 compiler (Xcode Command Line Tools on macOS, Clang/GCC on Linux)
- OpenLDAP runtime library (`libldap`) installed on the host at runtime:
  - RHEL / Rocky / AlmaLinux: `openldap`
  - Debian / Ubuntu: `libldap2` (or `libldap-2.5-0`)
  - macOS (Homebrew): `brew install openldap`

You can override the shared library path with `BLOOD_LDAP_LIB_PATH` or pass it explicitly to `Context.create(lib_path)`.

## Using as a Dependency

Add `blood-ldap` from a Git tag (with `--name blood_ldap`, `--caps=Stdio`, and `--allow-ffi`):

```sh
blood pkg add --name blood_ldap --caps=Stdio --allow-ffi github:jarede/blood-ldap@v0.1.0
```

`--name blood_ldap` is required because Blood cannot infer an underscore package name from the hyphenated `blood-ldap` repository URL.

## Quick Example

```blood
provide { blood_ldap.LdapSys, blood_ldap.LdapObserver.Noop } {
    let ctx = blood_ldap.Context.create("")?
    defer ctx.destroy()

    let cfg = blood_ldap.ConnConfig.new("ldaps://ldap.example.org:636")
        .with_tls_verify(.Demand)
    let conn = ctx.open(cfg)?
    defer conn.unbind()

    conn.bind_simple("cn=reader,dc=example,dc=org", "secret")?

    let safe_uid = blood_ldap.escape_filter_value("alice")
    let req = blood_ldap.SearchRequest.new("dc=example,dc=org", "(uid=${safe_uid})")
        .with_scope(.Subtree)
        .with_attributes(["cn", "mail"])
    let entries = conn.search(req)?
    for entry in entries {
        // ...
    }
}
```

For simple authentication flows (open, optional StartTLS, bind, unbind), use `ctx.authenticate(cfg, bind_dn, password, use_starttls)`.

## Development & Verification

```sh
blood check
blood test
tests/offline/run.sh
blood build blood_ldap_runner.main --release -o build/blood_ldap
```

To run the live smoke test against an LDAP directory, copy `.env.example` to `.env`, fill in your test credentials, and run `./build/blood_ldap`.

## Observer Events

`LdapObserver.on_event` is called once per operation on both success and failure:

| `op` | Emitted by | `entries_returned` |
|---|---|---:|
| `open` | `Context.open` | 0 |
| `start_tls` | `Conn.start_tls` | 0 |
| `bind_simple` | `Conn.bind_simple` | 0 |
| `search` | `Conn.search` | count of returned entries |
| `unbind` | `Conn.unbind` | 0 |

Events never contain DNs, passwords, filters, URIs, or error messages.

## Credits & License

- `blood-ldap` is licensed under the [Apache License, Version 2.0](LICENSE).
- Third-party attribution for **The OpenLDAP Foundation** and **The OpenLDAP Project** (`libldap`, OpenLDAP Public License v2.8) is documented in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
