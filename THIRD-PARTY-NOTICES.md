# Third-Party Notices

`blood-ldap` is licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)).

## OpenLDAP (`libldap`)

- **Project:** The OpenLDAP Project
- **Maintainer:** The OpenLDAP Foundation (<https://www.openldap.org/>)
- **License:** OpenLDAP Public License, Version 2.8 (<https://www.openldap.org/software/release/license.html>)

`blood-ldap` does **not** bundle, vendor, modify, or redistribute OpenLDAP source code or binaries. At runtime, its C11 shim dynamically loads the system-installed `libldap` shared library using `dlopen` (and resolves symbols via `dlsym`).

The ABI-compatible struct layouts, option numbers, scope values, and LDAP result code constants declared in `csrc/blood_ldap.c` reflect the public OpenLDAP C API and IETF RFC 4511 protocol definitions. Users installing and distributing `libldap` must comply with the OpenLDAP Public License (and any applicable platform packaging terms).
