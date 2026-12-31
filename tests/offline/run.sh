#!/bin/sh
# Runs tests/offline/offline_tests.blood against the real Blood sources and C shim,
# with OpenLDAP calls faked by fake_ldap.c. Needs no LDAP server or libldap installed.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R "$root/src" "$root/csrc" "$work/"
cp "$root/tests/offline/fake_ldap.c" "$work/csrc/"
cp "$root/tests/offline/offline_tests.blood" "$work/src/"
sed 's|"csrc/blood_ldap.c"|"csrc/fake_ldap.c"|' "$root/package.blood" > "$work/package.blood"
cd "$work"
blood test "$@"
