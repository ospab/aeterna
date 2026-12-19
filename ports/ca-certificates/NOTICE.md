# CA certificates

The bundle is the unmodified 2026-12-03 PEM extract from [curl CA Extract](https://curl.se/docs/caextract.html).
It is based on the Mozilla NSS certificate list. The original bundle header describes its
provenance and MPL-2.0 license. Do not treat the PEM file as a full reproduction of Firefox
trust policy: the extraction omits browser-specific constraints.

The corresponding [Mozilla NSS source file](https://raw.githubusercontent.com/mozilla-firefox/firefox/6fa1b15d2bfca8e1bef7516890dec7ae48f4c756/security/nss/lib/ckfw/builtins/certdata.txt)
has SHA-256 `6d177e33ab54b338edfee24dc3868585833636716a320a725137ab4a15927292`.

The accompanying MPL-2.0 text comes from the [Mozilla Public License page](https://www.mozilla.org/en-US/MPL/2.0/).
