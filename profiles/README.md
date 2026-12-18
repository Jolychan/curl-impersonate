# Windows desktop profiles captured on 2026-12-18

`windows-20261218.json` is a dated, reproducible input to
`scripts/generate_fingerprints.py`, not a moving `latest` alias.

| Target | Stable browser build | Platform | Dedicated HTTP/3 fingerprint |
| --- | --- | --- | --- |
| `chrome159` | Google Chrome 159.0.8154.113 | Windows x64 (NT 10.0) | No |
| `edge159` | Microsoft Edge 159.0.4402.70 | Windows x64 (NT 10.0) | No |
| `firefox162` | Firefox 162.0.1 | Windows x64 (NT 10.0) | No |

Chrome selection follows the **default, pinnable stable installer**, not the
highest version number present anywhere in Version History. On the capture date,
159.0.8154.113 has `fraction: 1` and `pinnable: true`; Chrome 160.0.8195.44 is a
separate 0.5% non-pinnable staged rollout (160.0.8195.45 has fraction zero).
The Chrome profile does not claim to impersonate that staged 160 rollout.

## Capture provenance and scope

Each profile records its official version/download endpoints, executable
SHA-256, and two independent captures from fresh, isolated desktop-browser
profiles. Google Chrome is the branded stable desktop build, not Chrome for
Testing. All three run in desktop mode; no `HeadlessChrome` User-Agent was
rewritten. Headers use an en-US initial top-level HTTPS navigation to localhost.
The HTTPS server advertises `h2` and `http/1.1`; its self-signed certificate is
accepted only for the isolated capture session. Chromium QUIC is disabled for
these TCP captures. Firefox is driven through Marionette.

Each `source.samples` entry retains the raw first TLS ClientHello record
(base64), ordered request headers, and the initial HTTP/2 SETTINGS,
connection WINDOW_UPDATE, and HEADERS priority. TLS public key shares and random
GREASE values in these records are capture evidence, **not** preset constants.
No user cookies, browsing profiles, private TLS keys, or authentication data
are included. The local hostname and ephemeral ports are intentionally kept.

The fingerprint options and YAML signatures cover:

- TLS cipher, supported-group and signature-algorithm ordering; GREASE;
  certificate compression; delegated credentials; record-size limit; ALPN/ALPS;
  ECH extension presence; and trust-anchor contents and ordering where present.
- Captured record/handshake versions, session-ID length, compression methods,
  supported versions, and key-share group/length sequences. Random key material,
  ECH payloads, and total packet lengths are not used as fixed expectations.
- HTTP/2 SETTINGS ordering, connection window update, pseudo-header order,
  default header values/order, and HEADERS weight/exclusive settings.

Chrome advertises sorted trust-anchor IDs and `image/jxl` in Accept; Edge
advertises neither in these captures. Both explicitly enable signature-algorithm
GREASE. Firefox has its own cipher/group/signature ordering, a 16385-byte record
limit, `mpas` pseudo-header order, and HEADERS weight 42. Do not replace Edge's
profile with Chrome's or update only the User-Agent/version strings.

These are **TCP TLS and HTTP/2 profiles**. No HTTP/3/QUIC browser traffic was
captured, and no dedicated HTTP/3 fingerprint is claimed or copied from an older
profile. Request context, browser feature rollouts, locale, and OS can change
headers or fingerprints; these targets describe the documented captures.

## Regenerate

With the matching `../curl-chrome` source checkout and PyYAML installed, run
from the `curl-impersonate` root:

```sh
python scripts/generate_fingerprints.py profiles/windows-20261218.json --dry-run
python scripts/generate_fingerprints.py profiles/windows-20261218.json
```

This updates the three C presets, POSIX/Windows wrappers, YAML signatures, and
wrapper/libcurl test registrations. Other profiles are preserved. The
`signature.tls_client_hello` overrides add safe fields from the raw captures to
the generator's option-derived partial expectations.

Export the reviewed source changes with `../curl-chrome/export.sh` as described
in `docs/dev.rst`; the superbuild consumes `patches/curl.patch`, not the sibling
checkout. If that helper's local `git df` alias is unavailable, its equivalent is:

```sh
cd ../curl-chrome
git diff --abbrev=10 curl-8_23_0 -- . ':(exclude)tests/**' > ../curl-impersonate/patches/curl.patch
```

Then run the offline capture/generator checks and the installed-build TLS smoke
checks (the latter also covers the older Chrome 152/154 profiles):

```sh
cd ../curl-impersonate/tests
python -m pytest test_generate_fingerprints.py test_desktop_profiles.py -q
python -m pytest test_impersonate.py::test_tls_client_hello_smoke --install-dir <prefix> -v
```

Use Python UTF-8 mode on Windows if the system locale is not UTF-8.
The standard Linux integration suite also checks these wrappers and their
`CURL_IMPERSONATE`/libcurl paths against the HTTP/2 signatures.

## Validation for this update

The source patch was built in WSL Ubuntu 24.04 with GCC 13.3 using:

```sh
cmake -S . -B build/linux-profiles -GNinja -DCMAKE_BUILD_TYPE=Release \
  -DSUBJOBS=8 -DUSE_LIBIDN2=OFF -DCMAKE_INSTALL_PREFIX="$PWD/build/linux-install"
cmake --build build/linux-profiles --target install-all --parallel 4
make checkbuild BUILD_DIR=build/linux-profiles CHECK_IDN=0
```

The optional IDN component was disabled for this local verification build.
The generator/capture tests plus installed-build TLS smoke tests passed
(139 cases), as did the selected HTTP/2 wrapper/libcurl cases (11 cases,
including Chrome 154, Firefox 160, and Edge 101 regressions). The 133 offline
cases also passed under Windows Python 3.12 in UTF-8 mode. The Windows workflow
is configured to build and check all six smoke profiles on x86_64, i686, and
ARM64; those CI results are separate from the local Linux build verification.

`checksrc.pl` was also compared on LF-normalized copies of the sibling C source.
It is **not clean** for this generated preset file: both the pre-change and
post-change file report the same two copyright/comment-parser errors. Warnings
increase from 378 to 407 for the added generated cipher/header/option strings
(including long lines). The update preserves the existing generator format;
this style check is not counted as a passing test above.
