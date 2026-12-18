# Automatic local Edge profiles

Use `curl_edge_auto` instead of maintaining a new `edgeNNN` preset for each
browser update. The runtime adapter discovers the installed **Windows desktop
Edge**, learns its TCP TLS/HTTP2 traffic, and applies the options to the existing
curl executable or libcurl DLL. If discovery/probing is unavailable or the
observed protocol is not supported, it uses the newest **bundled** Edge preset
in this release: `edge159`. This does not mean the newest version on the Internet.

## Quick start (installed Windows build)

Install Python 3.10+ and the two optional capture dependencies once:

```powershell
python -m pip install -r .\edge-auto-requirements.txt
.\curl_edge_auto.bat --edge-auto-status
.\curl_edge_auto.bat -sS -o NUL -w "%{http_code}" https://www.3et.com
```

The helper, requirements file, and launcher are installed beside
`curl-impersonate.exe`. `CURL_EDGE_AUTO_PYTHON` can point to an explicit Python
executable/virtual environment. If Python is absent the launcher directly uses
the bundled `edge159`. If optional probe dependencies are absent, Python still
supports an existing valid cache and the built-in fallback. Nothing is pip
installed, downloaded, or added to the system certificate store automatically.

From the source checkout, use an existing matching built binary:

```powershell
python scripts/curl_edge_auto.py --edge-auto-curl C:\path\to\curl-impersonate.exe --edge-auto-status
python scripts/curl_edge_auto.py --edge-auto-curl C:\path\to\curl-impersonate.exe https://www.3et.com
```

On Linux/macOS, `curl_edge_auto` deliberately falls back to `edge159`; automatic
local-browser discovery/capture in this version is Windows-only. No claim is made
that it can discover Windows Edge from WSL. The same runtime parameter application
is exercised against the Linux executable/shared library in integration tests.

## Selection, cache, and safety

1. Discover `msedge.exe` from Windows App Paths or standard installation paths.
   Read its actual file version, executable SHA-256, path, timestamps, and engine
   metadata. `--edge-auto-browser PATH` explicitly selects an alternative binary.
2. Reuse an automatically maintained evidence cache if that identity is unchanged
   and the capture is less than seven days old. No browser launch or optional
   Python libraries are needed on a cache hit.
3. Otherwise launch Edge twice using separate, fresh temporary profiles and a
   hidden/off-screen desktop window. The probe visits only a random localhost
   HTTPS URL; it does not visit the requested target. It observes ClientHello,
   HTTP2 SETTINGS, WINDOW_UPDATE, pseudo-header/header order, and priority.
4. Require the two captures to agree after normalizing protocol randomness. Reject
   unknown/unrepresentable extensions, algorithm IDs, TLS layouts, session-resumed
   samples, and unexpected credentials. Do not silently fake a new User-Agent.
5. Cache the evidence atomically, derive runtime options, then send the user's
   request using curl. On discovery/probe/permission failures use `edge159` and
   report the reason on stderr (or in the status JSON).

The cache defaults to `%LOCALAPPDATA%\curl-impersonate\edge-auto`.
`--edge-auto-cache DIR` changes it; `--edge-auto-refresh` bypasses valid caches
and the one-hour failure cooldown. Concurrent probes use a per-identity lock;
other requests fall back instead of spawning extra browsers. A failed refresh
never relabels stale or unsupported traffic as a valid local profile.
`--edge-auto-timeout SECONDS` controls each probe (1..60, default 12).
`--edge-auto-status` prints selection diagnostics without contacting a target.

The temporary browser does **not** load the user's existing profile, account,
cookies, extensions, or proxy settings. Its sandbox remains enabled. Certificate
exceptions are limited to the probe's ephemeral SPKI pin; destination curl
certificate verification is not disabled. Probe-only TLS tickets are disabled
to avoid mistaking speculative-preconnect resumption for a first handshake.
Only the process tree created for the probe is terminated. Temporary browser
profiles, private certificate keys, and sockets are cleaned up afterward.

The adapter never rewrites DLLs, generates/exports source patches, installs a
browser, or updates a version table at runtime. The small protocol codepoint map
is an implementation capability table, not a browser-version fingerprint list.
New underlying TLS/HTTP features can still require an engine/adapter update;
unsupported captures fall back with a reason rather than promising perpetual
zero-maintenance compatibility.

## DLL/Python users

Use the runtime adapter rather than calling a nonexistent native
`curl_easy_impersonate("edge_auto")`. The existing native target API is unchanged.
There is no implicit browser process launch inside arbitrary native DLL calls.

```python
import ctypes
from curl_edge_auto import create_handle  # installed beside the curl binary

lib = ctypes.CDLL(r"C:\path\to\libcurl-impersonate.dll")
handle, selection = create_handle(lib)
print(selection["mode"])  # "local-edge" or "builtin"
try:
    # Set URL, application headers, proxy/auth, callbacks, etc. using
    # curl_easy_setopt on this handle; then call curl_easy_perform.
    # CURLOPT_HTTPBASEHEADER is copied by this fork, so the adapter frees its list.
    pass
finally:
    lib.curl_easy_cleanup(handle)
```

`create_handle` owns only the **new** handle it returns; it does not touch any
existing application handle, connection, or session. It queries options by name
rather than hard-coding this fork's custom option numbers. If setting a runtime
option fails it discards the partly configured handle and creates a fresh
built-in one. Initialize libcurl globally as normal for multi-threaded programs.
Load one compatible library instance and use this adapter before setting your
request-specific options. Non-Python applications can invoke the launcher or
implement the same option-setting adapter; they do not get automatic discovery
just by continuing to pass `edge159` to the native API.

## Scope and request behavior

This version learns **TCP TLS + HTTP2**, not HTTP3/QUIC or full browser behavior.
It does not execute target-site JavaScript, reuse browser authentication, or
promise a 200 response. Browser feature rollouts and request context can change
fingerprints. It captures a fresh en-US desktop top-level GET, not every possible
browser request context. No headers are manually changed from headless to desktop.

Ordinary curl arguments are forwarded as an argv list, without shell expansion;
explicit application options come last and can override the automatic defaults.
Implicit `.curlrc` loading is disabled. Neither HTTP errors such as 403 nor failed
POST requests trigger an automatic retry with another profile. The curl exit
status is preserved. Request data and response bodies are not put in the cache.

## Tests

```sh
cd tests
python -m pytest test_edge_auto.py -k 'not real and not dll_invalid' -q
python -m pytest test_edge_auto.py --install-dir <prefix> -v
```

The first command needs no installed browser or binary. The second additionally
compares actual dynamic CLI/DLL ClientHello and HTTP2 output against the independent
Edge captures (HTTP2 tests require `nghttpd`). Windows CI runs the offline tests
and dynamic CLI TLS check; Linux CI runs the installed-build checks too.

On December 18, 2026, the user's actual installed Edge 159.0.4402.55 was detected
and captured successfully twice, and the next selection hit the cache. A local
WSL build sent both its runtime parameters and the bundled `edge159` to
`https://www.3et.com`: initial and follow-redirect GET checks all returned HTTP2
**200**, zero redirects, and successful certificate verification. Page title:
`3et`. No logged-in browser cookies were imported. This is a point-in-time
homepage observation, not a guarantee about later responses or other endpoints.
The ctypes runtime adapter was also tested against the same homepage using the
Linux shared library and the actual Windows Edge probe; it returned 200 too.
