#!/usr/bin/env python3
"""Learn local desktop Edge at runtime; fall back to the bundled edge159.

Optional capture dependencies: pip install h2 cryptography
CLI: curl_edge_auto [--edge-auto-refresh] [ordinary curl arguments ...]
DLL: handle, selection = create_handle(ctypes.CDLL(path_to_libcurl))
No browser version table, generated C preset, or rebuilt DLL is needed.
"""

import argparse
import base64
import ctypes
from ctypes import wintypes
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

SCHEMA = 1
FALLBACK = "edge159"
MAX_AGE = 7 * 86400
RETRY_AFTER = 3600
MAX_CACHE_BYTES = 128 * 1024
# Protocol codepoints, NOT a table of browser-version fingerprints.
CIPHERS = {
    4865: "TLS_AES_128_GCM_SHA256", 4866: "TLS_AES_256_GCM_SHA384",
    4867: "TLS_CHACHA20_POLY1305_SHA256", 49195: "ECDHE-ECDSA-AES128-GCM-SHA256",
    49199: "ECDHE-RSA-AES128-GCM-SHA256", 49196: "ECDHE-ECDSA-AES256-GCM-SHA384",
    49200: "ECDHE-RSA-AES256-GCM-SHA384", 52393: "ECDHE-ECDSA-CHACHA20-POLY1305",
    52392: "ECDHE-RSA-CHACHA20-POLY1305", 49171: "ECDHE-RSA-AES128-SHA",
    49172: "ECDHE-RSA-AES256-SHA", 156: "AES128-GCM-SHA256",
    157: "AES256-GCM-SHA384", 47: "AES128-SHA", 53: "AES256-SHA",
}
GROUPS = {23: "P-256", 24: "P-384", 25: "P-521", 29: "X25519",
          4588: "X25519MLKEM768", 25497: "X25519Kyber768Draft00", 514: "MLKEM1024"}
SIGALGS = {
    513: "rsa_pkcs1_sha1", 515: "ecdsa_sha1", 1025: "rsa_pkcs1_sha256",
    1027: "ecdsa_secp256r1_sha256", 1281: "rsa_pkcs1_sha384",
    1283: "ecdsa_secp384r1_sha384", 1537: "rsa_pkcs1_sha512",
    1539: "ecdsa_secp521r1_sha512", 2052: "rsa_pss_rsae_sha256",
    2053: "rsa_pss_rsae_sha384", 2054: "rsa_pss_rsae_sha512", 2055: "ed25519",
    2308: "mldsa44", 2309: "mldsa65", 2310: "mldsa87",
}
COMPRESSIONS = {1: "zlib", 2: "brotli", 3: "zstd"}
EXTENSIONS = {0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51,
              17513, 17613, 51764, 65037, 65281}
# key: (libcurl option name, command-line option name, value type)
OPTIONS = {
    "ciphers": ("SSL_CIPHER_LIST", "ciphers", str),
    "groups": ("SSL_EC_CURVES", "curves", str),
    "sigalgs": ("SSL_SIG_HASH_ALGS", "signature-hashes", str),
    "compression": ("SSL_CERT_COMPRESSION", "cert-compression", str),
    "grease": ("TLS_GREASE", "tls-grease", bool),
    "grease_sigalgs": ("TLS_GREASE_SIGALGS", "tls-grease-sigalgs", bool),
    "alps": ("SSL_ENABLE_ALPS", "alps", bool),
    "new_alps": ("TLS_USE_NEW_ALPS_CODEPOINT", "tls-use-new-alps-codepoint", bool),
    "sct": ("TLS_SIGNED_CERT_TIMESTAMPS", "tls-signed-cert-timestamps", bool),
    "tickets": ("SSL_ENABLE_TICKET", "tls-session-ticket", bool),
    "ech": ("ECH", "ech", str),
    "keyshares": ("TLS_KEY_SHARES_LIMIT", "tls-key-shares-limit", int),
    "settings": ("HTTP2_SETTINGS", "http2-settings", str),
    "window_update": ("HTTP2_WINDOW_UPDATE", "http2-window-update", int),
    "pseudo_order": ("HTTP2_PSEUDO_HEADERS_ORDER", "http2-pseudo-headers-order", str),
    "weight": ("STREAM_WEIGHT", "http2-stream-weight", int),
    "exclusive": ("STREAM_EXCLUSIVE", "http2-stream-exclusive", int),
    "no_priority": ("HTTP2_NO_PRIORITY", "http2-no-priority", bool),
    "header_order": ("HTTPHEADER_ORDER", "http-header-order", str),
}


class ProbeError(ValueError):
    """The observed browser cannot safely be represented by this engine."""


def _grease(n):
    return n & 0x0f0f == 0x0a0a and n >> 8 == n & 255


def _u16(data, offset=0):
    if len(data) < offset + 2:
        raise ProbeError("truncated TLS vector")
    return int.from_bytes(data[offset:offset + 2], "big")


def _vector(data, width=2):
    size = int.from_bytes(data[:width], "big")
    if len(data) < width or size != len(data) - width or size % 2:
        raise ProbeError("invalid TLS vector size")
    return [_u16(data, i) for i in range(width, len(data), 2)]


def _names(ids, table, separator=":"):
    try:
        return separator.join(table[n] for n in ids if not _grease(n))
    except KeyError as exc:
        raise ProbeError(f"unsupported protocol codepoint: {exc}") from exc


def _hello(record):
    if (len(record) < 44 or record[0] != 22 or record[5] != 1 or
            _u16(record, 3) != len(record) - 5 or
            int.from_bytes(record[6:9], "big") != len(record) - 9):
        raise ProbeError("invalid/fragmented ClientHello")
    pos = 43
    pos += 1 + record[pos]
    size = _u16(record, pos)
    ciphers = _vector(record[pos:pos + 2 + size])
    pos += 2 + size
    if pos >= len(record) or record[pos:pos + 2] != b"\x01\x00":
        raise ProbeError("unsupported TLS compression")
    pos += 2
    if _u16(record, pos) != len(record) - pos - 2:
        raise ProbeError("invalid TLS extension size")
    pos += 2
    extensions = {}
    while pos < len(record):
        kind, size = _u16(record, pos), _u16(record, pos + 2)
        pos += 4
        if pos + size > len(record) or kind in extensions:
            raise ProbeError("truncated/duplicate TLS extension")
        if not _grease(kind):
            extensions[kind] = record[pos:pos + size]
        pos += size
    return ciphers, extensions


def _oid(raw):
    result, value = [], 0
    for byte in raw:
        value = (value << 7) | (byte & 127)
        if value > 0xffffffffffffffff:
            raise ProbeError("trust-anchor component overflow")
        if not byte & 128:
            result.append(str(value))
            value = 0
    if not raw or raw[-1] & 128:
        raise ProbeError("invalid trust-anchor OID")
    return ".".join(result)


def profile_from_capture(capture):
    try:
        return _profile_from_capture(capture)
    except (KeyError, TypeError, IndexError, AttributeError, struct.error) as exc:
        raise ProbeError("malformed capture") from exc


def _profile_from_capture(capture):
    """Extract options from traffic, never by substituting a version string."""
    ciphers, ext = _hello(base64.b64decode(capture["client_hello_base64"], validate=True))
    unknown = set(ext) - EXTENSIONS
    required = {0, 5, 10, 11, 13, 16, 23, 27, 43, 45, 51, 65281}
    if unknown or not required.issubset(ext):
        raise ProbeError(f"unsupported TLS extension set: {sorted(unknown)}")
    if ext[11] != b"\x01\x00" or ext[45] != b"\x01\x01":
        raise ProbeError("unsupported EC point formats or PSK mode")
    if ext[16] != b"\x00\x0c\x02h2\x08http/1.1":
        raise ProbeError("unsupported ALPN")
    if [v for v in _vector(ext[43], 1) if not _grease(v)] != [772, 771]:
        raise ProbeError("unsupported TLS version list")
    if 17513 in ext and 17613 in ext:
        raise ProbeError("multiple ALPS codepoints")
    if any(ext[k] != b"\x00\x03\x02h2" for k in (17513, 17613) if k in ext):
        raise ProbeError("unsupported ALPS protocols")
    group_ids = [n for n in _vector(ext[10]) if not _grease(n)]
    share_data = ext[51]
    if _u16(share_data) != len(share_data) - 2:
        raise ProbeError("invalid key-share vector")
    pos, shares = 2, []
    expected_lengths = {23: 65, 24: 97, 25: 133, 29: 32, 4588: 1216}
    while pos < len(share_data):
        group, size = _u16(share_data, pos), _u16(share_data, pos + 2)
        pos += 4 + size
        if pos > len(share_data):
            raise ProbeError("truncated key share")
        if not _grease(group):
            if expected_lengths.get(group) != size:
                raise ProbeError("unsupported key share")
            shares.append(group)
    if not shares or shares != group_ids[:len(shares)]:
        raise ProbeError("non-prefix key-share order")
    sigalgs = _vector(ext[13])
    if any(_grease(n) for n in sigalgs[1:]):
        raise ProbeError("non-leading signature-algorithm GREASE")
    if any(_grease(n) for n in ciphers[1:]):
        raise ProbeError("non-leading cipher GREASE")
    headers = [[k, v] for k, v in capture["headers"] if not k.startswith(":")]
    header_dict = dict(headers)
    ua = header_dict.get("user-agent", "")
    if not re.search(r"\bEdg/\d+", ua) or "HeadlessChrome" in ua:
        raise ProbeError("capture is not a desktop Edge navigation")
    if any(k in header_dict for k in ("cookie", "authorization", "proxy-authorization")):
        raise ProbeError("unexpected credentials in isolated capture")
    if len(headers) != len(header_dict) or len(headers) > 32:
        raise ProbeError("duplicate or excessive headers")
    frames = capture["frames"]
    if len(frames) < 3 or [f["type"] for f in frames[:3]] != [
            "SETTINGS", "WINDOW_UPDATE", "HEADERS"]:
        raise ProbeError("unsupported initial HTTP/2 frames")
    if [k for k, v in capture["headers"] if k.startswith(":")].count(":method") != 1:
        raise ProbeError("invalid pseudo-header set")
    if any(f["stream_id"] != sid for f, sid in zip(frames[:3], (0, 0, 1))):
        raise ProbeError("unsupported HTTP/2 stream IDs")
    priority = frames[2]
    if priority.get("depends_on", 0) != 0:
        raise ProbeError("unsupported HTTP/2 dependency")
    settings = frames[0]["settings"]
    if len(dict(settings)) != len(settings) or any(k not in (1, 2, 3, 4, 5, 6, 8, 9) for k, v in settings):
        raise ProbeError("unsupported HTTP/2 settings")
    pseudos = {":method": "m", ":authority": "a", ":scheme": "s", ":path": "p"}
    if [k for k, v in settings] != list(dict(settings)):
        raise ProbeError("duplicate HTTP/2 settings")
    if not all(type(k) is int and type(v) is int and 0 <= v <= 0xffffffff for k, v in settings):
        raise ProbeError("invalid HTTP/2 settings values")
    profile = {
        "ciphers": _names(ciphers, CIPHERS), "groups": _names(group_ids, GROUPS),
        "sigalgs": _names(sigalgs, SIGALGS),
        "compression": _names(_vector(ext[27], 1), COMPRESSIONS, ",") if 27 in ext else "",
        "grease": any(_grease(n) for n in ciphers),
        "grease_sigalgs": any(_grease(n) for n in sigalgs),
        "alps": 17513 in ext or 17613 in ext, "new_alps": 17613 in ext,
        "sct": 18 in ext, "tickets": 35 in ext,
        "ech": "true" if 65037 in ext else "false", "keyshares": len(shares),
        "settings": ";".join(f"{k}:{v}" for k, v in settings),
        "window_update": frames[1]["window_size_increment"],
        "pseudo_order": "".join(pseudos[k] for k, v in capture["headers"] if k.startswith(":")),
        "weight": priority["weight"], "exclusive": priority["exclusive"],
        "no_priority": not priority["priority"],
        "header_order": ",".join(k for k, v in headers), "headers": headers,
        "extension_ids": sorted(ext), "trust_anchors": "",
    }
    if 51764 in ext:
        raw, anchors, ids, pos = ext[51764], [], [], 2
        if _u16(raw) != len(raw) - 2:
            raise ProbeError("invalid trust anchors")
        while pos < len(raw):
            size = raw[pos]
            pos += 1
            if pos + size > len(raw):
                raise ProbeError("truncated trust anchor")
            ids.append(raw[pos:pos + size])
            anchors.append(_oid(ids[-1]))
            pos += size
        if ids != sorted(ids):
            raise ProbeError("shuffled trust anchors need new engine support")
        profile["trust_anchors"] = ",".join(anchors)
    validate_profile(profile)
    if not all(profile[k] for k in ("ciphers", "groups", "sigalgs", "compression")):
        raise ProbeError("empty algorithm list")
    return profile


def validate_profile(profile):
    if not isinstance(profile, dict) or set(profile) != set(OPTIONS) | {
            "headers", "extension_ids", "trust_anchors"}:
        raise ProbeError("invalid cached profile fields")
    for key, (_, _, kind) in OPTIONS.items():
        value = profile[key]
        if type(value) is not kind:
            raise ProbeError(f"invalid option type: {key}")
        if kind is str and (len(value) > 16384 or any(ord(c) < 32 for c in value)):
            raise ProbeError("control character or excessive option length")
        if kind is int and not 0 <= value <= 0x7fffffff:
            raise ProbeError("option outside supported integer range")
    if not (0 <= profile["weight"] <= 256 and profile["exclusive"] in (0, 1)):
        raise ProbeError("invalid HTTP/2 priority")
    if sorted(profile["pseudo_order"]) != sorted("masp"):
        raise ProbeError("invalid pseudo-header order")
    if not isinstance(profile["extension_ids"], list) or not all(
            type(n) is int and n in EXTENSIONS for n in profile["extension_ids"]):
        raise ProbeError("unsupported cached extension")
    anchors = profile["trust_anchors"]
    if not isinstance(anchors, str) or len(anchors) > 16384 or (
            anchors and not re.fullmatch(r"\d+(?:\.\d+)*(?:,\d+(?:\.\d+)*)*", anchors)):
        raise ProbeError("invalid cached anchors")
    rows = profile["headers"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 32:
        raise ProbeError("invalid header count")
    for row in rows:
        if not isinstance(row, list) or len(row) != 2 or not all(isinstance(s, str) for s in row):
            raise ProbeError("invalid header row")
        key, value = row
        if (not re.fullmatch(r"[a-z0-9-]+", key) or key in (
                "cookie", "authorization", "proxy-authorization") or
                len(value) > 16384 or any(ord(c) < 32 or ord(c) > 126 for c in value)):
            raise ProbeError("unsafe header")
    if len(dict(rows)) != len(rows) or profile["header_order"] != ",".join(k for k, v in rows):
        raise ProbeError("invalid header ordering")
    if "HeadlessChrome" in dict(rows).get("user-agent", "") or not re.search(
            r"\bEdg/\d+", dict(rows).get("user-agent", "")):
        raise ProbeError("missing Edge identity")


def find_edge(explicit=None):
    """Use explicit path, Windows App Paths, or standard install locations."""
    if explicit is not None:
        path = Path(explicit).expanduser().resolve()
        if not path.is_file():
            raise ProbeError("specified Edge executable does not exist")
        return path
    if sys.platform != "win32":
        raise ProbeError("automatic installed-Edge discovery currently requires Windows")
    import winreg
    candidates = []
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(hive, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe",
                                    0, winreg.KEY_READ | view) as key:
                    candidates.append(Path(winreg.QueryValue(key, None).strip('"')))
            except OSError:
                pass
    for variable in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        if os.environ.get(variable):
            candidates.append(Path(os.environ[variable]) / "Microsoft/Edge/Application/msedge.exe")
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise ProbeError("local Edge installation not found")


def edge_identity(path):
    if sys.platform != "win32":
        raise ProbeError("desktop Edge capture currently requires Windows")
    version_dll = ctypes.WinDLL("version", use_last_error=True)
    version_dll.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    version_dll.GetFileVersionInfoSizeW.restype = wintypes.DWORD
    version_dll.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
    version_dll.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR,
                                         ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT)]
    size = version_dll.GetFileVersionInfoSizeW(str(path), None)
    if not 0 < size < 1024 * 1024:
        raise ProbeError("cannot read Edge file version")
    data = ctypes.create_string_buffer(size)
    pointer, length = ctypes.c_void_p(), wintypes.UINT()
    if not version_dll.GetFileVersionInfoW(str(path), 0, size, data) or not version_dll.VerQueryValueW(
            data, "\\", ctypes.byref(pointer), ctypes.byref(length)) or length.value < 52:
        raise ProbeError("invalid Edge file version")
    words = ctypes.cast(pointer, ctypes.POINTER(ctypes.c_uint32))
    if words[0] != 0xFEEF04BD:
        raise ProbeError("invalid version signature")
    version = ".".join(str(n) for n in (words[2] >> 16, words[2] & 65535,
                                        words[3] >> 16, words[3] & 65535))
    info = path.stat()
    identity = {"path": str(path), "version": version, "size": info.st_size,
                "mtime_ns": info.st_mtime_ns, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    engine = path.parent / version / "msedge.dll"
    if engine.is_file():
        identity["engine"] = [engine.stat().st_size, engine.stat().st_mtime_ns]
    return identity


def default_cache_dir():
    base = os.environ.get("LOCALAPPDATA") if sys.platform == "win32" else os.environ.get("XDG_CACHE_HOME")
    return Path(base or Path.home() / ".cache") / "curl-impersonate/edge-auto"


def _atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + secrets.token_hex(8) + ".tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, indent=2, allow_nan=False)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def select_profile(browser=None, cache_dir=None, refresh=False, timeout=12):
    """Any detection/probe/cache failure selects the built-in profile."""
    fallback = {"mode": "builtin", "target": FALLBACK, "reason": ""}
    try:
        edge = find_edge(browser)
        identity = edge_identity(edge)
        key = hashlib.sha256(json.dumps([SCHEMA, identity], sort_keys=True).encode()).hexdigest()
        directory = Path(cache_dir) if cache_dir is not None else default_cache_dir()
        cache, failure = directory / (key + ".json"), directory / (key + ".failed.json")
        now = time.time()
        if not refresh:
            try:
                if cache.stat().st_size > MAX_CACHE_BYTES:
                    raise ProbeError("oversized profile cache")
                entry = json.loads(cache.read_text(encoding="utf-8"))
                if (entry["schema"] == SCHEMA and entry["identity"] == identity and
                        0 <= now - entry["captured_at"] < MAX_AGE):
                    # Derive from evidence, never execute cached curl arguments.
                    if not isinstance(entry["samples"], list) or len(entry["samples"]) != 2:
                        raise ProbeError("invalid cached sample count")
                    profiles = [profile_from_capture(sample) for sample in entry["samples"]]
                    if len(profiles) != 2 or profiles[0] != profiles[1]:
                        raise ProbeError("inconsistent cached evidence")
                    return {"mode": "local-edge", "target": "runtime", "identity": identity,
                            "cache": str(cache), "cached": True, "profile": profiles[0]}
            except (OSError, ValueError, KeyError, TypeError, IndexError, struct.error):
                pass
            try:
                if failure.stat().st_size < 4096:
                    failed = json.loads(failure.read_text(encoding="utf-8"))
                    if 0 <= now - failed["at"] < RETRY_AFTER:
                        raise ProbeError("recent probe failed; retry later or use --edge-auto-refresh")
            except (OSError, json.JSONDecodeError, KeyError, TypeError):
                pass
        directory.mkdir(parents=True, exist_ok=True)
        lock = directory / (key + ".lock")
        try:
            lock.mkdir()
        except FileExistsError:
            if 0 <= now - lock.stat().st_mtime < max(60, timeout * 3):
                raise ProbeError("another local-Edge probe is in progress")
            # Never recursively delete a computed path, even for crash recovery.
            lock.rmdir()
            lock.mkdir()
        try:
            try:
                samples = [capture_edge(edge, timeout) for _ in range(2)]
                profiles = [profile_from_capture(sample) for sample in samples]
                if profiles[0] != profiles[1]:
                    raise ProbeError("two Edge captures disagree; using builtin rather than guessing")
                if edge_identity(edge) != identity:
                    raise ProbeError("Edge changed during capture")
                _atomic_json(cache, {"schema": SCHEMA, "identity": identity,
                                     "captured_at": now, "samples": samples})
                failure.unlink(missing_ok=True)
                return {"mode": "local-edge", "target": "runtime", "identity": identity,
                        "cache": str(cache), "cached": False, "profile": profiles[0]}
            except (OSError, ValueError, ImportError, RuntimeError, subprocess.SubprocessError) as exc:
                _atomic_json(failure, {"at": now})
                raise ProbeError(f"local capture unavailable: {type(exc).__name__}: {exc}") from exc
        finally:
            lock.rmdir()
    except (OSError, ValueError, ImportError, RuntimeError, KeyError, TypeError) as exc:
        fallback["reason"] = str(exc)
        return fallback


def capture_edge(executable, timeout=12):
    """Optional libraries are imported ONLY on a cache miss, not on fallback."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import h2.config
    import h2.connection
    import h2.events
    import h2.exceptions
    from hyperframe.frame import Frame

    if sys.platform != "win32":
        raise ProbeError("capture requires Windows desktop Edge")
    result, done, stop = [], threading.Event(), threading.Event()
    sockets, workers = [], []
    token = "/" + secrets.token_hex(20)
    with tempfile.TemporaryDirectory(prefix="curl-edge-probe-") as temporary:
        root = Path(temporary)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
                .sign(key, hashes.SHA256()))
        (root / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (root / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        spki = key.public_key().public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)
        pin = base64.b64encode(hashlib.sha256(spki).digest()).decode()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "cert.pem", root / "key.pem")
        context.set_alpn_protocols(["h2", "http/1.1"])
        context.options |= ssl.OP_NO_TICKET
        context.num_tickets = 0  # speculative preconnect must not yield a resumed sample
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        listener.settimeout(.2)
        port = listener.getsockname()[1]

        def handle(conn):
            try:
                conn.settimeout(min(timeout, 5))
                deadline, raw = time.monotonic() + min(timeout, 5), b""
                while not stop.is_set() and time.monotonic() < deadline:
                    raw = conn.recv(65536, socket.MSG_PEEK)
                    if not raw:
                        return
                    if len(raw) >= 5 and len(raw) >= 5 + _u16(raw, 3):
                        break
                    time.sleep(.01)
                packet = raw[:5 + _u16(raw, 3)]
                _hello(packet)
                with context.wrap_socket(conn, server_side=True) as tls:
                    sockets.append(tls)
                    if tls.selected_alpn_protocol() != "h2":
                        return
                    h2conn = h2.connection.H2Connection(config=h2.config.H2Configuration(
                        client_side=False, header_encoding="utf-8"))
                    h2conn.initiate_connection()
                    tls.sendall(h2conn.data_to_send())
                    buffer, preface, frames = b"", True, []
                    while not stop.is_set():
                        chunk = tls.recv(65536)
                        if not chunk:
                            return
                        buffer += chunk
                        if len(buffer) > 65536:
                            return
                        if preface and len(buffer) >= 24:
                            if buffer[:24] != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
                                return
                            buffer, preface = buffer[24:], False
                        while not preface and len(buffer) >= 9:
                            size = int.from_bytes(buffer[:3], "big")
                            if len(buffer) < size + 9:
                                break
                            frame, _ = Frame.parse_frame_header(memoryview(buffer[:9]))
                            frame.parse_body(memoryview(buffer[9:size + 9]))
                            info = {"stream_id": frame.stream_id}
                            if frame.__class__.__name__ == "SettingsFrame" and "ACK" not in frame.flags:
                                info.update(type="SETTINGS", settings=[list(row) for row in frame.settings.items()])
                            elif frame.__class__.__name__ == "WindowUpdateFrame" and frame.stream_id == 0:
                                info.update(type="WINDOW_UPDATE", window_size_increment=frame.window_increment)
                            elif frame.__class__.__name__ == "HeadersFrame":
                                priority = "PRIORITY" in frame.flags
                                info.update(type="HEADERS", priority=priority,
                                    weight=frame.stream_weight + 1 if priority else 0,
                                    exclusive=int(frame.exclusive) if priority else 0,
                                    depends_on=frame.depends_on if priority else 0)
                            if "type" in info and len(frames) < 12:
                                frames.append(info)
                            buffer = buffer[size + 9:]
                        for event in h2conn.receive_data(chunk):
                            if isinstance(event, h2.events.RequestReceived):
                                headers = dict(event.headers)
                                if headers.get(":path") != token or headers.get(":authority") != f"localhost:{port}":
                                    return
                                result.append({"client_hello_base64": base64.b64encode(packet).decode(),
                                               "headers": [list(row) for row in event.headers],
                                               "frames": frames[:3]})
                                h2conn.send_headers(event.stream_id, [(":status", "200"),
                                                     ("content-length", "0")], end_stream=True)
                                tls.sendall(h2conn.data_to_send())
                                done.set()
                                return
                        tls.sendall(h2conn.data_to_send())
            except (OSError, ValueError, IndexError, struct.error, h2.exceptions.H2Error):
                return
            finally:
                conn.close()

        def serve():
            while not stop.is_set() and len(workers) < 8:
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                sockets.append(conn)
                worker = threading.Thread(target=handle, args=(conn,), daemon=True)
                workers.append(worker)
                worker.start()

        server = threading.Thread(target=serve, daemon=True)
        server.start()
        process = None
        try:
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = 0
            # No --no-sandbox, global CA changes, existing user profile, or blanket
            # --ignore-certificate-errors. Only this probe certificate is pinned.
            command = [str(executable), "--window-position=-32000,-32000",
                "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
                "--disable-component-update", "--disable-sync", "--disable-quic", "--lang=en-US",
                "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost",
                f"--ignore-certificate-errors-spki-list={pin}",
                f"--user-data-dir={root / 'browser'}", f"https://localhost:{port}{token}"]
            process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                startupinfo=startup, creationflags=subprocess.CREATE_NO_WINDOW)
            if not done.wait(timeout):
                raise ProbeError("Edge local probe timed out")
            return result[0]
        finally:
            stop.set()
            listener.close()
            for conn in sockets:
                try:
                    conn.close()
                except OSError:
                    pass
            server.join(timeout=1)
            for worker in workers:
                worker.join(timeout=1)
            if process is not None and process.poll() is None:
                # Terminate only the PID/tree we created, never all msedge processes.
                taskkill = Path(os.environ["SystemRoot"]) / "System32/taskkill.exe"
                subprocess.run([str(taskkill), "/PID", str(process.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
                    creationflags=subprocess.CREATE_NO_WINDOW)
                process.wait(timeout=5)


def cli_arguments(selection):
    """Do not load user .curlrc implicitly; caller arguments deliberately win."""
    if selection["mode"] != "local-edge":
        return ["--disable", "--impersonate", FALLBACK, "--compressed"]
    profile = selection["profile"]
    validate_profile(profile)
    result = ["--disable", "--impersonate", FALLBACK + ":no", "--compressed",
              "--http2", "--tlsv1.2", "--tls-max", "1.3", "--tls-permute-extensions",
              "--http2-streams", "", "--split-cookies", "--form-boundary", "webkit"]
    for key, (_, flag, kind) in OPTIONS.items():
        value = profile[key]
        if kind is bool:
            result.append("--" + ("" if value else "no-") + flag)
        else:
            result.extend(["--" + flag, str(value)])
    if 51764 in profile["extension_ids"]:
        result.extend(["--tls-trust-anchors", profile["trust_anchors"]])
    for name, value in profile["headers"]:
        result.extend(["--header", f"{name}: {value}"])
    return result


class _EasyOption(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char_p), ("id", ctypes.c_int),
                ("type", ctypes.c_int), ("flags", ctypes.c_uint)]


def create_handle(library, **selection_options):
    """Return (new CURL* as int, selection); caller must curl_easy_cleanup(handle).

    This is a Python/ctypes adapter to the EXISTING DLL, not a new native
    --impersonate target. Configure URL/auth/etc only after this call returns.
    If applying a runtime option fails, discard the new handle and start a fresh
    built-in handle; no partly applied profile is ever returned.
    """
    selection = select_profile(**selection_options)
    library.curl_easy_init.argtypes = []
    library.curl_easy_init.restype = ctypes.c_void_p
    library.curl_easy_cleanup.argtypes = [ctypes.c_void_p]
    library.curl_easy_cleanup.restype = None
    library.curl_easy_impersonate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    library.curl_easy_impersonate.restype = ctypes.c_int
    library.curl_easy_setopt.argtypes = [ctypes.c_void_p, ctypes.c_int]
    library.curl_easy_setopt.restype = ctypes.c_int
    library.curl_easy_option_by_name.argtypes = [ctypes.c_char_p]
    library.curl_easy_option_by_name.restype = ctypes.POINTER(_EasyOption)
    library.curl_slist_append.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    library.curl_slist_append.restype = ctypes.c_void_p
    library.curl_slist_free_all.argtypes = [ctypes.c_void_p]
    library.curl_slist_free_all.restype = None

    def allocate():
        handle = library.curl_easy_init()
        if not handle:
            raise MemoryError("curl_easy_init failed")
        try:
            code = library.curl_easy_impersonate(handle, FALLBACK.encode(), 1)
            if code:
                raise RuntimeError(f"built-in {FALLBACK} unavailable: CURLcode {code}")
            setopt(handle, "ACCEPT_ENCODING", "")  # enable decoding, like CLI --compressed
            return handle
        except BaseException:
            library.curl_easy_cleanup(handle)
            raise

    def setopt(handle, name, value):
        option = library.curl_easy_option_by_name(name.encode())
        if not option:
            raise ProbeError(f"DLL does not support {name}")
        converted = (ctypes.c_long(value) if type(value) in (int, bool) else
                     ctypes.c_char_p(value.encode()) if isinstance(value, str) else value)
        code = library.curl_easy_setopt(handle, option.contents.id, converted)
        if code:
            raise ProbeError(f"DLL rejected {name}: CURLcode {code}")

    handle = allocate()
    if selection["mode"] != "local-edge":
        return handle, selection
    try:
        profile = selection["profile"]
        validate_profile(profile)
        setopt(handle, "HTTP_VERSION", 3)  # CURL_HTTP_VERSION_2_0
        setopt(handle, "SSLVERSION", 6 | (7 << 16))  # TLS 1.2..1.3
        setopt(handle, "SSL_PERMUTE_EXTENSIONS", True)
        setopt(handle, "HTTP2_STREAMS", "")
        setopt(handle, "ACCEPT_ENCODING", dict(profile["headers"]).get("accept-encoding", ""))
        for key, (option, _, kind) in OPTIONS.items():
            setopt(handle, option, profile[key])
        if 51764 in profile["extension_ids"]:
            setopt(handle, "TLS_TRUST_ANCHORS", profile["trust_anchors"])
        headers = None
        try:
            for name, value in profile["headers"]:
                appended = library.curl_slist_append(headers, f"{name}: {value}".encode())
                if not appended:
                    raise MemoryError("header allocation failed")
                headers = appended
            # This fork COPIES HTTPBASEHEADER, so freeing here is safe.
            setopt(handle, "HTTPBASEHEADER", ctypes.c_void_p(headers))
        finally:
            library.curl_slist_free_all(headers)
        return handle, selection
    except (ValueError, RuntimeError) as exc:
        library.curl_easy_cleanup(handle)
        selection = {"mode": "builtin", "target": FALLBACK, "reason": str(exc)}
        return allocate(), selection
    except BaseException:
        library.curl_easy_cleanup(handle)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--edge-auto-browser", type=Path)
    parser.add_argument("--edge-auto-curl", type=Path)
    parser.add_argument("--edge-auto-cache", type=Path)
    parser.add_argument("--edge-auto-refresh", action="store_true")
    parser.add_argument("--edge-auto-status", action="store_true")
    parser.add_argument("--edge-auto-timeout", type=float, default=12)
    args, curl_args = parser.parse_known_args(argv)
    if not 1 <= args.edge_auto_timeout <= 60:
        parser.error("--edge-auto-timeout must be between 1 and 60 seconds")
    selection = select_profile(browser=args.edge_auto_browser, cache_dir=args.edge_auto_cache,
                               refresh=args.edge_auto_refresh, timeout=args.edge_auto_timeout)
    diagnostic = {k: v for k, v in selection.items() if k != "profile"}
    if args.edge_auto_status:
        print(json.dumps(diagnostic, indent=2, ensure_ascii=False))
        return 0
    message = (f"local Edge {selection['identity']['version']} " +
               ("(cache)" if selection["cached"] else "(new capture)")) if selection["mode"] == "local-edge" else (
                   f"fallback {FALLBACK}: {selection['reason']}")
    print("[edge-auto] " + message, file=sys.stderr)
    binary = args.edge_auto_curl or Path(__file__).with_name(
        "curl-impersonate.exe" if sys.platform == "win32" else "curl-impersonate")
    if not binary.is_file():
        print(f"[edge-auto] curl executable not found: {binary}", file=sys.stderr)
        return 127
    try:
        return subprocess.run([str(binary.resolve()), *cli_arguments(selection), *curl_args], check=False).returncode
    except OSError as exc:
        print(f"[edge-auto] cannot launch curl: {exc}", file=sys.stderr)
        return 127


if __name__ == "__main__":
    raise SystemExit(main())
