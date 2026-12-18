"""Auto-Edge discovery/cache/fallback regressions and installed-build checks."""

import asyncio
import base64
import copy
import ctypes
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import time

import pytest
from th1.http2.parser import parse_nghttpd_log
from th1.http2.signature import HTTP2Signature
from th1.tls.signature import TLSClientHelloSignature

from test_impersonate import _assert_partial_tls_signature, _read_proc_output, nghttpd

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("curl_edge_auto", ROOT / "scripts/curl_edge_auto.py")
auto = importlib.util.module_from_spec(spec)
spec.loader.exec_module(auto)
BUNDLE = json.loads((ROOT / "profiles/windows-20261218.json").read_text())
EDGE = next(p for p in BUNDLE["data"] if p["name"] == "edge159")


@pytest.fixture
def capture():
    return copy.deepcopy(EDGE["source"]["samples"][0])


@pytest.fixture
def discovery(monkeypatch, tmp_path, capture):
    identity = {"path": "C:/Edge/msedge.exe", "version": "159.1.2.3", "sha256": "test"}
    calls = []
    monkeypatch.setattr(auto, "find_edge", lambda path=None: Path(identity["path"]))
    monkeypatch.setattr(auto, "edge_identity", lambda path: copy.deepcopy(identity))

    def probe(path, timeout):
        calls.append(str(path))
        return copy.deepcopy(capture)

    monkeypatch.setattr(auto, "capture_edge", probe)
    return identity, calls, tmp_path


def test_derive_from_wire_not_version(capture):
    profile = auto.profile_from_capture(capture)
    fp = EDGE["fingerprint"]
    assert profile["settings"] == fp["http2_settings"]
    assert profile["groups"] == ":".join(fp["tls_supported_groups"])
    assert profile["sigalgs"] == ":".join(fp["tls_signature_hashes"])
    assert profile["headers"] == [[k, v] for k, v in fp["headers"].items()]
    assert profile["weight"] == 256 and profile["exclusive"] == 1
    assert profile["trust_anchors"] == ""
    second = auto.profile_from_capture(EDGE["source"]["samples"][1])
    assert profile == second  # randomized GREASE and extension order don't leak


@pytest.mark.parametrize("mutation", ["headless", "cookie", "duplicate", "alpn", "unknown", "psk", "truncated", "priority"])
def test_unsupported_capture_is_not_mislabeled(capture, mutation):
    if mutation == "headless":
        next(row for row in capture["headers"] if row[0] == "user-agent")[1] += " HeadlessChrome"
    elif mutation == "cookie":
        capture["headers"].append(["cookie", "secret"])
    elif mutation == "duplicate":
        capture["headers"].append(["accept", "extra"])
    elif mutation == "priority":
        capture["frames"][2]["depends_on"] = 3
    else:
        raw = bytearray(base64.b64decode(capture["client_hello_base64"]))
        if mutation == "truncated":
            raw = raw[:-1]
        else:
            old = b"\x00\x10\x00\x0e"  # ALPN extension header
            new = {"unknown": b"\x12\x34\x00\x0e", "psk": b"\x00\x29\x00\x0e",
                   "alpn": b"\x00\x10\x00\x0d"}[mutation]
            assert raw.count(old) == 1
            raw = raw.replace(old, new)
        capture["client_hello_base64"] = base64.b64encode(raw).decode()
    with pytest.raises((auto.ProbeError, ValueError)):
        auto.profile_from_capture(capture)


def test_cache_hit_needs_neither_browser_launch_nor_optional_dependencies(discovery, monkeypatch):
    identity, calls, directory = discovery
    first = auto.select_profile(cache_dir=directory)
    assert first["mode"] == "local-edge" and not first["cached"]
    assert len(calls) == 2
    monkeypatch.setattr(auto, "capture_edge", lambda *a: pytest.fail("must use cache"))
    second = auto.select_profile(cache_dir=directory)
    assert second["cached"] and first["profile"] == second["profile"]


def test_upgrade_refresh_and_expiry_invalidate_cache(discovery):
    identity, calls, directory = discovery
    auto.select_profile(cache_dir=directory)
    identity["version"] = "160.0.0.1"
    changed = auto.select_profile(cache_dir=directory)
    assert changed["mode"] == "local-edge" and not changed["cached"]
    assert len(calls) == 4
    auto.select_profile(cache_dir=directory, refresh=True)
    assert len(calls) == 6
    path = Path(changed["cache"])
    entry = json.loads(path.read_text())
    entry["captured_at"] = time.time() - auto.MAX_AGE - 1
    path.write_text(json.dumps(entry))
    assert not auto.select_profile(cache_dir=directory)["cached"]
    assert len(calls) == 8


@pytest.mark.parametrize("corruption", ["json", "oversized", "evidence", "schema"])
def test_corrupt_cache_is_reprobed(discovery, corruption):
    identity, calls, directory = discovery
    first = auto.select_profile(cache_dir=directory)
    path = Path(first["cache"])
    entry = json.loads(path.read_text())
    if corruption == "json":
        path.write_text("{")
    elif corruption == "oversized":
        path.write_text(" " * (auto.MAX_CACHE_BYTES + 1))
    else:
        if corruption == "schema":
            entry["schema"] = -1
        else:
            entry["samples"] = []
        path.write_text(json.dumps(entry))
    assert auto.select_profile(cache_dir=directory)["mode"] == "local-edge"
    assert len(calls) == 4


@pytest.mark.parametrize("error", [ImportError("h2"), OSError("browser failure"), auto.ProbeError("new extension")])
def test_probe_failure_falls_back_and_cools_down(discovery, monkeypatch, error):
    identity, calls, directory = discovery

    def fail(*args):
        calls.append("failure")
        raise error

    monkeypatch.setattr(auto, "capture_edge", fail)
    result = auto.select_profile(cache_dir=directory)
    assert result["mode"] == "builtin" and result["target"] == "edge159"
    assert "unavailable" in result["reason"]
    result = auto.select_profile(cache_dir=directory)
    assert "recent probe failed" in result["reason"]
    assert len(calls) == 1
    auto.select_profile(cache_dir=directory, refresh=True)
    assert len(calls) == 2


def test_missing_edge_falls_back_without_cache_write(monkeypatch, tmp_path):
    def missing(path):
        raise auto.ProbeError("Edge not installed")

    monkeypatch.setattr(auto, "find_edge", missing)
    result = auto.select_profile(cache_dir=tmp_path)
    assert result == {"mode": "builtin", "target": "edge159", "reason": "Edge not installed"}
    assert list(tmp_path.iterdir()) == []


def test_concurrent_probe_does_not_launch_another_browser(discovery):
    identity, calls, directory = discovery
    result = auto.select_profile(cache_dir=directory)
    lock = Path(result["cache"]).with_suffix(".lock")
    lock.mkdir()
    result = auto.select_profile(cache_dir=directory, refresh=True)
    assert result["mode"] == "builtin" and "in progress" in result["reason"]
    assert len(calls) == 2


def test_two_disagreeing_captures_fall_back(discovery, monkeypatch, capture):
    identity, calls, directory = discovery
    sequence = [copy.deepcopy(capture), copy.deepcopy(capture)]
    sequence[1]["headers"].append(["x-extra", "different"])
    monkeypatch.setattr(auto, "capture_edge", lambda *args: sequence.pop(0))
    assert auto.select_profile(cache_dir=directory)["mode"] == "builtin"


def test_cli_preserves_arguments_and_request_exit_code(monkeypatch, tmp_path, capture):
    selected = {"mode": "local-edge", "profile": auto.profile_from_capture(capture),
                "identity": {"version": "159.test"}, "cached": True}
    monkeypatch.setattr(auto, "select_profile", lambda **kw: selected)
    binary = tmp_path / "path with spaces" / "curl-impersonate"
    binary.parent.mkdir()
    binary.touch()
    commands = []

    def run(args, **kw):
        commands.append((args, kw))
        return subprocess.CompletedProcess(args, 22)

    monkeypatch.setattr(auto.subprocess, "run", run)
    assert auto.main(["--edge-auto-curl", str(binary), "-H", "X-Test: a & b", "https://example.test/"]) == 22
    args, kw = commands[0]
    assert args[-3:] == ["-H", "X-Test: a & b", "https://example.test/"]
    assert "shell" not in kw
    assert args[1:4] == ["--disable", "--impersonate", "edge159:no"]
    assert "--tls-trust-anchors" not in args  # absent != empty extension


def test_cli_status_does_not_issue_request(monkeypatch, capsys):
    monkeypatch.setattr(auto, "select_profile", lambda **kw: {"mode": "builtin", "target": "edge159", "reason": "missing"})
    monkeypatch.setattr(auto.subprocess, "run", lambda *a, **k: pytest.fail("no request expected"))
    assert auto.main(["--edge-auto-status"]) == 0
    assert json.loads(capsys.readouterr().out)["mode"] == "builtin"


@pytest.fixture
def runtime_selection(capture):
    return {"mode": "local-edge", "profile": auto.profile_from_capture(capture),
            "identity": {"version": "159.fixture"}, "cached": True}


def installed_binary(pytestconfig):
    prefix = Path(pytestconfig.getoption("install_dir"))
    binary = prefix / "bin" / ("curl-impersonate.exe" if auto.sys.platform == "win32" else "curl-impersonate")
    if not binary.is_file():
        pytest.skip("installed build not supplied")
    return binary.resolve()


def test_runtime_cli_real_tls(pytestconfig, runtime_selection):
    binary = installed_binary(pytestconfig)
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(8)
        port = server.getsockname()[1]
        command = [str(binary), *auto.cli_arguments(runtime_selection), "--noproxy", "*",
                   "--resolve", f"fingerprint.test:{port}:127.0.0.1", "--max-time", "8",
                   f"https://fingerprint.test:{port}/"]
        with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
            try:
                connection, _ = server.accept()
                with connection, connection.makefile("rb") as stream:
                    header = stream.read(5)
                    body = stream.read(int.from_bytes(header[3:5], "big"))
            finally:
                process.kill()
                _, stderr = process.communicate(timeout=5)
    actual = TLSClientHelloSignature.from_bytes(header + body)
    _assert_partial_tls_signature(actual, EDGE["signature"]["tls_client_hello"], True)


@pytest.mark.asyncio
async def test_runtime_cli_real_http2(pytestconfig, runtime_selection, nghttpd):
    binary = installed_binary(pytestconfig)
    process = await asyncio.create_subprocess_exec(
        str(binary), *auto.cli_arguments(runtime_selection), "--noproxy", "*", "-k",
        "--max-time", "8", "https://localhost:8443", stdout=subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE,
    )
    _, stderr = await process.communicate()
    assert process.returncode == 0, stderr
    actual = parse_nghttpd_log(await _read_proc_output(nghttpd, timeout=1))
    import yaml
    signature = yaml.safe_load((ROOT / "tests/signatures/edge159.yaml").read_text())
    expected = HTTP2Signature.from_dict(signature["signature"]["http2"])
    equal, reason = actual.equals(expected)
    assert equal, reason


def installed_library(pytestconfig):
    prefix = installed_binary(pytestconfig).parent.parent
    matches = [p for pattern in ("lib/libcurl-impersonate.so*", "lib/libcurl-impersonate.dylib*",
                                  "lib/libcurl-impersonate*.dll") for p in prefix.glob(pattern)]
    if not matches:
        pytest.skip("installed shared library not supplied")
    return ctypes.CDLL(str(matches[0].resolve()))


def library_option(library, handle, name, value):
    option = library.curl_easy_option_by_name(name.encode())
    assert option, name
    argument = ctypes.c_char_p(value.encode()) if isinstance(value, str) else (
        ctypes.c_long(value) if type(value) is int else value)
    code = library.curl_easy_setopt(handle, option.contents.id, argument)
    assert code == 0, (name, code)


def test_runtime_dll_real_tls(pytestconfig, monkeypatch, runtime_selection):
    library = installed_library(pytestconfig)
    monkeypatch.setattr(auto, "select_profile", lambda **kw: runtime_selection)
    handle, selected = auto.create_handle(library)
    assert selected["mode"] == "local-edge", selected
    library.curl_easy_perform.argtypes = [ctypes.c_void_p]
    library.curl_easy_perform.restype = ctypes.c_int
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(8)
        port = server.getsockname()[1]
        # localhost preserves SNI but needs no CURLOPT_RESOLVE/slists.
        library_option(library, handle, "URL", f"https://localhost:{port}/")
        library_option(library, handle, "NOPROXY", "*")
        library_option(library, handle, "TIMEOUT", 8)
        import concurrent.futures
        try:
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                request = pool.submit(library.curl_easy_perform, handle)
                connection, _ = server.accept()
                with connection, connection.makefile("rb") as stream:
                    header = stream.read(5)
                    body = stream.read(int.from_bytes(header[3:5], "big"))
                assert request.result(timeout=10) != 0  # server closes before handshake
        finally:
            library.curl_easy_cleanup(handle)
    _assert_partial_tls_signature(TLSClientHelloSignature.from_bytes(header + body),
                                  EDGE["signature"]["tls_client_hello"], True)


@pytest.mark.asyncio
async def test_runtime_dll_real_http2(pytestconfig, monkeypatch, runtime_selection, nghttpd):
    library = installed_library(pytestconfig)
    monkeypatch.setattr(auto, "select_profile", lambda **kw: runtime_selection)
    handle, selected = auto.create_handle(library)
    assert selected["mode"] == "local-edge", selected
    library.curl_easy_perform.argtypes = [ctypes.c_void_p]
    library.curl_easy_perform.restype = ctypes.c_int
    library_option(library, handle, "URL", "https://localhost:8443/")
    library_option(library, handle, "NOPROXY", "*")
    library_option(library, handle, "SSL_VERIFYPEER", 0)
    library_option(library, handle, "SSL_VERIFYHOST", 0)
    library_option(library, handle, "TIMEOUT", 8)
    callback_type = ctypes.CFUNCTYPE(ctypes.c_size_t, ctypes.c_void_p,
                                    ctypes.c_size_t, ctypes.c_size_t, ctypes.c_void_p)
    callback = callback_type(lambda ptr, size, count, user: size * count)
    library_option(library, handle, "WRITEFUNCTION", ctypes.cast(callback, ctypes.c_void_p))
    try:
        assert await asyncio.to_thread(library.curl_easy_perform, handle) == 0
    finally:
        library.curl_easy_cleanup(handle)
    actual = parse_nghttpd_log(await _read_proc_output(nghttpd, timeout=1))
    import yaml
    signature = yaml.safe_load((ROOT / "tests/signatures/edge159.yaml").read_text())
    equal, reason = actual.equals(HTTP2Signature.from_dict(signature["signature"]["http2"]))
    assert equal, reason


def test_runtime_dll_invalid_options_return_fresh_fallback(pytestconfig, monkeypatch, runtime_selection):
    library = installed_library(pytestconfig)
    changed = copy.deepcopy(runtime_selection)
    changed["profile"]["keyshares"] = -1
    monkeypatch.setattr(auto, "select_profile", lambda **kw: changed)
    handle, result = auto.create_handle(library)
    try:
        assert result["mode"] == "builtin" and result["target"] == "edge159"
    finally:
        library.curl_easy_cleanup(handle)


@pytest.mark.parametrize("bad", [None, [], {}, {"client_hello_base64": 17},
                                 {"client_hello_base64": "not-base64"}])
def test_malformed_capture_raises_probe_error(bad):
    with pytest.raises((auto.ProbeError, ValueError)):
        auto.profile_from_capture(bad)


def test_browser_update_during_capture_falls_back(discovery, monkeypatch, capture):
    identity, calls, directory = discovery

    def change(*args):
        identity["version"] = "161.0.0.1"
        return copy.deepcopy(capture)

    monkeypatch.setattr(auto, "capture_edge", change)
    result = auto.select_profile(cache_dir=directory)
    assert result["mode"] == "builtin" and "changed during capture" in result["reason"]
