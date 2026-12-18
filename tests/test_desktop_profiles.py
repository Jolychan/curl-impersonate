"""Regressions anchored to independent desktop-browser wire captures."""

import base64
import importlib.util
import json
from pathlib import Path
import re

import pytest
import yaml
from th1.tls.signature import TLSClientHelloSignature

from test_impersonate import _assert_partial_tls_signature


ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "profiles/windows-20261218.json"
PROFILES = json.loads(BUNDLE.read_text(encoding="utf-8"))["data"]
spec = importlib.util.spec_from_file_location(
    "generate_fingerprints", ROOT / "scripts/generate_fingerprints.py"
)
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)


@pytest.mark.parametrize("profile", PROFILES, ids=lambda p: p["name"])
@pytest.mark.parametrize("sample", [0, 1])
def test_desktop_capture_matches_tls_profile(profile, sample):
    source = profile["source"]["samples"][sample]
    packet = base64.b64decode(source["client_hello_base64"], validate=True)
    actual = TLSClientHelloSignature.from_bytes(packet)
    signature = generator.render_signature(profile, profile["name"], 32)["signature"]
    expected = signature["tls_client_hello"]
    _assert_partial_tls_signature(
        actual, expected, profile["fingerprint"]["tls_permute_extensions"]
    )


@pytest.mark.parametrize("profile", PROFILES, ids=lambda p: p["name"])
@pytest.mark.parametrize("sample", [0, 1])
def test_desktop_capture_matches_http2_profile(profile, sample):
    capture = profile["source"]["samples"][sample]
    fp = profile["fingerprint"]
    signature = generator.render_signature(profile, profile["name"], 32)["signature"]
    frames = signature["http2"]["frames"]
    assert [frame["frame_type"] for frame in frames] == [
        frame["type"] for frame in capture["frames"]
    ]
    settings = [[item["key"], item["value"]] for item in frames[0]["settings"]]
    assert settings == capture["frames"][0]["settings"]
    assert (frames[1]["window_size_increment"] ==
            capture["frames"][1]["window_size_increment"])
    assert frames[2]["pseudo_headers"] == [
        key for key, _ in capture["headers"] if key.startswith(":")
    ]
    assert frames[2]["headers"] == [
        f"{key}: {value}" for key, value in capture["headers"]
        if not key.startswith(":")
    ]
    priority = capture["frames"][2]
    assert fp["http2_no_priority"] is not priority["priority"]
    assert fp["http2_stream_weight"] == priority["weight"]
    assert fp["http2_stream_exclusive"] == priority["exclusive"]
    assert priority["depends_on"] == 0


@pytest.mark.parametrize("profile", PROFILES, ids=lambda p: p["name"])
def test_desktop_profile_generated_artifacts(profile):
    target = profile["name"]
    signature = yaml.safe_load((ROOT / f"tests/signatures/{target}.yaml").read_text())
    assert signature == generator.render_signature(profile, target, 32)
    assert "http3" not in signature["signature"]
    assert profile["source"]["http3_captured"] is False
    for path in (f"bin/curl_{target}", f"win/bin/curl_{target}.bat"):
        assert f'--impersonate "{target}"' in (ROOT / path).read_text()
    assert (ROOT / f"bin/curl_{target}").read_bytes().startswith(b"#!/bin/sh\n")
    rows = yaml.safe_load((ROOT / "tests/targets.yaml").read_text())
    assert rows.count([f"curl_{target}", None, None, target]) == 1
    assert rows.count([
        "minicurl", {"CURL_IMPERSONATE": target}, "libcurl-impersonate", target
    ]) == 1

    # Check the actual superbuild input, not just the sibling source checkout.
    patch = (ROOT / "patches/curl.patch").read_text()
    section = re.search(
        r"^diff --git a/lib/impersonate\.c b/lib/impersonate\.c\n(.*?)(?=^diff --git |\Z)",
        patch, re.M | re.S,
    )
    assert section is not None
    exported = "\n".join(
        line[1:] for line in section[1].splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )
    assert exported.count(f'.target = "{target}"') == 1
    assert generator.render_preset(profile, target, 32) in exported


def test_desktop_profiles_keep_browser_differences():
    profiles = {profile["name"]: profile["fingerprint"] for profile in PROFILES}
    chrome, edge, firefox = (
        profiles[name] for name in ("chrome159", "edge159", "firefox162")
    )
    assert chrome["tls_trust_anchors"] and not chrome["tls_trust_anchors_permute"]
    assert edge["tls_trust_anchors"] is None
    assert chrome["tls_grease_sigalgs"] and edge["tls_grease_sigalgs"]
    assert not firefox["tls_grease"] and not firefox["tls_grease_sigalgs"]
    assert "image/jxl" in chrome["headers"]["accept"]
    assert "image/jxl" not in edge["headers"]["accept"]
    assert firefox["tls_record_size_limit"] == 16385
    assert firefox["http2_pseudo_headers_order"] == "mpas"
    assert firefox["http2_stream_weight"] == 42
    assert all("HeadlessChrome" not in fp["headers"]["user-agent"]
               for fp in profiles.values())
