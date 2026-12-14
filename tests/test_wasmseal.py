import json
import subprocess
import sys

from wasmseal import WasmError, audit, parse_wasm, render_text
from wasmseal.__main__ import _make_demo_wasm, _str, _uleb


def test_uleb_encoding():
    assert _uleb(0) == b"\x00"
    assert _uleb(624485) == b"\xe5\x8e&"


def test_parse_header_only():
    info = parse_wasm(b"\x00asm\x01\x00\x00\x00")
    assert info.imports == [] and info.exports == []
    assert "stripped" in " ".join(info.notes)


def test_bad_magic_raises_wasm_error():
    try:
        parse_wasm(b"NOTWASM!\x00\x00\x00")
        assert False
    except WasmError:
        pass


def test_truncated_section_raises():
    data = b"\x00asm\x01\x00\x00\x00\x02\x10\x01"  # section size 16 but no body
    try:
        parse_wasm(data)
        assert False
    except WasmError as exc:
        assert "exceeds" in str(exc)


def test_demo_module_capabilities():
    info = parse_wasm(_make_demo_wasm())
    assert len(info.imports) == 11
    assert any(e.module == "wasi_snapshot_preview1" and e.name == "fd_write" for e in info.imports)
    assert any(e.kind == "mem" for e in info.exports)
    assert info.capabilities["import_func"] == 11


def test_audit_flags_broad_wasi_and_host_exec():
    info = parse_wasm(_make_demo_wasm())
    codes = {c for _, c, _ in audit(info)}
    assert {"WS001", "WS002", "WS003"} <= codes


def test_two_formats_same_findings(tmp_path):
    target = tmp_path / "demo.wasm"
    target.write_bytes(_make_demo_wasm())
    info = parse_wasm(target.read_bytes())
    findings = audit(info)
    text = render_text(info, findings)
    for _, code, detail in findings:
        assert code in text and detail in text


def test_cli_inspect_and_gate(tmp_path):
    out = tmp_path / "demo"
    base = [sys.executable, "-m", "wasmseal", "demo", "--dir", str(out)]
    j = subprocess.run(base + ["--format", "json"], capture_output=True, text=True)
    assert j.returncode == 0
    payload = json.loads(j.stdout)
    assert payload["capabilities"]["import_func"] == 11
    assert len(payload["findings"]) >= 3
    gate = subprocess.run([sys.executable, "-m", "wasmseal", "demo", "--dir", str(out / "d2"),
                           "--format", "text", "--fail-on", "critical"], capture_output=True, text=True)
    assert gate.returncode == 1
