"""CLI for wasmseal."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import WasmError, audit, parse_wasm, render_text


def _uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _str(s: str) -> bytes:
    raw = s.encode("utf-8")
    return _uleb(len(raw)) + raw


def _make_demo_wasm() -> bytes:
    """Hand-build a minimal WASM module with a broad WASI import surface."""
    imports = []
    for name in ("fd_write", "fd_read", "proc_exit", "environ_get", "args_get",
                 "clock_time_get", "random_get", "path_open", "fd_close", "fd_seek"):
        imports.append(_str("wasi_snapshot_preview1") + _str(name) + b"\x00" + _uleb(0))
    imports.append(_str("env") + _str("system") + b"\x00" + _uleb(0))
    imp_body = _uleb(len(imports)) + b"".join(imports)
    imp_sec = b"\x02" + _uleb(len(imp_body)) + imp_body
    exp_body = _uleb(2) + _str("memory") + b"\x02" + _uleb(0) + _str("run") + b"\x00" + _uleb(0)
    exp_sec = b"\x07" + _uleb(len(exp_body)) + exp_body
    return b"\x00asm\x01\x00\x00\x00" + imp_sec + exp_sec


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="wasmseal", description="WebAssembly capability audit")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("inspect")
    s.add_argument("file")
    s.add_argument("--format", choices=("text", "json"), default="text")
    s.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"), default="none")
    d = sub.add_parser("demo")
    d.add_argument("--dir", required=True)
    d.add_argument("--format", choices=("text", "json"), default="text")
    d.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"), default="none")
    args = p.parse_args(argv)

    if args.cmd == "demo":
        os.makedirs(args.dir, exist_ok=True)
        target = os.path.join(args.dir, "demo.wasm")
        with open(target, "wb") as fh:
            fh.write(_make_demo_wasm())
        args.file = target

    try:
        with open(args.file, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        info = parse_wasm(data)
    except WasmError as exc:
        print(f"wasmseal: invalid module: {exc}", file=sys.stderr)
        return 2
    findings = audit(info)

    if args.format == "json":
        payload = info.as_dict()
        payload["findings"] = [{"severity": s, "code": c, "detail": d} for s, c, d in findings]
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(render_text(info, findings))

    if getattr(args, "fail_on", "none") != "none":
        rank = ("critical", "high", "medium", "low")
        threshold = rank.index(args.fail_on)
        if any(rank.index(s) <= threshold for s, _, _ in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
