"""wasmseal - WebAssembly capability seal: parse imports/exports from raw WASM.

Hand-written binary parser (zero dependencies): reads the 8-byte header, iterates
top-level sections, decodes LEB128, and extracts import/export entries with their
module/name/kind. Reports capability surface: how many external functions/memories
a module can reach, flags broad WASI imports and writable memory exports.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


MAGIC = b"\x00asm"
KIND_NAMES = {0x00: "func", 0x01: "table", 0x02: "mem", 0x03: "global"}


class WasmError(ValueError):
    """Raised for malformed WASM binary."""


@dataclass(frozen=True)
class Entry:
    module: str
    name: str
    kind: str
    detail: str = ""

    def as_dict(self) -> dict:
        return {"module": self.module, "name": self.name, "kind": self.kind, "detail": self.detail}


@dataclass
class ModuleInfo:
    imports: list[Entry] = field(default_factory=list)
    exports: list[Entry] = field(default_factory=list)
    sections: list[tuple[int, int]] = field(default_factory=list)  # (id, size)
    notes: list[str] = field(default_factory=list)

    @property
    def capabilities(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for e in self.imports:
            out[f"import_{e.kind}"] = out.get(f"import_{e.kind}", 0) + 1
        for e in self.exports:
            out[f"export_{e.kind}"] = out.get(f"export_{e.kind}", 0) + 1
        return out

    def as_dict(self) -> dict:
        return {
            "imports": [e.as_dict() for e in self.imports],
            "exports": [e.as_dict() for e in self.exports],
            "sections": [{"id": s, "size": z} for s, z in self.sections],
            "capabilities": self.capabilities,
            "notes": self.notes,
        }


def _uleb(data: bytes, pos: int) -> tuple[int, int]:
    """Unsigned LEB128 decode with an explicit 64-bit cap (no runaway loop)."""
    result = 0
    shift = 0
    while pos < len(data) and shift < 64:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if b < 0x80:
            return result, pos
        shift += 7
    raise WasmError("unterminated LEB128 or value too large")


def _name(data: bytes, pos: int) -> tuple[str, int]:
    length, pos = _uleb(data, pos)
    if pos + length > len(data):
        raise WasmError("string exceeds section bounds")
    raw = data[pos:pos + length]
    pos += length
    try:
        return raw.decode("utf-8"), pos
    except UnicodeDecodeError as exc:
        raise WasmError(f"invalid UTF-8 in name: {exc}") from exc


def parse_wasm(data: bytes) -> ModuleInfo:
    """Parse a WASM module's import/export sections. Bounds-checked throughout."""
    if len(data) < 8 or data[:4] != MAGIC:
        raise WasmError("not a WASM module (bad magic)")
    version = int.from_bytes(data[4:8], "little")
    if version != 1:
        raise WasmError(f"unsupported WASM version {version}")
    info = ModuleInfo()
    pos = 8
    while pos < len(data):
        sec_id = data[pos]
        pos += 1
        size, pos = _uleb(data, pos)
        if pos + size > len(data):
            raise WasmError(f"section {sec_id} size {size} exceeds module")
        end = pos + size
        if sec_id == 2:  # import section
            count, p = _uleb(data, pos)
            for _ in range(count):
                module, p = _name(data, p)
                name, p = _name(data, p)
                if p >= end:
                    raise WasmError("truncated import kind")
                kind_id = data[p]
                p += 1
                detail = ""
                if kind_id == 0x00:
                    _, p = _uleb(data, p)  # type index
                elif kind_id == 0x01:
                    p += 1  # elem kind byte
                    _, p = _uleb(data, p)  # table limitsmin
                    _, p = _uleb(data, p)  # table max (coarse; accept)
                elif kind_id == 0x02:
                    flags = data[p] if p < end else 0
                    p += 1
                    _, p = _uleb(data, p)  # min pages
                    if flags & 0x01:
                        _, p = _uleb(data, p)
                    detail = "memory"
                elif kind_id == 0x03:
                    p += 2  # valtype + mutability
                else:
                    raise WasmError(f"unknown import kind 0x{kind_id:02X}")
                info.imports.append(Entry(module, name, KIND_NAMES.get(kind_id, f"0x{kind_id:02X}"), detail))
        elif sec_id == 7:  # export section
            count, p = _uleb(data, pos)
            for _ in range(count):
                name, p = _name(data, p)
                if p >= end:
                    raise WasmError("truncated export kind")
                kind_id = data[p]
                p += 1
                _, p = _uleb(data, p)  # index
                info.exports.append(Entry("", name, KIND_NAMES.get(kind_id, f"0x{kind_id:02X}")))
        info.sections.append((sec_id, size))
        pos = end
    if not info.imports and not info.exports:
        info.notes.append("no import/export sections found; module may be minimal or sections stripped")
    else:
        info.notes.append("capabilities are declared surface; runtime behavior is not analyzed")
    return info


def audit(info: ModuleInfo) -> list[tuple[str, str, str]]:
    """Return (severity, code, detail) findings on the capability surface."""
    out: list[tuple[str, str, str]] = []
    wasi = [e for e in info.imports if e.module.startswith("wasi")]
    if len(wasi) >= 10:
        out.append(("high", "WS001", f"broad WASI surface: {len(wasi)} imports"))
    if any(e.kind == "mem" for e in info.exports):
        out.append(("high", "WS002", "memory exported (writable state reachable by host)"))
    if any(e.module in ("env", "host") and e.name in ("system", "exec", "spawn") for e in info.imports):
        out.append(("critical", "WS003", "host process execution import"))
    if any(e.name in ("fd_write", "proc_exit") for e in info.imports):
        out.append(("medium", "WS004", "WASI I/O or process-exit capability"))
    return out


def render_text(info: ModuleInfo, findings: list[tuple[str, str, str]]) -> str:
    lines = ["wasmseal report",
             f"  sections    : {len(info.sections)}",
             f"  imports     : {len(info.imports)}  {info.capabilities}",
             f"  exports     : {len(info.exports)}",
             f"  findings    : {len(findings)}"]
    for e in info.imports:
        lines.append(f"  [import] {e.module}.{e.name} ({e.kind}){(' ' + e.detail) if e.detail else ''}")
    for e in info.exports:
        lines.append(f"  [export] {e.name} ({e.kind})")
    for sev, code, detail in findings:
        lines.append(f"  [{sev:<8}] {code} {detail}")
    for n in info.notes:
        lines.append(f"  note: {n}")
    return "\n".join(lines)
