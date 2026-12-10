#!/usr/bin/env python3
"""Fail if any shipped PE binary cannot load on Windows 7 SP1 x64.

Checks every *.exe and *.dll under the given directories:
  1. the PE subsystem version is at most 6.1 (a higher value makes the Windows 7 loader refuse the file);
  2. every DLL in the static import table exists on Windows 7 SP1 (win7-system-dlls.txt) or ships in the
     bundle itself (app-local MSVC/UCRT runtime, Qt, OpenSSL, tunnel.dll, ...);
  3. no function imported from a system DLL is a Windows 8+ API (win8plus-imports.tsv, generated from
     Microsoft win32metadata, plus win8plus-extra.tsv); functions Windows 7 gets from a named update
     (win7-update-exports.tsv) pass and are listed as installer requirements;
  4. every function imported from a bundled DLL is exported by that DLL;
  5. a Go binary (Go 1.21+) was built by go-legacy-win7: stock Go resolves its Windows 8+/10 functions
     (bcryptprimitives!ProcessPrng and others) at run time through LoadLibrary, which no import table
     shows, and Go 1.21+ requires Windows 10. go-legacy-win7 keeps the RtlGenRandom (advapi32
     SystemFunction036) fallback, so its runtime carries that name and stock Go's does not.
Delay-load imports get the same checks but only warn: they fail at the call, not at load.

--deny is the header-filtered list that tools/filter_by_headers.py writes (CI generates it on the runner
from win8plus-metadata.tsv); win8plus-extra.tsv is always added.

Usage: check_win7_imports.py --deny win8plus-imports.tsv [--json report.json] <dir> [<dir> ...]
Exit 0 = every binary loads on Windows 7 SP1 as far as the import tables can tell; 1 = violations.
"""
import argparse
import json
import os
import re
import sys

import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_SUBSYSTEM = (6, 1)


def _read_tsv(name, cols):
    out = {}
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            out[parts[0]] = parts[1:cols]
    return out


def _read_list(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return {l.strip().lower() for l in f if l.strip() and not l.startswith("#")}


def load_rules(deny_path):
    deny = _read_tsv(os.path.abspath(deny_path), 3)
    if len(deny) < 100:
        raise SystemExit(f"{deny_path}: only {len(deny)} names - not a generated deny list")
    deny.update(_read_tsv("win8plus-extra.tsv", 3))
    updates = _read_tsv("win7-update-exports.tsv", 3)
    system = _read_list("win7-system-dlls.txt")
    return deny, updates, system


def pe_files(roots):
    for root in roots:
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                if name.lower().endswith((".exe", ".dll")):
                    yield os.path.join(dirpath, name)


def exports_of(path, cache):
    if path not in cache:
        names = set()
        try:
            pe = pefile.PE(path, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if sym.name:
                        names.add(sym.name.decode("ascii", "replace"))
            pe.close()
        except pefile.PEFormatError:
            pass
        cache[path] = names
    return cache[path]


GO_BUILDINFO = b"\xff Go buildinf:"


def go_version(data):
    """The Go toolchain version from the build info blob, or None for a non-Go binary."""
    i = data.find(GO_BUILDINFO)
    if i < 0 or len(data) < i + 33:
        return None
    flags = data[i + 15]
    if not flags & 2:
        return "go(pre-1.18)"
    pos, length, shift = i + 32, 0, 0
    while True:
        b = data[pos]
        pos += 1
        length |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            break
    return data[pos:pos + length].decode("ascii", "replace")


def go_needs_legacy(version):
    m = re.match(r"go(\d+)\.(\d+)", version)
    return not m or (int(m.group(1)), int(m.group(2))) >= (1, 21)


def check(roots, deny_path):
    deny, updates, system = load_rules(deny_path)
    files = sorted(set(pe_files(roots)))
    bundled = {}
    for p in files:
        bundled.setdefault(os.path.basename(p).lower(), p)
    export_cache = {}
    report = {"files": {}, "errors": [], "warnings": [], "requires_updates": {}}

    def problem(kind, rel, msg, delay):
        entry = f"{rel}: {msg}" + (" (delay-load)" if delay else "")
        (report["warnings"] if delay or kind == "warn" else report["errors"]).append(entry)

    for path in files:
        rel = os.path.relpath(path, os.path.commonpath(roots) if len(roots) > 1 else roots[0])
        try:
            pe = pefile.PE(path, fast_load=True)
        except pefile.PEFormatError as e:
            report["warnings"].append(f"{rel}: not a PE file ({e})")
            continue
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
        ])
        oh = pe.OPTIONAL_HEADER
        subsystem = (oh.MajorSubsystemVersion, oh.MinorSubsystemVersion)
        machine = pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
        info = {"machine": machine, "subsystem_version": "%d.%d" % subsystem, "imports": {}}
        if subsystem > MAX_SUBSYSTEM:
            problem("error", rel, "subsystem version %d.%d > 6.1: the Windows 7 loader refuses it" % subsystem, False)

        tables = [(e, False) for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])]
        tables += [(e, True) for e in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", [])]
        for entry, delay in tables:
            dll = entry.dll.decode("ascii", "replace")
            low = dll.lower()
            funcs = [imp.name.decode("ascii", "replace") if imp.name else "#%d" % imp.ordinal for imp in entry.imports]
            info["imports"][dll + (" [delay]" if delay else "")] = funcs
            if low in bundled:
                exported = exports_of(bundled[low], export_cache)
                for fn in funcs:
                    if not fn.startswith("#") and exported and fn not in exported:
                        problem("error", rel, f"{dll}!{fn} is not exported by the bundled {dll}", delay)
                continue
            if low.startswith("api-ms-win-crt-") or low in ("ucrtbase.dll", "vcruntime140.dll", "vcruntime140_1.dll") or low.startswith("msvcp140"):
                problem("error", rel, f"imports {dll}, which Windows 7 lacks without KB2999226 and the bundle does not ship", delay)
                continue
            if low not in system:
                problem("error", rel, f"imports {dll}, which is not a Windows 7 SP1 system DLL and is not in the bundle", delay)
                continue
            for fn in funcs:
                if fn in updates:
                    report["requires_updates"].setdefault(updates[fn][0], set()).add(f"{rel}: {dll}!{fn}")
                elif fn in deny:
                    first = deny[fn][0]
                    problem("error", rel, f"{dll}!{fn} needs {first}", delay)
        with open(path, "rb") as f:
            data = f.read()
        gv = go_version(data)
        if gv:
            info["go"] = gv
            if go_needs_legacy(gv) and b"SystemFunction036" not in data:
                problem("error", rel, f"built by stock Go ({gv}): its runtime needs Windows 10 - rebuild with go-legacy-win7", False)
        report["files"][rel] = info
        pe.close()
    report["requires_updates"] = {k: sorted(v) for k, v in report["requires_updates"].items()}
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", help="write the full report (every import of every file) here")
    ap.add_argument("--deny", required=True, help="header-filtered Windows 8+ list (tools/filter_by_headers.py)")
    ap.add_argument("dirs", nargs="+")
    args = ap.parse_args()
    roots = [os.path.abspath(d) for d in args.dirs]
    report = check(roots, args.deny)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=1, sort_keys=True)
    print(f"Checked {len(report['files'])} PE files for Windows 7 SP1 x64")
    for upd, users in report["requires_updates"].items():
        print(f"REQUIRES {upd}: {len(users)} import(s), e.g. {users[0]}")
    for w in report["warnings"]:
        print("WARN  " + w)
    for e in report["errors"]:
        print("ERROR " + e)
    if report["errors"]:
        print(f"FAILED: {len(report['errors'])} import(s) that Windows 7 SP1 cannot load")
        return 1
    print("OK: no Windows 8+ imports")
    return 0


if __name__ == "__main__":
    sys.exit(main())
