#!/usr/bin/env python3
"""Drop false positives from the win32metadata Windows 8+ list using Windows header version guards.

win32metadata takes the "Minimum supported client" of the documentation page, and many old functions are
documented as "Windows 8.1 [desktop apps | UWP apps]" because they were opened to UWP then (all of
ws2_32, msi, ...). The Windows headers guard each declaration with the real desktop minimum
(#if _WIN32_WINNT >= 0x0602 ...). This script compiles one translation unit that references every listed
function twice - targeting Windows 7 (0x0601) and Windows 10 (0x0A00) - and classifies each name:
  declared for Windows 7            -> dropped (the headers offer it to Windows 7 programs)
  declared for 10 only              -> kept, confirmed by a header guard ("guard")
  not declared by the headers used  -> kept, metadata only, conservatively ("metadata")

The reference is the Windows SDK as seen by clang-cl in an MSVC developer environment (INCLUDE set by
vcvars) - Microsoft's own guards; CI runs it that way on every build (.github/workflows/tribe-windows7.yml).
The mingw-w64 mode exists only for a quick local look: mingw-w64 declares several Windows 8+ functions
without a guard (GetSystemTimePreciseAsFileTime, WaitOnAddress, ...), so its output is not used.
After filtering, every name in must-deny.txt has to survive, or the run fails (exit 3).

Usage: filter_by_headers.py --clang-cl <clang-cl.exe> [--dropped f] <metadata.tsv> > win8plus-imports.tsv
       filter_by_headers.py --mingw <mingw-w64-headers dir> --clang <clang> <metadata.tsv> > out.tsv
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile

HEADERS = """
winsock2.h ws2tcpip.h mswsock.h windows.h iphlpapi.h netioapi.h fwpmu.h msi.h msiquery.h shellapi.h shlobj.h
shlwapi.h commctrl.h winhttp.h windns.h wlanapi.h ncrypt.h bcrypt.h wincrypt.h setupapi.h cfgmgr32.h dwmapi.h
uxtheme.h d3d11.h dxgi1_3.h shellscalingapi.h userenv.h wtsapi32.h powrprof.h psapi.h dbghelp.h authz.h tdh.h
mfapi.h wincodec.h dwrite.h d2d1.h roapi.h winstring.h pathcch.h sddl.h aclapi.h lm.h winevt.h evntrace.h
winscard.h wincred.h oleacc.h uiautomation.h processthreadsapi.h synchapi.h sysinfoapi.h memoryapi.h
libloaderapi.h winternl.h ntsecapi.h wintrust.h softpub.h dpapi.h winsvc.h wtypes.h objbase.h ole2.h
""".split()

UNDECLARED = re.compile(r"use of undeclared identifier '([A-Za-z0-9_]+)'")
NTDDI = {"0x0601": "0x06010000", "0x0A00": "0x0A000000"}
HERE = os.path.dirname(os.path.abspath(__file__))


def undeclared(names, args, winnt):
    gen = tempfile.mkdtemp()
    src = os.path.join(gen, "t.cpp" if args.clang_cl else "t.c")
    with open(src, "w") as f:
        for h in HEADERS:
            f.write(f"#include <{h}>\n")
        f.write("void *refs[] = {\n")
        for n in names:
            f.write(f"  (void *)&{n},\n")
        f.write("};\n")
    defines = [f"_WIN32_WINNT={winnt}", f"WINVER={winnt}", f"NTDDI_VERSION={NTDDI[winnt]}", "UNICODE", "_UNICODE"]
    if args.clang_cl:
        # C++: several SDK headers (dwrite.h, d2d1.h, ...) are C++-only.
        cmd = [args.clang_cl, "/nologo", "/Zs", "/TP", "/W0", "/clang:-ferror-limit=0"]
        cmd += ["/D" + d for d in defines] + [src]
    else:
        with open(os.path.join(args.mingw, "crt", "_mingw.h.in")) as f:
            text = f.read().replace("@DEFAULT_MSVCRT_VERSION@", "0xE00")
        with open(os.path.join(gen, "_mingw.h"), "w") as f:
            f.write(text)
        resource = subprocess.check_output([args.clang, "-print-resource-dir"], text=True).strip()
        cmd = [args.clang, "--target=x86_64-w64-windows-gnu", "-fsyntax-only", "-ferror-limit=0", "-w", "-nostdinc",
               "-isystem", resource + "/include", "-isystem", gen, "-isystem", os.path.join(args.mingw, "crt"),
               "-isystem", os.path.join(args.mingw, "include")] + ["-D" + d for d in defines] + [src]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    out = proc.stdout + proc.stderr
    base = os.path.basename(src)
    # An error on one of our reference lines other than "undeclared" (e.g. an overloaded C++ inline) still
    # means the name is declared; an error inside a header means the header set is broken.
    other = [l for l in out.splitlines()
             if "error:" in l and "undeclared identifier" not in l and base not in l and "errors generated" not in l]
    if other:
        sys.stderr.write("header errors (fix HEADERS):\n" + "\n".join(other[:20]) + "\n")
        sys.exit(2)
    return set(UNDECLARED.findall(out))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--clang-cl")
    ap.add_argument("--mingw")
    ap.add_argument("--clang", default="clang")
    ap.add_argument("--dropped", help="write the dropped names here")
    ap.add_argument("metadata")
    args = ap.parse_args()
    if not args.clang_cl and not args.mingw:
        ap.error("--clang-cl or --mingw is required")
    rows = []
    header_line = ""
    with open(args.metadata, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#"):
                header_line = line.rstrip("\n")
                continue
            rows.append(line.rstrip("\n").split("\t"))
    names = [r[0] for r in rows]
    missing7 = undeclared(names, args, "0x0601")
    missing10 = undeclared(names, args, "0x0A00")
    if not missing10 or len(missing10) == len(names):
        sys.stderr.write("the compiler saw no declaration at all, or every one: headers not found?\n")
        sys.exit(2)
    source = "clang-cl + Windows SDK (INCLUDE)" if args.clang_cl else "mingw-w64 headers (NOT authoritative)"
    print(header_line + f" Filtered by filter_by_headers.py with {source}: a name the headers declare for"
          " _WIN32_WINNT=0x0601 is dropped. Fourth column: guard = confirmed by a header guard,"
          " metadata = no header declares it (kept conservatively).")
    kept = 0
    dropped_rows = []
    for r in rows:
        if r[0] not in missing7:
            dropped_rows.append("\t".join(r[:3]))
            continue
        kept += 1
        print("\t".join(r[:3] + ["metadata" if r[0] in missing10 else "guard"]))
    sys.stderr.write(f"kept {kept}, dropped {len(dropped_rows)}\n")
    if args.dropped:
        with open(args.dropped, "w", encoding="utf-8") as f:
            f.write("\n".join(dropped_rows) + "\n")
    with open(os.path.join(HERE, "..", "must-deny.txt"), encoding="utf-8") as f:
        must = [l.split("#")[0].strip() for l in f]
    lost = [n for n in must if n and n in names and n not in missing7]
    missing_from_meta = [n for n in must if n and n not in names]
    if missing_from_meta:
        sys.stderr.write("must-deny names absent from the metadata list (add them to win8plus-extra.tsv): "
                         + ", ".join(missing_from_meta) + "\n")
    if lost:
        sys.stderr.write("the headers declare known Windows 8+ functions for Windows 7 - filter not trusted: "
                         + ", ".join(lost) + "\n")
        sys.exit(3)


if __name__ == "__main__":
    main()
