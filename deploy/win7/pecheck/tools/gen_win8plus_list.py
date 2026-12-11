#!/usr/bin/env python3
"""Generate win8plus-imports.tsv: Win32 functions that a binary for Windows 7 SP1 must not import.

Two Microsoft sources, both pinned:
  1. win32metadata as JSON (marlersoft/win32json): every function with "DllImport" and "Platform" (the
     SupportedOSPlatform attribute). It takes the FIRST "Minimum supported client" of the docs page, and many
     old functions read "Windows 8.1, Windows Vista [desktop apps | UWP apps]" (opened to UWP later): all of
     ws2_32 and msi come out as Windows 8+ there - noise.
  2. The documentation itself (MicrosoftDocs/sdk-api, the front matter req.target-min-winverclnt of each
     function page), where the full text is kept.
A function is listed when the documentation names only Windows 8 or later as its minimum client (and
win32metadata does not name a client before Windows 8), or, if the documentation does not say, when
win32metadata says Windows 8 / Server 2012 or later (conservative).
A function the documentation says ran on Windows 7 or earlier is not listed. Every name in must-deny.txt has
to end up in the list, or the script fails.

Usage: gen_win8plus_list.py <win32json>/api <sdk-api>/sdk-api-src/content > win8plus-imports.tsv
The output is committed with the source commits in its header.
"""
import json
import os
import re
import sys

WIN32JSON_COMMIT = "071df4995290b72320010ecfc2fca51946b5c6b4"  # marlersoft/win32json, 2026-07-15
SDKAPI_COMMIT = "656e9656bfaef34dd29cd7ee9e1146aec17e924c"     # MicrosoftDocs/sdk-api, 2026-10-09

HERE = os.path.dirname(os.path.abspath(__file__))
_client = re.compile(r"^windows(\d+)\.(\d+)")
_server = re.compile(r"^windowsServer(\d{4})")
# Pages of old functions moved to a new header in 2021 read "Windows 10 Build 20348" (SetHandleCount,
# IsCharLowerW, EnumResourceNamesA): that is the header move, not the function's age.
ARTIFACT = re.compile(r"Build\s+20348")
# The docs write "Windows\xa08.1" (no-break space): \s matches it.
OLD = re.compile(r"Windows\s+(2000|XP|Vista|7)\b|Windows\s+Server\s+200[38]")
NEW = re.compile(r"Windows\s+(8\.1|8|10|11)\b|Windows\s+Server\s+(2012|2016|2019|2022|2025)")


def meta_too_new(platform):
    if not platform:
        return False
    m = _client.match(platform)
    if m:
        return (int(m.group(1)), int(m.group(2))) >= (6, 2)
    m = _server.match(platform)
    return bool(m) and int(m.group(1)) >= 2012


def meta_too_old(platform):
    """win32metadata names a client before Windows 8: it wins over a "Windows 10 version 1903" docs page
    (Wow64GetThreadContext, a Vista function moved to wow64apiset.h)."""
    m = _client.match(platform or "")
    return bool(m) and (int(m.group(1)), int(m.group(2))) < (6, 2)


def read_metadata(api_dir):
    rows = {}
    for name in sorted(os.listdir(api_dir)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(api_dir, name), encoding="utf-8-sig") as f:
            data = json.load(f)
        for fn in data.get("Functions", []):
            rows.setdefault(fn["Name"], (fn.get("Platform"), (fn.get("DllImport") or "").lower()))
    return rows


def read_docs(content_dir):
    """name -> 'old' | 'new' | 'unknown' from req.target-min-winverclnt of the function pages."""
    out = {}
    for root, _dirs, files in os.walk(content_dir):
        for fname in files:
            if not (fname.startswith("nf-") and fname.endswith(".md")):
                continue
            with open(os.path.join(root, fname), encoding="utf-8", errors="replace") as f:
                text = f.read(20000)
            if not text.startswith("---"):
                continue
            front = text.split("---", 2)[1]
            client = ""
            names = []
            in_names = False
            for line in front.splitlines():
                if line.startswith("req.target-min-winverclnt:"):
                    client = line.split(":", 1)[1]
                if line.startswith("api_name:"):
                    in_names = True
                    continue
                if in_names:
                    m = re.match(r"\s*-\s*(.+)", line)
                    if m:
                        # "InetPtonA or inet_pton": every identifier on the line is a name of this page.
                        names.extend(n for n in re.findall(r"[A-Za-z_][A-Za-z0-9_.]*", m.group(1)) if n != "or")
                        continue
                    in_names = False
            if OLD.search(client):
                verdict = "old"
            elif NEW.search(client) and not ARTIFACT.search(client):
                verdict = "new"
            else:
                verdict = "unknown"
            for n in names:
                n = n.split(".")[-1]
                # A name documented twice (A/W pages, several headers): old wins - it ran on Windows 7 somewhere.
                if out.get(n) != "old":
                    out[n] = verdict
    return out


def main():
    meta = read_metadata(sys.argv[1])
    docs = read_docs(sys.argv[2])
    rows = {}
    for name, (platform, dll) in meta.items():
        verdict = docs.get(name, "unknown")
        if verdict == "old":
            continue
        if verdict == "new" and not meta_too_old(platform):
            rows[name] = (platform or "windows8+", dll, "docs")
        elif meta_too_new(platform):
            rows[name] = (platform, dll, "metadata")
    with open(os.path.join(HERE, "..", "must-deny.txt"), encoding="utf-8") as f:
        must = [l.split("#")[0].strip() for l in f if l.split("#")[0].strip()]
    lost = [n for n in must if n not in rows]
    if lost:
        sys.exit("must-deny names not in the generated list: " + ", ".join(lost))
    print(f"# Win32 functions a Windows 7 SP1 binary must not import. Generated by tools/gen_win8plus_list.py from"
          f" marlersoft/win32json@{WIN32JSON_COMMIT} and MicrosoftDocs/sdk-api@{SDKAPI_COMMIT}."
          f" name<TAB>platform<TAB>metadata dll<TAB>source (docs = documentation names only Windows 8+;"
          f" metadata = not in the documentation, win32metadata says Windows 8+)")
    for name in sorted(rows):
        print("\t".join((name,) + rows[name]))
    sys.stderr.write(f"listed {len(rows)} (docs {sum(1 for r in rows.values() if r[2] == 'docs')}), "
                     f"dropped as documented for Windows 7 or earlier: "
                     f"{sum(1 for n, (p, _d) in meta.items() if meta_too_new(p) and docs.get(n) == 'old')}\n")


if __name__ == "__main__":
    main()
