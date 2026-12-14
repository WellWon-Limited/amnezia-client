# AVPN: check the shipped DEX and native code, including multidex and every ABI.
import sys
import zipfile

path, mode = sys.argv[1:]
if mode not in ("true", "false"):
    sys.exit("expected APK path and true (devtools) or false (release)")

required = {"dev_drop_node", "DevDropTun", "devDropTun", "DevDropRule", "tribe-dev-flags.json"}
forbidden = required | {"DevDropNode", "devDropBind", "devDropAWG"}
seen = set()
with zipfile.ZipFile(path) as apk:
    for entry in apk.infolist():
        if not entry.filename.endswith((".dex", ".so")):
            continue
        data = apk.read(entry)
        seen.add(entry.filename.rsplit(".", 1)[1])
        if mode == "true":
            if entry.filename.endswith(".dex"):
                required = {s for s in required if s.encode() not in data}
        else:
            for token in forbidden:
                if token.encode() in data or token.encode("utf-16le") in data:
                    sys.exit(f"{entry.filename}: release contains {token}")
if seen != {"dex", "so"}:
    sys.exit("missing Android code")
if mode == "true" and required:
    sys.exit(f"missing development DEX markers: {sorted(required)}")
