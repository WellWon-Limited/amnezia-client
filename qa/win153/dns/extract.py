"""Use original connection state callbacks, bound to verified release files."""
import hashlib
from pathlib import Path
import subprocess

out = Path(__file__).parent
before = subprocess.check_output(["git", "show", "98a6a1e4936472c33df2b0a62b4e2db3dcf4ca59:client/vpnConnection.cpp"])
after = Path("client/vpnConnection.cpp").read_bytes()
for version, raw, expected, begin, end in [
    (151, before, "64e255bf2467854eb892858d9188571d8c59df22baef7712570898b0d8272c12", 178, 329),
    (153, after, "d6aabb2d34954982af557aa669c7b06d2c2ad92677088e29d05f322563455993", 186, 341),
]:
    data = raw.replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != expected:
        raise SystemExit(f"Unexpected source for {version}")
    lines = data.decode().splitlines(keepends=True)
    with (out / f"handler{version}.inc").open("w", encoding="utf-8") as file:
        for first, last in [(58,77), (82,95), (begin,end)]:
            file.write(f'#line {first} "{version}/client/vpnConnection.cpp"\n')
            file.writelines(lines[first-1:last])
