#!/usr/bin/env python3
"""AVPN (release 157): the native libraries of a single-processor APK are complete and of that processor.

One APK is built per processor (.github/workflows/tribe-android.yml); only arm64-v8a runs on the test phones, so the
others get the static half of a start: every library is an ELF of the expected machine, every library Tribe loads by
name is there, and every NEEDED name is either in the APK or a public library of the Android system.
Usage: check_apk_native_libs.py <apk> <abi> <ELF machine as llvm-readelf prints it> <llvm-readelf>; exit 0 = OK.
"""
import os
import re
import subprocess
import sys
import tempfile
import zipfile

# Public NDK libraries (developer.android.com/ndk/guides/stable_apis), minSdk 28.
SYSTEM = {"libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so", "libandroid.so", "libjnigraphics.so", "libEGL.so",
          "libGLESv1_CM.so", "libGLESv2.so", "libGLESv3.so", "libOpenSLES.so", "libOpenMAXAL.so", "libmediandk.so",
          "libaaudio.so", "libcamera2ndk.so", "libvulkan.so", "libneuralnetworks.so", "libsync.so"}
# The application, the VPN cores and what they load (client/cmake/android.cmake, Kotlin loadSharedLibrary).
REQUIRED = {"libAmneziaVPN_{abi}.so", "libplugins_platforms_qtforandroid_{abi}.so", "libQt6Core_{abi}.so",
            "libc++_shared.so", "libgojni.so", "libwg-go.so", "libwg.so", "libwg-quick.so", "libck-ovpn-plugin.so",
            "libovpn3.so", "libovpnutil.so", "librsapss.so", "libssl_3.so", "libcrypto_3.so"}


def problems(apk, abi, machine, readelf):
    found = []
    with zipfile.ZipFile(apk) as z, tempfile.TemporaryDirectory() as tmp:
        names = [n for n in z.namelist() if n.startswith("lib/")]
        foreign = sorted({n.split("/")[1] for n in names} - {abi})
        if foreign:
            found.append(f"libraries of other processors: {foreign}")
        libs = {os.path.basename(n): n for n in names if n.startswith(f"lib/{abi}/")}
        for want in sorted(r.format(abi=abi) for r in REQUIRED):
            if want not in libs:
                found.append(f"missing {want}")
        for base, member in sorted(libs.items()):
            if not base.endswith(".so"):
                continue
            path = os.path.join(tmp, base)
            with open(path, "wb") as f:
                f.write(z.read(member))
            out = subprocess.run([readelf, "-h", "-d", path], capture_output=True, text=True, check=False).stdout
            m = re.search(r"Machine:\s+(.+)", out)
            if not m or m.group(1).strip() != machine:
                found.append(f"{base}: machine {m.group(1).strip() if m else 'unreadable'}, expected {machine}")
            for need in re.findall(r"\(NEEDED\).*\[(.+?)\]", out):
                if need not in libs and need not in SYSTEM:
                    found.append(f"{base}: needs {need}, which is neither in the APK nor a system library")
    return found, len(libs)


def main():
    if len(sys.argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    found, count = problems(*sys.argv[1:])
    for p in found:
        print(f"FAIL {p}")
    print(f"native libraries of {sys.argv[2]}: {count}, {'OK' if not found else str(len(found)) + ' problem(s)'}")
    return 1 if found or not count else 0


if __name__ == "__main__":
    sys.exit(main())
