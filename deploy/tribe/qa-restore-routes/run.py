"""Compile the candidate's Windows Connected handler and record its requested routes without changing OS routes."""
from pathlib import Path
import subprocess
import tempfile

base = Path(__file__).resolve().parent
repo = base.parents[2]
source = subprocess.check_output(["git","show","921c39a00d49b63aa9429829a241078a09f57bd9:client/vpnConnection.cpp"],cwd=repo).decode()
start = source.index("void VpnConnection::onConnectionStateChanged(")
finish = source.index("const QString &VpnConnection::remoteAddress()",start)
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    (root/"handler.inc").write_text(source[start:finish],encoding="utf-8")
    (root/"case.cpp").write_text((base/"case.cpp").read_text(),encoding="utf-8")
    (root/"CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.16)\nproject(route_check LANGUAGES CXX)\nadd_executable(route_check case.cpp)\ntarget_compile_features(route_check PRIVATE cxx_std_17)\nenable_testing()\nadd_test(NAME restore-routes COMMAND route_check)\n")
    for args in (["cmake","-S",".","-B","out"],["cmake","--build","out","--config","Release"],["ctest","--test-dir","out","-C","Release","--verbose"]):
        subprocess.run(args,cwd=root,check=True)
