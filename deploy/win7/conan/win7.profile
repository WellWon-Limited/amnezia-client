# Tribe for Windows 7 (deploy/win7): every Go part (tunnel.dll of awg-windows, amnezia_xray.dll of
# amnezia-xray-bindings, tun2socks.exe) is built by go-legacy-win7 of the same Go line instead of stock Go,
# whose runtime needs Windows 10 since Go 1.21. Added to the host and the build profile by
# cmake/platform_settings.cmake when AVPN_WIN7 is on; the versions are in recipes/go/conandata.yml.
[replace_tool_requires]
go/1.26.0: go/1.26.12-win7.1
go/1.26.12: go/1.26.12-win7.1
go/1.27.4: go/1.27.5-win7.1
go/1.27.5: go/1.27.5-win7.1

# GOTOOLCHAIN=local: a go.mod that asks for a newer Go fails the build instead of making the go command fetch a
# stock toolchain (whose binaries need Windows 10). -modcacherw: the module cache in a build folder stays
# deletable, so a later forced rebuild or "conan cache clean" can remove it. A recipe that defines GOFLAGS
# itself keeps its own value.
[buildenv]
GOTOOLCHAIN=local
GOFLAGS=-modcacherw
