from conan import ConanFile
from conan.tools.cmake import cmake_layout, CMake, CMakeToolchain
from conan.tools.files import copy, load, patch, replace_in_file
from conan.errors import ConanInvalidConfiguration
from conan.tools.scm import Git

import os
import platform
import hashlib

class AwgAndroid(ConanFile):
    name = "awg-android"
    # tribe.2 = tribe.1 + patch 0002 (Android userspace RU split, CONNECT-INVARIANTS §28-A): off unless Wireguard.kt
    # calls awgSetDirectSplit for a start that carries "directSplit"; without it awgTurnOn gets the TUN untouched.
    # tribe.4 = tribe.2 + per-cause counters of failed direct TCP flows in the stats line (fail_unreach/refused/timeout/
    # reset/protect/limit/other, app_gone); instrumentation only, the data path is unchanged.
    # tribe.3 (fork PR #32): tribe.1 with amneziawg-go v3.1.20261116 (the core macOS, Linux and iOS already ship: timer
    # race, junk validation, the first packet after a UAPI set of S4 kept; no wire change) and Go 1.26.12 for libwg-go.
    # The Tribe patches stay recorded on the v3.1.20260828 tree (_AWG_GO_V3_PATCH_BASE); the core moves last
    # (_bump_awg_go_core), after every patch.
    # tribe.5 (release 152) = tribe.4 (split 0002 with its per-cause counters) + tribe.3's core and toolchain.
    version = "3.1.20260814-tribe.5"
    _upstream_version = "3.1.20260814"
    settings = "os", "arch", "build_type", "compiler"

    # AVPN: tags in this repository have moved before.  Verify both the
    # wrapper commit and the Go module it embeds, instead of trusting a tag.
    _AWG_ANDROID_COMMIT = "5c16489e2cd9ed3a0a7a27c7445bba5238132f86"
    # The tree the Tribe patches are recorded on (go.mod / go.sum context of their hunks).
    _AWG_GO_V3_PATCH_BASE = (
        "github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20260828"
    )
    _AWG_GO_V3_PATCH_BASE_H1 = "h1:D8d8gGvwXcTxUIsE4z6F6vjy4/VZddu95vMNtOygh1c="
    # The core the package builds (sum.golang.org; the go.mod h1 is the same for 0814, 0828 and 1116).
    _AWG_GO_V3_REQ = (
        "github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20261116"
    )
    _AWG_GO_V3_H1 = "h1:/LZYudfChLgd1qmfKR9gaNg1z4xBW9hyS+Ij0MJNVzo="
    _PROTECTED_START_SOURCE_SHA256 = (
        "30e870eb2f670e6faee25c253c03d103a697622f4944033ce044a6d593f2d7c6"
    )
    _PROTECTED_START_JNI_PATCH_SHA256 = (
        "e923de05300bd80a7c001fcdb5f6aee7e3542db4eb5761fa8b2a86cf6fb7d353"
    )
    # AVPN (tribe.2, tribe.4): directsplit.go (+ JNI protect bridge, go.mod gVisor require), recorded on the tree after 0001
    # and the protected-start overlay; the recipe's patch tool takes no fuzz, so the order below is part of the pin.
    _DIRECT_SPLIT_PATCH_SHA256 = (
        "ed48c48c2bcf32551f2d0412ef63acaf8607115098bd45d269c5cfe0a2c6d0d7"
    )

    exports_sources = "files/*", "patches/*"

    @staticmethod
    def _file_sha256(path):
        digest = hashlib.sha256()
        with open(path, "rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @property
    def _upstream_root(self):
        # exports_sources are materialized in source_folder before source().
        # Keep the immutable upstream checkout separate so the clone target is
        # empty and the local overlay/patch inputs remain auditable.
        return os.path.join(self.source_folder, "upstream")

    def configure(self):
        self.settings.rm_safe("compiler.libcxx")
        self.settings.rm_safe("compiler.cppstd")

    def layout(self):
        cmake_layout(self)

    def build_requirements(self):
        self.tool_requires("cmake/[>=3.4.1 <4]")

    def validate(self):
        if self.settings.os != "Android":
            raise ConanInvalidConfiguration(f"{self.name} v{self.version} does not support {self.settings.os}")

    def source(self):
        git = Git(self)
        git.clone(
            url="https://github.com/amnezia-vpn/amneziawg-android.git",
            target="upstream",
            args=["--recurse-submodules", "--branch", f"v{self._upstream_version}"]
        )
        actual_commit = Git(self, folder=self._upstream_root).get_commit().strip()
        if actual_commit != self._AWG_ANDROID_COMMIT:
            raise ConanInvalidConfiguration(
                "awg-android: tag v{} resolved to {}, expected immutable {}"
                .format(self.version, actual_commit, self._AWG_ANDROID_COMMIT)
            )
        # AVPN: retain the immutable JNI wrapper and upgrade only its Go core.
        go_dir = os.path.join(self._upstream_root, "tunnel", "tools", "libwg-go")
        for filename in ("go.mod", "go.sum"):
            replace_in_file(self, os.path.join(go_dir, filename),
                "github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20260814",
                self._AWG_GO_V3_PATCH_BASE, strict=True)
        replace_in_file(self, os.path.join(go_dir, "go.sum"),
            "h1:l2AhBD+sFycU8Im81n/bZORMxW7fWtlZJEuJ4Hh0+z0=",
            self._AWG_GO_V3_PATCH_BASE_H1, strict=True)

    def generate(self):
        tc = CMakeToolchain(self)
        tc.variables["GRADLE_USER_HOME"] = os.path.join(self.build_folder, "gradle_user_home")
        tc.variables["CMAKE_LIBRARY_OUTPUT_DIRECTORY"] = os.path.join(self.build_folder, "out")
        # not to warn in case of strtok() usage
        tc.extra_cflags = ["-Wno-deprecated-declarations"]
        tc.generate()

    # AVPN: гвард версии amneziawg-go внутри обёртки. История: (1) S4 keepalive-паддинг чинится
    # только >=0.2.18 — CONNECT-INVARIANTS §14.1; (2) апстрим ПЕРЕДВИГАЛ тег обёртки v2.0.1
    # (2026-06-12: внутри 0.2.16 -> 0.2.18), а conan снапшотит источники — кеш тихо собирал
    # старый движок во все APK. Поэтому содержимому тега не доверяем и валидируем go.mod явно.
    def _check_awg_go_v3(self, req=None):
        req = req or self._AWG_GO_V3_PATCH_BASE
        d = os.path.join(self._upstream_root, "tunnel", "tools", "libwg-go")
        gomod = load(self, os.path.join(d, "go.mod"))
        if req not in gomod:
            raise ConanInvalidConfiguration(
                "awg-android: go.mod без amneziawg-go/v3 — conan затянул СТАРЫЙ снапшот тега "
                "(2.0-эра, тег обёртки передвинут?). Очисти кеш: "
                "conan remove 'awg-android/*' -c и пересобери; сверь go.mod тега на GitHub")
        gosum = load(self, os.path.join(d, "go.sum"))
        if req not in gosum:
            raise ConanInvalidConfiguration(
                "awg-android: go.sum без строк amneziawg-go/v3 — снапшот источников "
                "не соответствует go.mod, пересобери с чистым кешем")

    def _patch_sources(self):
        self._check_awg_go_v3()
        source_overlay = os.path.join(
            self.export_sources_folder, "files", "protected-start.go"
        )
        jni_patch = os.path.join(
            self.export_sources_folder, "patches", "0001-protected-start-jni.patch"
        )
        if self._file_sha256(source_overlay) != self._PROTECTED_START_SOURCE_SHA256:
            raise ConanInvalidConfiguration(
                "awg-android: protected-start.go digest mismatch"
            )
        if self._file_sha256(jni_patch) != self._PROTECTED_START_JNI_PATCH_SHA256:
            raise ConanInvalidConfiguration(
                "awg-android: protected-start JNI patch digest mismatch"
            )
        direct_split_patch = os.path.join(
            self.export_sources_folder, "patches", "0002-tribe-userspace-direct-split.patch"
        )
        if self._file_sha256(direct_split_patch) != self._DIRECT_SPLIT_PATCH_SHA256:
            raise ConanInvalidConfiguration(
                "awg-android: direct split patch digest mismatch"
            )
        patch(self, base_path=self._upstream_root, patch_file=jni_patch)
        copy(
            self,
            "protected-start.go",
            src=os.path.dirname(source_overlay),
            dst=os.path.join(
                self._upstream_root, "tunnel", "tools", "libwg-go"
            ),
        )
        # AVPN (tribe.2): after 0001 and the overlay - the patch was recorded on that tree.
        patch(self, base_path=self._upstream_root, patch_file=direct_split_patch)
        if platform.system() == 'Darwin':
            replace_in_file(self,
                os.path.join(self._upstream_root, "tunnel", "tools", "libwg-go", "Makefile"),
                'flock "$@.lock" -c \' \\\n',
                "",
            )
            replace_in_file(self,
                os.path.join(self._upstream_root, "tunnel", "tools", "libwg-go", "Makefile"),
                'mv "$@.tmp" "$@"\'',
                'mv "$@.tmp" "$@"',
            )
            replace_in_file(self,
                os.path.join(self._upstream_root, "tunnel", "tools", "libwg-go", "Makefile"),
                'touch "$@"\'',
                'touch "$@"',
            )
            replace_in_file(self,
                os.path.join(self._upstream_root, "tunnel", "tools", "libwg-go", "Makefile"),
                'sha256sum -c',
                'shasum -a 256 -c'
            )
        # Last, after every Tribe patch: they are recorded on the v3.1.20260828 tree.
        self._bump_awg_go_core()
        self._pin_go_toolchain()

    # tribe.3: the wrapper's Makefile downloads its own Go (1.24.2, out of support since February 2026) and patches
    # its runtime (goruntime-boottime-over-monotonic.diff: timers count time asleep). Go 1.26.12 instead: the
    # runtime diff applies to it unchanged, and it carries the 1.26 fix for 64-bit time on 32-bit arm kernels
    # (golang/go#77930, the reason Cloak stays on 1.23). Hashes from https://go.dev/dl/?mode=json&include=all.
    _GO_TOOLCHAIN = "1.26.12"
    _GO_TOOLCHAIN_SHA256 = {
        "darwin-amd64": "2fe7122cfcb50fd1e41e804402900c9ff142bd00aa9e4ffaa0de4f0340b0b5e6",
        "darwin-arm64": "8b4ad658d0e26c675a8ea1577dd19720e0abaa71d1b74745fb780e271889674d",
        "linux-amd64": "625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f",
    }
    _GO_TOOLCHAIN_UPSTREAM = ("1.24.2", {
        "darwin-amd64": "238d9c065d09ff6af229d2e3b8b5e85e688318d69f4006fb85a96e41c216ea83",
        "darwin-arm64": "b70f8b3c5b4ccb0ad4ffa5ee91cd38075df20fdbd953a1daedd47f50fbcff47a",
        "linux-amd64": "68097bd680839cbc9d464a0edce4f7c333975e27a90246890e9f1078c7e702ad",
    })

    def _pin_go_toolchain(self):
        makefile = os.path.join(self._upstream_root, "tunnel", "tools", "libwg-go", "Makefile")
        old_version, old_sha256 = self._GO_TOOLCHAIN_UPSTREAM
        replace_in_file(self, makefile, f"GO_VERSION := {old_version}\n",
                        f"GO_VERSION := {self._GO_TOOLCHAIN}\n", strict=True)
        for platform_name, digest in self._GO_TOOLCHAIN_SHA256.items():
            replace_in_file(self, makefile, f"GO_HASH_{platform_name} := {old_sha256[platform_name]}\n",
                            f"GO_HASH_{platform_name} := {digest}\n", strict=True)

    def _bump_awg_go_core(self):
        # tribe.3: the patch base -> the core the package builds. strict: a patch that rewrote these lines fails here.
        go_dir = os.path.join(self._upstream_root, "tunnel", "tools", "libwg-go")
        for filename in ("go.mod", "go.sum"):
            replace_in_file(self, os.path.join(go_dir, filename),
                self._AWG_GO_V3_PATCH_BASE, self._AWG_GO_V3_REQ, strict=True)
        replace_in_file(self, os.path.join(go_dir, "go.sum"),
            self._AWG_GO_V3_PATCH_BASE_H1, self._AWG_GO_V3_H1, strict=True)
        self._check_awg_go_v3(self._AWG_GO_V3_REQ)

    def build(self):
        self._patch_sources()
        cmake = CMake(self)
        cmake.configure(build_script_folder=os.path.join(self._upstream_root, "tunnel", "tools"))
        cmake.build(target=["libwg-go.so", "libwg.so", "libwg-quick.so"])

    def package(self):
        copy(self, "libwg-go.h", src=os.path.join(self.build_folder, "out"), dst=os.path.join(self.package_folder, "include"))
        copy(self, "libwg-go.so", src=os.path.join(self.build_folder, "out"), dst=os.path.join(self.package_folder, "lib"))
        copy(self, "libwg.so", src=os.path.join(self.build_folder, "out"), dst=os.path.join(self.package_folder, "bin"))
        copy(self, "libwg-quick.so", src=os.path.join(self.build_folder, "out"), dst=os.path.join(self.package_folder, "bin"))

    def package_info(self):
        self.cpp_info.set_property("cmake_target_name", "amnezia::awg-android")
        self.cpp_info.libs = [ "wg-go" ]
        self.cpp_info.set_property("cmake_extra_variables", {
            "AMNEZIA_ANDROID_LIBWG_PATH": os.path.join(self.package_folder, "bin", "libwg.so"),
            "AMNEZIA_ANDROID_LIBWG_QUICK_PATH": os.path.join(self.package_folder, "bin", "libwg-quick.so"),
            "AWG_ANDROID_ADAPTER_VERSION": self.version,
            "AWG_ANDROID_SOURCE_COMMIT": self._AWG_ANDROID_COMMIT,
            "AWG_ANDROID_GO_CORE": self._AWG_GO_V3_REQ.split()[-1],
            "AWG_ANDROID_GO_TOOLCHAIN": self._GO_TOOLCHAIN,
            "AWG_ANDROID_UAPI_ABI": "awg-android-jni-uapi-v3.1-protected-start.1-direct-split.1",
        })
