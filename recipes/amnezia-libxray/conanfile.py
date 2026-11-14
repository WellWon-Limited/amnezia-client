from conan import ConanFile
from conan.tools.files import (
    apply_conandata_patches,
    copy,
    download,
    export_conandata_patches,
    get,
    mkdir,
    patch,
    save,
)
from conan.tools.layout import basic_layout
from conan.errors import ConanException, ConanInvalidConfiguration
from conan.tools.env import Environment

import os
import stat
import hashlib
import io

from pathlib import Path

class AmneziaLibxray(ConanFile):
    name = "amnezia-libxray"
    # tribe.2: tribe.1 + Xray core moved to amnezia-xray-core v1.261101.0 (Go 1.27.4) with its
    # own controller-error patch, 0005 (FreeOSMemory loop started once per process) and 0006
    # (StopXray restores the Go memory settings), 0007 (in-process per-outbound counters,
    # xray.OutboundStatsJSON) with core 0008 (the buffered first write is counted). Same
    # pinned geo data. Its AAR has not been built or locked yet (release C): package() refuses
    # to produce it until _pins_by_version records a reproduced artifact_sha256.
    version = "1.0.3-tribe.2"
    settings = "os", "arch", "compiler"

    # Core + Go per version (absent = tribe.1: the upstream go.mod pin v1.260728.0, Go 1.26.0).
    _pins_default = {
        "go": "1.26.0",
        "core": "1.260728.0",
        "core_patches": ("0004-xray-core-controller-errors.patch",),
        "artifact_sha256": "3bc7786bc21db0a5af66a268ab9ab34ad1158ad0fbd8cc63d2b9513eabf4984c",
    }
    _pins_by_version = {
        "1.0.3-tribe.2": {
            "go": "1.27.4",
            "core": "1.261101.0",
            "core_patches": ("0004-xray-core-261101-controller-errors.patch",
                             "0008-xray-core-261101-counted-buffered-flush.patch"),
            "artifact_sha256": None,
        },
    }

    @property
    def _pins(self):
        return self._pins_by_version.get(str(self.version), self._pins_default)

    _upstream_version = "1.0.3"
    _geosite_release = "20260827152101"
    _geosite_sha256 = "ba1adf51d4d724abbc157c53234a02bda00c94cdb8211709682e51a6855520b7"
    _geoip_release = "202608050239"
    _geoip_sha256 = "c67bd077eb102cec74fab759b73d17f99275f56af10a87c14d9fd983508f5ce1"
    # Release time of the newer pinned data set (domain-list-community), not build time.
    _geo_data_epoch = "1787844067"
    # Artifact lock per version (_pins["artifact_sha256"]): tribe.1 was rebuilt from the
    # controller-slot/core patches in independent clean Conan homes and compared byte-for-byte
    # before its lock was recorded.  The release-packaged per-ABI hashes are a separate Gradle gate.

    def export_sources(self):
        export_conandata_patches(self)
        for core_patch in self._pins["core_patches"]:
            copy(
                self,
                core_patch,
                src=os.path.join(self.recipe_folder, "patches"),
                dst=os.path.join(self.export_sources_folder, "patches"),
            )

    def configure(self):
        self.settings.rm_safe("compiler.libcxx")
        self.settings.rm_safe("compiler.cppstd")

    def package_id(self):
        # gomobile always emits one AAR containing the complete four-ABI
        # matrix at the recipe-pinned Android API level.  Host arch/compiler
        # and the consumer API level therefore do not describe this package;
        # retaining them would rebuild the same locked bytes four times.
        self.info.settings.rm_safe("arch")
        self.info.settings.rm_safe("compiler")
        self.info.settings.rm_safe("os.api_level")

    def layout(self):
        basic_layout(self, build_folder=".")

    def build_requirements(self):
        self.tool_requires(f"go/{self._pins['go']}")
    
    def validate(self):
        if self.settings.os != "Android":
            raise ConanInvalidConfiguration(f"{self.name} v{self.version} does not support {self.settings.os}")

    def source(self):
        get(self, f"https://github.com/amnezia-vpn/amnezia-libxray/archive/refs/tags/v{self._upstream_version}.zip",
            sha256="3b1194c2a76e73913fdae49983c40a219c45a164ebdae72ef1297469348de730", strip_root=True
        )
        data_dir = os.path.join(self.source_folder, "dat")
        mkdir(self, data_dir)
        download(
            self,
            f"https://github.com/v2fly/domain-list-community/releases/download/"
            f"{self._geosite_release}/dlc.dat",
            os.path.join(data_dir, "geosite.dat"),
            sha256=self._geosite_sha256,
        )
        download(
            self,
            f"https://github.com/v2fly/geoip/releases/download/"
            f"{self._geoip_release}/geoip.dat",
            os.path.join(data_dir, "geoip.dat"),
            sha256=self._geoip_sha256,
        )
        save(self, os.path.join(data_dir, "timestamp.txt"), self._geo_data_epoch)

    def generate(self):
        env = Environment()
        ndk_path_str = self.conf.get("tools.android:ndk_path")
        if ndk_path_str:
            ndk_path = Path(ndk_path_str)
            if len(ndk_path.parts) > 2:
                sdk_path = ndk_path.parents[1]
                env.define("ANDROID_HOME", str(sdk_path))
        env.vars(self).save_script("conan_provide_androidhome")

    def _patch_sources(self):
        apply_conandata_patches(self)
        build_path = os.path.join(self.build_folder, "build.sh")
        build_stat = os.stat(build_path)
        os.chmod(build_path, build_stat.st_mode | stat.S_IEXEC)

    def build(self):
        self._patch_sources()
        # The pinned Xray core currently logs and ignores dial/listener controller errors.
        # Vendor the go.sum-locked graph, apply the narrow propagation patch, and prove both
        # the wrapper slot and patched core before gomobile sees the sources.
        go_path = os.path.join(self.build_folder, ".tribe-go-path")
        go_cache = os.path.join(self.build_folder, ".tribe-go-cache")
        prep_env = Environment()
        prep_env.define("GOPATH", go_path)
        prep_env.define("GOCACHE", go_cache)
        prep_env.define("GOFLAGS", "")
        prep_env.define("GOTOOLCHAIN", "local")
        with prep_env.vars(self).apply():
            if self._pins is not self._pins_default:
                # tribe.2+: our own core pin (upstream libxray v1.0.3 pins v1.260728.0).
                self.run("go mod edit -replace=github.com/xtls/xray-core="
                         f"github.com/amnezia-vpn/amnezia-xray-core@v{self._pins['core']}")
            self.run("go mod tidy")
            self.run("go mod vendor")
            # gomobile creates its own temporary module and therefore cannot
            # run globally under ``-mod=vendor``.  Turn the exact vendored,
            # subsequently patched Xray tree into a local module replacement;
            # gomobile may then use normal module mode without ever escaping
            # to the unpatched upstream core.
            xray_modules = list(
                (Path(go_path) / "pkg" / "mod" / "github.com" / "amnezia-vpn").glob(
                    f"amnezia-xray-core@v{self._pins['core']}"
                )
            )
            if len(xray_modules) != 1:
                raise ConanException(
                    "expected exactly one pinned amnezia-xray-core module, "
                    f"found {len(xray_modules)}"
                )
            local_xray_core = Path(self.build_folder) / "vendor" / "github.com" / "xtls" / "xray-core"
            for module_file in ("go.mod", "go.sum"):
                copy(
                    self,
                    module_file,
                    src=str(xray_modules[0]),
                    dst=str(local_xray_core),
                    keep_path=False,
                )
        for core_patch in self._pins["core_patches"]:
            patch(
                self,
                base_path=os.path.join(self.source_folder, "vendor", "github.com", "xtls", "xray-core"),
                patch_file=os.path.join(self.source_folder, "patches", core_patch),
            )
        vendor_env = Environment()
        vendor_env.define("GOPATH", go_path)
        vendor_env.define("GOCACHE", go_cache)
        vendor_env.define("GOFLAGS", "-mod=vendor -trimpath -buildvcs=false")
        vendor_env.define("GOTOOLCHAIN", "local")
        with vendor_env.vars(self).apply():
            self.run("go test -count=1 -run '^TestTribeAndroidControllerSlot' .")
            if os.path.exists(os.path.join(self.source_folder, "nodep", "memory_tribe_test.go")):
                # tribe.2 (0005): N RunXray-equivalent starts leave one FreeOSMemory loop;
                # (0006): StopXray / a failed RunXray restore GOGC and the memory limit.
                self.run("go test -count=1 -run "
                         "'^TestTribe(ForceFreeLoopStartsOnce|RestoreRuntimeAfterSession)$' ./nodep")
                self.run("go test -count=1 -run '^TestTribeXraySessionRestoresRuntime$' ./xray")
            if os.path.exists(os.path.join(self.source_folder, "xray", "stats_tribe_test.go")):
                # tribe.2 (0007 + core 0008): per-outbound counters of a real core, under -race.
                self.run("go test -count=1 -run '^TestTribeBufferedFlushIsCounted$' "
                         "github.com/xtls/xray-core/common/buf")
                self.run("go test -race -count=1 -run '^TestTribeOutboundStats$' ./xray")
            self.run(
                "go test -count=1 -run '^TestTribeExternalControllerErrorsArePropagated$' "
                "github.com/xtls/xray-core/transport/internet"
            )

        self.run(
            "go mod edit "
            "-replace=github.com/xtls/xray-core=./vendor/github.com/xtls/xray-core"
        )
        gomobile_env = Environment()
        gomobile_env.define("GOPATH", go_path)
        gomobile_env.define("GOCACHE", go_cache)
        gomobile_env.define("GOFLAGS", "-mod=mod -trimpath -buildvcs=false")
        gomobile_env.define("GOTOOLCHAIN", "local")
        with gomobile_env.vars(self).apply():
            replacement = io.StringIO()
            self.run(
                "go list -m -f '{{.Replace.Dir}}' github.com/xtls/xray-core",
                stdout=replacement,
            )
            resolved = replacement.getvalue().strip()
            if Path(resolved).resolve() != local_xray_core.resolve():
                raise ConanException("gomobile graph escaped the patched local Xray core")
            self.run(
                "go test -count=1 -run '^TestTribeExternalControllerErrorsArePropagated$' "
                "github.com/xtls/xray-core/transport/internet"
            )
            self.run("./build.sh android")

    def package(self):
        copy(self, "libxray.aar", src=self.build_folder, dst=os.path.join(self.package_folder, "aar"))
        artifact = os.path.join(self.package_folder, "aar", "libxray.aar")
        with open(artifact, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        locked = self._pins["artifact_sha256"]
        if locked is None:
            raise ConanException(
                f"amnezia-libxray/{self.version} artifact lock is pending: "
                f"candidate universal AAR SHA-256 is {digest}; do not release"
            )
        if digest != locked:
            raise ConanException(
                "amnezia-libxray Android artifact reproducibility drift: "
                f"expected {locked}, got {digest}"
            )
        save(self, os.path.join(self.package_folder, "aar", "libxray.aar.sha256"), digest + "\n")

    def package_info(self):
        artifact = os.path.join(self.package_folder, "aar", "libxray.aar")
        digest_file = artifact + ".sha256"
        with open(digest_file, "r", encoding="ascii") as handle:
            artifact_sha256 = handle.read().strip()
        self.cpp_info.set_property("cmake_extra_variables", {
            "AMNEZIA_LIBXRAY_PATH": artifact,
            "AMNEZIA_LIBXRAY_ARTIFACT_SHA256": artifact_sha256,
            "AMNEZIA_LIBXRAY_ADAPTER_VERSION": self.version,
            "AMNEZIA_LIBXRAY_SOURCE_COMMIT": "e8cc06d7427251fa549093e7cc32c28b0f5fbafa",
            "AMNEZIA_LIBXRAY_CORE_VERSION": self._pins["core"],
            "AMNEZIA_LIBXRAY_GO_VERSION": self._pins["go"],
            "AMNEZIA_LIBXRAY_ABI": "gomobile-libxray-v2-controller-slot",
        })
