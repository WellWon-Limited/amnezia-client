from conan import ConanFile
from conan.tools.files import get, copy, collect_libs, chdir, rename
from conan.tools.layout import basic_layout
from conan.errors import ConanException, ConanInvalidConfiguration
from conan.tools.gnu import Autotools, AutotoolsToolchain
from conan.tools.apple import XCRun, is_apple_os
from conan.tools.apple.apple import _to_apple_arch
from conan.tools.env import Environment

import io
import os
import shlex


class AmneziaXrayBindings(ConanFile):
    name = "amnezia-xray-bindings"
    # AVPN: tribe.1 = upstream v1.4.0 sources with the Xray core moved from the upstream pin
    # (amnezia-xray-core v1.260728.0) to v1.261101.0 by a `go mod edit -replace` in build(); no
    # source patch. Built with Go 1.27.4 (the new core declares `go 1.27`). Upstream v1.5.0 still
    # pins 260728, so there is no upstream tag to move to.
    version = "1.4.0-tribe.1"
    settings = "os", "arch", "compiler"

    _upstream_version = "1.4.0"
    _xray_core_version = "1.261101.0"
    _go_version = "1.27.4"

    _arch_map = {
        "x86": "386",
        "x86_64": "amd64",
        "armv8": "arm64"
    }

    @property
    def _goos(self):
        return {
            "Linux": "linux",
            "iOS": "ios",
            "Macos": "darwin",
            "Windows": "windows"
        }.get(str(self.settings.os))

    @property
    def _archs(self):
        return str(self.settings.arch).split("|")

    @property
    def _is_multiarch(self):
        return len(self._archs) > 1

    @property
    def _is_windows(self):
        return str(self.settings.os).startswith("Windows")

    def config_options(self):
        self.package_type = "shared-library" if self._is_windows else "static-library"

    def configure(self):
        self.settings.rm_safe("compiler.libcxx")
        self.settings.rm_safe("compiler.cppstd")
        if self._is_windows:
            # mingw-builds is being used on Windows
            del self.settings.compiler

    def layout(self):
        basic_layout(self)

    def build_requirements(self):
        self.tool_requires(f"go/{self._go_version}")
        if self._is_windows:
            self.win_bash = True
            if not self.conf.get("tools.microsoft.bash:path", check_type=str):
                self.tool_requires("msys2/cci.latest")
            self.tool_requires("mingw-builds/15.1.0")

    def validate(self):
        if not self._goos or not all(arch in self._arch_map for arch in self._archs):
            raise ConanInvalidConfiguration(
                f"{self.name} v{self.version} does not support {self.settings.os} {self.settings.arch}"
            )

        if self._is_multiarch and not is_apple_os(self):
            raise ConanInvalidConfiguration(
                f"{self.name} v{self.version} does not support multiarch builds"
            )

    def source(self):
        get(self, f"https://github.com/amnezia-vpn/amnezia-xray-bindings/archive/refs/tags/v{self._upstream_version}.zip",
            sha256="8977896bba99f1a3bad61d734b2929ec3d01c3ca0e206ee8ce5eb013d38ab118", strip_root=True)

    def generate(self):
        tc = AutotoolsToolchain(self)
        tc.apple_arch_flag = None
        env = tc.environment()
        env.define("GOPATH", os.path.join(self.build_folder, "gopath"))
        env.define("GOMODCACHE", os.path.join(self.build_folder, "gopath", "pkg", "mod"))
        env.define("GOCACHE", os.path.join(self.build_folder, "gocache"))
        env.define("GOOS", self._goos)
        if self._is_windows:
            env.define("OS", "windows")
        self._ldflags = tc.ldflags
        self._cflags = tc.cflags
        tc.generate(env)

    def _pin_core(self):
        env = Environment()
        env.define("GOFLAGS", "")
        env.define("GOTOOLCHAIN", "local")
        with env.vars(self).apply():
            self.run("go mod edit -replace=github.com/xtls/xray-core="
                     f"github.com/amnezia-vpn/amnezia-xray-core@v{self._xray_core_version}")
            # `go get .`, not `go mod tidy`: GOPATH (generate()) lives inside the module root,
            # and tidy would walk the module cache as packages of this module.
            self.run("go get .")
            resolved = io.StringIO()
            self.run("go list -m -f '{{.Replace.Path}}@{{.Replace.Version}}' github.com/xtls/xray-core",
                     stdout=resolved)
        expected = f"github.com/amnezia-vpn/amnezia-xray-core@v{self._xray_core_version}"
        if resolved.getvalue().strip() != expected:
            raise ConanException(
                f"xray-core resolves to {resolved.getvalue().strip()!r}, expected {expected!r}")

    def build(self):
        with chdir(self, self.source_folder):
            self._pin_core()
            for arch in self._archs:
                build_dir = os.path.join(self.build_folder, arch) if self._is_multiarch else self.build_folder
                goarch = self._arch_map.get(arch)

                cflags = list(self._cflags)
                ldflags = list(self._ldflags)
                if is_apple_os(self):
                    cflags.append(f"-arch {_to_apple_arch(arch)}")
                    ldflags.append(f"-arch {_to_apple_arch(arch)}")

                env = Environment()
                env.define("ARCH", goarch)
                env.define("CGO_CFLAGS", " ".join(cflags))
                env.define("CGO_LDFLAGS", " ".join(ldflags))
                with env.vars(self).apply():
                    at = Autotools(self)
                    make_build_dir = build_dir.replace("\\", "/") if self._is_windows else build_dir
                    at.make(args=[
                        f"BUILD_DIR={make_build_dir}"
                    ])

            if is_apple_os(self) and self._is_multiarch:
                lipo = XCRun(self).find('lipo')
                archives = [os.path.join(self.build_folder, arch, "amnezia_xray.a") for arch in self._archs]
                output = os.path.join(self.build_folder, "amnezia_xray.a")
                self.run("{} -create -output {} {}".format(
                    shlex.quote(lipo),
                    shlex.quote(output),
                    shlex.join(archives)
                ))

                copy(self, "*.h", os.path.join(self.build_folder, self._archs[0]), self.build_folder)

    def _rename_header(self):
        if not self._is_windows:
            rename(self,
                os.path.join(self.package_folder, "lib", "amnezia_xray.a"),
                os.path.join(self.package_folder, "lib", "libamnezia_xray.a")
            )

    def package(self):
        copy(self, "amnezia_xray.h", src=self.build_folder, dst=os.path.join(self.package_folder, "include"), keep_path=False)
        copy(self, "amnezia_xray.a", src=self.build_folder, dst=os.path.join(self.package_folder, "lib"), keep_path=False)
        copy(self, "amnezia_xray.lib", src=self.build_folder, dst=os.path.join(self.package_folder, "lib"), keep_path=False)
        copy(self, "amnezia_xray.dll", src=self.build_folder, dst=os.path.join(self.package_folder, "bin"), keep_path=False)
        self._rename_header()

    def package_info(self):
        self.cpp_info.set_property("cmake_target_name", "amnezia::xray-bindings")
        self.cpp_info.set_property("cmake_extra_variables", {
            "AMNEZIA_XRAY_BINDINGS_UPSTREAM_VERSION": self._upstream_version,
            "AMNEZIA_XRAY_BINDINGS_CORE_VERSION": self._xray_core_version,
            "AMNEZIA_XRAY_BINDINGS_GO_VERSION": self._go_version,
        })
        self.cpp_info.libs = collect_libs(self)
