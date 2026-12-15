from conan import ConanFile

class AmneziaVPN(ConanFile):
    settings = "os", "compiler", "build_type", "arch"
    generators = "VirtualBuildEnv", "CMakeConfigDeps"

    options = {
        "macos_ne": [True, False]
    }
    default_options = {
        "macos_ne": False
    }

    def requirements(self):
        os = str(self.settings.os)

        has_ne = os == "iOS" or (os == "Macos" and self.options.macos_ne)
        has_service = os == "Windows" or os == "Linux" or (os == "Macos" and not has_ne)

        if has_service:
            if os == "Windows":
                # tribe.2: amneziawg-go v3.1.20261116 (the core of macOS / Linux / iOS), Go 1.26.12.
                self.requires("awg-windows/3.1.20260814-tribe.2")
                self.requires("tap-windows6/9.27.0")
                self.requires("win-split-tunnel/1.2.5.0")
                self.requires("wintun/0.14.1")
            else:
                # amneziawg-go v3.1.20261116: upstream bug fixes only (timer race, runtime parameter changes - also
                # the first packet after the UAPI set of S4 is no longer lost -, junk validation), no wire change;
                # the same source pin the iOS package (awg-apple tribe.21) builds.
                self.requires("awg-go/3.1.20261116", options={"tribe_probe": os == "Macos"})

            # AVPN: 1.4.0 sources, Xray core amnezia-xray-core v1.261101.0.
            # tribe.4 (release 152): tribe.3 (path_ms, core 0017 + engine 0016, fork PR #34) built with Go 1.27.5 (fork
            # PR #32's tribe.2 = tribe.1 on Go 1.27.5); one version carries both.
            self.requires("amnezia-xray-bindings/1.4.0-tribe.4")
            self.requires("tun2socks/2.6.0")
            self.requires("openvpn/2.7.10")
            # AVPN: the one pinned, cut geo pair (v2fly, tags private/category-ru/tiktok/
            # speedtest/youtube + private/ru); installed next to Tribe-service on every desktop OS
            # (service/server/CMakeLists.txt). It replaces v2ray-rules-dat (Loyalsoldier), whose
            # only consumer was that CMake file; the recipe stays for rebuilding old releases.
            self.requires("tribe-xray-geo/1.0.0")

        if has_ne:
            # Official parser-fixed 3.1.4 plus the existing Tribe
            # dnsfwd/warmup/rebind patch set.
            # tribe.22: tribe.21 after device round air-G (a new 5-tuple begins with the handshake: a roam after a
            # real loss or to another interface is a new device on the same TUN; the verdict for the app's
            # failover counts from lasting data; adapter patch 0019 + TribeRoaming.swift, the same Go archive).
            # tribe.21: tribe.20 on upstream amneziawg-apple v3.1.5 (HTTP/2 request body buffer capped at 32 KiB)
            # and amneziawg-go v3.1.20261116 (bug fixes, no wire change); same patches and Swift sources + one
            # test-only patch (the core no longer loses the first packet after a UAPI set of S4).
            # tribe.20: tribe.19 after its review (bounded roam reset, the proof restart's own allowance).
            # tribe.19: tribe.18 after device round air-D (a roam is another network; a stale session is proved
            # at once on the new path; same patches).
            # tribe.18: tribe.17 after the second review (handshake by time only, RandomTrailers as the engine
            # reads it, service TX settled over the handshake window; same patches).
            # tribe.17: tribe.16 after its review (service traffic from the session's config, idle end of an
            # episode, sampling gaps, data_stall_s for the app's failover; same patches).
            # tribe.16: tribe.15 + one definition of "data is flowing" for the stall ladder and the app's
            # failover (TribeRoaming.swift, patch 0017 exports data_quiet_s; device round 24.11, B1).
            # tribe.15: tribe.14 + the probe engine's host limits (in-app probe host). tribe.14: tribe.12 (Xray core amnezia-xray-core v1.261101.0 on Go 1.27.4, LibXrayTribeHTTP,
            # FreeOSMemory loop once per process, the Scanner's probe engine) + the tunnel-side data
            # watch (patches 0012 and 0016).
            # tribe.25 (release 152): tribe.24 (tribe.22 + path_ms, core 0017 + engine 0016, fork PR #34) built with
            # Go 1.27.5 (fork PR #32's tribe.23 = tribe.22 on Go 1.27.5); one version carries both.
            # tribe.26: tribe.25 + adapter patch 0020 (re-up in place: the stall ladder's stage-3 soft restart and the
            # app's `reassert` message apply the session's network settings again on top of a new device).
            self.requires("awg-apple/3.1.5-tribe.26")
            # Cut geo pair, shipped as appex resources and passed as datDir.
            self.requires("tribe-xray-geo/1.0.0")
            self.requires("hev-socks5-tunnel/2.15.0-tribe.2", options={"as_framework": True})
            self.requires("openvpnadapter/1.0.0")

        if os == "Android":
            # tribe.3: tribe.2 (core v1.261101.0, root TribeOutboundStatsJSON, no geo in the AAR) +
            # the Scanner's probe engine (TribeScanMessage / TribeScanStopAll / TribeScanSetProtector).
            # tribe.5: tribe.3 + core 0015 (the VLESS outbound decides its splice flag before it dials; data race).
            # tribe.6: tribe.5 + path_ms, the Scanner row's device -> server latency (core 0017, engine 0016, fork PR #34).
            # tribe.7 (release 152): tribe.6 built with Go 1.27.5 (fork PR #32), its own artifact lock.
            self.requires("amnezia-libxray/1.0.3-tribe.7")
            # Cut geo pair, packed as APK assets tribe-geo/ and installed on disk by Xray.kt as datDir.
            self.requires("tribe-xray-geo/1.0.0")
            # AVPN tribe.2: tribe.1 + the userspace RU split (patch 0002, off unless the session asks for it - §28-A);
            # tribe.4: + the split's TCP failures counted by cause in its stats line (audit 12.12, F10);
            # tribe.5 (release 152): tribe.4 + amneziawg-go v3.1.20261116 and Go 1.26.12 (fork PR #32's tribe.3), the core
            # moved after every Tribe patch.
            self.requires("awg-android/3.1.20260814-tribe.5")
            self.requires("openvpn-pt-android/1.0.0")

        # expicitly use libssh@amnezia to prevent it from being downloaded from conan-center
        self.requires("libssh/0.11.3@amnezia")
        # OpenSSL 3.5 LTS (3.6 is end of life since 2026-11-01; recipes/openssl/conanfile.py).
        self.requires("openssl/3.5.10")
        self.requires("zlib/1.3.2")
