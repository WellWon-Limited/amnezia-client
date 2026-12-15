import Foundation
import Network
import NetworkExtension

// AVPN (build 147, plan ios-ondemand-xray; CONNECT-INVARIANTS §27): the provider side of a keep-tunnel Xray session -
// one whose saved profile says `tribeSessionMetadata.keep_tunnel = 1` and may therefore get the iOS On-Demand rule.
// Such an extension never ends its tunnel itself: the rules and numbers are XrayCoreRecovery.swift, the restart and
// its schedule XrayRoamDriver / XrayCoreRecoveryEngine (XraySocketCallbackLifecycle.swift, both host-tested); here
// only the provider's operations handed to them, the errors' classes, the journal records, the answer to a start
// asked by iOS, the hold settings and the `engine_down` status reply. Own file: the upstream Amnezia files
// (PacketTunnelProvider.swift, PacketTunnelProvider+Xray.swift) only call in here at marked `// AVPN` points.
// Nothing here runs for AmneziaWG / OpenVPN, nor for an Xray session without the key - except the device
// verification hook at the end, which is not compiled into any release build. This file never ends the tunnel.

extension PacketTunnelProvider {
    // MARK: - errors -> failure classes

    /// What a failed start or restart of the core is for the recovery. T2 (a retry cannot change it): the saved
    /// config this extension cannot read, geo data or the resource directory missing, listen / port not parseable.
    static func xrayFailureClass(_ error: Error) -> XrayCoreFailureClass {
        guard let known = error as? XrayErrors else {
            // Thrown while decoding the saved envelope or the core's JSON: the same bytes fail the same way again.
            if error is DecodingError || (error as NSError).domain == NSCocoaErrorDomain { return .deterministic }
            return .transient
        }
        switch known {
        case .supersededSession:
            return .superseded
        case .upstreamLeaseTerminal, .upstreamLeaseInvalid, .upstreamOsStart:
            return .leaseEnded
        case .noXrayConfig, .xrayConfigIsWrong, .cantParseListenAndPort, .xrayGeoDataMissing, .xrayResourceDirMissing,
             .injectedUnreadableConfig:
            return .deterministic
        case .cantSaveXrayConfig, .cantAcquireLocalPort, .cantSaveHevSocksConfig, .cantRegisterSocketProtection,
             .callbackSlotBusy, .xrayCoreStartFailed, .socketProtectionFailed, .tun2socksExited,
             .networkSettingsTimeout, .injectedFault:
            return .transient
        }
    }

    // MARK: - session

    var survivalMetadata: [String: Any]? {
        #if os(iOS)
        if let m = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["tribeSessionMetadata"] as? [String: Any],
           XrayCoreRecovery.survival(m) { return m }
        #endif
        return nil
    }

    var survivalStartAllowed: Bool {
        guard let m = survivalMetadata else { return true }
        guard let store = TribeSharedState.appGroup else { return false }
        let intent = store.read("TribeIntentState.json")
        guard let survivalBinding, XrayCoreRecovery.Binding(m, intent) == survivalBinding else { return false }
        if tribeStartSource != nil {
            return intent["action"] as? String == "resume" && intent["failed"] as? Bool != true
        }
        let stop = store.read("TribeLastStop.json")
        if stop["intentional"] as? Bool == true,
           let cfg = m["generation"] as? String, stop["configuration_generation"] as? String == cfg,
           ((stop["utc_ms"] as? NSNumber)?.int64Value ?? 0) >= ((intent["created_ms"] as? NSNumber)?.int64Value ?? 0) {
            return false
        }
        return XrayCoreRecovery.startAllowed(m, intent, expected: survivalBinding)
    }

    /// startTunnel of an Xray profile: a new tunnel session (its ticket is returned - review round 2 F1 / F2,
    /// TunnelRuntimeSession.beginTunnel) and the recovery starts over for it; only a keep-tunnel session gets its
    /// operations (without them every entry below does nothing).
    func xrayBeginRecoverySession() -> UInt64 {
        let tunnel = xrayRuntimeSession.beginTunnel()
        xrayRecovery.reset(ops: xrayKeepTunnel ? xrayRecoveryOps(tunnel: tunnel) : nil, tunnel: tunnel)
        xrayDebugFaultSessionBegan()
        return tunnel
    }

    private func xrayRecoveryOps(tunnel: UInt64) -> XrayCoreRecoveryEngine.Ops {
        XrayCoreRecoveryEngine.Ops(
            // Both halves of the restart present the ticket of the tunnel session they belong to: the stop and
            // the start move the generation only while that session is the current one and its stop has not begun.
            stopCore: { [weak self] in self?.stopXray(restartOf: tunnel) { } },
            startCore: { [weak self] done in
                guard let self else { done(XrayErrors.supersededSession); return }
                self.startXray(preservingCounters: true, restartOf: tunnel, completionHandler: done)
            },
            classify: { Self.xrayFailureClass($0) },
            sessionStopping: { [weak self] in self?.tribeStartSlot.sessionStopping ?? true },
            leaseEnded: { [weak self] in self?.upstreamBlocksCoreRestart ?? true },
            waitEarlierRun: {
                _ = XrayHevRuns.shared.waitIdle(until: Date().addingTimeInterval(XrayHevStop.exitLimitSeconds))
            },
            setReasserting: { [weak self] on in self?.reasserting = on },
            pathUsable: { [weak self] in self?.xrayCurrentPathUsable() ?? false },
            now: { ProcessInfo.processInfo.systemUptime },
            after: { [weak self] delay, item in
                self?.networkChangeApplyQueue.asyncAfter(deadline: .now() + delay, execute: item)
            },
            record: { [weak self] event, fields in
                var all = fields
                all["generation"] = self?.tribeRuntimeGeneration ?? ""
                TribeSharedState.appGroup?.recordAsync(source: "ne", event: event, fields: all)
            },
            log: { xrayLog(.error, message: $0) },
            queue: networkChangeApplyQueue, survival: survivalMetadata != nil,
            installHold: { [weak self] done in
                guard let self, self.xrayRecovery.serves(tunnel), !self.tribeStartSlot.sessionStopping else { return }
                let once = XrayOnce()
                DispatchQueue.global().asyncAfter(deadline: .now() + XrayCoreRecoveryPolicy.osStartSettingsWaitSeconds) {
                    if once.take() { done(false) }
                }
                self.setTunnelNetworkSettings(self.xrayHoldNetworkSettings()) { error in
                    if once.take() { done(error == nil) }
                }
            })
    }

    /// The one gate in front of every restart of a keep-tunnel session's core, whoever asks (review F5).
    func xrayRestartAllowed() -> Bool {
        xrayRecovery.restartAllowed()
    }

    /// R1: the core or hev of tunnel session `tunnel` is gone while that session stands.
    func xrayCoreFault(_ cause: String, error: Error, tunnel: UInt64) {
        xrayRecovery.fault(cause: cause, error: error, tunnel: tunnel)
    }

    // MARK: - the answer to startTunnel

    /// One answer per start (the slot of startTunnel). Without the key, or for a start by the app: the error, as in
    /// build 146. A start asked by iOS of a keep-tunnel profile is answered as started when this very start applied
    /// network settings (real or hold settings) and nothing superseded or stopped it (XrayCoreRecovery.osStartAnswer);
    /// the failure then goes to the recovery (R-class) or to hold (T2). After stopTunnel began the slot turns any
    /// success into an error anyway - a stop always wins.
    func xrayAnswerStart(_ outcome: XrayStartOutcome, tunnel: UInt64, expected: XrayCoreRecovery.Binding?,
                         completionHandler: @escaping (Error?) -> Void) {
        xrayRecovery.answerStart(
            outcome, tunnel: tunnel, keepTunnel: xrayKeepTunnel, osStart: tribeStartSource == nil,
            classify: { Self.xrayFailureClass($0) },
            generationCurrent: { [xrayRuntimeSession] in xrayRuntimeSession.isCurrent(generation: $0) },
            stopping: { [tribeStartSlot] in tribeStartSlot.sessionStopping },
            log: { xrayLog(.error, message: $0) },
            veto: {
                guard let expected else { return nil }
                guard xrayRecovery.serves(tunnel), survivalBinding == expected, survivalStartAllowed else {
                    if outcome.error == nil {
                        networkChangeApplyQueue.async { [weak self] in self?.stopXray(restartOf: tunnel) {} }
                    }
                    return XrayErrors.supersededSession
                }
                return nil
            },
            answer: completionHandler)
    }

    /// S2: the fixed part of the Xray settings - the tunnel address, the default IPv4 route, `::/0` without an IPv6
    /// source (§24), DNS 1.1.1.1 - and no split routes: everything the phone sends is captured and stalls.
    func xrayHoldNetworkSettings() -> NEPacketTunnelNetworkSettings {
        XrayCoreRecovery.holdSettings(fullDNS: survivalMetadata != nil)
    }

    // MARK: - socket protection (R3)

    /// A socket could not be bound although an interface index is known: the index may be stale. Read the physical
    /// interface of the current path again; the next dial binds to it. Off the core's thread.
    func xrayRefreshInterfaceAfterProtectFailure() {
        networkChangeApplyQueue.async { [weak self] in
            guard let self, let iface = self.tribeCurrentPhysicalInterface() else { return }
            let index = UInt32(iface.index)
            guard index != self.activeIfaceIdx else { return }
            xrayLog(.error, message: "Tribe recovery (xray): socket protection refused a dial; interface \(self.activeIfaceIdx) -> \(index) (\(iface.name))")
            self.activeIfaceIdx = index
            self.activeIfaceName = iface.name
        }
    }

    // MARK: - status

    /// The status reply while no core runs: `engine_down` with the session metadata (the tribe.22 contract of the
    /// AmneziaWG path, one builder). nil = a core runs, or the session has no key: the reply is as before.
    func xrayEngineDownReply() -> Data? {
        if survivalMetadata != nil {
            guard let phase = xrayRecovery.survivalPhase else { return nil }
            let stopped = xrayRuntimeSession.snapshot().state == .stopped
            return tribeEngineDownPayload(phase: phase == "hold" && !stopped ? "entering_hold" : phase)
        }
        guard xrayKeepTunnel, xrayRecovery.engineDown else { return nil }
        return tribeEngineDownPayload()
    }
}

// MARK: - device verification hook (plan §9 steps 7, 8, 9, 9a) - NOT in release builds

// Compiled only with the Swift condition TRIBE_XRAY_FAULT_HOOK (CMake option of the same name, OFF by default; no
// release script sets it; source gate check_ios_start_park_wiring.sh P10). Without it the four entry points below are
// empty and return nil - the call sites in PacketTunnelProvider+Xray.swift need no condition of their own.
//
// A reason-17 stop cannot be produced on demand and neither can a dying core, so the device round injects the faults.
// The steps need the app CLOSED (a hold is healed by opening it), so the hook is not a provider message: it is a file
// in the App Group container, put there from the Mac with
//   xcrun devicectl device copy to --device <id> --domain-type appGroupDataContainer \
//       --domain-identifier group.hk.wellwon.tribe --source fault.json --destination TribeDebugXrayFault.json
// and read by the extension at every Xray start and every 2 s while a keep-tunnel session runs. Keys:
//   "id": "<any string>"          a plan is applied once per id (change it to apply the same plan again)
//   "hev_exit": true              make the running hev return now, without a stop (R1)
//   "fail_restarts": N            the next N in-place restarts fail with a transient error (the backoff, engine_down)
//   "deterministic_restart": true the next in-place restart fails for a reason a retry cannot cure (hold)
//   "os_start": "settings"        a start asked by iOS fails at the system's settings step (S2')
//   "os_start": "unreadable"      a start asked by iOS fails before its settings as an unreadable profile (S2, hold)
// "os_start" acts for as long as the file says so; delete the file (or copy `{}`) to end it.
#if TRIBE_XRAY_FAULT_HOOK
final class XrayDebugFaults {
    static let shared = XrayDebugFaults()
    static let fileName = "TribeDebugXrayFault.json"
    private let lock = NSLock()
    private var appliedId = ""
    private var failRestartsLeft = 0
    private var deterministicRestart = false
    private var timer: DispatchSourceTimer?

    static func read() -> [String: Any] {
        guard let container = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: "group.hk.wellwon.tribe"),
              let data = try? Data(contentsOf: container.appendingPathComponent(fileName)),
              let plan = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return [:] }
        return plan
    }

    /// Applies a plan with a new id; true = it asks for hev to return now.
    func apply(_ plan: [String: Any]) -> Bool {
        guard let id = plan["id"] as? String, !id.isEmpty else { return false }
        lock.lock()
        defer { lock.unlock() }
        guard id != appliedId else { return false }
        appliedId = id
        failRestartsLeft = (plan["fail_restarts"] as? NSNumber)?.intValue ?? 0
        deterministicRestart = (plan["deterministic_restart"] as? NSNumber)?.boolValue ?? false
        return (plan["hev_exit"] as? NSNumber)?.boolValue ?? false
    }

    func takeRestartFault() -> XrayErrors? {
        lock.lock()
        defer { lock.unlock() }
        if deterministicRestart {
            deterministicRestart = false
            return .injectedUnreadableConfig
        }
        guard failRestartsLeft > 0 else { return nil }
        failRestartsLeft -= 1
        return .injectedFault
    }

    func startPolling(_ tick: @escaping () -> Void) {
        lock.lock()
        timer?.cancel()
        let source = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        source.schedule(deadline: .now() + 2, repeating: 2)
        source.setEventHandler(handler: tick)
        timer = source
        lock.unlock()
        source.resume()
    }

    func stopPolling() {
        lock.lock()
        timer?.cancel()
        timer = nil
        lock.unlock()
    }
}

extension PacketTunnelProvider {
    func xrayDebugFaultSessionBegan() {
        guard xrayKeepTunnel else {
            XrayDebugFaults.shared.stopPolling()
            return
        }
        xrayLog(.error, message: "Tribe DEBUG fault hook is compiled in (device verification build)")
        XrayDebugFaults.shared.startPolling { [weak self] in
            guard let self, self.xrayKeepTunnel, !self.tribeStartSlot.sessionStopping else { return }
            guard XrayDebugFaults.shared.apply(XrayDebugFaults.read()) else { return }
            // hev returns while its generation is current: exactly what handleTun2socksExit sees for a dying hev.
            let rc = LiveHevControl().tryQuit()
            xrayLog(.error, message: "Tribe DEBUG fault: hev asked to return (rc=\(rc))")
            TribeSharedState.appGroup?.recordAsync(source: "ne", event: "xray_debug_fault", fields: ["fault": "hev_exit", "rc": Int(rc)])
        }
    }

    func xrayDebugFaultOnStart(inSessionRestart: Bool, osStart: Bool) -> Error? {
        if inSessionRestart {
            _ = XrayDebugFaults.shared.apply(XrayDebugFaults.read())
            guard let fault = XrayDebugFaults.shared.takeRestartFault() else { return nil }
            TribeSharedState.appGroup?.recordAsync(source: "ne", event: "xray_debug_fault", fields: ["fault": "restart", "error": "\(fault)"])
            return fault
        }
        guard osStart, XrayDebugFaults.read()["os_start"] as? String == "unreadable" else { return nil }
        TribeSharedState.appGroup?.recordAsync(source: "ne", event: "xray_debug_fault", fields: ["fault": "os_start_unreadable"])
        return XrayErrors.injectedUnreadableConfig
    }

    func xrayDebugFaultOnOsStartSettings() -> Error? {
        guard XrayDebugFaults.read()["os_start"] as? String == "settings" else { return nil }
        TribeSharedState.appGroup?.recordAsync(source: "ne", event: "xray_debug_fault", fields: ["fault": "os_start_settings"])
        return XrayErrors.networkSettingsTimeout
    }
}
#else
extension PacketTunnelProvider {
    func xrayDebugFaultSessionBegan() {}
    func xrayDebugFaultOnStart(inSessionRestart: Bool, osStart: Bool) -> Error? { nil }
    func xrayDebugFaultOnOsStartSettings() -> Error? { nil }
}
#endif
