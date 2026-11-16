import Darwin
import Foundation
import Network
import NetworkExtension
import ObjectiveC
import os

// AVPN (Scanner, lane L4; plan scanner-client-plan.md v2.2 §2.3, CONNECT-INVARIANTS §32): the provider glue of
// the probe host (TribeScanHost.swift). Own file: the upstream Amnezia files only call in here at `// AVPN`
// points - PacketTunnelProvider.swift (the scan dispatch, the reply for actions without a branch, the stop-all
// on stopTunnel), PacketTunnelProvider+Xray.swift (stop-all inside stopXray's gate, before the core stops),
// PacketTunnelProvider+WireGuard.swift (stop-all before a soft restart and before a configuration switch) and
// our PacketTunnelProvider+Upstream.swift (stop-all before a terminal lease answer stops the core).
//
// Nothing here runs until the app sends its first scan_* message: no monitor, no engine call, no state. Nothing
// here acts on the tunnel: no connect, stop, restart, route or socket of the tunnel; probe sockets are bound by
// the engine itself to the index passed in the host options, so a probe's failure stays the probe's.
//
// AWG mini probe (patch 0014): this host passes what the runner needs - the physical interface index and, on an
// AmneziaWG tunnel, `awg_live_peer` (the adapter's current peer) with scan_start; it refuses awg_mini candidates
// when that peer cannot be read, and stops every scan before a peer change of the live tunnel. Its pool is
// offered (lowered by memory headroom); the app gates it. Build 140's in-place peer switch must call
// tribeScanStopAllIfUsed first (PacketTunnelProvider+DataWatch.swift tribeSwitchConfiguration). The adapter's
// own backend restarts (TribeRoaming pause/resume, in-place soft restart, fresh port) keep the same peer and are
// not hooked: a probe session then is wasteful for the probe, not unsafe for the tunnel.

/// Per provider: the host (made on the first scan message) and the scan's own path monitor ("ne" source).
final class TribeScanProviderState {
    let generation = TribeScanPathGeneration()
    let messageQueue = DispatchQueue(label: Constants.processQueueName + ".tribe-scan", attributes: .concurrent)
    private let monitorQueue = DispatchQueue(label: Constants.processQueueName + ".tribe-scan-path")
    private let lock = NSLock()
    private var hostStorage: TribeScanHost?
    private var monitor: NWPathMonitor?
    private var satisfiedStorage: Bool?

    var host: TribeScanHost? {
        lock.lock()
        defer { lock.unlock() }
        return hostStorage
    }

    /// nil until the monitor delivered its first path.
    var satisfied: Bool? {
        lock.lock()
        defer { lock.unlock() }
        return satisfiedStorage
    }

    func host(orMake make: () -> TribeScanHost) -> TribeScanHost {
        lock.lock()
        defer { lock.unlock() }
        if let hostStorage { return hostStorage }
        let made = make()
        hostStorage = made
        // The tunnel's own utun (and any other VPN) is type .other: the path seen here is the physical one.
        let pathMonitor = NWPathMonitor(prohibitedInterfaceTypes: [.other])
        pathMonitor.pathUpdateHandler = { [weak self] path in self?.observe(path) }
        pathMonitor.start(queue: monitorQueue)
        monitor = pathMonitor
        return made
    }

    private func observe(_ path: Network.NWPath) {
        let facts = Self.facts(of: path)
        lock.lock()
        satisfiedStorage = facts.satisfied
        lock.unlock()
        generation.observe(signature: facts.signature)
    }

    static func facts(of path: Network.NWPath) -> TribeScanPathFacts {
        let physical = path.availableInterfaces.filter {
            $0.type != .loopback && $0.type != .other && !PacketTunnelProvider.isVirtualInterfaceName($0.name)
                && path.usesInterfaceType($0.type)
        }
        let interfaces = physical.map { "\(typeName($0.type)):\($0.name):\($0.index)" }
        let addresses = TribeScanPathFacts.addresses(ofInterfaces: Set(physical.map(\.name)))
        return TribeScanPathFacts(satisfied: path.status == .satisfied, interfaces: interfaces,
                                  addresses: addresses, gateways: path.gateways.map { "\($0)" })
    }

    private static func typeName(_ type: NWInterface.InterfaceType) -> String {
        switch type {
        case .wifi: return "wifi"
        case .cellular: return "cellular"
        case .wiredEthernet: return "wired"
        case .loopback: return "loopback"
        case .other: return "other"
        @unknown default: return "unknown"
        }
    }
}

/// The adapter's answer, handed from its work queue to the waiting scan queue.
private final class TribeScanPeerBox {
    private let lock = NSLock()
    private var storage: String?
    func set(_ v: String?) { lock.lock(); storage = v; lock.unlock() }
    var value: String? { lock.lock(); defer { lock.unlock() }; return storage }
}

private var tribeScanStateKey: UInt8 = 0
private let tribeScanStateLock = NSLock()

extension PacketTunnelProvider {
    /// Actions handleAppMessage has a branch for. An action outside this set is answered with
    /// {"error":"unknown_action"} before the branches (plan §2.3, risk R4): add every new branch's action here
    /// (run_ios_swift_checks.sh fails when a branch is missing from the set).
    static let tribeAppActionsWithBranch: Set<String> = [
        Constants.kActionStatus,
        Constants.kActionRebind,
        Constants.kActionSoftRestart,
        UpstreamProviderKeys.actionLeaseSet,
    ]

    func tribeAppActionHasBranch(_ action: String) -> Bool {
        Self.tribeAppActionsWithBranch.contains(action)
    }

    func tribeAnswerUnknownAction(_ action: String, completionHandler: (Data?) -> Void) {
        neLog(.info, message: "App message: no branch for action \(TribeScanHost.safeToken(action)); unknown_action")
        completionHandler(TribeScanHost.unknownActionReply)
    }

    private var tribeScanStateIfMade: TribeScanProviderState? {
        tribeScanStateLock.lock()
        defer { tribeScanStateLock.unlock() }
        return objc_getAssociatedObject(self, &tribeScanStateKey) as? TribeScanProviderState
    }

    private var tribeScanState: TribeScanProviderState {
        tribeScanStateLock.lock()
        defer { tribeScanStateLock.unlock() }
        if let state = objc_getAssociatedObject(self, &tribeScanStateKey) as? TribeScanProviderState { return state }
        let state = TribeScanProviderState()
        objc_setAssociatedObject(self, &tribeScanStateKey, state, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
        return state
    }

    /// The dispatch of handleAppMessage: true = a scan message, answered here (off the provider's message
    /// handler: a scan_start that replaces a running scan may wait up to 3 s, a scan_cancel up to 1.5 s). The
    /// bytes are never logged (they carry the scan token and the candidates' configs).
    func tribeHandleScanMessageIfScan(_ messageData: Data, completionHandler: ((Data?) -> Void)?) -> Bool {
        guard let message = TribeScanHost.scanMessage(of: messageData) else { return false }
        let state = tribeScanState
        let host = state.host(orMake: { makeTribeScanHost(state: state) })
        state.messageQueue.async {
            let reply = host.handle(message.bytes, action: message.action)
            completionHandler?(reply)
        }
        return true
    }

    private func makeTribeScanHost(state: TribeScanProviderState) -> TribeScanHost {
        let generation = state.generation
        return TribeScanHost(
            engine: TribeScanEngine(messageFn: LibXrayTribeScanMessage, stopAllFn: LibXrayTribeScanStopAll),
            gate: xrayNativeLifecycleGate,
            path: { [weak self, weak state] in
                // The index the tunnel's own sockets are bound to (the provider's path, never the utun).
                let index = self?.activeIfaceIdx ?? 0
                let satisfied = state?.satisfied ?? (index != 0)
                return TribeScanPathInfo(bindIndex: index, satisfied: satisfied, element: generation.element)
            },
            availableMB: { Self.tribeScanAvailableMB() },
            liveAwgPeer: { [weak self] in self?.tribeScanLiveAwgPeer() ?? .unknown },
            log: { neLog(.info, message: $0) })
    }

    /// The live AmneziaWG tunnel's peer for the scan_start host option `awg_live_peer`: the adapter's CURRENT
    /// peer from its runtime configuration (UAPI), so a peer the tunnel moved to is the one refused.
    /// notAmneziaWG on an Xray / OpenVPN tunnel; unknown on AmneziaWG without a running adapter, without a peer in
    /// its answer, or when it does not answer within 500 ms (the host then refuses awg_mini candidates). The UAPI
    /// text (it carries the private key) is parsed here and dropped, never logged or kept.
    func tribeScanLiveAwgPeer() -> TribeScanHost.LivePeer {
        guard protoType == .wireguard else { return .notAmneziaWG }
        guard let adapter = wgAdapter else { return .unknown }
        let done = DispatchSemaphore(value: 0)
        let box = TribeScanPeerBox()
        adapter.getRuntimeConfiguration { uapi in
            box.set(uapi.flatMap { TribeScanHost.awgLivePeerJSON(fromUAPI: $0) })
            done.signal()
        }
        guard done.wait(timeout: .now() + .milliseconds(500)) == .success, let peer = box.value else { return .unknown }
        return .known(peer)
    }

    static func tribeScanAvailableMB() -> Double? {
#if os(iOS)
        return Double(os_proc_available_memory()) / 1_048_576
#else
        return nil
#endif
    }

    /// Before the tunnel core stops, restarts or changes peer, and on sleep: every scan ends (reason
    /// tunnel_stopped) and its probe instances close, under xrayNativeLifecycleGate. No-op while the app never
    /// started a scan in this process.
    func tribeScanStopAllIfUsed(reason: String) {
        tribeScanStateIfMade?.host?.stopAll(reason: reason)
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        tribeScanStopAllIfUsed(reason: "sleep")
        completionHandler()
    }
}
