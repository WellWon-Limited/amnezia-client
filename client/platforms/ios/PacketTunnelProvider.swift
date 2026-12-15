import Foundation
import NetworkExtension
import Network
import os
import Darwin
import OpenVPNAdapter

enum TunnelProtoType: String {
  case wireguard, openvpn, xray

}

struct Constants {
  static let kDefaultPathKey = "defaultPath"
  static let processQueueName = "org.amnezia.process-packets"
  static let kActivationAttemptId = "activationAttemptId"
  static let ovpnConfigKey = "ovpn"
  static let xrayConfigKey = "xray"
  static let wireGuardConfigKey = "wireguard"
  static let loggerTag = "NET"
  
  static let kActionStart = "start"
  static let kActionRestart = "restart"
  static let kActionStop = "stop"
  static let kActionGetTunnelId = "getTunnelId"
  static let kActionStatus = "status"
  static let kActionRebind = "rebind" // AVPN BUG-4 auto-heal: listen_port=0 в живом awg-go
  // AVPN (U6, awg-apple tribe.8): мягкий рестарт бэкенда — wgTurnOff+wgTurnOn на том же TUN-fd
  // без setTunnelNetworkSettings; utun и потоки приложений (звонки) живут.
  static let kActionSoftRestart = "soft_restart"
  // AVPN (awg-apple tribe.26, iOS background stall 15.12): re-up in place - a new device on the same TUN on top of the
  // session's network settings applied again (the stall ladder's stage-3 step, asked by the app on its return to the
  // foreground over a stalled session). Reply: {"reassert":"performed"} | {"reassert":"denied","reason":...}.
  static let kActionReassert = "reassert"
  static let kActionIsServerReachable = "isServerReachable"
  static let kMessageKeyAction = "action"
  static let kMessageKeyTunnelId = "tunnelId"
  // AVPN (awg-apple tribe.26, review F5): the session generation a `reassert` request is about.
  static let kMessageKeyGeneration = "generation"
  static let kMessageKeyConfig = "config"
  static let kMessageKeyErrorCode = "errorCode"
  static let kMessageKeyHost = "host"
  static let kMessageKeyPort = "port"
  static let kMessageKeyOnDemand = "is-on-demand"
  static let kMessageKeySplitTunnelType = "SplitTunnelType"
  static let kMessageKeySplitTunnelSites = "SplitTunnelSites"
}

class PacketTunnelProvider: NEPacketTunnelProvider {
    var tribeLastRecoverySummary = ""
    var tribeRuntimeGeneration = UUID().uuidString
    // AVPN (build 141, data watch): the provider's half of the tunnel-side data watch
    // (TribeDataWatchRuntime.swift). Idle unless the app's plan file switches the watch on.
    let tribeDataWatch = TribeDataWatchRuntime()
    /// AVPN (build 141, data watch stage 2): the configuration the session was started with (the
    /// profile's node); an in-place switch goes back to it when the candidates are exhausted.
    var tribeHomeConfiguration: TunnelConfiguration?
    /// AVPN (build 141, data watch stage 2): who started this run of the tunnel - the
    /// `tribeStartSource` of the start options (the app and our commands always pass one), nil
    /// when the start carried none (iOS: Settings, On-Demand).
    var tribeStartSource: String?

    // AVPN (D5): the adapter reference is cleared from the adapter's own workQueue (stop
    // completion) and read from the provider's message queue; guard every access with a lock.
    private let wgAdapterLock = NSLock()
    private var wgAdapterStorage: WireGuardAdapter?
    var wgAdapter: WireGuardAdapter? {
        get { wgAdapterLock.lock(); defer { wgAdapterLock.unlock() }; return wgAdapterStorage }
        set { wgAdapterLock.lock(); wgAdapterStorage = newValue; wgAdapterLock.unlock() }
    }

    /// Clears the adapter only if it is still `adapter` (a newer start may already have replaced it).
    func clearWgAdapter(ifIdenticalTo adapter: WireGuardAdapter) {
        wgAdapterLock.lock()
        if wgAdapterStorage === adapter { wgAdapterStorage = nil }
        wgAdapterLock.unlock()
    }
    // AVPN (журнал тестирования v2): строка статистики туннеля в ne.log раз в 10 с, пока включён
    // файловый лог (переключатель журнала). Только чтение счётчиков — на коннект не влияет.
    var tribeStatsTimer: DispatchSourceTimer?
    let tribeStatsQueue = DispatchQueue(label: Constants.processQueueName + ".tribe-stats")
    var ovpnAdapter: OpenVPNAdapter?
    private lazy var openVPNPacketFlowAdapter = PacketTunnelFlowAdapter(flow: packetFlow)
    private let pathMonitorQueue = DispatchQueue(label: Constants.processQueueName + ".path-monitor")
    private let networkChangeQueue = DispatchQueue(label: Constants.processQueueName + ".network-change")
    // AVPN (review R47 H1b): the in-place Xray restart runs here, serially, not on the main queue - its stop waits for
    // hev's run to return (bounded) and must not hold back anything the extension does on main.
    let networkChangeApplyQueue = DispatchQueue(label: Constants.processQueueName + ".network-change-apply") // AVPN (build 147): internal - the keep-tunnel recovery runs its attempts on it (PacketTunnelProvider+XrayRecovery.swift)
    private let pathMonitor = NWPathMonitor()
    private var didReceiveInitialPathUpdate = false
    private var currentPath: Network.NWPath?
    private var currentPathSignature: String?
    // AVPN разделение РФ в расширении (§28): последний физический аплинк, для сброса прямых
    // соединений при его смене. Читается и пишется только на pathMonitorQueue.
    private var directSplitUplink: String?
    private var pendingOpenVPNReconnectWorkItem: DispatchWorkItem?
    private var pendingNetworkChangeWorkItem: DispatchWorkItem?
    private var isApplyingNetworkChange = false
    private var lastOpenVPNReachabilityStatus: OpenVPNReachabilityStatus?

    var splitTunnelType: Int?
    var splitTunnelSites: [String]?
    var openVpnDnsServers: [String] = []
    var openVpnRemoteAddress: String?
    var openVpnRedirectGatewayDef1 = false
    var openVpnLocalAddress: String?
    var openVpnLocalMask: String?
    var openVpnGatewayAddress: String?
    var lastOpenVPNSettings: NEPacketTunnelNetworkSettings?
    var lastOpenVPNStatsLogTime = Date.distantPast

    let vpnReachability = OpenVPNReachability()

    var startHandler: ((Error?) -> Void)?
    var stopHandler: (() -> Void)?
    var protoType: TunnelProtoType?
    
    var activeIfaceIdx: UInt32 = 0
    // Имя выбранного физического интерфейса — только для диагностики (en0/pdp_ip0/…).
    var activeIfaceName: String = ""

    // AVPN backend-first (Task 6): network-change reconnect debounce for the xray tunnel, cached from
    // XrayConfig.networkChangeDebounceMs when startXray() decodes the NE provider configuration (see
    // PacketTunnelProvider+Xray.swift). Default matches the pre-Task-6 literal (1.0s) byte-for-byte.
    var xrayNetworkChangeDebounceSeconds: TimeInterval = 1.0
    // AVPN seamless roaming (2026-09-03): ядро Xray перезапускается ТОЛЬКО при смене физического
    // аплинка (подпись интерфейсов без статуса пути). Потеря и возврат того же Wi-Fi (mesh-роуминг)
    // ядро не трогают: его TCP-сессии переживают паузу радио, а рестарт рвал бы их гарантированно.
    // kill-switch: XrayConfig.restartOnPathLoss=1 -> прежнее поведение (рестарт на любую смену).
    var xrayRestartOnPathLoss = false
    var xrayAppliedUplinkSignature: String?
    // AVPN (case W4, XrayNetworkSettingsStep): this session's network settings are applied (a fresh start clears it).
    var xrayNetworkSettingsApplied = false

    // AVPN (волна AWG 3.1 + Xray, этап D3): runtime-статус и жизненный цикл xray-пути.
    // Сессия (поколение + счётчики rx/tx tun-интерфейса hev), реестр сырого контекста
    // protect-колбэка ядра и gate нативных старт/стоп — см. PacketTunnelProvider+Xray.swift,
    // TunnelRuntimeStatus.swift, XraySocketCallbackLifecycle.swift. AWG/OpenVPN-пути не трогают.
    let xrayRuntimeSession = TunnelRuntimeSession()
    // Счётчики защиты сокетов ядра Xray — чтобы «Подключено без трафика» перестало быть
    // безымянным: видно, сколько дозвонов реально привязано к физическому интерфейсу.
    let xrayProtectCounters = XrayProtectCounters()
    let xraySocketCallbackRegistry = XraySocketCallbackRegistry<XraySocketCallbackContext>()
    let xrayNativeLifecycleGate = XrayNativeLifecycleGate()
    // Последняя причина отказа старта Xray (текст ядра): уходит в статус-ответ приложению,
    // чтобы «вечное подключение» на устройстве имело внятную причину.
    var lastXrayStartFailure: String?
    // AVPN (upstream nodes): lease renewer, SOCKS endpoint of the core, terminal stop (decision E) -
    // PacketTunnelProvider+Upstream.swift.
    let tribeUpstream = TribeUpstreamState()
    // AVPN (device round air-B 24.11): the answer to startTunnel - a stop answers a start still running
    // (TunnelRuntimeStatus.swift, TunnelStartSlot).
    let tribeStartSlot = TunnelStartSlot()
    // AVPN (build 147, plan ios-ondemand-xray; CONNECT-INVARIANTS §27): the saved profile says
    // `tribeSessionMetadata.keep_tunnel = 1` (own Xray, features.ios_on_demand_xray on at connect) - this
    // extension then never ends the tunnel itself: in-place core recovery and hold (XrayCoreRecovery.swift,
    // PacketTunnelProvider+XrayRecovery.swift). false = every Xray path is the one of build 146.
    var xrayKeepTunnel = false
    let xrayRecovery = XrayCoreRecoveryEngine()

    func openVPNPacketFlow() -> OpenVPNAdapterPacketFlow {
        openVPNPacketFlowAdapter
    }

    override init() {
        super.init()
        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            self.currentPath = path
            let signature = self.pathSignature(for: path)
            let hasMeaningfulChange = self.currentPathSignature != signature
            self.currentPathSignature = signature
            self.updateActiveInterfaceIndex(for: path)

            // AVPN разделение РФ в расширении (§28): при смене физического аплинка (Wi-Fi <->
            // сотовая) наружные сокеты прямых соединений остаются на прежнем интерфейсе, а
            // приложение этого не видит — его сторона идёт через TUN. Сбрасываем их, приложение
            // пересоздаёт соединения сразу, как без VPN. «Тот же Wi-Fi пропал и вернулся» подпись
            // не меняет. Без движка разделения вызов ничего не делает.
            let uplink = self.uplinkSignature(for: path)
            if uplink != "none" {
                if let previous = self.directSplitUplink, previous != uplink {
                    let reset = wgDirectSplitPathChanged()
                    if reset > 0 {
                        wg_log(.info, message: "Tribe direct split: uplink changed, reset \(reset) tcp flows")
                    }
                }
                self.directSplitUplink = uplink
            }

            guard self.didReceiveInitialPathUpdate else {
                self.didReceiveInitialPathUpdate = true
                return
            }

            guard hasMeaningfulChange, let proto = self.protoType else { return }

            // WireGuard/AWG and OpenVPN manages network changes internally in its own adapter.
            if proto == .wireguard || proto == .openvpn {
                return
            }

            if proto == .openvpn {
                self.scheduleOpenVPNReconnect(reason: "NWPath changed")
                return
            }

            if self.isApplyingNetworkChange || self.reasserting {
                xrayLog(.debug, message: "Ignoring path change while xray restart is in progress")
                return
            }

            if proto == .xray && !self.xrayRestartOnPathLoss {
                let uplink = self.uplinkSignature(for: path)
                let satisfiable = path.status == .satisfied || path.status == .requiresConnection
                guard satisfiable else {
                    xrayLog(.info, message: "Tribe roaming (xray): path lost, keeping core and TUN (uplink=\(uplink))")
                    return
                }
                // AVPN (build 147, §27): a recovery attempt that came due while there was no usable path runs now
                // (keep-tunnel sessions only; the restart gate is asked inside).
                if self.xrayKeepTunnel { self.xrayRecovery.pathBecameUsable() }
                if uplink == self.xrayAppliedUplinkSignature {
                    xrayLog(.info, message: "Tribe roaming (xray): path back on the same uplink, no restart (uplink=\(uplink))")
                    return
                }
                xrayLog(.info, message: "Tribe roaming (xray): uplink changed \(self.xrayAppliedUplinkSignature ?? "-") -> \(uplink), restarting core")
                self.xrayAppliedUplinkSignature = uplink
            }

            self.scheduleNetworkChangeHandling(for: proto, path: path)
        }
        pathMonitor.start(queue: pathMonitorQueue)

        currentPath = pathMonitor.currentPath
        currentPathSignature = pathSignature(for: pathMonitor.currentPath)
    }

    func updateActiveInterfaceIndex(for path: Network.NWPath?) {
        guard let path else {
            activeIfaceIdx = 0
            return
        }

        // AVPN (девайс-разбор 2026-09-02): исключаем ВИРТУАЛЬНЫЕ интерфейсы — прежде всего наш
        // собственный utun. После setTunnelNetworkSettings он появляется в availableInterfaces с
        // типом .other, и привязка сокета ядра Xray к нему (IP_BOUND_IF) заворачивает дозвон в
        // тот же туннель: наружу не уходит ни одного TCP, коннект «висит подключается» навсегда.
        // Выбор вынесен в primaryPhysicalInterface (общий с подписью аплинка seamless roaming).
        let candidate = primaryPhysicalInterface(for: path)

        if let candidate {
            activeIfaceIdx = UInt32(candidate.index)
            activeIfaceName = candidate.name
        } else {
            activeIfaceIdx = 0
            activeIfaceName = ""
        }
    }

    /// Имена интерфейсов, на которые физический трафик привязывать нельзя: свой NE-туннель
    /// (utun*), IPSec/PPP-туннели сторонних VPN и мосты. Всё остальное считаем физикой.
    static func isVirtualInterfaceName(_ name: String) -> Bool {
        let virtualPrefixes = ["utun", "ipsec", "ppp", "tun", "tap", "bridge"]
        return virtualPrefixes.contains { name.hasPrefix($0) }
    }

    func updateActiveInterfaceIndexForCurrentPath() {
        if let currentPath {
            currentPathSignature = pathSignature(for: currentPath)
            updateActiveInterfaceIndex(for: currentPath)
            return
        }

        currentPath = pathMonitor.currentPath
        currentPathSignature = pathSignature(for: pathMonitor.currentPath)
        updateActiveInterfaceIndex(for: pathMonitor.currentPath)
    }

  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
      if messageData.count == 1 && messageData[0] == 0 {
          guard let completionHandler else { return }
          if protoType == .wireguard {
              handleWireguardAppMessage(messageData, completionHandler: completionHandler)
          } else {
              completionHandler(nil)
          }
          return
      }

      if tribeHandleScanMessageIfScan(messageData, completionHandler: completionHandler) { return } // AVPN (Scanner §2.3): before the log line below - scan messages carry tokens and configs

      guard let message = String(data: messageData, encoding: .utf8) else {
          if let completionHandler {
              completionHandler(nil)
          }
          return
      }

      // AVPN (upstream nodes): `upstream_lease_set` carries the renew token - never logged.
      neLog(.info, title: "App said: ", message: message.contains("upstream_lease") ? "upstream_lease_set (redacted)" : message)

      guard let message = try? JSONSerialization.jsonObject(with: messageData, options: []) as? [String: Any] else {
          if protoType == .wireguard {
              handleWireguardAppMessage(messageData, completionHandler: completionHandler)
              return
          }
          neLog(.error, message: "Failed to serialize message from app")
          return
      }

      guard let completionHandler else {
          neLog(.error, message: "Missing message completion handler")
          return
      }

      guard let action = message[Constants.kMessageKeyAction] as? String else {
          neLog(.error, message: "Missing action key in app message")
          completionHandler(nil)
          return
      }

      guard tribeAppActionHasBranch(action) else { tribeAnswerUnknownAction(action, completionHandler: completionHandler); return } // AVPN (Scanner §2.3, R4): every action gets an answer

      if action == Constants.kActionStatus {
          handleStatusAppMessage(messageData,
                                 completionHandler: completionHandler)
      }

      // AVPN (BUG-4 auto-heal): ребайнд UDP-сокета живого туннеля — новый локальный порт =
      // новый 5-tuple flow (лечит сессионный блок ТСПУ). Только WireGuard/AWG-путь.
      if action == Constants.kActionRebind {
          handleRebindAppMessage(completionHandler: completionHandler)
      }

      // AVPN (U6): шаг 2a лестницы движка перед полным переподъёмом той же ноды — новый сокет и
      // handshake без нового utun. Ответ: {"soft_restart":"performed"} | {"soft_restart":"denied",
      // "reason":"budget"|"not_started"|"offline"|"failed"}.
      if action == Constants.kActionSoftRestart {
          handleSoftRestartAppMessage(completionHandler: completionHandler)
      }

      // AVPN (awg-apple tribe.26): the app's return to the foreground over a stalled AmneziaWG session, before its own
      // data check. Reply when the re-up ended: {"reassert":"performed"} | {"reassert":"denied","reason":...}.
      if action == Constants.kActionReassert {
          handleReassertAppMessage(message, completionHandler: completionHandler)
      }

      // AVPN (upstream nodes, contract section 2): the lease of a provisional start, handed over by the app.
      if action == UpstreamProviderKeys.actionLeaseSet {
          handleUpstreamLeaseSetMessage(message, completionHandler: completionHandler)
      }
  }

    override func startTunnel(options: [String : NSObject]? = nil,
                              completionHandler: @escaping ((any Error)?) -> Void) {
        // AVPN (Scanner, review F1): a started tunnel reopens the scan host. AVPN (air-B 24.11): one answer per start,
        // and a stop answers a start that is still running (tribeStartSlot).
        let completionHandler = tribeStartSlot.begin(tribeScanReopenOnSuccess(completionHandler))
        tribeRuntimeGeneration = UUID().uuidString
        let metadata = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["tribeSessionMetadata"] as? [String: Any] ?? [:]
        // Кто поднял туннель: приложение и наши команды передают tribeStartSource, iOS (Настройки,
        // On-Demand после системной остановки) — нет.
        tribeStartSource = options?["tribeStartSource"] as? String // AVPN (build 141, data watch stage 2)
        xrayKeepTunnel = XrayCoreRecovery.keepTunnel(metadata: metadata) // AVPN (build 147, §27): known before anything is decoded
        let startSource = tribeStartSource ?? "os"
        TribeSharedState.appGroup?.record(source: "ne", event: "start", fields: ["generation": tribeRuntimeGeneration, "configuration_generation": metadata["generation"] ?? "legacy", "node_id": metadata["node_id"] ?? "unknown", "proto": metadata["proto"] ?? "unknown", "start_source": startSource])

        let activationAttemptId = options?[Constants.kActivationAttemptId] as? String
        let errorNotifier = ErrorNotifier(activationAttemptId: activationAttemptId)

        neLog(.info, message: "Start tunnel source=\(startSource)")
        if let vpnProto = protocolConfiguration as? NEVPNProtocol {
            if #available(iOS 14.0, macOS 11.0, *) {
                var details = "includeAllNetworks=\(vpnProto.includeAllNetworks)"
                if #available(iOS 14.2, macOS 11.0, *) {
                    details += " excludeLocalNetworks=\(vpnProto.excludeLocalNetworks)"
                }
                neLog(.info, title: "Protocol", message: details)
            }
        }

        if let protocolConfiguration = protocolConfiguration as? NETunnelProviderProtocol {
            let providerConfiguration = protocolConfiguration.providerConfiguration
            let providerKeys = providerConfiguration?.keys.sorted().joined(separator: ",") ?? ""
            var protocolDetails = "bundleId=\(protocolConfiguration.providerBundleIdentifier ?? "") keys=[\(providerKeys)]"
            if let ovpnData = providerConfiguration?[Constants.ovpnConfigKey] as? Data {
                let preview = String(decoding: ovpnData.prefix(512), as: UTF8.self)
                protocolDetails += " ovpnBytes=\(ovpnData.count) ovpnPreview=\(preview)"
            }
            neLog(.info, title: "Protocol", message: protocolDetails)

            if (providerConfiguration?[Constants.ovpnConfigKey] as? Data) != nil {
                protoType = .openvpn
            } else if (providerConfiguration?[Constants.wireGuardConfigKey] as? Data) != nil {
                protoType = .wireguard
            } else if (providerConfiguration?[Constants.xrayConfigKey] as? Data) != nil {
                protoType = .xray
            }
        }

        guard let protoType else {
            let error = NSError(domain: "Protocol is not selected", code: 0)
            completionHandler(error)
            return
        }

        cancelPendingOpenVPNReconnect()
        cancelPendingNetworkChangeHandling()
        didReceiveInitialPathUpdate = false
        updateActiveInterfaceIndexForCurrentPath()

        switch protoType {
        case .wireguard:
            startWireguard(activationAttemptId: activationAttemptId,
                           errorNotifier: errorNotifier,
                           completionHandler: completionHandler)
        case .openvpn:
            startOpenVPN(completionHandler: completionHandler)
        case .xray:
            // AVPN (build 147, §27): the start reports its stage; a start asked by iOS of a keep-tunnel profile that
            // failed after this start applied network settings is answered as started and recovers in place
            // (xrayAnswerStart, PacketTunnelProvider+XrayRecovery.swift). Without the key: the error, as before.
            let tunnel = xrayBeginRecoverySession()
            startXray(outcome: { [weak self] outcome in
                guard let self else { completionHandler(outcome.error); return }
                self.xrayAnswerStart(outcome, tunnel: tunnel, completionHandler: completionHandler)
            })

        }
    }

  
    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
#if os(iOS)
        let stopBegan = DispatchTime.now() // AVPN (air-B 24.11): the stop's own duration goes into the stop record
#endif
        let generation = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["tribeSessionMetadata"] as? [String: Any]
        let stop: [String: Any] = ["generation": tribeRuntimeGeneration, "configuration_generation": generation?["generation"] ?? "legacy", "reason": reason.rawValue,
                                   "intentional": reason == .userInitiated || reason == .configurationDisabled || reason == .configurationRemoved || reason == .superceded,
                                   "utc_ms": Int64(Date().timeIntervalSince1970 * 1000)]
        if let store = TribeSharedState.appGroup {
            // The NE is the only writer of TribeLastStop.json and write() replaces it atomically, so a
            // busy lock (peer frozen inside its critical section) must not cost the GUI its K2
            // intentional/reason attribution: fall back to the lock-free atomic write.
            do {
                try store.locked { try store.write(stop, "TribeLastStop.json") }
            } catch TribeSharedStateError.lockBusy {
                try? store.write(stop, "TribeLastStop.json")
            } catch {}
            store.record(source: "ne", event: "stop", fields: stop)
        }

        // AVPN (device round air-B 24.11; review R43 F3): one ordered decision for the two answers (TunnelStartSlot in
        // TunnelRuntimeStatus.swift). From here a start can only be answered with an error; when the native stop is
        // done (it no longer waits for a hev that never ran: XrayHevStop), a start still unanswered is answered and one
        // being delivered is waited for - the start's answer always reaches the system before the stop's. The stop
        // record gets the stop's own duration and whether a start was unanswered when the stop came, before the system
        // hears the stop is done - the app logs both with the Disconnected ("NE last stop"). Nothing of the session
        // runs any more by then, so the settings it applied go with the session (the system removes the tunnel's
        // virtual interface once the stop is answered; "pass nil to clear" is for a provider that keeps its tunnel -
        // review R43 F4). iOS only: the macOS NE target (not built by Tribe) keeps its stop as it was.
#if os(iOS)
        let startPendingAtStop = tribeStartSlot.stopBegan()
        let completionHandler: () -> Void = { [tribeStartSlot] in
            _ = tribeStartSlot.abortForStop()
            var done = stop
            done["stop_ms"] = Int64((DispatchTime.now().uptimeNanoseconds - stopBegan.uptimeNanoseconds) / 1_000_000)
            done["start_pending"] = startPendingAtStop ? 1 : 0
            try? TribeSharedState.appGroup?.write(done, "TribeLastStop.json")
            completionHandler()
        }
#endif

        tribeScanStopAllIfUsed(reason: "tunnel_stop", close: true) // AVPN (Scanner §2.3): probes end before any core stops; host closed
        cancelPendingOpenVPNReconnect()
        cancelPendingNetworkChangeHandling()

        guard let protoType else {
            completionHandler()
            return
        }

        switch protoType {
        case .wireguard:
            stopWireguard(with: reason,
                          completionHandler: completionHandler)
        case .openvpn:
            stopOpenVPN(with: reason,
                        completionHandler: completionHandler)
        case .xray:
            // AVPN (upstream nodes, contract section 6; review E5 of 18.11): the core stops first, then the seat is
            // released (<= 1.5 s) over the extension's direct path - never through the tunnel being abandoned.
            stopXrayThenReleaseUpstream(completionHandler: completionHandler)
        }
    }
  
    func handleStatusAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        guard let protoType else {
            completionHandler?(nil)
            return
        }

        switch protoType {
        case .wireguard:
            handleWireguardStatusMessage(messageData, completionHandler: completionHandler)
        case .openvpn:
            handleOpenVPNStatusMessage(messageData, completionHandler: completionHandler)
        case .xray:
            // AVPN (этап D3): rx/tx xray-пути для IosController::checkStatus / HealthLoop.
            handleXrayStatusMessage(completionHandler: completionHandler)
        }
    }
  
    // MARK: Network observing methods
    override func observeValue(forKeyPath keyPath: String?,
                               of object: Any?,
                               change: [NSKeyValueChangeKey: Any]?,
                               context: UnsafeMutableRawPointer?) {
        guard Constants.kDefaultPathKey == keyPath else {
            return
        }
    }
  
    private func handle(networkChange changePath: Network.NWPath, completion: @escaping (Error?) -> Void) {
        guard protoType == .xray else {
            updateActiveInterfaceIndex(for: changePath)
            completion(nil)
            return
        }

        updateActiveInterfaceIndex(for: changePath)
        // AVPN (upstream nodes, decision E): a terminal lease answer stopped the core for good.
        if upstreamBlocksCoreRestart {
            xrayLog(.info, message: "Tribe upstream: lease ended, core not restarted on the network change")
            completion(nil)
            return
        }
        // AVPN (build 147, §27; review F5): a keep-tunnel session asks the one gate of every restart (not held, lease
        // not ended, not stopping, no attempt in flight) and restarts through its recovery - a failed restart never
        // ends the tunnel (XrayCoreRecoveryEngine.uplinkChanged). The driver below is for sessions without the key.
        guard !xrayKeepTunnel else {
            guard xrayRestartAllowed() else {
                xrayLog(.info, message: "Tribe recovery (xray): core not restarted on the network change (held, stopping or an attempt in flight)")
                completion(nil)
                return
            }
            xrayLog(.info, message: "Applying network change to xray tunnel (keep-tunnel)")
            xrayRecovery.uplinkChanged(completion: completion)
            return
        }
        xrayLog(.info, message: "Applying network change to xray tunnel")
        noteUpstreamBytesBeforeCoreRestart() // AVPN (upstream nodes): hev zeroes its counters on restart
        // AVPN (этап D3): рестарт внутри той же NE-сессии — кумулятив rx/tx сохраняем.
        // AVPN (review R47 H1b): `reasserting` is cleared only by a restart that carries traffic again; a failed one is
        // tried once more after the earlier hev returned, then ends the tunnel with its error (XrayRoamDriver).
        let driver = XrayRoamDriver(
            stopCore: { [weak self] in self?.stopXray { } },
            startCore: { [weak self] done in
                guard let self else { done(XrayErrors.supersededSession); return }
                self.startXray(preservingCounters: true, completionHandler: done)
            },
            classify: { [weak self] error in
                let xe = error as? XrayErrors
                return (superseded: xe == .supersededSession,
                        leaseEnded: xe == .upstreamLeaseTerminal || (self?.upstreamBlocksCoreRestart ?? false))
            },
            sessionStopping: { [weak self] in self?.tribeStartSlot.sessionStopping ?? true },
            waitEarlierRun: { _ = XrayHevRuns.shared.waitIdle(until: Date().addingTimeInterval(XrayHevStop.exitLimitSeconds)) },
            setReasserting: { [weak self] on in self?.reasserting = on },
            endTunnel: { [weak self] error in self?.cancelTunnelWithError(error) },
            log: { xrayLog(.error, message: $0) },
            queue: networkChangeApplyQueue)
        driver.run(completion: completion)
    }

    private func scheduleNetworkChangeHandling(for proto: TunnelProtoType, path: Network.NWPath) {
        guard proto == .xray else { return }

        pendingNetworkChangeWorkItem?.cancel()

        let workItem = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.pendingNetworkChangeWorkItem = nil

            if self.isApplyingNetworkChange || self.reasserting {
                xrayLog(.debug, message: "Skipping network change while restart is already in progress")
                return
            }

            self.isApplyingNetworkChange = true
            // AVPN (review R47 H1b): off the main queue (the restart's stop waits for hev, bounded); its outcome is
            // handled inside (XrayRoamDriver) - here only the "a restart is in flight" flag ends.
            self.networkChangeApplyQueue.async {
                self.handle(networkChange: path) { [weak self] error in
                    if let error { xrayLog(.info, message: "Tribe roaming (xray): network change ended with \(error)") }
                    self?.networkChangeQueue.async {
                        self?.isApplyingNetworkChange = false
                    }
                }
            }
        }

        pendingNetworkChangeWorkItem = workItem
        // AVPN backend-first (Task 6): server-tunable via xrayNetworkChangeDebounceSeconds (cached from
        // XrayConfig.networkChangeDebounceMs at startXray()); fallback 1.0s unchanged.
        networkChangeQueue.asyncAfter(deadline: .now() + xrayNetworkChangeDebounceSeconds, execute: workItem)
    }

    private func scheduleOpenVPNReconnect(reason: String) {
        guard protoType == .openvpn else { return }

        pendingOpenVPNReconnectWorkItem?.cancel()

        let workItem = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.pendingOpenVPNReconnectWorkItem = nil

            guard self.protoType == .openvpn else { return }

            if self.reasserting {
                ovpnLog(.debug, message: "Skipping OpenVPN reconnect while session is already reasserting")
                return
            }

            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                guard !self.reasserting else {
                    ovpnLog(.debug, message: "Skipping OpenVPN reconnect while session is already reasserting")
                    return
                }

                ovpnLog(.info, message: "\(reason), reconnecting OpenVPN session")
                self.ovpnAdapter?.reconnect(afterTimeInterval: 1)
            }
        }

        pendingOpenVPNReconnectWorkItem = workItem
        networkChangeQueue.asyncAfter(deadline: .now() + 1.0, execute: workItem)
    }

    func handleOpenVPNReachabilityChange(_ status: OpenVPNReachabilityStatus) {
        defer { lastOpenVPNReachabilityStatus = status }

        guard let previousStatus = lastOpenVPNReachabilityStatus else {
            return
        }

        guard previousStatus != status else {
            return
        }

        switch status {
        case .reachableViaWiFi, .reachableViaWWAN:
            scheduleOpenVPNReconnect(reason: "Reachability changed")
        default:
            break
        }
    }

    private func cancelPendingOpenVPNReconnect() {
        pendingOpenVPNReconnectWorkItem?.cancel()
        pendingOpenVPNReconnectWorkItem = nil
        lastOpenVPNReachabilityStatus = nil
    }

    private func cancelPendingNetworkChangeHandling() {
        pendingNetworkChangeWorkItem?.cancel()
        pendingNetworkChangeWorkItem = nil
        isApplyingNetworkChange = false
        // AVPN (build 147, §27): a start and a stop end the tunnel session - no in-place restart of it takes a
        // generation from here (before the stop's own generation move: TunnelRuntimeSession.beginRestart) - and
        // cancel the pending recovery attempt.
        xrayRuntimeSession.endTunnel()
        xrayRecovery.reset(ops: nil)
    }
}

// AVPN seamless roaming: internal (не private) — нужны из PacketTunnelProvider+Xray.swift.
extension PacketTunnelProvider {
    // AVPN seamless roaming: подпись аплинка текущего пути (private-поля монитора — только отсюда).
    func currentUplinkSignature() -> String {
        uplinkSignature(for: currentPath ?? pathMonitor.currentPath)
    }

    // AVPN seamless roaming: идентичность физического аплинка БЕЗ статуса/дороговизны пути —
    // ТОТ ЖЕ выбор интерфейса, что и updateActiveInterfaceIndex (к нему привязаны сокеты ядра):
    // «тот же Wi-Fi пропал и вернулся» даёт ту же подпись, «Wi-Fi -> сотовая» — другую, а
    // появление сотовой ВТОРЫМ интерфейсом при живом Wi-Fi подпись не меняет.
    func uplinkSignature(for path: Network.NWPath) -> String {
        guard let iface = primaryPhysicalInterface(for: path) else { return "none" }
        let typeName: String
        switch iface.type {
        case .wiredEthernet: typeName = "ethernet"
        case .wifi: typeName = "wifi"
        case .cellular: typeName = "cellular"
        default: typeName = "other"
        }
        return "\(typeName):\(iface.name):\(iface.index)"
    }

    /// AVPN (журнал тестирования v2): текущий аплинк для строки статистики — статус пути и тип
    /// физического интерфейса (wifi/cellular/wired). Читает потокобезопасный pathMonitor.currentPath.
    func tribeUplinkDescription() -> String {
        let path = pathMonitor.currentPath
        let kind: String
        switch primaryPhysicalInterface(for: path)?.type {
        case .wifi: kind = "wifi"
        case .cellular: kind = "cellular"
        case .wiredEthernet: kind = "wired"
        case .none: kind = "none"
        default: kind = "other"
        }
        return "\(path.status)/\(kind)\(path.isExpensive ? "/exp" : "")"
    }

    /// AVPN (build 147, §27): a recovery attempt runs only on a usable path (the monitor is private to this file).
    func xrayCurrentPathUsable() -> Bool {
        let status = pathMonitor.currentPath.status
        return status == .satisfied || status == .requiresConnection
    }

    /// AVPN (build 141, data watch): the physical interface of the current path, for the request
    /// that must bypass the tunnel (private fields of the monitor are reachable only from this file).
    func tribeCurrentPhysicalInterface() -> NWInterface? {
        primaryPhysicalInterface(for: pathMonitor.currentPath)
    }

    /// Предпочтительный ФИЗИЧЕСКИЙ интерфейс пути (без loopback и виртуальных utun/ipsec/…):
    /// единый источник для привязки сокетов Xray и для подписи аплинка.
    func primaryPhysicalInterface(for path: Network.NWPath) -> NWInterface? {
        let preferredTypes: [NWInterface.InterfaceType] = [.wiredEthernet, .wifi, .cellular, .other]
        let nonLoopbackInterfaces = path.availableInterfaces.filter {
            $0.type != .loopback && !Self.isVirtualInterfaceName($0.name)
        }
        let activeInterfaces = nonLoopbackInterfaces.filter { path.usesInterfaceType($0.type) }
        return preferredTypes.compactMap { type in
            activeInterfaces.first { $0.type == type }
        }.first ?? activeInterfaces.first ?? nonLoopbackInterfaces.first
    }
}

private extension PacketTunnelProvider {
    func pathSignature(for path: Network.NWPath) -> String {
        var signatureComponents = [String(describing: path.status)]
        signatureComponents.append(path.isExpensive ? "exp" : "noexp")
        signatureComponents.append(path.isConstrained ? "con" : "nocon")

        // Ignore loopback and tunnel-style `.other` interfaces so Xray does not
        // react to its own utun lifecycle as if the physical uplink changed.
        let preferredTypes: [NWInterface.InterfaceType] = [.wiredEthernet, .wifi, .cellular]
        let externalInterfaces = path.availableInterfaces.filter { interface in
            interface.type == .wiredEthernet || interface.type == .wifi || interface.type == .cellular
        }

        let sortedInterfaces = externalInterfaces.sorted { lhs, rhs in
            if lhs.type == rhs.type {
                return lhs.index < rhs.index
            }

            let lhsOrder = preferredTypes.firstIndex(of: lhs.type) ?? preferredTypes.count
            let rhsOrder = preferredTypes.firstIndex(of: rhs.type) ?? preferredTypes.count

            if lhsOrder == rhsOrder {
                return lhs.index < rhs.index
            }

            return lhsOrder < rhsOrder
        }

        for interface in sortedInterfaces {
            let typeName: String
            switch interface.type {
            case .wiredEthernet: typeName = "ethernet"
            case .wifi: typeName = "wifi"
            case .cellular: typeName = "cellular"
            case .loopback, .other:
                continue
            @unknown default: typeName = "unknown"
            }
            signatureComponents.append("\(typeName):\(interface.index)")
        }

        // Include currently used interface preference ordering
        for type in preferredTypes {
            let usesType = path.usesInterfaceType(type)
            signatureComponents.append("uses-\(type):\(usesType)")
        }

        return signatureComponents.joined(separator: "|")
    }
}

extension WireGuardLogLevel {
  var osLogLevel: OSLogType {
    switch self {
    case .verbose:
      return .debug
    case .error:
      return .error
    }
  }
}

final class PacketTunnelFlowAdapter: NSObject, OpenVPNAdapterPacketFlow {
  private let flow: NEPacketTunnelFlow
  private var readLogCounter = 0
  private var writeLogCounter = 0

  init(flow: NEPacketTunnelFlow) {
    self.flow = flow
    super.init()
  }

  @objc(readPacketsWithCompletionHandler:)
  func readPackets(completionHandler: @escaping ([Data], [NSNumber]) -> Void) {
    flow.readPackets { packets, protocols in
#if os(macOS)
      if self.readLogCounter < 20, let firstPacket = packets.first, let firstProtocol = protocols.first {
        let prefix = firstPacket.prefix(12).map { String(format: "%02x", $0) }.joined()
        let header = Self.describePacketHeader(firstPacket)
        ovpnLog(.info, title: "FlowRead", message: "count=\(packets.count) proto0=\(firstProtocol) len0=\(firstPacket.count) prefix=\(prefix) \(header)")
        self.readLogCounter += 1
      }
#endif
      completionHandler(packets, protocols)
    }
  }

  @objc(writePackets:withProtocols:)
  func writePackets(_ packets: [Data], withProtocols protocols: [NSNumber]) -> Bool {
#if os(macOS)
    if writeLogCounter < 20, let firstPacket = packets.first, let firstProtocol = protocols.first {
      let prefix = firstPacket.prefix(12).map { String(format: "%02x", $0) }.joined()
      let header = Self.describePacketHeader(firstPacket)
      ovpnLog(.info, title: "FlowWrite", message: "count=\(packets.count) proto0=\(firstProtocol) len0=\(firstPacket.count) prefix=\(prefix) \(header)")
      writeLogCounter += 1
    }
#endif
    return flow.writePackets(packets, withProtocols: protocols)
  }

  private static func describePacketHeader(_ packet: Data) -> String {
    guard let versionNibble = packet.first.map({ Int($0 >> 4) }) else {
      return "ip=unknown"
    }

    if versionNibble == 4, packet.count >= 20 {
      let ihl = Int(packet[0] & 0x0f) * 4
      guard ihl >= 20, packet.count >= ihl else {
        return "ip=ipv4 malformed"
      }

      let proto = packet[9]
      let src = "\(packet[12]).\(packet[13]).\(packet[14]).\(packet[15])"
      let dst = "\(packet[16]).\(packet[17]).\(packet[18]).\(packet[19])"
      let l4Offset = ihl
      let ports: String
      if (proto == 6 || proto == 17) && packet.count >= l4Offset + 4 {
        let srcPort = (UInt16(packet[l4Offset]) << 8) | UInt16(packet[l4Offset + 1])
        let dstPort = (UInt16(packet[l4Offset + 2]) << 8) | UInt16(packet[l4Offset + 3])
        ports = "sport=\(srcPort) dport=\(dstPort)"
      } else {
        ports = "sport=- dport=-"
      }
      let protoName: String
      switch proto {
      case 1: protoName = "ICMP"
      case 6: protoName = "TCP"
      case 17: protoName = "UDP"
      default: protoName = "P\(proto)"
      }
      return "ip=ipv4 src=\(src) dst=\(dst) proto=\(protoName) \(ports)"
    }

    if versionNibble == 6, packet.count >= 40 {
      let proto = packet[6]
      func hex16(_ start: Int) -> String {
        let value = (UInt16(packet[start]) << 8) | UInt16(packet[start + 1])
        return String(format: "%x", value)
      }
      let src = stride(from: 8, to: 24, by: 2).map(hex16).joined(separator: ":")
      let dst = stride(from: 24, to: 40, by: 2).map(hex16).joined(separator: ":")
      let l4Offset = 40
      let ports: String
      if (proto == 6 || proto == 17) && packet.count >= l4Offset + 4 {
        let srcPort = (UInt16(packet[l4Offset]) << 8) | UInt16(packet[l4Offset + 1])
        let dstPort = (UInt16(packet[l4Offset + 2]) << 8) | UInt16(packet[l4Offset + 3])
        ports = "sport=\(srcPort) dport=\(dstPort)"
      } else {
        ports = "sport=- dport=-"
      }
      let protoName: String
      switch proto {
      case 58: protoName = "ICMPv6"
      case 6: protoName = "TCP"
      case 17: protoName = "UDP"
      default: protoName = "P\(proto)"
      }
      return "ip=ipv6 src=\(src) dst=\(dst) proto=\(protoName) \(ports)"
    }

    return "ip=v\(versionNibble) len=\(packet.count)"
  }
}

extension NEPacketTunnelFlow: OpenVPNAdapterPacketFlow {}

extension NEProviderStopReason {
  var amneziaDescription: String {
    switch self {
    case .none:
      return "No specific reason"
    case .userInitiated:
      return "The user stopped the NE"
    case .providerFailed:
      return "The NE failed to function correctly"
    case .noNetworkAvailable:
      return "No network connectivity is currently available"
    case .unrecoverableNetworkChange:
      return "The device’s network connectivity changed"
    case .providerDisabled:
      return "The NE was disabled"
    case .authenticationCanceled:
      return "The authentication process was canceled"
    case .configurationFailed:
      return "The VPNC is invalid"
    case .idleTimeout:
      return "The session timed out"
    case .configurationDisabled:
      return "The VPNC was disabled"
    case .configurationRemoved:
      return "The VPNC was removed"
    case .superceded:
      return "VPNC was superceded by a higher-priority VPNC"
    case .userLogout:
      return "The user logged out"
    case .userSwitch:
      return "The current console user changed"
    case .connectionFailed:
      return "The connection failed"
    case .internalError:
      return "The network extension reported an internal error"
    case .sleep:
      return "A stop reason indicating the VPNC enabled disconnect on sleep and the device went to sleep"
    case .appUpdate:
      return "appUpdat"
    @unknown default:
      return "@unknown default"
    }
  }
}
