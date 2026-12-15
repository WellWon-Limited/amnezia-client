import Foundation
import NetworkExtension

extension PacketTunnelProvider {
    func startWireguard(activationAttemptId: String?,
                        errorNotifier: ErrorNotifier,
                        completionHandler: @escaping (Error?) -> Void) {
        guard let protocolConfiguration = self.protocolConfiguration as? NETunnelProviderProtocol,
              let providerConfiguration = protocolConfiguration.providerConfiguration,
              let wgConfigData: Data = providerConfiguration[Constants.wireGuardConfigKey] as? Data else {
            wg_log(.error, message: "Can't start, config missing")
            completionHandler(nil)
            return
        }

        do {
            let wgConfig = try JSONDecoder().decode(WGConfig.self, from: wgConfigData)
            let wgConfigStr = wgConfig.str

            // AVPN split-DNS форвардер: настроить Go-слой ДО старта адаптера (wgTurnOn читает
            // конфиг форвардера при создании устройства). Выключен → явный сброс (переподключения).
            if wgConfig.dnsFwdEnabled {
                let rc = wgSetSplitDns(wgConfig.dnsFwdSuffixes ?? "",
                                       wgConfig.dnsFwdServer ?? "77.88.8.8",
                                       wgConfig.dns1,
                                       wgConfig.clientIP,
                                       1,
                                       wgConfig.dnsFwdWarmupEnabled ? 1 : 0)
                wg_log(.info, message: "AVPN dnsfwd: enable rc=\(rc) warmup=\(wgConfig.dnsFwdWarmupEnabled)")
            } else {
                _ = wgSetSplitDns("", "", "", "", 0, 0)
            }

            // AVPN разделение РФ внутри расширения (directsplit.go): настроить Go-слой ДО старта
            // адаптера. Нет ключа → явный сброс (переподключения). Список не прочитан → весь
            // трафик идёт в туннель, туннель при этом поднимается как обычно.
            var directSplitRanges: Int32 = 0
            if let fileName = wgConfig.directSplitFile,
               fileName == (fileName as NSString).lastPathComponent,
               let container = FileManager.default.containerURL(
                   forSecurityApplicationGroupIdentifier: "group.hk.wellwon.tribe") {
                directSplitRanges = wgSetDirectSplit(container.appendingPathComponent(fileName).path, 1)
                TribeSharedState.appGroup?.recordAsync(source: "ne", event: "direct_split",
                    fields: ["ranges": Int(directSplitRanges)])
                // AVPN (review of PR #27, F1): the app's «sites go direct» fact follows what this start applied
                XrayDirectSplit.recordApplied(Int(directSplitRanges), in: container)
            } else {
                _ = wgSetDirectSplit("", 0)
            }

            // AVPN (build 141, data watch): the plan file decides whether the watch and its probe
            // through the tunnel run in this session. Configured BEFORE the adapter starts; off =
            // explicit reset, like the two blocks above (PacketTunnelProvider+DataWatch.swift).
            prepareTribeDataWatch(wgConfig)

            let tunnelConfiguration = try TunnelConfiguration(fromWgQuickConfig: wgConfigStr)

            if tunnelConfiguration.peers.first!.allowedIPs
                .map({ $0.stringRepresentation })
                .joined(separator: ", ") == "0.0.0.0/0, ::/0" {
                if wgConfig.splitTunnelType == 1 {
                    for index in tunnelConfiguration.peers.indices {
                        tunnelConfiguration.peers[index].allowedIPs.removeAll()
                        var allowedIPs = [IPAddressRange]()

                        for allowedIPString in wgConfig.splitTunnelSites {
                            if let allowedIP = IPAddressRange(from: allowedIPString) {
                                allowedIPs.append(allowedIP)
                            }
                        }

                        tunnelConfiguration.peers[index].allowedIPs = allowedIPs
                    }
                } else if wgConfig.splitTunnelType == 2 {
                    for index in tunnelConfiguration.peers.indices {
                        var excludeIPs = [IPAddressRange]()

                        for excludeIPString in wgConfig.splitTunnelSites {
                            if let excludeIP = IPAddressRange(from: excludeIPString) {
                                excludeIPs.append(excludeIP)
                            }
                        }

                        tunnelConfiguration.peers[index].excludeIPs = excludeIPs
                    }
                }
            }

            wg_log(.info, message: "Starting tunnel from the " +
                   (activationAttemptId == nil ? "OS directly, rather than the app" : "app"))
            wg_log(.info, message: "Tribe split: type=\(wgConfig.splitTunnelType) routes=\(wgConfig.splitTunnelSites.count) userspace=\(directSplitRanges)")

            // Start the tunnel
            let generation = tribeRuntimeGeneration
            // AVPN (волна-4, P1-3): обработчик лога зовётся из Go (callLogger) на его потоке. Брать
            // здесь сильную ссылку на адаптер нельзя: во время stop() ссылка провайдера уже снята,
            // и временная ссылка колбэка оказывалась ПОСЛЕДНЕЙ — адаптер деаллоцировался внутри
            // Go-колбэка (2 краша NE 121/122: WireGuardAdapter.__deallocating_deinit <- closure in
            // setupLogHandler <- callLogger). У апстрима здесь одна строка wg_log. Счётчики читаем
            // по слабой ссылке с очереди журнала: там деаллокация безопасна.
            let adapterBox = TribeWeakAdapterBox()
            let adapter = WireGuardAdapter(with: self) { logLevel, message in
                wg_log(logLevel.osLogLevel, message: message)
                // Persist recovery evidence even with a dead/suspended GUI and disabled ne.log.
                // Never copy arbitrary native log text (it can contain endpoints/config values):
                // only the fixed event label (TribeNEJournal) and the adapter counters.
                guard let event = TribeNEJournal.event(forAdapterLog: message) else { return }
                TribeSharedState.journalQueue.async {
                    guard let live = adapterBox.adapter else {
                        TribeSharedState.appGroup?.recordAsync(source: "ne", event: event,
                            fields: ["generation": generation])
                        return
                    }
                    live.roamingCounters { counters in
                        TribeSharedState.appGroup?.recordAsync(source: "ne", event: event,
                            fields: ["generation": generation, "counters": counters.asDictionary])
                    }
                }
            }
            adapterBox.adapter = adapter
            wgAdapter = adapter
            tribeScanAttachAdapter(adapter) // AVPN (Scanner, review F2): the adapter's own backend restarts end scans first

            // AVPN seamless roaming: политика ДО start() (адаптер читает её на своей очереди).
            let roaming = wgConfig.roamingPolicy
            adapter.roamingPolicy = roaming
            tribeDataWatch.attach(adapter: adapter) // AVPN (build 141, data watch)
            // AVPN (build 141, data watch stage 2): the adapter asks for a candidate's configuration
            // only on an order of the watch's arbiter (never with the switch key off).
            adapter.dataWatchCandidate = { [weak self] nodeId in self?.tribeSwitchConfiguration(nodeId) }
            let startConfiguration = tribeStartConfiguration(profile: tunnelConfiguration, startSource: tribeStartSource)
            wg_log(.info, message: "Tribe roaming policy: keepBackend=\(roaming.keepBackendOnPathLoss) pauseAfter=\(Int(roaming.pauseAfterUnsatisfiedSeconds))s stallProbe=\(Int(roaming.stallProbeSeconds))s stallRebind=\(Int(roaming.stallRebindSeconds))s")

            adapter.start(tunnelConfiguration: startConfiguration) { adapterError in
                guard let adapterError else {
                    let interfaceName = adapter.interfaceName ?? "unknown"
                    wg_log(.info, message: "Tunnel interface is \(interfaceName)")
                    self.startTribeStatsTimer()
                    completionHandler(nil)
                    return
                }

                switch adapterError {
                case .cannotLocateTunnelFileDescriptor:
                    wg_log(.error, staticMessage: "Starting tunnel failed: could not determine file descriptor")
                    errorNotifier.notify(PacketTunnelProviderError.couldNotDetermineFileDescriptor)
                    completionHandler(PacketTunnelProviderError.couldNotDetermineFileDescriptor)
                case .dnsResolution(let dnsErrors):
                    let hostnamesWithDnsResolutionFailure = dnsErrors.map { $0.address }
                        .joined(separator: ", ")
                    wg_log(.error, message:
                            "DNS resolution failed for the following hostnames: \(hostnamesWithDnsResolutionFailure)")
                    errorNotifier.notify(PacketTunnelProviderError.dnsResolutionFailure)
                    completionHandler(PacketTunnelProviderError.dnsResolutionFailure)
                case .setNetworkSettings(let error):
                    wg_log(.error, message:
                            "Starting tunnel failed with setTunnelNetworkSettings returning \(error.localizedDescription)")
                    errorNotifier.notify(PacketTunnelProviderError.couldNotSetNetworkSettings)
                    completionHandler(PacketTunnelProviderError.couldNotSetNetworkSettings)
                case .startWireGuardBackend(let errorCode):
                    wg_log(.error, message: "Starting tunnel failed with wgTurnOn returning \(errorCode)")
                    errorNotifier.notify(PacketTunnelProviderError.couldNotStartBackend)
                    completionHandler(PacketTunnelProviderError.couldNotStartBackend)
                case .invalidState:
                    fatalError()
                }
            }
        } catch {
            wg_log(.error, message: "Can't parse WG config: \(String(describing: error))")
            errorNotifier.notify(PacketTunnelProviderError.savedProtocolConfigurationIsInvalid)
            completionHandler(PacketTunnelProviderError.savedProtocolConfigurationIsInvalid)
            return
        }
    }

    func handleWireguardStatusMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        guard let completionHandler = completionHandler else { return }
        guard let wgAdapter = wgAdapter else {
            completionHandler(nil)
            return
        }
        tribeDataWatch.noteAppStatusRequest() // AVPN (build 141, data watch): the app is alive
        wgAdapter.getRuntimeConfiguration { settings in
            guard let settings = settings else {
                // AVPN (build 141, data watch stage 2): no engine after a failed switch - say so
                // (nil without the watch, as before).
                completionHandler(self.tribeEngineDownReply())
                return
            }
            let components = settings.components(separatedBy: "\n")

            var settingsDictionary: [String: String] = [:]
            for component in components {
                let pair = component.components(separatedBy: "=")
                if pair.count == 2 {
                    settingsDictionary[pair[0]] = pair[1]
                }
            }

            let lastHandshakeString = settingsDictionary["last_handshake_time_sec"]
            let lastHandshake: Int64

            if let lastHandshakeValue = lastHandshakeString, let handshakeValue = Int64(lastHandshakeValue) {
                lastHandshake = handshakeValue
            } else {
                lastHandshake = -2  // Return an error if there is no value for `last_handshake_time_sec`
            }

            // AVPN seamless roaming: счётчики адаптера (path_lost/restored, bumps, rebinds,
            // pauses) — в тот же статус-ответ; движок и диагностика видят, что делал роуминг.
            wgAdapter.roamingCounters { counters in
                var metadata = (self.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["tribeSessionMetadata"] as? [String: Any] ?? [:]
                metadata["configuration_generation"] = metadata["generation"]
                metadata["generation"] = self.tribeRuntimeGeneration
                self.tribeApplySessionOverride(&metadata) // AVPN (build 141, data watch stage 2)
                let summary = counters.asDictionary.map { "\($0.key)=\($0.value)" }.sorted().joined(separator: " ")
                if summary != self.tribeLastRecoverySummary {
                    self.tribeLastRecoverySummary = summary
                    TribeSharedState.appGroup?.recordAsync(source: "ne", event: "recovery_status", fields: ["generation": metadata["generation"] ?? "legacy", "counters": counters.asDictionary])
                }
                var response: [String: Any] = [
                    "session_metadata": metadata,
                    "rx_bytes": settingsDictionary["rx_bytes"] ?? "0",
                    "tx_bytes": settingsDictionary["tx_bytes"] ?? "0",
                    "last_handshake_time_sec": lastHandshake,
                    "roam": counters.asDictionary.mapValues { Int(clamping: $0) }
                ]
                // AVPN (awg-apple tribe.17, device round 24.11 B1 + its review): the extension's stall verdict
                // for the app's failover - how long the path has gone without data that proved it, reported
                // only while the stall ladder sees a stall right now (0 while data comes in, also inside a
                // repair's echo window, and while nobody sends anything; never across a sampling gap).
                // Top level, not in `roam`: it changes every second and `roam` is logged and journaled on
                // every change. Absent = unknown. A new key (tribe.16 sent `data_quiet_s`, another meaning).
                if counters.dataQuietSeconds >= 0 { response["data_stall_s"] = counters.dataQuietSeconds }

                // AVPN (build 141, data watch): the `watch` block. With the watch off there is no
                // block and the reply is the one of build 139.
                self.tribeDataWatch.statusBlock { watch in
                    if let watch { response["watch"] = watch }
                    completionHandler(try? JSONSerialization.data(withJSONObject: response, options: []))
                }
            }
        }
    }

    // AVPN (BUG-4 auto-heal): ребайнд UDP-сокета живого туннеля. wgSetConfig("listen_port=0")
    // -> IpcSet -> BindUpdate в awg-go: сокет закрывается и открывается на НОВОМ эфемерном
    // порту (новый 5-tuple flow — лечит сессионный блок ТСПУ; эквивалент режима полёта), затем
    // keepalive — сервер сразу узнаёт новый порт. Туннель/handshake-стейт не трогаются.
    // AVPN (K4, awg-apple tribe.7+): ответ — {"rebind":"performed"} | {"rebind":"denied",
    // "reason":"budget"|"not_started"|"offline"}; отказ общего бюджета восстановления GUI/NE
    // подписан честно, а не «adapter not started». tribe.8: после listen_port=0 уходит только
    // keepalive (wgSendKeepalives), без второго BindUpdate нового сокета.
    func handleRebindAppMessage(completionHandler: ((Data?) -> Void)? = nil) {
        guard let completionHandler = completionHandler else { return }
        guard protoType == .wireguard, let wgAdapter = wgAdapter else {
            wg_log(.info, message: "AVPN rebind-heal: denied (no WireGuard adapter)")
            completionHandler(try? JSONSerialization.data(withJSONObject: TribeRebindResult.notStarted.responsePayload, options: []))
            return
        }
        wgAdapter.rebindListenPortResult { result in
            wg_log(.info, message: "AVPN rebind-heal: listen_port rebind \(result.logDescription)")
            completionHandler(try? JSONSerialization.data(withJSONObject: result.responsePayload, options: []))
        }
    }

    // AVPN (U6, awg-apple tribe.8): мягкий рестарт бэкенда в NE — wgTurnOff + wgTurnOn с той же
    // TunnelConfiguration на том же TUN-fd, БЕЗ setTunnelNetworkSettings: новое устройство, сокет и
    // handshake, а utun, маршруты и потоки приложений (VoIP) живут. Общий бюджет восстановления
    // GUI/NE (один на эпизод + rolling cap). Ответ: {"soft_restart":"performed"} |
    // {"soft_restart":"denied","reason":"budget"|"not_started"|"offline"|"failed"}.
    func handleSoftRestartAppMessage(completionHandler: ((Data?) -> Void)? = nil) {
        guard let completionHandler = completionHandler else { return }
        guard protoType == .wireguard, let wgAdapter = wgAdapter else {
            wg_log(.info, message: "AVPN soft-restart: denied (no WireGuard adapter)")
            completionHandler(try? JSONSerialization.data(withJSONObject: TribeSoftRestartResult.notStarted.responsePayload, options: []))
            return
        }
        tribeScanStopAllIfUsed(reason: "core_restart") // AVPN (Scanner §2.3): probes end before the backend restarts
        wgAdapter.softRestartBackendResult { result in
            wg_log(.info, message: "AVPN soft-restart: backend \(result.logDescription)")
            completionHandler(try? JSONSerialization.data(withJSONObject: result.responsePayload, options: []))
        }
    }

    // AVPN (awg-apple tribe.26, iOS background stall 15.12): re-up in place in the NE - the session's endpoints resolved
    // and its network settings applied again under the running device, then a new device on them on the same TUN
    // (TribeReassertDriver); a re-up that does not complete leaves what ran. What a stop/start of the same node changes
    // and an in-place soft restart does not. Shared GUI/NE budget (rolling cap, cooldown between two new devices). The
    // reply comes when the re-up ENDED: {"reassert":"performed"} | {"reassert":"denied","reason":...}
    // (TribeReassertResult.responsePayload). Review F5: `generation` = the session the app's stall verdict was about
    // (its sessionMetadata "generation"); another session here answers "stale" and touches nothing.
    func handleReassertAppMessage(_ message: [String: Any], completionHandler: ((Data?) -> Void)? = nil) {
        guard let completionHandler = completionHandler else { return }
        guard protoType == .wireguard, let wgAdapter = wgAdapter else {
            wg_log(.info, message: "AVPN reassert: denied (no WireGuard adapter)")
            completionHandler(try? JSONSerialization.data(withJSONObject: TribeReassertResult.notStarted.responsePayload, options: []))
            return
        }
        if let generation = message[Constants.kMessageKeyGeneration] as? String, !generation.isEmpty, generation != tribeRuntimeGeneration {
            wg_log(.info, message: "AVPN reassert: denied (stale: the request is about another session)")
            completionHandler(try? JSONSerialization.data(withJSONObject: ["reassert": "denied", "reason": "stale"], options: []))
            return
        }
        wgAdapter.reassertBackendResult { result in
            wg_log(.info, message: "AVPN reassert: backend \(result.logDescription)")
            completionHandler(try? JSONSerialization.data(withJSONObject: result.responsePayload, options: []))
        }
    }

    func handleWireguardAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        guard let completionHandler = completionHandler else { return }
        if messageData.count == 1 && messageData[0] == 0 {
            wgAdapter?.getRuntimeConfiguration { settings in
                var data: Data?
                if let settings {
                    data = settings.data(using: .utf8)!
                }
                completionHandler(data)
            }
        } else if messageData.count >= 1 {
            // Updates the tunnel configuration and responds with the active configuration
            wg_log(.info, message: "Switching tunnel configuration")
            guard let configString = String(data: messageData, encoding: .utf8)
            else {
                completionHandler(nil)
                return
            }

            do {
                let tunnelConfiguration = try TunnelConfiguration(fromWgQuickConfig: configString)
                tribeScanStopAllIfUsed(reason: "peer_change") // AVPN (Scanner §2.3): probes end before the peer changes
                wgAdapter?.update(tunnelConfiguration: tunnelConfiguration) { [weak self] error in
                    if let error {
                        wg_log(.error, message: "Failed to switch tunnel configuration: \(error.localizedDescription)")
                        completionHandler(nil)
                        return
                    }

                    self?.wgAdapter?.getRuntimeConfiguration { settings in
                        var data: Data?
                        if let settings {
                            data = settings.data(using: .utf8)!
                        }
                        completionHandler(data)
                    }
                }
            } catch {
                completionHandler(nil)
            }
        } else {
            completionHandler(nil)
        }
    }

    func stopWireguard(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        wg_log(.info, message: "Stopping tunnel: reason: \(reason.amneziaDescription)")
        stopTribeStatsTimer()
        tribeDataWatch.noteStop(userInitiated: reason == .userInitiated) // AVPN (build 141): the spare nodes' keys leave the plan file
        tribeDataWatch.detach() // AVPN (build 141, data watch)

        guard let adapter = wgAdapter else {
            ErrorNotifier.removeLastErrorFile()
            completionHandler()
            return
        }
        adapter.stop { error in
            self.clearWgAdapter(ifIdenticalTo: adapter)
            ErrorNotifier.removeLastErrorFile()

            if let error {
                wg_log(.error, message: "Failed to stop WireGuard adapter: \(error.localizedDescription)")
            }
            completionHandler()

#if os(macOS)
            // HACK: This is a filthy hack to work around Apple bug 32073323 (dup'd by us as 47526107).
            // Remove it when they finally fix this upstream and the fix has been rolled out to
            // sufficient quantities of users.
            exit(0)
#endif
        }
    }
}

/// AVPN (волна-4, P1-3): слабая ссылка на адаптер для обработчика лога (см. startWireguard).
final class TribeWeakAdapterBox {
    weak var adapter: WireGuardAdapter?
}

// MARK: - AVPN (журнал тестирования v2): статистика туннеля в ne.log

extension PacketTunnelProvider {
    /// Раз в 10 с, пока включён файловый лог: байты туда/обратно, возраст последнего рукопожатия,
    /// аплинк. В фоне приложение заморожено — эта строка единственный взгляд изнутри туннеля.
    func startTribeStatsTimer() {
        tribeStatsQueue.async { [weak self] in
            guard let self else { return }
            self.tribeStatsTimer?.cancel()
            let timer = DispatchSource.makeTimerSource(queue: self.tribeStatsQueue)
            timer.schedule(deadline: .now() + 10, repeating: 10, leeway: .seconds(2))
            timer.setEventHandler { [weak self] in self?.logTribeStats() }
            self.tribeStatsTimer = timer
            timer.resume()
        }
    }

    func stopTribeStatsTimer() {
        tribeStatsQueue.async { [weak self] in
            self?.tribeStatsTimer?.cancel()
            self?.tribeStatsTimer = nil
        }
    }

    private func logTribeStats() {
        // AVPN (build 141, data watch): the order of this tick is the runtime's (tested there): the
        // plan file is re-read first and always - the kill switch reaches the extension here, with
        // the file log on or off - then the statistics line of the transport.
        tribeDataWatch.statsTick(isXray: protoType == .xray, loggingEnabled: Log.isLoggingEnabled,
                                 logXray: { [weak self] in self?.logTribeXrayStats() },
                                 logWireGuard: { [weak self] in self?.logTribeWireGuardStats() })
    }

    private func logTribeWireGuardStats() {
        guard let adapter = wgAdapter else { return }
        adapter.getRuntimeConfiguration { [weak self] settings in
            guard let settings else { return }
            var rx: UInt64 = 0
            var tx: UInt64 = 0
            var handshake: UInt64 = 0
            for line in settings.split(separator: "\n") {
                if line.hasPrefix("rx_bytes=") {
                    rx += UInt64(line.dropFirst("rx_bytes=".count)) ?? 0
                } else if line.hasPrefix("tx_bytes=") {
                    tx += UInt64(line.dropFirst("tx_bytes=".count)) ?? 0
                } else if line.hasPrefix("last_handshake_time_sec=") {
                    handshake = max(handshake, UInt64(line.dropFirst("last_handshake_time_sec=".count)) ?? 0)
                }
            }
            let now = UInt64(Date().timeIntervalSince1970)
            let age = handshake > 0 && now >= handshake ? "\(now - handshake)s" : "never"
            let uplink = self?.tribeUplinkDescription() ?? "?"
            wg_log(.info, message: "Tribe stats: rx=\(rx) tx=\(tx) hs_age=\(age) uplink=\(uplink) mem=\(PacketTunnelProvider.tribeFootprintMB()) direct=[\(PacketTunnelProvider.tribeDirectSplitStats())]\(self?.tribeDataWatch.statsSuffix ?? "")")
        }
    }

    /// Счётчики прямых соединений разделения в расширении: tcp=открыто/всего fail= udp= up= down=.
    private static func tribeDirectSplitStats() -> String {
        guard let raw = wgDirectSplitStats() else { return "?" }
        defer { free(raw) }
        return String(cString: raw)
    }

    /// Память расширения в МБ (phys_footprint — та же величина, по которой iOS держит лимит 50 МБ).
    static func tribeFootprintMB() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? UInt64(info.phys_footprint) / 1_048_576 : 0
    }
}
