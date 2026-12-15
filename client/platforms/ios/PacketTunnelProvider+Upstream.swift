import Foundation
import NetworkExtension

// AVPN upstream nodes (plan provider-pool, release A, lane L3; contract client-envelope-contract.md):
// the provider side of an upstream session - start-envelope decode, the lease renewer's wiring, the
// terminal answer (decision E), the release on stop (contract section 6), the `upstream` status object
// (section 5) and the app message `upstream_lease_set` (section 2). Own file: the upstream Amnezia
// files (PacketTunnelProvider.swift, PacketTunnelProvider+Xray.swift) only call in here at marked
// `// AVPN` points. Nothing here runs for AWG/OpenVPN, nor for an Xray session whose
// tribeSessionMetadata does not say `upstream: 1`.

// All upstream state of one provider (one stored property in PacketTunnelProvider).
final class TribeUpstreamState {
    private let lock = NSLock()
    // AVPN (review R43 F2): the stop takes the renewer and closes the slot in one step - a start still under way can
    // never attach one after it (StopClosableSlot, TunnelRuntimeStatus.swift).
    private let renewerSlot = StopClosableSlot<UpstreamLeaseRenewer>()
    private var socksStorage: (port: Int, user: String, pass: String)?
    private var coreStoppedStorage = false
    private var wantsStatsStorage = false
    private var proxyMeterStorage = UpstreamProxyMeterAccumulator()
    private var lastStatsErrorStorage = ""
    private var terminalStorage = UpstreamTerminalMemo()
    // Build 154 (features.ios_on_demand_upstream): this session's resume identity (nil = not a keep-upstream session:
    // nothing is recorded) and whether its first renewal is due at once (a lease resumed by a start iOS asked for).
    private var resumeIdentityStorage: (generation: String, profileId: String)?
    private var resumeDueStorage = false
    private var owedPlanStorage: UpstreamStartPlan?

    var renewer: UpstreamLeaseRenewer? {
        get { renewerSlot.current }
        set { renewerSlot.set(newValue) }
    }

    // The start attaches its renewer: false = the session's stop came first (the renewer must not start).
    func attachRenewer(_ renewer: UpstreamLeaseRenewer) -> Bool { renewerSlot.attach(renewer) }
    // The stop of the session: its renewer (nil = none), and no renewer attaches until the next tunnel start.
    func takeRenewerForStop() -> UpstreamLeaseRenewer? { renewerSlot.take() }
    // A fresh tunnel start (not a core restart inside the session).
    func openRenewerSlot() { renewerSlot.reopen() }

    // The core's SOCKS inbound of the CURRENT core start (port changes on every restart).
    var socks: (port: Int, user: String, pass: String)? {
        get { lock.lock(); defer { lock.unlock() }; return socksStorage }
        set { lock.lock(); socksStorage = newValue; lock.unlock() }
    }

    // This tunnel session's core config carries the stats keys (decided at the tunnel start, kept for
    // core restarts inside the session).
    var wantsStats: Bool {
        get { lock.lock(); defer { lock.unlock() }; return wantsStatsStorage }
        set { lock.lock(); wantsStatsStorage = newValue; lock.unlock() }
    }

    // Session totals of the core's per-outbound counters over core restarts. Returns the totals over
    // `tags` and the error code of a failed read the first time it differs from the last one ("" else).
    func recordProxyRead(_ read: XrayOutboundStatsRead, coreWillStop: Bool,
                         tags: [String]) -> (totals: (rx: Int64, tx: Int64), newError: String) {
        lock.lock()
        defer { lock.unlock() }
        if coreWillStop { proxyMeterStorage.coreWillStop(read) } else { proxyMeterStorage.record(read) }
        let code = read.usable ? "" : (read.errorCode.isEmpty ? "not_running" : read.errorCode)
        let newError = code != lastStatsErrorStorage ? code : ""
        lastStatsErrorStorage = code
        return (proxyMeterStorage.totals(tags: tags), newError)
    }

    func resetProxyMeter() {
        lock.lock()
        proxyMeterStorage = UpstreamProxyMeterAccumulator()
        lastStatsErrorStorage = ""
        lock.unlock()
    }

    // A terminal lease answer stopped the core (decision E): no restart of it on a network change.
    var coreStoppedByLease: Bool {
        get { lock.lock(); defer { lock.unlock() }; return coreStoppedStorage }
        set { lock.lock(); coreStoppedStorage = newValue; lock.unlock() }
    }

    // The terminal answer's code for the rest of the tunnel session (status after the renewer is gone).
    func recordTerminal(code: String) {
        lock.lock(); terminalStorage.record(code); lock.unlock()
    }

    func resetTerminal() {
        lock.lock(); terminalStorage.reset(); lock.unlock()
    }

    var terminalStatus: UpstreamLeaseStatus? {
        lock.lock(); defer { lock.unlock() }; return terminalStorage.status
    }

    var resumeIdentity: (generation: String, profileId: String)? {
        get { lock.lock(); defer { lock.unlock() }; return resumeIdentityStorage }
        set { lock.lock(); resumeIdentityStorage = newValue; lock.unlock() }
    }

    var resumeDue: Bool {
        get { lock.lock(); defer { lock.unlock() }; return resumeDueStorage }
        set { lock.lock(); resumeDueStorage = newValue; lock.unlock() }
    }

    // The plan of a resumed start whose renewer is not attached yet (its first start failed and the recovery owns the
    // core); taken by the first core that comes up, or dropped by the next start.
    var owedPlan: UpstreamStartPlan? {
        get { lock.lock(); defer { lock.unlock() }; return owedPlanStorage }
        set { lock.lock(); owedPlanStorage = newValue; lock.unlock() }
    }

    func takeOwedPlan() -> UpstreamStartPlan? {
        lock.lock(); defer { lock.unlock() }
        let plan = owedPlanStorage
        owedPlanStorage = nil
        return plan
    }
}

// Build 154 (features.ios_on_demand_upstream; CONNECT-INVARIANTS §31 p. 14): the resume point's file
// (UpstreamResumePoint, TribeUpstreamResume.json in the App Group container). The extension is its only writer; writes
// go in order on one queue, a clear waits for that queue (an intentional stop must not leave a live point behind).
enum UpstreamResumeStore {
    static let queue = DispatchQueue(label: "hk.wellwon.vpn.upstream-resume")

    static func read() -> UpstreamResumePoint? {
        guard let store = TribeSharedState.appGroup else { return nil }
        return UpstreamResumePoint(dictionary: store.read(UpstreamResumePoint.fileName))
    }

    static func write(_ point: UpstreamResumePoint) {
        queue.async { try? TribeSharedState.appGroup?.write(point.dictionary, UpstreamResumePoint.fileName) }
    }

    static func clear() {
        queue.sync {
            guard let store = TribeSharedState.appGroup else { return }
            try? FileManager.default.removeItem(at: store.directory.appendingPathComponent(UpstreamResumePoint.fileName))
        }
    }
}

enum UpstreamProviderKeys {
    static let lease = "upstream_lease"
    static let metadata = "tribeSessionMetadata"
    static let actionLeaseSet = "upstream_lease_set"
}

// Requests through the running core's local SOCKS inbound (LibXrayTribeHTTP, ABI
// libxray-tribe-http-v1): the host name goes to the proxy, so the profile's routing decides where the
// request leaves - THROUGH the provider, not around the tunnel (the extension's own sockets bypass it).
final class XrayCoreSocksTransport: UpstreamLeaseTransport {
    static let maxBodyBytes: Int64 = 64 * 1024
    private weak var provider: PacketTunnelProvider?

    init(provider: PacketTunnelProvider) {
        self.provider = provider
    }

    func send(method: String, url: String, headers: [String: String], body: String,
              timeoutMs: Int64) -> UpstreamLeaseWire.HTTPResult {
        // Port and credentials are read per request: a core restart on an uplink change picks a new port.
        guard let provider, provider.xrayRuntimeSession.snapshot().state == .running,
              !provider.tribeUpstream.coreStoppedByLease,
              let socks = provider.tribeUpstream.socks else {
            return UpstreamLeaseWire.HTTPResult(status: 0, body: Data(), errorCode: "core_not_running")
        }
        let headersData = (try? JSONSerialization.data(withJSONObject: headers, options: [.sortedKeys])) ?? Data()
        let headersJSON = String(decoding: headersData, as: UTF8.self)
        let address = "[::1]:\(socks.port)"
        let answer: String = address.withCString { addr in
            socks.user.withCString { user in
                socks.pass.withCString { pass in
                    method.withCString { m in
                        url.withCString { u in
                            headersJSON.withCString { h in
                                body.withCString { b in
                                    guard let raw = LibXrayTribeHTTP(addr, user, pass, m, u, h, b, timeoutMs,
                                                                     Self.maxBodyBytes) else { return "" }
                                    defer { free(raw) }
                                    return String(cString: raw)
                                }
                            }
                        }
                    }
                }
            }
        }
        return UpstreamLeaseWire.parseHTTPResult(answer)
    }
}

// Review E5 of 18.11: a plain HTTPS exchange from the extension's own process. Its sockets do not enter its own
// tunnel, so after the core stopped this is the physical network - the direct path a seat release takes.
// Blocking (called off every state queue), bounded by timeoutMs; no redirects, no cache, no cookies.
final class DirectHTTPTransport: NSObject, UpstreamLeaseTransport, URLSessionTaskDelegate {
    func send(method: String, url: String, headers: [String: String], body: String,
              timeoutMs: Int64) -> UpstreamLeaseWire.HTTPResult {
        guard let u = URL(string: url), u.scheme == "https" else {
            return UpstreamLeaseWire.HTTPResult(status: 0, body: Data(), errorCode: "bad_request")
        }
        var req = URLRequest(url: u, cachePolicy: .reloadIgnoringLocalCacheData,
                             timeoutInterval: Double(max(timeoutMs, 1)) / 1000.0)
        req.httpMethod = method
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        if !body.isEmpty {
            req.httpBody = Data(body.utf8)
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = req.timeoutInterval
        config.timeoutIntervalForResource = req.timeoutInterval
        config.httpShouldSetCookies = false
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var result = UpstreamLeaseWire.HTTPResult(status: 0, body: Data(), errorCode: "timeout")
        let done = DispatchSemaphore(value: 0)
        session.dataTask(with: req) { data, response, error in
            if let http = response as? HTTPURLResponse {
                result = UpstreamLeaseWire.HTTPResult(status: http.statusCode, body: data ?? Data(), errorCode: "")
            } else if let error = error as NSError? {
                result.errorCode = error.code == NSURLErrorTimedOut ? "timeout" : "transport"
            }
            done.signal()
        }.resume()
        _ = done.wait(timeout: .now() + .milliseconds(Int(timeoutMs) + 200))
        return result
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil) // redirect_refused, as the SOCKS transport
    }
}

extension PacketTunnelProvider {
    // MARK: - start

    // What this start is, from the provider configuration (start envelope, contract section 1).
    func upstreamStartPlan() -> UpstreamStartPlan {
        let provider = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        guard let profileId = UpstreamLeaseWire.upstreamProfileId(fromMetadata: provider?[UpstreamProviderKeys.metadata]) else {
            return .none
        }
        guard profileId.range(of: "^[A-Za-z0-9_-]{1,64}$", options: .regularExpression) != nil else {
            return .invalid(why: "profile_id")
        }
        guard let raw = provider?[UpstreamProviderKeys.lease], !UpstreamLeaseWire.isAbsent(raw) else {
            return .pending(profileId: profileId)
        }
        let (lease, why) = UpstreamLeaseWire.parseLeaseEnvelope(raw)
        guard let lease else { return .invalid(why: why) }
        return .active(profileId: profileId, lease: lease)
    }

    // Build 154: what a start does with the provider lane - the rule of build 153, and for a profile with
    // `keep_tunnel_upstream` started by iOS the resume of its lease or a hold (UpstreamOsStart.decide).
    func upstreamOsStartDecision(_ plan: UpstreamStartPlan) -> UpstreamOsStart {
        let provider = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let metadata = provider?[UpstreamProviderKeys.metadata] as? [String: Any] ?? [:]
        let keepUpstream = XrayCoreRecovery.keepTunnelUpstream(metadata: metadata)
        guard keepUpstream, tribeStartSource == nil else {
            return UpstreamOsStart.decide(startSource: tribeStartSource, plan: plan)
        }
        return UpstreamOsStart.decide(startSource: nil, plan: plan, keepUpstream: true, point: UpstreamResumeStore.read(),
                                      configurationGeneration: metadata["generation"] as? String ?? "",
                                      nowUtcMs: Int64(Date().timeIntervalSince1970 * 1000))
    }

    // Build 154: what the decision does to this start (startXray): a resumed lease replaces the envelope's lease and its
    // first renewal is due at once; a hold starts no provider lane (returns its code). Every start clears the earlier
    // start's `resumeDue`.
    func upstreamApplyOsStart(_ decision: UpstreamOsStart, plan: inout UpstreamStartPlan) -> String? {
        tribeUpstream.resumeDue = false
        tribeUpstream.owedPlan = nil
        switch decision {
        case .proceed, .refuse:
            return nil
        case .resume(let lease):
            if case .active(let profileId, _) = plan { plan = .active(profileId: profileId, lease: lease) }
            tribeUpstream.resumeDue = true
            tribeUpstream.owedPlan = plan
            xrayLog(.info, message: "Tribe upstream: started by the system; resuming the lease, renewal due now")
            return nil
        case .hold(let code):
            plan = .none
            return code
        }
    }

    // Build 154: a keep-upstream start iOS asked for without a live point of its lease - no core, no renewer; the start
    // applies hold settings and is answered as started (PacketTunnelProvider+Xray.swift), the status reply says
    // `terminal` with `code`, and no network change or recovery restarts the core (as after a terminal answer).
    func upstreamEnterStartHold(code: String) {
        tribeUpstream.renewer?.stop()
        tribeUpstream.renewer = nil
        tribeUpstream.resetTerminal()
        tribeUpstream.recordTerminal(code: code)
        tribeUpstream.coreStoppedByLease = true
        tribeUpstream.resumeIdentity = nil
        xrayLog(.error, message: "Tribe upstream: started by the system without a live lease (\(code)); hold, no core")
        TribeSharedState.appGroup?.recordAsync(source: "ne", event: "upstream_resume",
                                               fields: ["generation": tribeRuntimeGeneration, "result": "hold", "code": code])
    }

    // Build 154: the in-place restart that brought up the core of a resumed start whose own first start failed.
    func attachOwedUpstreamRenewer() {
        guard tribeUpstream.renewer == nil, let plan = tribeUpstream.takeOwedPlan() else { return }
        attachUpstreamRenewer(plan)
    }

    // The core and hev run: start owning the lease. Called once per tunnel start (not on a core restart).
    func attachUpstreamRenewer(_ plan: UpstreamStartPlan) {
        tribeUpstream.owedPlan = nil
        tribeUpstream.renewer?.stop()
        tribeUpstream.renewer = nil
        tribeUpstream.coreStoppedByLease = false
        tribeUpstream.resetTerminal()
        let resumeDue = tribeUpstream.resumeDue
        tribeUpstream.resumeDue = false
        tribeUpstream.resumeIdentity = nil
        let profileId: String
        switch plan {
        case .none, .invalid:
            return
        case .pending(let id), .active(let id, _):
            profileId = id
        }
        // Build 154: a keep-upstream session records its lease for the next extension iOS may start (resume point);
        // every other session records nothing.
        let metadata = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?[UpstreamProviderKeys.metadata] as? [String: Any] ?? [:]
        let generation = metadata["generation"] as? String ?? ""
        let keepUpstream = xrayKeepTunnel && XrayCoreRecovery.keepTunnelUpstream(metadata: metadata) && !generation.isEmpty
        let renewer = UpstreamLeaseRenewer(
            profileId: profileId,
            transport: XrayCoreSocksTransport(provider: self),
            byteTotals: { [weak self] scope, tags in self?.upstreamMeterTotals(scope: scope, tags: tags) },
            statsAvailable: { [weak self] in
                guard let self, self.tribeUpstream.wantsStats else { return false }
                return Self.readOutboundStats().usable
            },
            onTerminal: { [weak self] code in self?.upstreamLeaseTerminal(code: code) },
            log: { xrayLog(.info, message: $0) })
        if keepUpstream {
            if !resumeDue { UpstreamResumeStore.clear() } // a start by the app: the point of an earlier session is gone
            tribeUpstream.resumeIdentity = (generation, profileId)
            renewer.onProgress = { [weak self] progress in
                // Only while this session is the one recorded (a newer start or a stop changes the identity).
                guard let identity = self?.tribeUpstream.resumeIdentity, identity.generation == generation,
                      identity.profileId == profileId else { return }
                UpstreamResumeStore.write(UpstreamResumePoint(configurationGeneration: generation, profileId: profileId,
                                                              progress: progress,
                                                              nowUtcMs: Int64(Date().timeIntervalSince1970 * 1000)))
            }
        }
        // AVPN (review R43 F2): a stop that came while this start was still under way took the slot - nothing of the
        // stopped session may outlive it (the renewer would keep a seat renewed for a tunnel that is gone).
        guard tribeUpstream.attachRenewer(renewer) else {
            xrayLog(.info, message: "Tribe upstream: the session stopped before its renewer attached; not started")
            return
        }
        if case .active(_, let lease) = plan {
            renewer.startActive(lease: lease, renewDueNow: resumeDue)
            if resumeDue {
                TribeSharedState.appGroup?.recordAsync(source: "ne", event: "upstream_resume",
                                                       fields: ["generation": tribeRuntimeGeneration, "result": "resumed"])
            }
        } else {
            renewer.startPending()
        }
    }

    // Cumulative bytes of the tunnel interface since tunnel start (meter_scope "tunnel"): hev's
    // counters through the session accumulator, which survives core restarts (preservingCounters).
    func upstreamTunnelTotals() -> (rx: Int64, tx: Int64)? {
        let snapshot = xrayRuntimeSession.snapshot()
        if snapshot.state == .running {
            _ = xrayRuntimeSession.record(readHevTrafficSample(), generation: snapshot.generation)
        }
        let counters = xrayRuntimeSession.snapshot().counters
        return (rx: Int64(clamping: counters.rxBytes), tx: Int64(clamping: counters.txBytes))
    }

    // The meter of a lease's scope: "tunnel" = hev (above); "proxy" = the core's counters over `tags`.
    func upstreamMeterTotals(scope: UpstreamMeterScope, tags: [String]) -> (rx: Int64, tx: Int64)? {
        guard scope == .proxy else { return upstreamTunnelTotals() }
        return recordProxyMeter(coreWillStop: false, tags: tags)
    }

    // One LibXrayTribeOutboundStats read (ABI libxray-tribe-stats-v1; malloc'd JSON, freed here).
    static func readOutboundStats() -> XrayOutboundStatsRead {
        guard let raw = LibXrayTribeOutboundStats() else {
            return XrayOutboundStatsRead(running: false, outbounds: [:], errorCode: "no_answer")
        }
        defer { free(raw) }
        return XrayOutboundStatsRead.parse(String(cString: raw))
    }

    @discardableResult
    func recordProxyMeter(coreWillStop: Bool, tags: [String]) -> (rx: Int64, tx: Int64) {
        let result = tribeUpstream.recordProxyRead(Self.readOutboundStats(), coreWillStop: coreWillStop, tags: tags)
        if !result.newError.isEmpty {
            xrayLog(.info, message: "Tribe upstream: outbound stats read failed (\(result.newError))")
        }
        return result.totals
    }

    // Before a core restart on an uplink change: the bytes of the stopping hev go into the session
    // cumulative (hev zeroes its counters on the next start), and the stopping core's per-outbound
    // counters into the proxy meter's base (the next core counts from zero). Only for an upstream session.
    func noteUpstreamBytesBeforeCoreRestart() {
        guard tribeUpstream.renewer != nil else { return }
        _ = upstreamTunnelTotals()
        if tribeUpstream.wantsStats { recordProxyMeter(coreWillStop: true, tags: []) }
    }

    // The provider's core config of this start gets the stats keys (contract section 4) - merged, never
    // replacing its policy. Upstream sessions only (UpstreamMeterPlan.wantsStats).
    func mergeUpstreamStatsKeys(into config: inout [String: Any]) {
        guard tribeUpstream.wantsStats else { return }
        if !XrayStatsConfig.merge(into: &config) {
            tribeUpstream.wantsStats = false
            xrayLog(.error, message: "Tribe upstream: config has a non-object policy/stats; metering tunnel")
        }
    }

    // A fresh tunnel start (not a core restart): this session's metering state.
    func beginUpstreamMeter(_ plan: UpstreamStartPlan) {
        tribeUpstream.openRenewerSlot() // AVPN (review R43 F2): a new session may attach its renewer again
        tribeUpstream.resetProxyMeter()
        tribeUpstream.wantsStats = UpstreamMeterPlan.wantsStats(plan)
    }

    // A network change must not restart a core a terminal lease answer stopped (decision E).
    var upstreamBlocksCoreRestart: Bool {
        tribeUpstream.coreStoppedByLease
    }

    // MARK: - terminal answer (decision E)

    // The server ended the lease (not_entitled, over_quota, disabled, lease_gone): stop the core, keep
    // the tunnel interface and hev - traffic stops, nothing leaks around the tunnel, no reconnect and
    // no On-Demand (a provider session is never armed, CONNECT-INVARIANTS §27). The app reads `upstream.state =
    // terminal` + code from the next status reply and leaves the node through its dead-session path.
    func upstreamLeaseTerminal(code: String) {
        tribeUpstream.recordTerminal(code: code)
        tribeUpstream.coreStoppedByLease = true
        let stopped: Bool = xrayNativeLifecycleGate.withExclusive {
            tribeScanStopAllIfUsed(reason: "core_stop") // Scanner (plan §2.3): probes end before the core stops
            let active = xrayRuntimeSession.snapshot()
            if let identity = XraySocketCallbackIdentity(generation: active.generation, sessionId: active.sessionId),
               xraySocketCallbackRegistry.value(for: identity) != nil {
                return retireXrayCallback(identity: identity, stopCore: true)
            }
            let coreStopped = XrayNativeCStringResult.consume(LibXrayStopXray())
            let drained = XrayNativeCStringResult.consume(LibXraySetSockCallback(nil, nil))
            return coreStopped && drained
        }
        tribeUpstream.socks = nil
        // Build 154: the next start iOS asks for holds without a core (UpstreamOsStart.hold); the renewer's own progress
        // says the same - this covers a leave it does not report (renew_rejected).
        if let identity = tribeUpstream.resumeIdentity, var point = UpstreamResumeStore.read(),
           point.configurationGeneration == identity.generation {
            point.terminalCode = code
            UpstreamResumeStore.write(point)
        }
        xrayLog(.error, message: "Tribe upstream: lease ended (\(code)); core stopped, tunnel kept (core_stop_ok=\(stopped))")
        TribeSharedState.appGroup?.recordAsync(source: "ne", event: "upstream_terminal",
                                               fields: ["generation": tribeRuntimeGeneration, "code": code])
    }

    // MARK: - stop (contract section 6)

    // Any stop of an upstream session ends its seat: DELETE with the final report through the tunnel
    // while the core still runs, bounded to 1.5 s, then `then` (the normal stopXray). Nothing is sent
    // after a terminal answer (the renewer is already stopped) or for a session without a lease.
    // Review E5 of 18.11: one release, after the teardown. The final report is read while the core still counts,
    // the core stops, and only then the DELETE goes over the extension's direct path (its own sockets never enter
    // its tunnel) - a provider that failed its data check can no longer swallow the release.
    // Build 154: `intentional` = the stop's reason is the person's, the app's, another VPN's or the profile's
    // (stopTunnel). A keep-upstream session stopped by the system keeps its seat and its resume point - no release; every
    // other stop releases and clears the point (XrayCoreRecovery.releasesSeatOnStop).
    func stopXrayThenReleaseUpstream(intentional: Bool = true, completionHandler: @escaping () -> Void) {
        let keepUpstream = tribeUpstream.resumeIdentity != nil
        tribeUpstream.resumeIdentity = nil // nothing of this session is recorded from here on
        let release = XrayCoreRecovery.releasesSeatOnStop(intentional: intentional, keepUpstream: keepUpstream)
        // AVPN (review R43 F2): take and close in one step - a start still queued cannot attach a renewer after this.
        guard let renewer = tribeUpstream.takeRenewerForStop() else {
            if release && keepUpstream { UpstreamResumeStore.clear() }
            stopXray(completionHandler: completionHandler)
            return
        }
        guard release else {
            renewer.stop() // no release: the lease goes on in the next extension iOS starts (or ends at its TTL)
            xrayLog(.info, message: "Tribe upstream: stopped by the system; seat and resume point kept")
            stopXray(completionHandler: completionHandler)
            return
        }
        let prepared = renewer.prepareRelease()
        if keepUpstream { // build 154: no progress is recorded after this; the point goes with the released seat
            renewer.drainProgress()
            UpstreamResumeStore.clear()
        }
        stopXray {
            guard let prepared else {
                completionHandler()
                return
            }
            renewer.sendRelease(prepared, via: DirectHTTPTransport(), completion: completionHandler)
        }
    }

    // MARK: - status (contract section 5) and the app message (section 2)

    // Adds `upstream` to the Xray status reply of an upstream session (absent for every other session).
    func appendUpstreamStatus(to response: inout [String: Any]) {
        guard let renewer = tribeUpstream.renewer else {
            // Renewer gone after the terminal answer was applied: keep telling the app, code included.
            if let terminal = tribeUpstream.terminalStatus {
                response["upstream"] = terminal.dictionary
            }
            return
        }
        let status = renewer.status()
        response["upstream"] = status.dictionary
        // Build 154: this session can be started by iOS and go on with its lease (a keep-upstream session that holds a
        // granted lease and records it). The app arms the On-Demand rule of a provider session only after this; an
        // extension without build 154 never says it (an old extension behind a new app is never armed).
        if tribeUpstream.resumeIdentity != nil, status.state == "active" { response["upstream_resume"] = true }
    }

    // {"action":"upstream_lease_set","upstream_lease":{...}} -> the reply {"upstream":{...}} (the same
    // object as in the status reply). A broken lease leaves the session pending (logged by field name).
    func handleUpstreamLeaseSetMessage(_ message: [String: Any], completionHandler: @escaping (Data?) -> Void) {
        guard protoType == .xray, let renewer = tribeUpstream.renewer else {
            // The same object as the status reply: a session that ended on a terminal answer says so.
            let status = (protoType == .xray ? tribeUpstream.terminalStatus : nil) ?? UpstreamLeaseStatus()
            completionHandler(try? JSONSerialization.data(withJSONObject: ["upstream": status.dictionary]))
            return
        }
        let (lease, why) = UpstreamLeaseWire.parseLeaseEnvelope(message[UpstreamProviderKeys.lease])
        let status: UpstreamLeaseStatus
        if let lease {
            status = renewer.handOver(lease: lease)
        } else {
            xrayLog(.error, message: "Tribe upstream: lease hand-over refused (\(why))")
            status = renewer.status()
        }
        completionHandler(try? JSONSerialization.data(withJSONObject: ["upstream": status.dictionary]))
    }

    // MARK: - start failures that must reach the app (CONNECT-INVARIANTS §22.13)

    func recordXrayStartFailure(_ reason: String) {
        lastXrayStartFailure = reason
        xrayLog(.error, message: "Xray start refused: \(reason)")
        TribeSharedState.appGroup?.recordAsync(source: "ne", event: "xray_start_failed",
                                               fields: ["generation": tribeRuntimeGeneration, "reason": reason])
    }
}
