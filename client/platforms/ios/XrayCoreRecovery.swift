import Foundation
import NetworkExtension

// AVPN (build 147, plan ios-ondemand-xray; CONNECT-INVARIANTS §27): an Xray extension whose profile may get the
// iOS On-Demand rule never ends its tunnel itself. A tunnel that goes down with the rule armed is raised again by
// iOS, the same failure ends it again, and every gap leaks outside the VPN - so the three places that used to call
// cancelTunnelWithError (hev returned, the in-place restart failed twice, a socket could not be bound) become an
// in-place recovery of the core with a bounded backoff (TUN and the session's network settings stay: whatever the
// tunnel captures stays captured), and a failure a retry cannot cure becomes a HOLD (core stopped, TUN kept) - the
// state a terminal lease answer already leaves the tunnel in (decision E).
//
// Applies only to a session whose saved profile says `tribeSessionMetadata.keep_tunnel = 1` (own Xray, written by the
// app at connect while features.ios_on_demand_xray is on). Without the key every decision here equals build 146:
// `next(keepTunnel: false, ...)` is XrayRoamRestart.next for every input.
//
// Pure (Foundation only): the rules, the numbers and the ledger. The restart itself is XrayRoamDriver, the
// orchestration XrayCoreRecoveryEngine (XraySocketCallbackLifecycle.swift) - the provider and the host test run the
// same code. Tests: tests/XrayCoreRecoveryTests.swift, tests/XraySocketCallbackLifecycleTests.swift.

/// What a failed start or restart of the core is (the provider maps its errors, PacketTunnelProvider+XrayRecovery.swift).
enum XrayCoreFailureClass: Equatable {
    case transient      // R-class: a retry may cure it (callback slot busy, an earlier hev run not returned, port taken)
    case deterministic  // T2: a retry cannot change it (config not decodable, geo data or resource dir missing)
    case superseded     // a newer start or the session's stop took over: nothing is touched
    case leaseEnded     // a provider seat ended or was refused: never retried
}

/// The numbers. Compiled in, as the AmneziaWG budget in TribeRoaming.swift; the server controls only the switch.
enum XrayCoreRecoveryPolicy {
    /// Delays before the attempts that follow the 2nd, 3rd, ... failure in a row; then `steadyDelay` for ever.
    static let retryDelays: [TimeInterval] = [2, 5, 15, 30, 60, 120]
    static let steadyDelay: TimeInterval = 120
    /// The streak of failures resets only when a started core has run this long without a fault.
    static let stableRunSeconds: TimeInterval = 60
    /// An uplink change while recovering attempts at once only this long after the last attempt...
    static let uplinkMinGapSeconds: TimeInterval = 2
    /// ...and only while fewer than `uplinkMaxAttempts` attempts ran in the last `uplinkWindowSeconds` (the cap
    /// numbers of the AmneziaWG budget, CONNECT-INVARIANTS §23 3a).
    static let uplinkWindowSeconds: TimeInterval = 120
    static let uplinkMaxAttempts = 4
    /// A start asked by iOS waits this long for the system to apply the network settings (the bound the AmneziaWG
    /// adapter uses).
    static let osStartSettingsWaitSeconds: TimeInterval = 5

    /// The delay before the attempt that follows the `streak`-th failure in a row: 0 (at once, after the earlier
    /// hev run returned), 2, 5, 15, 30, 60, 120, 120, ...
    static func delay(afterFailure streak: Int) -> TimeInterval {
        guard streak >= 2 else { return 0 }
        let index = streak - 2
        return index < retryDelays.count ? retryDelays[index] : steadyDelay
    }
}

/// The session's recovery bookkeeping. Times are seconds of any monotonic clock.
struct XrayCoreRecoveryLedger: Equatable {
    /// Failures in a row without a stable run of the core between them.
    private(set) var streak = 0
    /// No running core since the last fault.
    private(set) var recovering = false
    /// T2: the core is stopped for good; ends only with the session.
    private(set) var held = false
    /// When the core last came up (nil while it is down or being restarted).
    private(set) var lastGoodStart: TimeInterval?
    /// Start times of the attempts of the last `uplinkWindowSeconds`.
    private(set) var attempts: [TimeInterval] = []

    var lastAttempt: TimeInterval? { attempts.last }

    /// Judged lazily, at the next event (no polling): a core that ran `stableRunSeconds` clears the streak; one
    /// that started and died within a second keeps climbing the delays.
    private mutating func settle(now: TimeInterval) {
        if let good = lastGoodStart, now - good >= XrayCoreRecoveryPolicy.stableRunSeconds { streak = 0 }
    }

    /// A start or restart of the core failed. Returns the streak including this failure.
    @discardableResult
    mutating func noteFault(now: TimeInterval) -> Int {
        settle(now: now)
        streak += 1
        recovering = true
        lastGoodStart = nil
        return streak
    }

    /// The core or hev is gone while the session stood (R1), or the session's own first start failed after its
    /// settings (S3). Returns the streak the attempt that follows is scheduled by. Review round 2 (F7): the death of
    /// a core that had run `stableRunSeconds` is NOT a failure - it is what starts the schedule of plan §3.2 from
    /// its beginning (an attempt at once, one more after the earlier hev run returned, then 2, 5, 15, ... s); it
    /// used to be counted as the first failure, which left a stable core a single immediate attempt. A core that
    /// had not run that long (started and died, or never came up) is one more failure in a row: it keeps climbing
    /// the delays instead of spinning.
    @discardableResult
    mutating func noteCoreLost(now: TimeInterval) -> Int {
        let stable = lastGoodStart.map { now - $0 >= XrayCoreRecoveryPolicy.stableRunSeconds } ?? false
        if stable { streak = 0 } else { streak += 1 }
        recovering = true
        lastGoodStart = nil
        return streak
    }

    /// A restart begins (planned on an uplink change, or a recovery attempt).
    mutating func noteAttempt(now: TimeInterval) {
        settle(now: now)
        lastGoodStart = nil
        attempts = attempts.filter { now - $0 < XrayCoreRecoveryPolicy.uplinkWindowSeconds }
        attempts.append(now)
    }

    /// The core came up. The streak stays: only a stable run clears it.
    mutating func noteStarted(now: TimeInterval) {
        recovering = false
        lastGoodStart = now
    }

    mutating func noteHold() {
        held = true
        recovering = true
        lastGoodStart = nil
    }
}

enum XrayCoreRecoveryStep: Equatable {
    case connected                  // the restart carries traffic again
    case superseded                 // a newer restart or the session's stop: nothing touched
    case leaseEnded                 // the seat ended: `reasserting` cleared, no restart
    case retryNow                   // once more after any earlier hev run returned (bounded)
    case retryAfter(TimeInterval)   // keep-tunnel only: `engine_down`, the next attempt after the delay
    case hold                       // keep-tunnel only: the core stays stopped, no retry
    case endTunnel                  // without the key only: cancelTunnelWithError (build 146)
}

enum XrayProtectFailureAction: Equatable {
    case failSession            // build 146: the session is failed and the tunnel cancelled
    case refuseDialRefreshPath  // keep-tunnel: this dial is refused (fail-closed stays), the interface is read again
}

enum XrayOsStartAnswer: Equatable {
    case error    // the start is answered with its error
    case started  // the start is answered as started; the failure goes to the recovery (R-class) or to hold (T2)
}

/// What a start of the Xray leg ended with. A failure carries its stage: whether THIS start applied network
/// settings (real or hold settings) - never read from a provider-wide flag a newer start can overwrite - and the
/// generation the start ran under (0 = it failed before a generation was taken).
enum XrayStartOutcome {
    case started
    case failed(error: Error, settingsAppliedByThisStart: Bool, generation: UInt64)

    var error: Error? {
        if case .failed(let error, _, _) = self { return error }
        return nil
    }
}

enum XrayCoreRecovery {
    static func advertise(_ metadata: inout [String: Any]) {
        #if os(iOS) || SURVIVAL_HOST_TEST
        if survival(metadata) { metadata["survival_capability"] = Int(AVPN_SURVIVAL_CAPABILITY) }
        #endif
    }

    static func holdSettings(fullDNS: Bool, dns: [String] = []) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "254.1.1.1")
        settings.mtu = 9000
        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.0.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        let ipv6 = NEIPv6Settings(addresses: [], networkPrefixLengths: [])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6
        settings.dnsSettings = NEDNSSettings(servers: dns.isEmpty ? ["1.1.1.1"] : dns)
        if fullDNS { settings.dnsSettings?.matchDomains = [""] }
        return settings
    }

    static func survival(_ metadata: [String: Any]) -> Bool {
        keepTunnel(metadata: metadata) && (metadata["survival_version"] as? NSNumber)?.intValue == 1
    }

    struct Binding: Equatable {
        let command: String
        let configuration: String

        init?(_ metadata: [String: Any], _ intent: [String: Any]) {
            guard let cfg = metadata["generation"] as? String, !cfg.isEmpty,
                  let id = intent["generation"] as? String, !id.isEmpty else { return nil }
            command = id
            configuration = cfg
        }
    }

    static func startAllowed(_ metadata: [String: Any], _ intent: [String: Any], expected: Binding? = nil) -> Bool {
        guard survival(metadata) else { return true }
        guard let current = Binding(metadata, intent), expected == nil || expected == current else { return false }
        return intent["action"] as? String == "resume" && intent["failed"] as? Bool != true
            && intent["configuration_generation"] as? String == current.configuration
    }

    /// The profile's key: an own Xray session whose extension keeps the tunnel. A provider session never qualifies,
    /// whatever its metadata says.
    static func keepTunnel(metadata: [String: Any]) -> Bool {
        guard metadata["upstream"] == nil else { return false }
        return (metadata["keep_tunnel"] as? NSNumber)?.intValue == 1
    }

    /// What follows a start of the core inside the session. `attempt` (1 = the first start of this run) decides
    /// without the key, exactly as XrayRoamRestart; `streak` (failures in a row, this one counted) and
    /// `deterministic` decide with it.
    static func next(keepTunnel: Bool, failed: Bool, superseded: Bool, leaseEnded: Bool, sessionStopping: Bool,
                     deterministic: Bool, attempt: Int, streak: Int) -> XrayCoreRecoveryStep {
        guard keepTunnel else {
            switch XrayRoamRestart.next(failed: failed, superseded: superseded, leaseEnded: leaseEnded,
                                        sessionStopping: sessionStopping, attempt: attempt) {
            case .connected: return .connected
            case .superseded: return .superseded
            case .leaseEnded: return .leaseEnded
            case .retry: return .retryNow
            case .endTunnel: return .endTunnel
            }
        }
        guard failed else { return .connected }
        if superseded || sessionStopping { return .superseded }
        if leaseEnded { return .leaseEnded }
        if deterministic { return .hold }
        let delay = XrayCoreRecoveryPolicy.delay(afterFailure: streak)
        return delay == 0 ? .retryNow : .retryAfter(delay)
    }

    /// The status reply says `engine_down` (the tribe.22 contract of the AmneziaWG path): from the second failure
    /// in a row while no core runs, and for the whole of a hold.
    static func engineDown(_ ledger: XrayCoreRecoveryLedger) -> Bool {
        ledger.held || (ledger.recovering && ledger.streak >= 2)
    }

    /// The one gate in front of every restart, whoever asks (the timer, an uplink change, a usable path).
    static func restartAllowed(held: Bool, leaseEnded: Bool, stopping: Bool, inFlight: Bool) -> Bool {
        !held && !leaseEnded && !stopping && !inFlight
    }

    /// An uplink change while recovering: at once only inside the budget; otherwise the schedule stands.
    static func uplinkAttemptAllowed(_ ledger: XrayCoreRecoveryLedger, now: TimeInterval) -> Bool {
        if let last = ledger.lastAttempt, now - last < XrayCoreRecoveryPolicy.uplinkMinGapSeconds { return false }
        let recent = ledger.attempts.filter { now - $0 < XrayCoreRecoveryPolicy.uplinkWindowSeconds }.count
        return recent < XrayCoreRecoveryPolicy.uplinkMaxAttempts
    }

    static func protectFailureAction(keepTunnel: Bool) -> XrayProtectFailureAction {
        keepTunnel ? .refuseDialRefreshPath : .failSession
    }

    /// How a failed start is answered to the system. "Started" only when ALL hold: the profile has the key, the
    /// start was asked by iOS (the app's attempt owner needs its error), this very start applied network settings
    /// (without routes a "connected" tunnel would pass traffic around it), nothing superseded it, its generation is
    /// still current, and the session's stop has not begun. Anything else: the error, as in build 146.
    static func osStartAnswer(keepTunnel: Bool, osStart: Bool, settingsAppliedByThisStart: Bool, superseded: Bool,
                              generationCurrent: Bool, stopping: Bool) -> XrayOsStartAnswer {
        keepTunnel && osStart && settingsAppliedByThisStart && !superseded && generationCurrent && !stopping
            ? .started : .error
    }
}

/// One start's own stage: did THIS start apply network settings. Set from the settings completion, read where the
/// start's outcome is built (any queue).
final class XrayStartStage {
    private let lock = NSLock()
    private var applied = false

    var settingsApplied: Bool { lock.lock(); defer { lock.unlock() }; return applied }
    func markSettingsApplied() { lock.lock(); applied = true; lock.unlock() }
}

/// The first caller wins (the bounded wait for the system's settings answer: the answer or the bound).
final class XrayOnce {
    private let lock = NSLock()
    private var taken = false

    func take() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !taken else { return false }
        taken = true
        return true
    }
}

extension XrayCoreRecoveryEngine {
    /// The answer to one start of the Xray leg (PacketTunnelProvider.xrayAnswerStart; the host test runs this very
    /// function over the model). Without the key, or for a start by the app: the error, as in build 146. A start
    /// asked by iOS of a keep-tunnel profile is answered as started when XrayCoreRecovery.osStartAnswer says so; the
    /// failure then goes to hold (T2) or to the recovery (R-class). After stopTunnel began the start slot turns any
    /// success into an error anyway and `fault` starts nothing for a stopping session - a stop always wins.
    /// `tunnel` = the ticket of the tunnel session this start belongs to (review round 2 F2): what follows the
    /// answer is reported for THAT session, so a replacement that began meanwhile is neither held nor restarted.
    func answerStart(_ outcome: XrayStartOutcome, tunnel: UInt64, keepTunnel: Bool, osStart: Bool,
                     classify: (Error) -> XrayCoreFailureClass, generationCurrent: (UInt64) -> Bool,
                     stopping: () -> Bool, log: (String) -> Void,
                     commit: (() -> Void) -> Error? = { $0(); return nil },
                     answer: (Error?) -> Void) {

        guard case .failed(let error, let settingsApplied, let generation) = outcome else {
            if let error = commit({ noteCoreStarted(tunnel: tunnel); answer(nil) }) { answer(error) }
            return
        }
        let decision = XrayCoreRecovery.osStartAnswer(
            keepTunnel: keepTunnel, osStart: osStart, settingsAppliedByThisStart: settingsApplied,
            superseded: classify(error) == .superseded,
            generationCurrent: generation != 0 && generationCurrent(generation) && serves(tunnel),
            stopping: stopping())
        guard decision == .started else {
            answer(error)
            return
        }
        log("Tribe recovery (xray): start asked by the system failed after its settings (\(error)); answered as started, tunnel kept")
        if let denial = commit({ answer(nil) }) { answer(denial); return }
        fault(cause: "os_start", error: error, tunnel: tunnel)
    }
}
