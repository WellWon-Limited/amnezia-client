import Darwin
import Foundation

// AVPN (волна AWG 3.1 + Xray, этап D3): жизненный цикл protect-колбэка ядра Xray в NE.
// Изолированный файл (Darwin/Foundation-only), покрыт хостовым тестом
// tests/XraySocketCallbackLifecycleTests.swift. Использование — PacketTunnelProvider+Xray.swift.
//
// Инварианты: (1) колбэк ставится ДО старта ядра; (2) слот колбэка держит ровно один сырой
// Swift-контекст, освобождать его можно только после LibXraySetSockCallback(nil, nil) —
// он синхронно берёт write-lock и дожидается колбэков в полёте (иначе UAF в Go-потоке);
// (3) старт/стоп нативных движков сериализованы одним gate'ом.

/// C-ABI libxray в awg-apple 3.1.4-tribe.3 (патч 0002): регистрация колбэка на успех
/// возвращает nil, Run/Stop — аллоцированную пустую C-строку. Любая непустая строка —
/// ошибка. Потребитель освобождает каждый non-nil результат ровно один раз.
enum XrayNativeCStringResult {
    static func consume(_ result: UnsafeMutablePointer<CChar>?) -> Bool {
        message(result) == nil
    }

    /// Текст ошибки ядра (nil = успех). Конвенция libxray та же, что на Android
    /// (`Xray.kt::isNotNullOrBlank`): непустая строка = отказ. Волна 2026-09-02: раньше
    /// сообщение молча освобождалось, и «Xray не стартовал» приходило на устройство без
    /// единой причины — диагностировать было нечем.
    static func message(_ result: UnsafeMutablePointer<CChar>?) -> String? {
        guard let result else { return nil }
        defer { free(result) }
        let text = String(cString: result).trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty ? nil : text
    }
}

/// Счётчики protect-колбэка. Колбэк зовётся из Go-потоков ядра, поэтому доступ под замком.
/// bound — сокет привязан к физическому интерфейсу; unbound — интерфейс ещё неизвестен и дозвон
/// разрешён без привязки (апстримная семантика); rejected — привязка провалилась (туннель гасим).
final class XrayProtectCounters {
    struct Snapshot: Equatable {
        let bound: Int
        let unbound: Int
        let rejected: Int
    }

    private let lock = NSLock()
    private var bound = 0
    private var unbound = 0
    private var rejected = 0

    func countBound() { lock.lock(); bound += 1; lock.unlock() }
    func countUnbound() { lock.lock(); unbound += 1; lock.unlock() }
    func countRejected() { lock.lock(); rejected += 1; lock.unlock() }

    func reset() {
        lock.lock()
        defer { lock.unlock() }
        bound = 0; unbound = 0; rejected = 0
    }

    func snapshot() -> Snapshot {
        lock.lock()
        defer { lock.unlock() }
        return Snapshot(bound: bound, unbound: unbound, rejected: rejected)
    }
}

struct XraySocketCallbackIdentity: Hashable {
    let generation: UInt64
    let sessionId: String

    init?(generation: UInt64, sessionId: String) {
        guard generation > 0,
              sessionId == sessionId.lowercased(),
              UUID(uuidString: sessionId)?.uuidString.lowercased() == sessionId else {
            return nil
        }
        self.generation = generation
        self.sessionId = sessionId
    }
}

/// Нативный слот колбэка владеет не более чем одним сырым Swift-контекстом. Удаление законно
/// только после того, как LibXraySetSockCallback(nil, nil) синхронно осушил нативные вызовы.
final class XraySocketCallbackRegistry<Value: AnyObject> {
    private let lock = NSLock()
    private var entry: (identity: XraySocketCallbackIdentity, value: Value)?

    func install(_ value: Value, identity: XraySocketCallbackIdentity) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard entry == nil else { return false }
        entry = (identity, value)
        return true
    }

    func value(for identity: XraySocketCallbackIdentity) -> Value? {
        lock.lock()
        defer { lock.unlock() }
        guard entry?.identity == identity else { return nil }
        return entry?.value
    }

    @discardableResult
    func remove(identity: XraySocketCallbackIdentity) -> Value? {
        lock.lock()
        defer { lock.unlock() }
        guard entry?.identity == identity else { return nil }
        let value = entry?.value
        entry = nil
        return value
    }

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return entry == nil ? 0 : 1
    }
}

final class XraySocketCallbackFence {
    private let lock = NSLock()
    let identity: XraySocketCallbackIdentity
    private var active = true

    init(identity: XraySocketCallbackIdentity) {
        self.identity = identity
    }

    func accepts(currentGeneration: UInt64, currentSessionId: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return active && identity.generation == currentGeneration
            && identity.sessionId == currentSessionId
    }

    @discardableResult
    func deactivate(expected: XraySocketCallbackIdentity) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard active, identity == expected else { return false }
        active = false
        return true
    }
}

/// Один рекурсивный process-local gate сериализует точные нативные старт/стоп Xray. Перепроверка
/// TunnelRuntimeSession делается внутри gate'а непосредственно перед нативной мутацией, поэтому
/// стоп, уже инвалидировавший поколение, не может быть догнан поздним стартом ядра или tun2socks.
final class XrayNativeLifecycleGate {
    private let lock = NSRecursiveLock()

    func withExclusive<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }
}

enum XraySocketCallbackTeardown {
    /// StopXray синхронно закрывает ядро, пока protect-колбэк ещё взведён. Затем очистка
    /// берёт нативный write-lock и осушает колбэки в полёте. Сырой контекст отпускается только
    /// после обеих операций — без окна незащищённого dial'а и без UAF.
    static func execute(stopCore: () -> Bool, drain: () -> Bool,
                        retireContext: () -> Bool) -> Bool {
        // Провальное/неоднозначное синхронное закрытие не даёт права чистить protect-слот:
        // ядро ещё может создавать сокеты. Колбэк и контекст остаются взведёнными — внешний
        // гард остаётся fail-closed, а поздняя попытка восстановления повторит точный teardown.
        guard stopCore() else { return false }
        let drained = drain()
        guard drained else { return false }
        return retireContext()
    }
}

// AVPN (review R43 F1, R46 R1/R2): the hev (tun2socks) part of an Xray stop.
//
// hev 2.15.0's quit (hev_socks5_tunnel_quit -> hev_socks5_tunnel_stop) loops `for (;;)` until hev's event fd exists,
// sleeping 100 ms: a stop that came before hev ran (24.11: 0.2 s into an Xray start) waited there for ever, inside the
// native gate. The non-blocking request of recipes/hev-socks5-tunnel (patches 0001 + 0002, hev_socks5_tunnel_try_quit)
// "never blocks" and, since 0002, "belongs to the run in progress and never survives it": 0 = queued to the running
// tunnel, -EAGAIN = a run is in progress but not running yet (kept for that run, taken as it runs), -ESRCH = no run in
// progress (nothing kept). Its set-and-check and the run's publish-and-take share one mutex (review R46 R2).
// The rule (R46 R1):
//  - hev not entered (no worker, or one still queued - TunnelRuntimeSession.enterHev refuses it after the generation
//    move): nothing to stop, no wait;
//  - hev entered (initialising or running): the request is driven for THAT run (its epoch, XrayHevRuns) - repeated
//    every retry interval whatever it answered (one made before the run reached the library is not kept; a repeat to a
//    run that has it already is harmless) - until that run has returned; the stop completes only then, bounded by
//    exitLimitSeconds (a loud log line if hev never returns). A running hev returns after the first request (patch
//    0003: a session's cancel is sticky, a handshake answered at the stop no longer keeps it alive - review R47 H1a);
//  - no worker enters a new run while an earlier run of the process has not returned (XrayHevRuns.enter).
// The blocking quit is never called from a stop. Everything after it (the core stop, the callback teardown) is reached
// on every path. Measured on the real library (recipes/hev-socks5-tunnel/test): a running hev returns 0.08 ms after
// the request (median of 50, max 0.10 ms), so a stop of a running tunnel waits for practically nothing more than before.
protocol XrayHevControl {
    /// hev_socks5_tunnel_try_quit (never blocks).
    func tryQuit() -> Int32
    /// hev_socks5_tunnel_quit: blocks until hev's event fd exists - never from a stop.
    func quitBlocking()
}

/// The hev runs of this process (hev is process-global): one at a time, each with its epoch.
final class XrayHevRuns {
    static let shared = XrayHevRuns()
    private let cond = NSCondition()
    private var running: UInt64 = 0 // the epoch of the run in progress, 0 = none
    private var last: UInt64 = 0

    /// The worker, right before Socks5Tunnel.run: this run's epoch once no earlier run is in progress; nil = an
    /// earlier run did not return within `waitSeconds` - this one must not run (two runs would share hev's state).
    func enter(waitSeconds: TimeInterval) -> UInt64? {
        cond.lock()
        defer { cond.unlock() }
        let deadline = Date().addingTimeInterval(waitSeconds)
        while running != 0 && cond.wait(until: deadline) {}
        guard running == 0 else { return nil }
        last = last == UInt64.max ? 1 : last + 1
        running = last
        return last
    }

    /// The worker, when Socks5Tunnel.run returned (or when it entered and then did not run).
    func exit(_ epoch: UInt64) {
        cond.lock()
        if running == epoch {
            running = 0
            cond.broadcast()
        }
        cond.unlock()
    }

    func inProgress(_ epoch: UInt64) -> Bool {
        cond.lock()
        defer { cond.unlock() }
        return epoch != 0 && running == epoch
    }

    /// Waits until no run of the process is in progress, at most until `deadline`. true = none is.
    func waitIdle(until deadline: Date) -> Bool {
        cond.lock()
        defer { cond.unlock() }
        while running != 0 && cond.wait(until: deadline) {}
        return running == 0
    }

    /// Waits until run `epoch` is no longer in progress, at most until `deadline`. true = it returned.
    func waitReturn(_ epoch: UInt64, until deadline: Date) -> Bool {
        cond.lock()
        defer { cond.unlock() }
        while epoch != 0 && running == epoch && cond.wait(until: deadline) {}
        return !(epoch != 0 && running == epoch)
    }
}

enum XrayHevStop: Equatable {
    case notRunning                              // no hev of this session entered: nothing to stop, no wait
    case returned(requests: Int)                 // the run returned; how many requests it took
    case exitTimedOut(lastRc: Int32, requests: Int) // the run did not return within the limit (logged loudly)

    static let exitLimitSeconds: TimeInterval = 2
    static let retrySeconds: TimeInterval = 0.005

    /// Inside stopXray's native gate, right after TunnelRuntimeSession.beginStopReportingHev(): `run` = the epoch of
    /// the session's hev run (0 = none entered).
    static func execute(run: UInt64, runs: XrayHevRuns, hev: XrayHevControl,
                        limitSeconds: TimeInterval = exitLimitSeconds,
                        retrySeconds: TimeInterval = retrySeconds) -> XrayHevStop {
        guard run != 0 else { return .notRunning }
        let deadline = Date().addingTimeInterval(limitSeconds)
        var requests = 0
        var lastRc: Int32 = 0
        while runs.inProgress(run) {
            lastRc = hev.tryQuit()
            requests += 1
            let next = min(deadline, Date().addingTimeInterval(retrySeconds))
            if runs.waitReturn(run, until: next) { break }
            if Date() >= deadline { return .exitTimedOut(lastRc: lastRc, requests: requests) }
        }
        return .returned(requests: requests)
    }
}

// AVPN (review R47 H1b): the in-place restart of the Xray core on a network change (PacketTunnelProvider
// handle(networkChange:): reasserting, stopXray, startXray(preservingCounters: true)). iOS shows the tunnel Connected
// again when `reasserting` is cleared (NETunnelProvider.h), so it is cleared only by a restart that carries traffic
// again - never after a failed start (the error used to be dropped: "Connected" with no hev running). A failed
// restart is tried once more after any earlier hev run of the process has returned (bounded); a second failure ends
// the tunnel with that error (cancelTunnelWithError), so the app sees it end. A restart superseded by a newer one or
// by the session's stop touches nothing. A lease that ended (decision E) clears `reasserting` without a restart: the
// tunnel is then exactly where an ordinary terminal answer leaves it (core stopped, tunnel kept, Connected), and the
// app - whose status poll reads only a Connected tunnel (ios_controller.mm checkStatus) - reads the terminal code
// and leaves the node through its dead-session path (review R50 1: still reasserting, the app never learned it).
enum XrayRoamRestart: Equatable {
    case connected
    case superseded
    case leaseEnded
    case retry
    case endTunnel

    static func next(failed: Bool, superseded: Bool, leaseEnded: Bool, sessionStopping: Bool,
                     attempt: Int) -> XrayRoamRestart {
        guard failed else { return .connected }
        if superseded || sessionStopping { return .superseded }
        if leaseEnded { return .leaseEnded }
        return attempt < 2 ? .retry : .endTunnel
    }
}

// AVPN (device rounds air-F and air-G, case W4): what a start of the Xray leg does with the tunnel's network settings.
// The first start of a session applies them. The in-place restart of the core on an uplink change used to apply the
// same settings again (startXray is one function for both; upstream does the same): the system takes the tunnel's
// routes down and puts 10.8 thousand of them back, about 2 s on the iPhone Air, and in that window connections left
// outside the tunnel (pages loaded with the direct exit while the app showed Connected) and then stayed there for as
// long as the browser reused them. Nothing in the settings depends on the uplink, so the restart keeps them: only
// the core and hev restart, packets wait in the utun (the AmneziaWG roam never re-applied settings either).
enum XrayNetworkSettingsStep: Equatable {
    case apply   // setTunnelNetworkSettings
    case keep    // the session's settings stay as they are

    static func forStart(inSessionRestart: Bool, appliedInSession: Bool) -> XrayNetworkSettingsStep {
        inSessionRestart && appliedInSession ? .keep : .apply
    }
}

/// Build 147 (plan ios-ondemand-xray, §27): what the restart needs of a keep-tunnel session's recovery
/// (XrayCoreRecoveryEngine below). nil in the driver = a session without the key: XrayRoamRestart, as build 146.
struct XrayRecoveryHooks {
    let deterministic: (Error) -> Bool        // T2: a retry cannot change this failure
    let noteFault: (Error) -> Int             // counts this failed start; the streak including it
    let noteStarted: () -> Void               // the core carries traffic again
    let mayRestart: () -> Bool                // the gate without "in flight": not held, lease not ended, not stopping
    let scheduleRetry: (TimeInterval) -> Void // `engine_down` from here; the next attempt after the delay
    let hold: (Error) -> Void                 // the core stays stopped, TUN kept, no retry
}

/// The restart itself, with the provider's operations injected (the provider and the host test run the same code).
struct XrayRoamDriver {
    let stopCore: () -> Void                                  // stopXray { }
    let startCore: (@escaping (Error?) -> Void) -> Void       // startXray(preservingCounters: true)
    let classify: (Error) -> (superseded: Bool, leaseEnded: Bool)
    let sessionStopping: () -> Bool                           // the session's stopTunnel began
    let waitEarlierRun: () -> Void                            // XrayHevRuns.waitIdle, bounded
    let setReasserting: (Bool) -> Void
    let endTunnel: (Error) -> Void                            // cancelTunnelWithError (sessions without the key only)
    let log: (String) -> Void
    let queue: DispatchQueue                                  // where a retry runs (never the main queue)
    var recovery: XrayRecoveryHooks? = nil                    // build 147: a keep-tunnel session never ends its tunnel

    /// `reassert` = false: an attempt of the backoff schedule - `engine_down` is already told, the system status
    /// must not flap every two minutes (the two immediate attempts and every restart without the key reassert).
    func run(reassert: Bool = true, completion: @escaping (Error?) -> Void) {
        if reassert { setReasserting(true) }
        stopCore()
        startCore { finish($0, attempt: 1, reasserting: reassert, completion: completion) }
    }

    private func finish(_ error: Error?, attempt: Int, reasserting: Bool, completion: @escaping (Error?) -> Void) {
        let kind = error.map(classify) ?? (superseded: false, leaseEnded: false)
        let stopping = sessionStopping()
        var deterministic = false
        var streak = 0
        if let recovery, let error, !kind.superseded, !kind.leaseEnded, !stopping {
            deterministic = recovery.deterministic(error)
            if !deterministic { streak = recovery.noteFault(error) }
        }
        let next = XrayCoreRecovery.next(keepTunnel: recovery != nil, failed: error != nil, superseded: kind.superseded,
                                         leaseEnded: kind.leaseEnded, sessionStopping: stopping,
                                         deterministic: deterministic, attempt: attempt, streak: streak)
        switch next {
        case .connected:
            recovery?.noteStarted()
            if reasserting { setReasserting(false) }
            completion(nil)
        case .superseded:
            log("Tribe roaming (xray): restart \(next) (\(String(describing: error)))")
            completion(error)
        case .leaseEnded:
            // Review R50 1: back to the state of an ordinary terminal answer (Connected, core stopped by the lease):
            // the app polls the status of a Connected tunnel only, reads the terminal code there and leaves the node.
            log("Tribe roaming (xray): restart \(next) (\(String(describing: error))); the app leaves the node")
            setReasserting(false)
            completion(error)
        case .retryNow:
            log("Tribe roaming (xray): in-place restart failed (\(String(describing: error))); once more after the earlier hev returned")
            queue.async {
                waitEarlierRun()
                guard !sessionStopping() else {
                    completion(error)
                    return
                }
                if let recovery, !recovery.mayRestart() { // held or the lease ended while waiting: no start
                    if reasserting { setReasserting(false) }
                    completion(error)
                    return
                }
                stopCore()
                startCore { finish($0, attempt: attempt + 1, reasserting: reasserting, completion: completion) }
            }
        case .retryAfter(let delay):
            // Build 147: the tunnel is kept. `reasserting` is cleared although nothing carries traffic (R47 H1b
            // cleared it only on success): the app polls the status of a Connected tunnel only, and the honest
            // signal from here is `engine_down` in that reply - the app acts on it (as R50 1 for a lease).
            log("Tribe roaming (xray): in-place restart failed (\(String(describing: error))); tunnel kept, engine down, next attempt in \(Int(delay)) s")
            if reasserting { setReasserting(false) }
            recovery?.scheduleRetry(delay)
            completion(error)
        case .hold:
            log("Tribe roaming (xray): restart refused for a reason a retry cannot change (\(String(describing: error))); holding: core stopped, tunnel kept")
            if let error { recovery?.hold(error) }
            if reasserting { setReasserting(false) }
            completion(error)
        case .endTunnel:
            log("Tribe roaming (xray): in-place restart failed twice (\(String(describing: error))); ending the tunnel")
            completion(error)
            if let error { endTunnel(error) }
        }
    }
}

// AVPN (build 147, plan ios-ondemand-xray §3.2; CONNECT-INVARIANTS §27): the recovery of a keep-tunnel session's
// core, around the one restart above. One owner of every restart: the planned one on an uplink change (§23.4), the
// attempt right after a fault, the attempts of the backoff schedule and the kick of a path that became usable all go
// through `attempt`, behind one gate (`restartAllowed`). Never cancelTunnelWithError. Ends: the core carries traffic
// again, the session's stop (`reset` cancels the pending attempt; the gate refuses a stopping session), a lease that
// ended, or hold. The provider injects its operations (PacketTunnelProvider+XrayRecovery.swift); the host test runs
// this very class over the model (XraySocketCallbackLifecycleTests.swift).
// Review round 2 (F2): the engine serves ONE tunnel session, named by its ticket (TunnelRuntimeSession.beginTunnel,
// handed over by `reset`). Everything that reports a past event - a fault, the outcome of a start - says which
// tunnel session it happened in, and an event of another one is dropped: the process outlives a tunnel, and a
// failed start of session A used to be able to hold or restart its replacement B. The engine's own timers and
// attempts carry the same ticket. (F6): no attempt, whoever asks, runs without a usable path - it waits for the
// path monitor's next usable update and spends nothing of the schedule.
// Review round 3 (F2, F10): a ticket that was checked, and then acted on after the lock was let go, is no check - a
// stop and the next session's start fit in between (A's hold landed on B and cleared B's pending attempt; A's
// attempt claimed B's "in flight", which only A's completion would have released; A's timer sat in B's slot). So
// what the engine keeps for a session (the ledger with its hold, "in flight", the timer, the deferred attempt) is
// ONE value that is changed in exactly two places: `reset`, which replaces it whole, and `inSession`, which
// compares the ticket and changes it in the same critical section. Whatever began earlier - an event, a timer's
// callback, an attempt and its completion - carries the ticket it began under into that section; with a stale one
// it changes nothing and claims nothing. A look taken before the section (the session's operations, the gate) only
// fetches what to call and never licenses a change. Nothing of `Ops` is called under the lock.
final class XrayCoreRecoveryEngine {
    struct Ops {
        let stopCore: () -> Void
        let startCore: (@escaping (Error?) -> Void) -> Void
        let classify: (Error) -> XrayCoreFailureClass
        let sessionStopping: () -> Bool
        let leaseEnded: () -> Bool
        let waitEarlierRun: () -> Void
        let setReasserting: (Bool) -> Void
        let pathUsable: () -> Bool                        // satisfied / requiresConnection
        let now: () -> TimeInterval                       // monotonic seconds
        let after: (TimeInterval, DispatchWorkItem) -> Void // the pending attempt's timer, on `queue`
        let record: (String, [String: Any]) -> Void       // journal: xray_core_fault / xray_core_recovery
        let log: (String) -> Void
        let queue: DispatchQueue                          // serial; never the main queue
        var survival = false
        var installHold: (@escaping (Bool) -> Void) -> Void = { $0(false) }
    }

    /// What the engine keeps for the tunnel session it serves. Written only by `reset` and inside `inSession`.
    private struct Session {
        var ledger = XrayCoreRecoveryLedger()
        var stoppedForHold = false
        var holdFailed = false
        var inFlight = false                                    // an attempt runs: claimed in `attempt`, released by its completion
        var pending: (mark: TimerMark, item: DispatchWorkItem)? // the timer of the backoff schedule, one at a time
        var deferred: (cause: String, reassert: Bool)?          // an attempt came due on an unusable path: the next usable update runs it
    }
    /// One installed timer. Its callback acts only while its own mark still holds the slot: a timer that was
    /// replaced or cancelled after its callback began starts nothing and frees nothing.
    private final class TimerMark {}

    private let lock = NSLock()
    private var ops: Ops?
    private var tunnel: UInt64 = 0      // the tunnel session served (0 = none): nothing of another one touches it
    private var session = Session()

    /// Tests only: called with the section's name right before every `inSession`, outside the lock - the place where
    /// a stop and the next session's start land between a caller's last look and the change.
    var testHookBeforeSection: ((String) -> Void)?

    /// A fresh tunnel start (its operations and its ticket), and the session's stop (nil): the pending attempt is
    /// cancelled, the bookkeeping starts over.
    func reset(ops newOps: Ops?, tunnel ticket: UInt64 = 0) {
        lock.lock()
        tunnel = newOps == nil ? 0 : ticket
        ops = newOps
        let item = session.pending?.item
        session = Session()
        lock.unlock()
        item?.cancel()
    }

    var ledgerSnapshot: XrayCoreRecoveryLedger { lock.lock(); defer { lock.unlock() }; return session.ledger }
    var survivalPhase: String? {
        lock.lock()
        defer { lock.unlock() }
        if session.holdFailed { return "hold_failed" }
        if session.ledger.held { return session.stoppedForHold ? "hold" : "entering_hold" }
        return session.ledger.recovering ? "recovering" : nil
    }
    var engineDown: Bool { XrayCoreRecovery.engineDown(ledgerSnapshot) }
    var held: Bool { ledgerSnapshot.held }
    var hasPendingAttempt: Bool {
        lock.lock()
        defer { lock.unlock() }
        return session.pending != nil || session.deferred != nil
    }

    /// The first start of tunnel session `ticket` came up.
    func noteCoreStarted(tunnel ticket: UInt64) {
        guard let ops = ops(of: ticket) else { return }
        let now = ops.now()
        _ = inSession(ticket, "started") { (s: inout Session) -> Bool? in
            s.ledger.noteStarted(now: now)
            return true
        }
    }

    /// The one gate in front of every restart: not held, lease not ended, session not stopping, no attempt in flight.
    func restartAllowed() -> Bool {
        guard let current = served() else { return false }
        return gateOpen(current.tunnel)
    }

    /// handle(networkChange:) of a keep-tunnel session: the uplink changed (§23.4). A healthy core restarts at once,
    /// as in build 146; while recovering the change attempts at once only inside the budget, otherwise the
    /// schedule stands.
    func uplinkChanged(completion: @escaping (Error?) -> Void) {
        guard let (ops, token) = served() else { completion(nil); return }
        guard gateOpen(token) else {
            ops.log("Tribe recovery (xray): restart on the uplink change not allowed (held, lease ended, stopping or in flight)")
            completion(nil)
            return
        }
        let now = ops.now()
        let budget = inSession(token, "uplink") { (s: inout Session) -> (recovering: Bool, allowed: Bool)? in
            (s.ledger.recovering, XrayCoreRecovery.uplinkAttemptAllowed(s.ledger, now: now))
        }
        guard let budget else { completion(nil); return }
        if budget.recovering && !budget.allowed {
            ops.log("Tribe recovery (xray): uplink changed while recovering, outside the budget; the schedule stands")
            completion(nil)
            // An attempt of that schedule that came due without a path is still owed: the uplink is back, it runs
            // (the path handler does not call pathBecameUsable in every mode - xray_restart_on_path_loss).
            runDeferred(ops, token)
            return
        }
        attempt(cause: "uplink", reassert: !budget.recovering, token: token, completion: completion)
    }

    /// R1 / S3: the core or hev of tunnel session `ticket` is gone while that session stands (hev returned by itself;
    /// a start asked by iOS failed after its network settings were applied). `error` nil = a transient fault with
    /// nothing to classify. A fault of another tunnel session than the one served is dropped (review round 2 F2) -
    /// wherever the replacement lands: before the queue runs it, or between any two lines below (round 3 F2).
    func fault(cause: String, error: Error?, tunnel ticket: UInt64) {
        guard let ops = ops(of: ticket) else { return }
        ops.queue.async { [self] in
            guard serves(ticket), !ops.sessionStopping(), !ops.leaseEnded() else { return }
            if let error, ops.classify(error) == .deterministic {
                enterHold(cause: cause, error: error, token: ticket)
                return
            }
            let now = ops.now()
            let lost = inSession(ticket, "core_lost") { (s: inout Session) -> (streak: Int, flying: Bool)? in
                guard !s.ledger.held else { return nil }
                return (s.ledger.noteCoreLost(now: now), s.inFlight)
            }
            guard let lost else { return }
            ops.record("xray_core_fault", ["cause": cause, "streak": lost.streak, "error": error.map { "\($0)" } ?? "-"])
            guard !lost.flying else { return } // the attempt in flight ends with its own result and schedules itself
            let delay = XrayCoreRecoveryPolicy.delay(afterFailure: lost.streak)
            if delay == 0 {
                attempt(cause: cause, reassert: true, token: ticket, completion: nil)
            } else {
                schedule(delay, token: ticket)
            }
        }
    }

    /// The path monitor: a usable path runs an attempt that came due while there was none.
    func pathBecameUsable() {
        guard let (ops, token) = served() else { return }
        runDeferred(ops, token)
    }

    /// Tunnel session `ticket` is the one served now (a keep-tunnel session that has not been stopped or replaced).
    func serves(_ ticket: UInt64) -> Bool { ops(of: ticket) != nil }

    // MARK: - private

    /// The operations of tunnel session `ticket` - nil unless it is the one served now. A look: what to call, never
    /// a licence to change the session's state (that is `inSession`).
    private func ops(of ticket: UInt64) -> Ops? {
        lock.lock()
        defer { lock.unlock() }
        return ticket != 0 && ticket == tunnel ? ops : nil
    }
    /// The served tunnel session and its operations, read together: what an event without a past ("now the uplink
    /// changed", "now there is a path") acts for. Its ticket goes with everything that follows.
    private func served() -> (ops: Ops, tunnel: UInt64)? {
        lock.lock()
        defer { lock.unlock() }
        guard let ops, tunnel != 0 else { return nil }
        return (ops, tunnel)
    }

    /// The ONE place the state of the session served is changed for anything that began earlier: the ticket is
    /// compared and `body` runs in the same critical section. nil = the ticket is stale (another tunnel session is
    /// served, or none: nothing was touched), or `body` declined.
    private func inSession<T>(_ ticket: UInt64, _ section: String, _ body: (inout Session) -> T?) -> T? {
        testHookBeforeSection?(section)
        lock.lock()
        defer { lock.unlock() }
        guard ticket != 0, ticket == tunnel, ops != nil else { return nil }
        return body(&session)
    }

    /// The gate for tunnel session `ticket`. A look - the attempt's claim checks "in flight" and hold again in its
    /// own section.
    private func gateOpen(_ ticket: UInt64) -> Bool {
        lock.lock()
        let ops = ticket != 0 && ticket == tunnel ? self.ops : nil
        let held = session.ledger.held
        let flying = session.inFlight
        lock.unlock()
        guard let ops else { return false }
        return XrayCoreRecovery.restartAllowed(held: held, leaseEnded: ops.leaseEnded(), stopping: ops.sessionStopping(),
                                               inFlight: flying)
    }

    private func runDeferred(_ ops: Ops, _ token: UInt64) {
        lock.lock()
        let waiting = token == tunnel && session.deferred != nil
        lock.unlock()
        guard waiting else { return }
        ops.queue.async { [self] in
            let owed = inSession(token, "path") { (s: inout Session) -> (cause: String, reassert: Bool)? in
                defer { s.deferred = nil }
                return s.deferred
            }
            guard let owed, gateOpen(token) else { return }
            attempt(cause: owed.cause, reassert: owed.reassert, token: token, completion: nil)
        }
    }

    private func enterHold(cause: String, error: Error, token: UInt64) {
        guard let ops = ops(of: token) else { return }
        var cancelled: DispatchWorkItem?
        let entered = inSession(token, "hold") { (s: inout Session) -> Bool? in
            guard !s.ledger.held else { return nil }
            s.ledger.noteHold()
            s.deferred = nil
            cancelled = s.pending?.item
            s.pending = nil
            return true
        }
        guard entered != nil else { return }
        cancelled?.cancel()
        ops.stopCore()
        if ops.survival {
            guard serves(token), !ops.sessionStopping() else { return }
            ops.installHold { [weak self] installed in
                guard let self, !ops.sessionStopping() else { return }
                let accepted = self.inSession(token, "stopped") { s -> Bool? in
                    guard !s.stoppedForHold, !s.holdFailed else { return nil }
                    s.stoppedForHold = installed
                    s.holdFailed = !installed
                    return true
                }
                guard accepted == true else { return }
                let result = installed ? "hold" : "hold_failed"
                ops.record("xray_core_recovery", ["result": result, "cause": cause, "error": "\(error)"])
                ops.log("Tribe recovery (xray): \(result), core stopped")
            }
            return
        }
        ops.record("xray_core_recovery", ["result": "hold", "cause": cause, "error": "\(error)"])
        ops.log("Tribe recovery (xray): HOLD (\(error)): core stopped, no retry until the session ends")
    }

    /// The timer of the backoff schedule: one pending attempt at a time. It takes the slot only in the session it was
    /// asked for; a timer of a session that was replaced meanwhile is never installed.
    private func schedule(_ delay: TimeInterval, token: UInt64) {
        guard let ops = ops(of: token) else { return }
        let mark = TimerMark()
        let item = DispatchWorkItem { [weak self] in self?.timerFired(mark, token: token) }
        var previous: DispatchWorkItem?
        let streak = inSession(token, "schedule") { (s: inout Session) -> Int? in
            guard !s.ledger.held else { return nil }
            previous = s.pending?.item
            s.pending = (mark, item)
            s.deferred = nil
            return s.ledger.streak
        }
        guard let streak else { return }
        previous?.cancel()
        ops.record("xray_core_recovery", ["result": "retry", "delay_s": Int(delay), "streak": streak])
        ops.after(delay, item)
    }

    /// A timer of the schedule came due. It gives its slot back and attempts only if the slot is still its own, in
    /// the session it was installed for: a callback that began before a stop, a hold or a newer timer took the slot
    /// is a no-op and leaves the slot to its owner.
    private func timerFired(_ mark: TimerMark, token: UInt64) {
        let due = inSession(token, "timer") { (s: inout Session) -> Bool? in
            guard s.pending?.mark === mark else { return nil }
            s.pending = nil
            return true
        }
        // The gate, whoever asks: in hold, after a lease's end, in a stopping session or beside an attempt in
        // flight a fired timer starts nothing. (No usable path: `attempt` leaves it to the path monitor.)
        guard due != nil, gateOpen(token) else { return }
        attempt(cause: "timer", reassert: false, token: token, completion: nil)
    }

    /// Every restart goes through here: the planned one on an uplink change, the one right after a fault, the
    /// attempts of the schedule, the kick of a usable path. Review round 2 (F6): without a usable path (satisfied /
    /// requiresConnection) NONE of them runs - the attempt is left to the path monitor's next usable update
    /// (pathBecameUsable) and nothing of the schedule is spent: not the ledger's attempt, not a failure, not a delay.
    /// The check used to sit in the timer alone: a hev exit during a loss of connectivity restarted at once.
    /// Review round 3 (F10): `token` is the tunnel session the caller decided for. "In flight" and the deferred slot
    /// are claimed for THAT session in one section; the path is asked before it, and a session that began meanwhile
    /// is not claimed for (its "in flight" would have had no one to release it).
    private func attempt(cause: String, reassert: Bool, token: UInt64, completion: ((Error?) -> Void)?) {
        guard let ops = ops(of: token) else { completion?(nil); return }
        let usable = ops.pathUsable()
        let now = ops.now()
        let claim = inSession(token, "attempt") { (s: inout Session) -> (run: Bool, replaced: DispatchWorkItem?)? in
            guard !s.inFlight, !s.ledger.held else { return nil }
            let replaced = s.pending?.item
            s.pending = nil
            guard usable else {
                s.deferred = (cause, reassert)
                return (false, replaced) // the path monitor owns this attempt now
            }
            s.inFlight = true
            s.ledger.noteAttempt(now: now)
            s.deferred = nil
            return (true, replaced)      // this attempt replaces the scheduled one
        }
        guard let claim else { completion?(nil); return }
        claim.replaced?.cancel()
        guard claim.run else {
            ops.record("xray_core_recovery", ["result": "wait_path", "cause": cause])
            completion?(nil)
            return
        }
        let hooks = XrayRecoveryHooks(
            deterministic: { ops.classify($0) == .deterministic },
            noteFault: { [self] error in
                let now = ops.now()
                let streak = inSession(token, "fault") { (s: inout Session) -> Int? in s.ledger.noteFault(now: now) }
                guard let streak else { return 1 }
                ops.record("xray_core_fault", ["cause": "restart", "streak": streak, "error": "\(error)"])
                return streak
            },
            noteStarted: { [self] in
                let now = ops.now()
                let streak = inSession(token, "started") { (s: inout Session) -> Int? in
                    s.ledger.noteStarted(now: now)
                    return s.ledger.streak
                }
                guard let streak else { return }
                ops.record("xray_core_recovery", ["result": "connected", "cause": cause, "streak": streak])
            },
            mayRestart: { [self] in
                let open = inSession(token, "may_restart") { (s: inout Session) -> Bool? in s.ledger.held ? nil : true }
                guard open != nil, !ops.leaseEnded(), !ops.sessionStopping() else { return false }
                // F6: the second immediate attempt waits for a usable path as every other one does.
                guard ops.pathUsable() else {
                    let waits = inSession(token, "wait_path") { (s: inout Session) -> Bool? in
                        guard !s.ledger.held else { return nil }
                        s.deferred = (cause, false)
                        return true
                    }
                    if waits != nil { ops.record("xray_core_recovery", ["result": "wait_path", "cause": cause]) }
                    return false
                }
                return true
            },
            scheduleRetry: { [self] delay in schedule(delay, token: token) },
            hold: { [self] error in enterHold(cause: cause, error: error, token: token) })
        let driver = XrayRoamDriver(
            stopCore: ops.stopCore,
            startCore: ops.startCore,
            classify: { error in
                let kind = ops.classify(error)
                return (superseded: kind == .superseded, leaseEnded: kind == .leaseEnded || ops.leaseEnded())
            },
            sessionStopping: ops.sessionStopping,
            waitEarlierRun: ops.waitEarlierRun,
            setReasserting: ops.setReasserting,
            endTunnel: { _ in }, // never reached with recovery hooks (XrayCoreRecovery.next(keepTunnel: true))
            log: ops.log,
            queue: ops.queue,
            recovery: hooks)
        driver.run(reassert: reassert) { [self] error in
            // Released by the attempt that claimed it, in its own session only: a session that began meanwhile has
            // its own "in flight" (false since its `reset`), which this completion must not clear.
            _ = inSession(token, "attempt_done") { (s: inout Session) -> Bool? in
                s.inFlight = false
                return true
            }
            completion?(error)
        }
    }
}
