import Foundation
import NetworkExtension

// AVPN (build 147, plan ios-ondemand-xray §8; CONNECT-INVARIANTS §27): the rules of a keep-tunnel Xray session
// (XrayCoreRecovery.swift) and the recovery engine (XrayCoreRecoveryEngine, XraySocketCallbackLifecycle.swift) over a
// fake core, a fake clock and a fake scheduler. The engine over the model of the provider (real hev worker, real
// start slot): XraySocketCallbackLifecycleTests.swift. Run: tests/run_ios_swift_checks.sh.

private var failures = 0
private var checks = 0
private func expect(_ condition: @autoclosure () -> Bool, _ message: String, line: Int = #line) {
    checks += 1
    if !condition() {
        failures += 1
        print("  FAILED (line \(line)): \(message)")
    }
}

private let bools = [false, true]

// MARK: - the decision table

private func testNextWithoutTheKeyIsBuild146() {
    // Every input: without the key the decision is XrayRoamRestart.next, whatever the keep-tunnel inputs say.
    var compared = 0
    for failed in bools { for superseded in bools { for leaseEnded in bools { for stopping in bools {
        for deterministic in bools { for attempt in 0...4 { for streak in 0...9 {
            let old = XrayRoamRestart.next(failed: failed, superseded: superseded, leaseEnded: leaseEnded,
                                           sessionStopping: stopping, attempt: attempt)
            let new = XrayCoreRecovery.next(keepTunnel: false, failed: failed, superseded: superseded,
                                            leaseEnded: leaseEnded, sessionStopping: stopping,
                                            deterministic: deterministic, attempt: attempt, streak: streak)
            let same: Bool
            switch (old, new) {
            case (.connected, .connected), (.superseded, .superseded), (.leaseEnded, .leaseEnded),
                 (.retry, .retryNow), (.endTunnel, .endTunnel): same = true
            default: same = false
            }
            compared += 1
            expect(same, "without the key: \(old) vs \(new) for failed=\(failed) superseded=\(superseded) lease=\(leaseEnded) stopping=\(stopping) attempt=\(attempt)")
        } } }
    } } } }
    expect(compared == 2 * 2 * 2 * 2 * 2 * 5 * 10, "the whole table was walked (\(compared))")
    // The numbers of build 146 themselves: one retry, then the end of the tunnel.
    expect(XrayCoreRecovery.next(keepTunnel: false, failed: true, superseded: false, leaseEnded: false, sessionStopping: false,
                                 deterministic: true, attempt: 1, streak: 5) == .retryNow, "146: the first failure is retried")
    expect(XrayCoreRecovery.next(keepTunnel: false, failed: true, superseded: false, leaseEnded: false, sessionStopping: false,
                                 deterministic: false, attempt: 2, streak: 1) == .endTunnel, "146: the second failure ends the tunnel")
}

private func testNextWithTheKey() {
    // Exhaustive: a keep-tunnel session never ends its tunnel.
    for failed in bools { for superseded in bools { for leaseEnded in bools { for stopping in bools {
        for deterministic in bools { for attempt in 0...4 { for streak in 0...12 {
            let step = XrayCoreRecovery.next(keepTunnel: true, failed: failed, superseded: superseded, leaseEnded: leaseEnded,
                                             sessionStopping: stopping, deterministic: deterministic, attempt: attempt,
                                             streak: streak)
            expect(step != .endTunnel, "a keep-tunnel session ended its tunnel")
            if !failed { expect(step == .connected, "a start that did not fail is connected") }
            if failed && (superseded || stopping) { expect(step == .superseded, "superseded / stopping touches nothing: \(step)") }
            if failed && !superseded && !stopping && leaseEnded {
                expect(step == .leaseEnded, "a lease that ended is never retried: \(step)")
            }
            if failed && !superseded && !stopping && !leaseEnded && deterministic {
                expect(step == .hold, "a failure a retry cannot cure is a hold: \(step)")
            }
        } } }
    } } } }
    func after(_ streak: Int, attempt: Int = 1) -> XrayCoreRecoveryStep {
        XrayCoreRecovery.next(keepTunnel: true, failed: true, superseded: false, leaseEnded: false, sessionStopping: false,
                              deterministic: false, attempt: attempt, streak: streak)
    }
    // The delay sequence: 0 (at once), 2, 5, 15, 30, 60, 120, 120, ...
    expect(after(1) == .retryNow, "the first failure: once more at once")
    expect(after(2) == .retryAfter(2) && after(3) == .retryAfter(5) && after(4) == .retryAfter(15)
               && after(5) == .retryAfter(30) && after(6) == .retryAfter(60) && after(7) == .retryAfter(120)
               && after(8) == .retryAfter(120) && after(500) == .retryAfter(120), "the backoff numbers")
    expect((1...9).map { XrayCoreRecoveryPolicy.delay(afterFailure: $0) } == [0, 2, 5, 15, 30, 60, 120, 120, 120], "delay(afterFailure:)")
    expect(XrayCoreRecoveryPolicy.delay(afterFailure: 0) == 0 && XrayCoreRecoveryPolicy.delay(afterFailure: -3) == 0, "no negative index")
    // The attempt number does not matter with the key (the streak does): a second run's first attempt climbs on.
    expect(after(4, attempt: 1) == after(4, attempt: 7), "the attempt number decides nothing with the key")
    expect(XrayCoreRecoveryPolicy.stableRunSeconds == 60 && XrayCoreRecoveryPolicy.uplinkMinGapSeconds == 2
               && XrayCoreRecoveryPolicy.uplinkWindowSeconds == 120 && XrayCoreRecoveryPolicy.uplinkMaxAttempts == 4
               && XrayCoreRecoveryPolicy.osStartSettingsWaitSeconds == 5, "the compiled-in numbers of the plan")
}

// MARK: - the ledger

private func testLedger() {
    var l = XrayCoreRecoveryLedger()
    expect(!XrayCoreRecovery.engineDown(l) && l.streak == 0 && !l.recovering && !l.held, "a fresh session")
    l.noteStarted(now: 100)
    // A fault after 59.9 s of running: the streak is not cleared (it is 0 anyway); after it: 1.
    expect(l.noteFault(now: 159.9) == 1 && l.recovering, "the first fault")
    expect(!XrayCoreRecovery.engineDown(l), "engine_down is not told on the first failure (the attempt at once runs)")
    expect(l.noteFault(now: 160) == 2 && XrayCoreRecovery.engineDown(l), "engine_down from the second failure in a row")
    l.noteAttempt(now: 162)
    l.noteStarted(now: 162.5)
    expect(!XrayCoreRecovery.engineDown(l) && l.streak == 2, "a start clears engine_down, not the streak")
    // The core dies 1 s after each start: the delays keep climbing.
    var now: TimeInterval = 163.5
    var seen: [TimeInterval] = []
    for _ in 0..<6 {
        let streak = l.noteFault(now: now)
        let delay = XrayCoreRecoveryPolicy.delay(afterFailure: streak)
        seen.append(delay)
        now += delay
        l.noteAttempt(now: now)
        l.noteStarted(now: now + 0.2)
        now += 1.2
    }
    expect(seen == [5, 15, 30, 60, 120, 120], "a core that dies within a second climbs the delays: \(seen)")
    // 59 s of running do not clear the streak; 60 s do.
    let streakBefore = l.streak
    l.noteStarted(now: 1000)
    expect(l.noteFault(now: 1059) == streakBefore + 1, "59 s without a fault do not clear the streak")
    l.noteAttempt(now: 1060)
    l.noteStarted(now: 1061)
    expect(l.noteFault(now: 1121) == 1, "60 s of a running core clear the streak (judged at the next fault)")
    // A planned restart (uplink change) of a core that ran long clears it too, before its own failure is counted.
    var p = XrayCoreRecoveryLedger()
    p.noteStarted(now: 0)
    _ = p.noteFault(now: 1); _ = p.noteFault(now: 2); _ = p.noteFault(now: 3)
    p.noteAttempt(now: 4); p.noteStarted(now: 5)
    p.noteAttempt(now: 500) // the uplink changed after 495 s of running
    expect(p.noteFault(now: 501) == 1, "a stable run before a planned restart clears the streak")
    // Review round 2 (F7): the death of a core. One that ran 60 s is not a failure - the schedule starts from its
    // beginning (two immediate attempts before the first delay); one that did not is one more failure in a row.
    var d = XrayCoreRecoveryLedger()
    d.noteStarted(now: 0)
    expect(d.noteCoreLost(now: 60) == 0 && d.recovering && !XrayCoreRecovery.engineDown(d), "a stable core's death is not a failure")
    expect(XrayCoreRecoveryPolicy.delay(afterFailure: 0) == 0, "the attempt after it runs at once")
    expect(d.noteFault(now: 60.1) == 1 && XrayCoreRecoveryPolicy.delay(afterFailure: 1) == 0 && !XrayCoreRecovery.engineDown(d),
           "the first failed attempt: once more at once, no engine_down yet")
    expect(d.noteFault(now: 60.2) == 2 && XrayCoreRecoveryPolicy.delay(afterFailure: 2) == 2 && XrayCoreRecovery.engineDown(d),
           "the second failed attempt: engine_down, 2 s")
    d.noteAttempt(now: 62.2); d.noteStarted(now: 62.3)
    expect(d.noteCoreLost(now: 63.3) == 3, "a core that died 1 s after its start is one more failure in a row")
    d.noteAttempt(now: 68.3); d.noteStarted(now: 68.4)
    expect(d.noteCoreLost(now: 128.3) == 4, "59.9 s of running are not a stable run")
    d.noteAttempt(now: 143.3); d.noteStarted(now: 143.4)
    expect(d.noteCoreLost(now: 203.4) == 0, "60 s of running: the next death starts the schedule over")
    var never = XrayCoreRecoveryLedger()
    expect(never.noteCoreLost(now: 5) == 1, "a core that never came up (S3: the session's own start failed) is the first failure")
    // Hold: engine_down for the rest of the session.
    var h = XrayCoreRecoveryLedger()
    h.noteHold()
    expect(h.held && XrayCoreRecovery.engineDown(h), "a held session says engine_down")
    h.noteStarted(now: 10)
    expect(XrayCoreRecovery.engineDown(h), "hold ends only with the session")
    // The attempts window keeps only the last 120 s.
    var w = XrayCoreRecoveryLedger()
    for t in [0.0, 10, 20, 30] { w.noteAttempt(now: t) }
    expect(w.attempts.count == 4 && w.lastAttempt == 30, "four attempts noted")
    w.noteAttempt(now: 125)
    expect(w.attempts == [10, 20, 30, 125], "attempts older than the window are dropped: \(w.attempts)")
}

private func testUplinkBudget() {
    var l = XrayCoreRecoveryLedger()
    expect(XrayCoreRecovery.uplinkAttemptAllowed(l, now: 0), "no attempt yet: allowed")
    l.noteAttempt(now: 100)
    expect(!XrayCoreRecovery.uplinkAttemptAllowed(l, now: 101.9), "1.9 s after the last attempt: the schedule stands")
    expect(XrayCoreRecovery.uplinkAttemptAllowed(l, now: 102), "2 s after the last attempt: at once")
    l.noteAttempt(now: 110); l.noteAttempt(now: 120); l.noteAttempt(now: 130)
    expect(!XrayCoreRecovery.uplinkAttemptAllowed(l, now: 140), "4 attempts in the last 120 s: the schedule stands")
    expect(!XrayCoreRecovery.uplinkAttemptAllowed(l, now: 219.9), "the oldest attempt still inside the window")
    expect(XrayCoreRecovery.uplinkAttemptAllowed(l, now: 220), "the oldest attempt left the window: allowed again")
}

private func testGateAndAnswers() {
    expect(XrayCoreRecovery.restartAllowed(held: false, leaseEnded: false, stopping: false, inFlight: false), "nothing in the way")
    for held in bools { for lease in bools { for stopping in bools { for flying in bools {
        let allowed = XrayCoreRecovery.restartAllowed(held: held, leaseEnded: lease, stopping: stopping, inFlight: flying)
        expect(allowed == (!held && !lease && !stopping && !flying), "the gate: held=\(held) lease=\(lease) stopping=\(stopping) inFlight=\(flying)")
    } } } }

    func answer(keep: Bool = true, os: Bool = true, applied: Bool = true, superseded: Bool = false, current: Bool = true,
                stopping: Bool = false) -> XrayOsStartAnswer {
        XrayCoreRecovery.osStartAnswer(keepTunnel: keep, osStart: os, settingsAppliedByThisStart: applied,
                                       superseded: superseded, generationCurrent: current, stopping: stopping)
    }
    expect(answer() == .started, "S3 / S2 with hold settings: answered as started")
    expect(answer(os: false) == .error, "S1: a start asked by the app always gets its error")
    expect(answer(applied: false) == .error, "S2': the system did not apply settings - an error, no hold without a TUN")
    expect(answer(keep: false) == .error, "without the key: build 146")
    expect(answer(superseded: true) == .error, "a superseded start is not a session to keep")
    expect(answer(current: false) == .error, "a stale generation")
    expect(answer(stopping: true) == .error, "the session's stop began: a stop always wins")
    for keep in bools { for os in bools { for applied in bools { for sup in bools { for cur in bools { for stop in bools {
        let a = answer(keep: keep, os: os, applied: applied, superseded: sup, current: cur, stopping: stop)
        expect((a == .started) == (keep && os && applied && !sup && cur && !stop), "the answer table")
    } } } } } }

    expect(XrayCoreRecovery.protectFailureAction(keepTunnel: false) == .failSession, "146: a socket that cannot be bound ends the session")
    expect(XrayCoreRecovery.protectFailureAction(keepTunnel: true) == .refuseDialRefreshPath, "with the key: one dial refused, the path read again")

    expect(XrayCoreRecovery.keepTunnel(metadata: ["keep_tunnel": NSNumber(value: 1), "node_id": "9"]), "the key in the profile")
    expect(!XrayCoreRecovery.keepTunnel(metadata: ["node_id": "9"]), "no key: build 146")
    expect(!XrayCoreRecovery.keepTunnel(metadata: [:]), "no metadata: build 146")
    expect(!XrayCoreRecovery.keepTunnel(metadata: ["keep_tunnel": NSNumber(value: 0)]), "keep_tunnel = 0")
    expect(!XrayCoreRecovery.keepTunnel(metadata: ["keep_tunnel": "1"]), "a string is not the key")
    expect(!XrayCoreRecovery.keepTunnel(metadata: ["keep_tunnel": NSNumber(value: 1), "upstream": NSNumber(value: 1)]),
           "a provider session never keeps the tunnel, whatever its metadata says")
    // As the profile hands it over: JSON through NSDictionary.
    let json = try! JSONSerialization.jsonObject(with: Data("{\"schema_version\":1,\"keep_tunnel\":1}".utf8)) as! [String: Any]
    expect(XrayCoreRecovery.keepTunnel(metadata: json), "the key as JSON")

    let once = XrayOnce()
    expect(once.take() && !once.take() && !once.take(), "the first caller wins")
    let stage = XrayStartStage()
    expect(!stage.settingsApplied, "a fresh start applied nothing")
    stage.markSettingsApplied()
    expect(stage.settingsApplied, "the start's own fact")
    expect(XrayStartOutcome.started.error == nil, "started has no error")
}

// MARK: - the engine over a fake core

private enum FakeError: Error, Equatable { case transient, unreadable, superseded, lease }

private final class FakeCore: @unchecked Sendable {
    let engine = XrayCoreRecoveryEngine()
    let queue = DispatchQueue(label: "test.recovery")
    var duringStop: (() -> Void)?
    private let lock = NSLock()
    private var clock: TimeInterval = 1000
    private var scheduled: [(delay: TimeInterval, item: DispatchWorkItem)] = []
    private var fired = 0                    // how many of `scheduled` (always the last one) were fired by the test
    private var results: [Error?] = []       // what the next starts answer; empty = success
    private(set) var starts = 0
    private(set) var stops = 0
    private(set) var reasserting: [Bool] = [] // every flip, in order
    private(set) var records: [(event: String, fields: [String: Any])] = []
    var stopping = false
    var leaseEnded = false
    var pathUsable = true
    var duringStart: (() -> Void)?
    var duringPathCheck: (() -> Void)?       // inside ops.pathUsable: between an attempt's look and its claim
    var duringClassify: (() -> Void)?        // inside ops.classify: between a fault's look and its bookkeeping
    var parkStarts = false                   // a start does not answer until the test releases it
    private var parked: [() -> Void] = []

    private(set) var tunnel: UInt64 = 0      // the ticket of the tunnel session the engine serves (0 = none)

    init(withOps: Bool = true) {
        if withOps { begin() }
    }

    /// startTunnel: a new tunnel session with its own ticket (TunnelRuntimeSession.beginTunnel in the provider).
    func begin() {
        lock.lock(); FakeCore.lastTunnel += 1; tunnel = FakeCore.lastTunnel; lock.unlock()
        engine.reset(ops: ops(), tunnel: tunnel)
    }
    private static var lastTunnel: UInt64 = 0

    func ops() -> XrayCoreRecoveryEngine.Ops {
        XrayCoreRecoveryEngine.Ops(
            stopCore: { [self] in lock.lock(); stops += 1; lock.unlock(); duringStop?() },
            startCore: { [self] done in
                lock.lock()
                starts += 1
                let result: Error? = results.isEmpty ? nil : results.removeFirst()
                let park = parkStarts
                if park { parked.append { done(result) } }
                lock.unlock()
                guard !park else { return }
                duringStart?()
                done(result)
            },
            classify: { [self] error in
                duringClassify?()
                switch error as? FakeError {
                case .unreadable: return .deterministic
                case .superseded: return .superseded
                case .lease: return .leaseEnded
                default: return .transient
                }
            },
            sessionStopping: { [self] in stopping },
            leaseEnded: { [self] in leaseEnded },
            waitEarlierRun: { },
            setReasserting: { [self] on in lock.lock(); reasserting.append(on); lock.unlock() },
            pathUsable: { [self] in duringPathCheck?(); return pathUsable },
            now: { [self] in lock.lock(); defer { lock.unlock() }; return clock },
            after: { [self] delay, item in lock.lock(); scheduled.append((delay, item)); lock.unlock() },
            record: { [self] event, fields in lock.lock(); records.append((event, fields)); lock.unlock() },
            log: { _ in },
            queue: queue, survival: true)
    }

    func fail(next errors: [Error?]) { lock.lock(); results = errors; lock.unlock() }
    func advance(_ seconds: TimeInterval) { lock.lock(); clock += seconds; lock.unlock() }
    func drain() { for _ in 0..<4 { queue.sync { } } }
    var delays: [TimeInterval] { lock.lock(); defer { lock.unlock() }; return scheduled.map { $0.delay } }
    /// Delays of the attempts still to come: scheduled, not cancelled, not fired yet.
    var live: [TimeInterval] {
        lock.lock(); defer { lock.unlock() }
        return scheduled.enumerated().filter { !$0.element.item.isCancelled && !firedIndexes.contains($0.offset) }.map { $0.element.delay }
    }
    private var firedIndexes = Set<Int>()
    /// Fires the last scheduled attempt (the clock moves by its delay), cancelled or not - as a timer already on its
    /// way to the queue would.
    /// `onQueue: false` = the callback runs on the caller's thread, so that what the test lands inside it may wait
    /// for the queue.
    func fireLast(onQueue: Bool = true) {
        lock.lock()
        guard let last = scheduled.last else { lock.unlock(); return }
        clock += last.delay
        fired += 1
        firedIndexes.insert(scheduled.count - 1)
        lock.unlock()
        if onQueue { queue.sync { last.item.perform() } } else { last.item.perform() }
        drain()
    }
    /// Every timer ever handed to the scheduler comes due (the cancelled ones do nothing, as on a real queue).
    func fireAll() {
        lock.lock()
        let all = scheduled.map { $0.item }
        lock.unlock()
        for item in all { queue.sync { item.perform() } }
        drain()
    }
    /// The oldest parked start answers.
    func releaseStart() {
        lock.lock()
        let answer = parked.isEmpty ? nil : parked.removeFirst()
        lock.unlock()
        answer?()
    }
    /// Everything the operations were asked to do so far: starts, stops, journal records, timers handed over.
    var asked: [Int] { lock.lock(); defer { lock.unlock() }; return [starts, stops, records.count, scheduled.count] }
    func count(_ event: String, _ key: String, _ value: String) -> Int {
        lock.lock(); defer { lock.unlock() }
        return records.filter { $0.event == event && "\($0.fields[key] ?? "")" == value }.count
    }
}

private func testEngineFaultAndBackoff() {
    // hev returned by itself: one restart at once, reasserting during it, nothing scheduled.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)
        c.drain()
        expect(c.starts == 1 && c.stops == 1 && c.reasserting == [true, false], "one restart at once, reasserting on then off: \(c.starts) \(c.reasserting)")
        expect(!c.engine.engineDown && c.delays.isEmpty && !c.engine.hasPendingAttempt, "recovered: no engine_down, nothing scheduled")
        expect(c.count("xray_core_fault", "cause", "hev_exit") == 1 && c.count("xray_core_recovery", "result", "connected") == 1, "journal: the fault and the recovery")
    }
    // Review round 2 (F7; plan §3.2). hev of a core that had run 60 s returns and every restart fails: an attempt at
    // once, ONE MORE at once (after the earlier hev run returned), only then engine_down and 2, 5, 15, 30, 60, 120,
    // 120 - never a cancel, `reasserting` on during the two immediate attempts, cleared once, not flipped again.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.advance(60)
        c.fail(next: Array(repeating: FakeError.transient as Error?, count: 40))
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)
        c.drain()
        expect(c.starts == 2 && c.delays == [2], "two immediate attempts before the first delay (starts \(c.starts), delays \(c.delays))")
        expect(c.engine.engineDown && c.engine.ledgerSnapshot.streak == 2, "engine_down from the second failed attempt (streak \(c.engine.ledgerSnapshot.streak))")
        expect(c.reasserting == [true, false], "reasserting cleared when engine_down begins: \(c.reasserting)")
        for _ in 0..<7 { c.fireLast() }
        expect(c.delays == [2, 5, 15, 30, 60, 120, 120, 120], "the schedule: \(c.delays)")
        expect(c.starts == 9 && c.engine.engineDown, "one start per fired attempt (\(c.starts)), engine_down throughout")
        expect(c.reasserting == [true, false], "no reasserting flips for the scheduled attempts: \(c.reasserting)")
        // The next attempt works: engine_down gone, nothing pending.
        c.fail(next: [])
        c.fireLast()
        expect(c.starts == 10 && !c.engine.engineDown && !c.engine.hasPendingAttempt, "the attempt that works ends the recovery")
        expect(c.reasserting == [true, false], "a scheduled attempt that connects does not touch reasserting")
    }
    // A core that dies before it ran 60 s: its death is itself the first failure in a row - one attempt at once,
    // then the delays (it climbs instead of spinning).
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.advance(59)
        c.fail(next: Array(repeating: FakeError.transient as Error?, count: 4))
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)
        c.drain()
        expect(c.starts == 1 && c.engine.engineDown && c.delays == [2], "a young core's death counts: one attempt at once, then 2 s (starts \(c.starts), delays \(c.delays))")
    }
    // A planned restart on an uplink change (R2 of the plan: it used to end the tunnel after two failures).
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.fail(next: [FakeError.transient, FakeError.transient])
        var ended: Error?? = .none
        c.engine.uplinkChanged { ended = .some($0) }
        c.drain()
        expect(c.starts == 2 && c.engine.engineDown && c.delays == [2], "two immediate attempts, then engine_down and 2 s: starts \(c.starts) delays \(c.delays)")
        expect(c.reasserting == [true, false] && ended != nil, "reasserting during the two attempts, cleared with engine_down")
        c.fireLast()
        expect(c.starts == 3 && !c.engine.engineDown, "the scheduled attempt connects")
    }
    // A healthy uplink change: one restart, as in build 146.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        var result: Error?? = .none
        c.engine.uplinkChanged { result = .some($0) }
        c.drain()
        expect(c.starts == 1 && c.reasserting == [true, false] && c.delays.isEmpty, "one restart with reasserting")
        expect(result.map { $0 == nil } == true, "the restart answered success")
    }
    // The streak clears only after 60 s of a running core.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.fail(next: [FakeError.transient])
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel) // streak 1 -> attempt fails -> 2 -> 2 s
        c.drain()
        c.fireLast()                                                    // connects
        expect(!c.engine.engineDown && c.engine.ledgerSnapshot.streak == 2, "connected, the streak stays")
        c.advance(59)
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)  // 59 s: streak 3 -> 5 s
        c.drain()
        expect(c.delays.last == 5 && c.engine.engineDown, "a fault after 59 s climbs on: \(c.delays)")
        c.fireLast()
        c.advance(60)
        let before = c.starts
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)  // 60 s: streak 1 -> at once
        c.drain()
        expect(c.starts == before + 1 && c.engine.ledgerSnapshot.streak == 0 && !c.engine.engineDown, "after 60 s of running the next fault starts over")
    }
}

private func testEngineHoldAndGate() {
    let own: [String: Any] = ["keep_tunnel": 1, "survival_version": 1, "generation": "A"]
    expect(XrayCoreRecovery.survival(own), "versioned own session")
    var wire = own
    XrayCoreRecovery.advertise(&wire)
    expect(wire["survival_capability"] as? Int == 3, "recovery and rule ownership")
    for keep in [0, 1] {
        var old: [String: Any] = ["keep_tunnel": keep, "generation": "A"]
        XrayCoreRecovery.advertise(&old)
        expect(old["survival_capability"] == nil && XrayCoreRecovery.startAllowed(old, [:]), "153 app profile")
    }
    for dns in [[], ["9.9.9.9"]] {
        let c = FakeCore()
        do {
            let settings = XrayCoreRecovery.holdSettings(fullDNS: true, dns: dns)
            expect(settings.ipv4Settings?.includedRoutes?.first?.destinationSubnetMask == "0.0.0.0"
                && settings.ipv6Settings?.includedRoutes?.first?.destinationNetworkPrefixLength.intValue == 0
                && (settings.ipv4Settings?.excludedRoutes ?? []).isEmpty
                && (settings.ipv6Settings?.excludedRoutes ?? []).isEmpty
                && settings.dnsSettings?.matchDomains == [""], "full hold routes")
            expect(settings.dnsSettings?.servers == (dns.isEmpty ? ["1.1.1.1"] : dns), "same DNS")
        }
        c.engine.fault(cause: "os_start", error: FakeError.unreadable, tunnel: c.tunnel)
        c.drain()
        expect(c.engine.survivalPhase == "hold" && c.live.isEmpty && c.starts == 0, "no second settings request")
    }
    var provider = own
    provider["upstream"] = 1
    expect(!XrayCoreRecovery.survival(provider), "provider veto")
    for action in ["off", "pause"] {
        expect(!XrayCoreRecovery.startAllowed(own, ["generation": "b", "action": action]), "later stop")
    }
    let resume: [String: Any] = ["generation": "c", "action": "resume", "configuration_generation": "A"]
    expect(XrayCoreRecovery.startAllowed(own, resume), "bound resume")
    expect(!XrayCoreRecovery.startAllowed(own, ["generation": "c", "action": "resume"]), "unbound resume")
    var other = own
    other["generation"] = "B"
    expect(!XrayCoreRecovery.startAllowed(other, resume), "wrong configuration")
    expect(XrayCoreRecovery.startAllowed(["keep_tunnel": 1], [:]), "153 profile")
    expect(!XrayCoreRecovery.startAllowed(own, [:]), "unknown shared intent")
    // T2: a restart refused for a reason a retry cannot change -> hold. Review F5: after it a fired timer, an uplink
    // change and a usable path give ZERO core starts.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.fail(next: [FakeError.transient, FakeError.unreadable])
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel) // at once: transient -> 2 s
        c.drain()
        var entering = false
        c.duringStop = { [unowned c] in entering = c.engine.survivalPhase == "entering_hold" }
        c.fireLast()                                                    // the scheduled attempt: unreadable -> hold
        expect(c.engine.held && c.engine.engineDown && c.starts == 2, "hold after the deterministic failure (starts \(c.starts))")
        expect(entering && c.engine.survivalPhase == "hold", "stop finishes before hold")
        expect(c.count("xray_core_recovery", "result", "hold") == 1, "the hold is journaled once")
        let stopsAtHold = c.stops
        expect(stopsAtHold >= 3, "the core is stopped on the way into hold")
        expect(c.live.isEmpty && !c.engine.hasPendingAttempt, "no attempt is left pending in hold")
        c.fireLast()                                                    // a timer already on its way
        var uplink: Error?? = .none
        c.engine.uplinkChanged { uplink = .some($0) }
        c.engine.pathBecameUsable()
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)
        c.drain()
        expect(c.starts == 2, "after a hold nothing starts the core: \(c.starts)")
        expect(!c.engine.restartAllowed() && uplink.map { $0 == nil } == true, "the gate refuses, the uplink change is answered without a restart")
        expect(c.engine.held && c.engine.engineDown, "hold ends only with the session")
        c.begin()
        expect(!c.engine.held && !c.engine.engineDown && c.engine.restartAllowed(), "a new session starts over")
    }
    // A fault that is itself of the T2 class (a start asked by iOS that cannot read the profile): hold at once.
    do {
        let c = FakeCore()
        c.engine.fault(cause: "os_start", error: FakeError.unreadable, tunnel: c.tunnel)
        c.drain()
        expect(c.engine.held && c.starts == 0 && c.stops == 1 && c.delays.isEmpty, "hold without a single start or timer")
    }
    // The session's stop during the wait: nothing runs after it.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.fail(next: [FakeError.transient])
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)
        c.drain()
        expect(c.delays == [2] && c.starts == 1, "waiting for the 2 s attempt")
        c.stopping = true
        c.fireLast()
        expect(c.starts == 1, "a stopping session got an attempt")
        c.engine.reset(ops: nil) // stopTunnel: cancelPendingNetworkChangeHandling
        expect(c.live.isEmpty, "the pending attempt is cancelled by the stop")
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)
        c.engine.pathBecameUsable()
        c.drain()
        expect(c.starts == 1 && !c.engine.restartAllowed(), "nothing after the stop")
    }
    // The lease ended during the wait: no attempt (a provider session has no key; the gate holds anyway).
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.fail(next: [FakeError.transient])
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)
        c.drain()
        c.leaseEnded = true
        c.fireLast()
        var uplink = false
        c.engine.uplinkChanged { _ in uplink = true }
        c.drain()
        expect(c.starts == 1 && uplink, "a lease that ended starts nothing")
    }
    // A lease that ends inside an attempt: never a retry, reasserting cleared.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.fail(next: [FakeError.lease])
        c.engine.uplinkChanged { _ in }
        c.drain()
        expect(c.starts == 1 && c.delays.isEmpty && c.reasserting == [true, false], "lease ended: no retry, no schedule")
    }
    // No usable path when the attempt comes due: it waits for the path, the schedule is not spent.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.fail(next: [FakeError.transient])
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)
        c.drain()
        let ledger = c.engine.ledgerSnapshot
        c.pathUsable = false
        c.fireLast()
        expect(c.starts == 1 && c.engine.hasPendingAttempt && c.delays == [2], "no start without a path, the attempt waits")
        expect(c.engine.ledgerSnapshot == ledger, "the schedule is not spent by waiting for a path")
        expect(c.count("xray_core_recovery", "result", "wait_path") == 1, "journal: waiting for a path")
        c.pathUsable = true
        c.engine.pathBecameUsable()
        c.drain()
        expect(c.starts == 2 && !c.engine.engineDown && !c.engine.hasPendingAttempt, "the usable path runs the attempt")
        c.engine.pathBecameUsable()
        c.drain()
        expect(c.starts == 2, "a usable path with nothing waiting starts nothing")
    }
    // An uplink change while recovering: at once inside the budget (2 s gap, 4 per 120 s), else the schedule stands.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.fail(next: Array(repeating: FakeError.transient as Error?, count: 40))
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel) // attempt 1 at t0 -> 2 s
        c.drain()
        c.advance(1)
        c.engine.uplinkChanged { _ in }
        c.drain()
        expect(c.starts == 1 && c.live == [2], "1 s after the last attempt: the schedule stands")
        c.advance(1.5)
        c.engine.uplinkChanged { _ in }
        c.drain()
        expect(c.starts == 2 && c.live == [5], "2.5 s after: an attempt at once, the 2 s timer replaced by the next delay (\(c.starts), \(c.live))")
        expect(c.reasserting == [true, false], "an uplink attempt while engine_down does not flip reasserting: \(c.reasserting)")
        c.advance(3); c.engine.uplinkChanged { _ in }; c.drain()
        c.advance(3); c.engine.uplinkChanged { _ in }; c.drain()
        expect(c.starts == 4, "attempts 3 and 4 inside the window")
        c.advance(3); c.engine.uplinkChanged { _ in }; c.drain()
        expect(c.starts == 4, "a fifth attempt inside 120 s: the schedule stands")
        c.advance(120); c.engine.uplinkChanged { _ in }; c.drain()
        expect(c.starts == 5, "the window passed: allowed again")
    }
    // One attempt at a time: a restart asked while one is in flight is refused by the gate.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        var allowedInside = true
        var answered = false
        c.duringStart = { [c] in
            allowedInside = c.engine.restartAllowed()
            c.duringStart = nil
            c.engine.uplinkChanged { _ in answered = true }
        }
        c.engine.uplinkChanged { _ in }
        c.drain()
        expect(!allowedInside && answered && c.starts == 1, "a second restart beside one in flight")
        expect(c.engine.restartAllowed(), "the gate opens when the attempt ended")
    }
    // A session without the key hands the engine no operations: every entry does nothing.
    do {
        let c = FakeCore(withOps: false)
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)
        c.engine.pathBecameUsable()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        var answered = false
        c.engine.uplinkChanged { _ in answered = true }
        c.drain()
        expect(c.starts == 0 && c.stops == 0 && answered && !c.engine.engineDown && !c.engine.restartAllowed(), "no operations: nothing runs")
    }
    // A late answer of the previous session's attempt does not touch the new session.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.fail(next: [FakeError.transient, FakeError.transient])
        c.duringStart = { [c] in c.duringStart = nil; c.begin() } // a new startTunnel lands inside the attempt
        c.engine.uplinkChanged { _ in }
        c.drain()
        expect(c.engine.ledgerSnapshot == XrayCoreRecoveryLedger() && c.delays.isEmpty && !c.engine.engineDown,
               "the earlier session's failure was counted against the new one")
    }
}

// Review round 2 (F6; plan §3.2 "an attempt runs only on a usable path"): no attempt, whoever asks for it, runs
// without a usable path - it waits for the path monitor and spends nothing of the schedule.
private func testEngineNoAttemptWithoutAPath() {
    // hev returns during a loss of connectivity: nothing is started, nothing counted as an attempt; the path
    // monitor's next usable update runs the attempt at once, with `reasserting` as the immediate attempt has it.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.advance(60)
        c.pathUsable = false
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)
        c.drain()
        expect(c.starts == 0 && c.stops == 0 && c.reasserting.isEmpty, "a restart ran without a usable path (starts \(c.starts), stops \(c.stops))")
        expect(c.engine.hasPendingAttempt && c.delays.isEmpty && c.engine.ledgerSnapshot.attempts.isEmpty && !c.engine.engineDown,
               "the attempt waits for the path; no attempt, delay or failure is spent")
        expect(c.count("xray_core_recovery", "result", "wait_path") == 1, "journal: waiting for a path")
        c.advance(300)
        c.pathUsable = true
        c.engine.pathBecameUsable()
        c.drain()
        expect(c.starts == 1 && c.reasserting == [true, false] && !c.engine.hasPendingAttempt && !c.engine.engineDown,
               "the usable path runs the attempt at once (starts \(c.starts), reasserting \(c.reasserting))")
    }
    // The same for a start asked by iOS that failed after its settings (S3) while there is no path.
    do {
        let c = FakeCore()
        c.pathUsable = false
        c.engine.fault(cause: "os_start", error: FakeError.transient, tunnel: c.tunnel)
        c.drain()
        expect(c.starts == 0 && c.engine.hasPendingAttempt && c.delays.isEmpty, "S3 without a path: nothing started, nothing scheduled")
        c.pathUsable = true
        c.engine.pathBecameUsable()
        c.drain()
        expect(c.starts == 1 && !c.engine.engineDown, "the path came: the core is started in place")
    }
    // The path goes away between the first immediate attempt and the second: the second waits for the path too.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.advance(60)
        c.fail(next: [FakeError.transient])
        c.duringStart = { [c] in c.duringStart = nil; c.pathUsable = false }
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)
        c.drain()
        expect(c.starts == 1 && c.delays.isEmpty && c.engine.hasPendingAttempt && c.engine.ledgerSnapshot.streak == 1,
               "the second immediate attempt ran without a path (starts \(c.starts), delays \(c.delays))")
        expect(c.reasserting == [true, false] && c.engine.restartAllowed(), "reasserting is not left on while waiting for a path")
        c.pathUsable = true
        c.engine.pathBecameUsable()
        c.drain()
        expect(c.starts == 2 && !c.engine.engineDown && !c.engine.hasPendingAttempt, "the path came: the attempt runs")
    }
    // A planned restart on an uplink change that finds no usable path waits as well (its completion is answered).
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.pathUsable = false
        var answered = false
        c.engine.uplinkChanged { _ in answered = true }
        c.drain()
        expect(c.starts == 0 && c.stops == 0 && answered && c.engine.hasPendingAttempt, "an uplink restart ran without a usable path")
        c.pathUsable = true
        c.engine.pathBecameUsable()
        c.drain()
        expect(c.starts == 1 && c.reasserting == [true, false], "it runs, reasserting as a planned restart has it")
    }
    // An attempt of the schedule that came due without a path is still owed when the uplink comes back outside
    // the uplink budget (4 attempts in the last 120 s): the change runs it instead of leaving nothing pending.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.fail(next: Array(repeating: FakeError.transient as Error?, count: 5))
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel) // attempt 1 -> 2 s
        c.drain()
        for _ in 0..<3 { c.fireLast() }                                                  // attempts 2-4 -> 30 s
        expect(c.starts == 4 && c.delays == [2, 5, 15, 30], "four attempts inside the window (\(c.starts), \(c.delays))")
        c.pathUsable = false
        c.fireLast()                                                                     // due without a path
        expect(c.starts == 4 && c.engine.hasPendingAttempt && c.live.isEmpty, "the due attempt waits for a path")
        c.pathUsable = true
        c.engine.uplinkChanged { _ in }
        c.drain()
        expect(c.starts == 5, "the uplink came back outside the budget: the owed attempt runs (starts \(c.starts))")
    }
    // Hold and stop still win over a waiting attempt.
    do {
        let c = FakeCore()
        c.pathUsable = false
        c.engine.fault(cause: "os_start", error: FakeError.transient, tunnel: c.tunnel)
        c.drain()
        c.engine.reset(ops: nil)
        c.pathUsable = true
        c.engine.pathBecameUsable()
        c.drain()
        expect(c.starts == 0 && !c.engine.hasPendingAttempt, "an attempt that waited for a path ran after the stop")
    }
}

// Review round 2 (F2): what a start or a core of tunnel session A reports late - after session B began in the same
// process - touches nothing of B: no hold, no core stop, no restart, no ledger entry.
private func testEngineDropsEventsOfAnotherTunnelSession() {
    let unreadable = XrayStartOutcome.failed(error: FakeError.unreadable, settingsAppliedByThisStart: true, generation: 7)
    let transient = XrayStartOutcome.failed(error: FakeError.transient, settingsAppliedByThisStart: true, generation: 7)
    func classify(_ error: Error) -> XrayCoreFailureClass { (error as? FakeError) == .unreadable ? .deterministic : .transient }
    // The interleaving of the finding: A's failed OS start is decided "started" (A current, not stopping); A is then
    // stopped and B started before A's fault is submitted. Here B begins inside A's answer - between the decision
    // and the fault.
    for outcome in [unreadable, transient] {
        let c = FakeCore()
        let a = c.tunnel
        var answers = 0
        c.engine.answerStart(outcome, tunnel: a, keepTunnel: true, osStart: true, classify: classify,
                             generationCurrent: { _ in true }, stopping: { false }, log: { _ in },
                             answer: { _ in
                                 answers += 1
                                 c.engine.reset(ops: nil) // stopTunnel of A
                                 c.begin()                // startTunnel of B
                                 c.engine.noteCoreStarted(tunnel: c.tunnel)
                             })
        c.drain()
        expect(answers == 1 && c.tunnel != a, "A was answered once, B is another tunnel session")
        expect(!c.engine.held && !c.engine.engineDown && c.starts == 0 && c.stops == 0 && c.delays.isEmpty,
               "A's failed start held or restarted its replacement B (held \(c.engine.held), starts \(c.starts), stops \(c.stops))")
        expect(c.engine.ledgerSnapshot.streak == 0 && !c.engine.ledgerSnapshot.recovering, "A's failure was counted against B")
        expect(c.count("xray_core_fault", "cause", "os_start") == 0, "A's fault was journaled for B")
    }
    // Any late report of A: a fault (hev of A returned), a start that came up.
    do {
        let c = FakeCore()
        let a = c.tunnel
        c.begin()
        c.engine.fault(cause: "hev_exit", error: FakeError.unreadable, tunnel: a)
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: a)
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: 0)
        c.drain()
        expect(!c.engine.held && c.starts == 0 && c.stops == 0 && c.engine.ledgerSnapshot == XrayCoreRecoveryLedger(),
               "a fault of an earlier tunnel session reached the current one")
        c.fail(next: [FakeError.transient])
        c.engine.fault(cause: "os_start", error: FakeError.transient, tunnel: c.tunnel) // B recovering, no core
        c.drain()
        let recovering = c.engine.ledgerSnapshot
        c.engine.noteCoreStarted(tunnel: a)
        expect(c.engine.ledgerSnapshot == recovering && recovering.recovering, "A's late 'started' marked B's core as running")
        expect(c.engine.serves(c.tunnel) && !c.engine.serves(a) && !c.engine.serves(0), "the engine serves one tunnel session")
        // A's failed start decided after B began is not answered as started either.
        var answer: [String] = []
        c.engine.answerStart(transient, tunnel: a, keepTunnel: true, osStart: true, classify: classify,
                             generationCurrent: { _ in true }, stopping: { false }, log: { _ in },
                             answer: { answer.append($0 == nil ? "started" : "error") })
        expect(answer == ["error"], "a start of a replaced tunnel session was answered as started: \(answer)")
    }
    // The fault is queued for B's predecessor and B begins before the queue runs it.
    do {
        let c = FakeCore()
        let a = c.tunnel
        c.queue.sync {
            c.engine.fault(cause: "hev_exit", error: FakeError.unreadable, tunnel: a) // queued behind this block
            c.begin()
        }
        c.drain()
        expect(!c.engine.held && c.stops == 0 && c.starts == 0, "a fault queued before the replacement began held it")
    }
}

// MARK: - review round 3 (F2, F10): a stop and the next start between a look and the change

/// stopTunnel of the session served, startTunnel of the next one, its core up.
private func replace(_ c: FakeCore) {
    c.engine.reset(ops: nil)
    c.begin()
    c.engine.noteCoreStarted(tunnel: c.tunnel)
}

private final class Landed { var done = false }

/// Lands `action` once, right before the engine's next check-and-act section named `section` - after whatever the
/// caller looked at last, before anything is changed.
@discardableResult
private func land(_ c: FakeCore, before section: String, _ action: @escaping () -> Void) -> Landed {
    let landed = Landed()
    c.engine.testHookBeforeSection = { [unowned c] name in
        guard name == section else { return }
        c.engine.testHookBeforeSection = nil
        landed.done = true
        action()
    }
    return landed
}

// F2: session A is being put into hold; A is stopped and B started after the last look at A's ticket and before
// the hold is written. B is not held, keeps its own pending work, and nothing is stopped or journaled for it.
private func testEngineHoldOfAReplacedSession() {
    // A's failed start asked by iOS (unreadable profile), on the engine's queue; B has an attempt waiting for a path.
    do {
        let c = FakeCore()
        let a = c.tunnel
        c.engine.noteCoreStarted(tunnel: a)
        var b = XrayCoreRecoveryLedger()
        var asked: [Int] = []
        let landed = land(c, before: "hold") {
            replace(c)
            c.pathUsable = false
            c.engine.uplinkChanged { _ in }
            b = c.engine.ledgerSnapshot
            asked = c.asked
        }
        let unreadable = XrayStartOutcome.failed(error: FakeError.unreadable, settingsAppliedByThisStart: true, generation: 7)
        c.engine.answerStart(unreadable, tunnel: a, keepTunnel: true, osStart: true,
                             classify: { ($0 as? FakeError) == .unreadable ? .deterministic : .transient },
                             generationCurrent: { _ in true }, stopping: { false }, log: { _ in }, answer: { _ in })
        c.drain()
        expect(landed.done && c.tunnel != a, "F2 fault: B replaced A between the look and the hold")
        expect(!c.engine.held && !c.engine.engineDown && c.engine.ledgerSnapshot == b,
               "F2 fault: A's failed start held B (held \(c.engine.held), ledger \(c.engine.ledgerSnapshot))")
        expect(c.engine.hasPendingAttempt, "F2 fault: A's hold cleared the attempt B has waiting")
        expect(c.asked == asked && c.count("xray_core_recovery", "result", "hold") == 0,
               "F2 fault: A's hold stopped a core or was journaled after B began (\(c.asked) vs \(asked))")
        c.pathUsable = true
        c.engine.pathBecameUsable()
        c.drain()
        expect(c.starts == 1 && !c.engine.hasPendingAttempt, "F2 fault: B's own waiting attempt runs (starts \(c.starts))")
    }
    // A's in-place restart is refused for good (the driver's hold); B is recovering with a timer of its own.
    do {
        let c = FakeCore()
        let a = c.tunnel
        c.engine.noteCoreStarted(tunnel: a)
        c.parkStarts = true
        c.fail(next: [FakeError.unreadable])
        c.engine.uplinkChanged { _ in } // A's restart, its start not answered yet
        var b = XrayCoreRecoveryLedger()
        var asked: [Int] = []
        let landed = land(c, before: "hold") {
            c.parkStarts = false
            replace(c)
            c.fail(next: [FakeError.transient, FakeError.transient])
            c.engine.uplinkChanged { _ in }
            c.drain() // B: two failed attempts, the next one in 2 s
            b = c.engine.ledgerSnapshot
            asked = c.asked
        }
        c.releaseStart() // A's start answers "unreadable"
        c.drain()
        expect(landed.done && c.tunnel != a && c.live == [2], "F2 restart: B replaced A and waits 2 s (\(c.live))")
        expect(!c.engine.held && c.engine.ledgerSnapshot == b, "F2 restart: A's hold landed on B (held \(c.engine.held))")
        expect(c.engine.hasPendingAttempt && c.asked == asked, "F2 restart: A's hold cancelled B's timer or stopped its core")
        c.fail(next: [])
        c.fireLast()
        expect(!c.engine.engineDown && c.starts == 4, "F2 restart: B's own timer recovers it (starts \(c.starts))")
    }
}

// F10: session A's attempt is being admitted; A is stopped and B started after the attempt's look and before it
// claims "in flight" (or the deferred slot). Nothing is claimed for B - A's completion would never release it.
private func testEngineAttemptOfAReplacedSession() {
    // No test seam here: B begins while the attempt asks for the path (the engine's own call between look and claim).
    do {
        let c = FakeCore()
        let a = c.tunnel
        c.engine.noteCoreStarted(tunnel: a)
        var b = XrayCoreRecoveryLedger()
        c.duringPathCheck = { c.duringPathCheck = nil; replace(c); b = c.engine.ledgerSnapshot }
        var answers = 0
        c.engine.uplinkChanged { _ in answers += 1 }
        c.drain()
        expect(c.tunnel != a && answers == 1, "F10 path: B replaced A inside the attempt's admission; the caller was answered")
        expect(c.starts == 0 && c.stops == 0, "F10 path: A's attempt ran after its session was replaced (starts \(c.starts))")
        expect(c.engine.restartAllowed(), "F10 path: B is marked busy by an attempt of A that nothing will release")
        expect(c.engine.ledgerSnapshot == b, "F10 path: A's attempt was counted in B's schedule")
        c.engine.uplinkChanged { _ in }
        c.drain()
        expect(c.starts == 1 && c.engine.restartAllowed(), "F10 path: B's own restart runs and ends (starts \(c.starts))")
    }
    // The same on an unusable path: the attempt A left waiting is not B's to run.
    do {
        let c = FakeCore()
        let a = c.tunnel
        c.engine.noteCoreStarted(tunnel: a)
        c.duringPathCheck = { c.duringPathCheck = nil; replace(c); c.pathUsable = false }
        c.engine.uplinkChanged { _ in }
        c.drain()
        expect(c.tunnel != a && !c.engine.hasPendingAttempt, "F10 no path: A's attempt was left waiting in B")
        expect(c.count("xray_core_recovery", "result", "wait_path") == 0, "F10 no path: journaled for B")
        c.pathUsable = true
        c.engine.pathBecameUsable()
        c.drain()
        expect(c.starts == 0, "F10 no path: the next usable path ran A's attempt in B")
    }
    // Every way into an attempt, B landing right before the claim: after a fault, from the schedule, from a path
    // that became usable, on an uplink change.
    for source in ["fault", "timer", "path", "uplink"] {
        let c = FakeCore()
        let a = c.tunnel
        c.engine.noteCoreStarted(tunnel: a)
        if source == "timer" || source == "path" { // A waits 2 s for its next attempt
            c.fail(next: [FakeError.transient])
            c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: a)
            c.drain()
            c.fail(next: [])
        }
        if source == "path" { // ... which comes due without a path
            c.pathUsable = false
            c.fireLast()
            c.pathUsable = true
        }
        var b = XrayCoreRecoveryLedger()
        var asked: [Int] = []
        let landed = land(c, before: "attempt") { replace(c); b = c.engine.ledgerSnapshot; asked = c.asked }
        switch source {
        case "fault": c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: a)
        case "timer": c.fireLast()
        case "path": c.engine.pathBecameUsable()
        default: c.engine.uplinkChanged { _ in }
        }
        c.drain()
        expect(landed.done && c.tunnel != a, "F10 \(source): B replaced A right before the claim")
        expect(c.asked == asked, "F10 \(source): A's attempt ran in B (\(c.asked) vs \(asked))")
        expect(c.engine.restartAllowed() && !c.engine.hasPendingAttempt && c.engine.ledgerSnapshot == b,
               "F10 \(source): B was left busy, waiting or counted for A's attempt")
    }
    // The completion of A's attempt arrives while B's own attempt is in flight: B stays in flight until ITS start
    // answers, and A's "started" is not B's.
    do {
        let c = FakeCore()
        let a = c.tunnel
        c.engine.noteCoreStarted(tunnel: a)
        c.parkStarts = true
        c.engine.uplinkChanged { _ in } // A's restart, not answered
        replace(c)
        var bAnswered = false
        c.engine.uplinkChanged { _ in bAnswered = true } // B's restart, not answered
        let b = c.engine.ledgerSnapshot
        expect(c.starts == 2 && !c.engine.restartAllowed(), "F10 completion: both starts are out, B is in flight")
        c.releaseStart() // A's start came up
        c.drain()
        expect(!c.engine.restartAllowed() && !bAnswered, "F10 completion: A's completion released B's attempt in flight")
        expect(c.engine.ledgerSnapshot == b && c.count("xray_core_recovery", "result", "connected") == 0,
               "F10 completion: A's start was noted as B's")
        c.releaseStart() // B's start came up
        c.drain()
        expect(c.engine.restartAllowed() && bAnswered && c.tunnel != a, "F10 completion: B's own completion releases it")
    }
}

// F10: the timer of the schedule. A timer is installed only in the session it was asked for; a callback that
// already runs when its slot is taken from it - by the next session or by a newer timer - starts nothing and
// leaves the slot to its owner.
private func testEngineTimerOfAReplacedSession() {
    // B begins after A's look and before A's timer takes the slot: it is never handed to the scheduler.
    do {
        let c = FakeCore()
        let a = c.tunnel
        c.engine.noteCoreStarted(tunnel: a)
        c.fail(next: [FakeError.transient])
        var b = XrayCoreRecoveryLedger()
        let landed = land(c, before: "schedule") { replace(c); b = c.engine.ledgerSnapshot }
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: a) // a young core: one attempt, then 2 s
        c.drain()
        expect(landed.done && c.tunnel != a && c.starts == 1, "F10 timer: B replaced A before A's timer was installed")
        expect(c.delays.isEmpty && !c.engine.hasPendingAttempt, "F10 timer: A's timer sits in B's slot (\(c.delays))")
        expect(c.engine.ledgerSnapshot == b && c.engine.restartAllowed() && c.count("xray_core_recovery", "result", "retry") == 0,
               "F10 timer: A's retry was counted or journaled for B")
        c.fireAll()
        expect(c.starts == 1, "F10 timer: a timer of A started B's core")
    }
    // A's timer came due and its callback runs; B begins and gets a timer of its own before the callback acts.
    do {
        let c = FakeCore()
        let a = c.tunnel
        c.engine.noteCoreStarted(tunnel: a)
        c.fail(next: [FakeError.transient])
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: a)
        c.drain()
        expect(c.live == [2], "A waits 2 s")
        var b = XrayCoreRecoveryLedger()
        var asked: [Int] = []
        let landed = land(c, before: "timer") {
            replace(c)
            c.fail(next: [FakeError.transient, FakeError.transient])
            c.engine.uplinkChanged { _ in }
            c.drain() // B: two failed attempts, its own 2 s timer
            c.fail(next: [])
            b = c.engine.ledgerSnapshot
            asked = c.asked
        }
        c.fireLast(onQueue: false)
        expect(landed.done && c.tunnel != a, "F10 callback: B replaced A inside A's timer callback")
        expect(c.engine.hasPendingAttempt && c.live == [2], "F10 callback: A's callback took B's timer slot (\(c.live))")
        expect(c.asked == asked && c.engine.ledgerSnapshot == b, "F10 callback: A's callback attempted in B (\(c.asked) vs \(asked))")
        c.fireLast()
        expect(!c.engine.engineDown && !c.engine.hasPendingAttempt, "F10 callback: B's own timer recovers it")
    }
    // The same session: the callback runs, an uplink change attempts at once and installs the next timer (5 s). The
    // first callback is no longer the slot's owner: no second attempt, the 5 s timer stays.
    do {
        let c = FakeCore()
        c.engine.noteCoreStarted(tunnel: c.tunnel)
        c.advance(60)
        c.fail(next: Array(repeating: FakeError.transient as Error?, count: 10))
        c.engine.fault(cause: "hev_exit", error: FakeError.transient, tunnel: c.tunnel)
        c.drain()
        expect(c.starts == 2 && c.live == [2], "two immediate attempts, then 2 s")
        let landed = land(c, before: "timer") { c.engine.uplinkChanged { _ in } }
        c.fireLast()
        expect(landed.done && c.starts == 3, "F10 superseded: one attempt for the uplink change, none for the callback it replaced (starts \(c.starts))")
        expect(c.engine.hasPendingAttempt && c.live == [5] && c.delays == [2, 5],
               "F10 superseded: the replaced callback gave away the newer timer's slot (\(c.live), \(c.delays))")
        c.fail(next: [])
        c.fireLast()
        expect(c.starts == 4 && !c.engine.engineDown && !c.engine.hasPendingAttempt, "F10 superseded: the 5 s timer runs once")
    }
}

// The bookkeeping of a fault (same class as F2): B begins while A's fault is being classified - after the fault's
// look at its ticket. A's fault is not counted against B and does not restart B's core. No test seam.
private func testEngineFaultOfAReplacedSession() {
    for error in [FakeError.transient, FakeError.unreadable] {
        let c = FakeCore()
        let a = c.tunnel
        c.engine.noteCoreStarted(tunnel: a)
        var b = XrayCoreRecoveryLedger()
        c.duringClassify = { c.duringClassify = nil; replace(c); b = c.engine.ledgerSnapshot }
        c.engine.fault(cause: "os_start", error: error, tunnel: a)
        c.drain()
        expect(c.tunnel != a && c.engine.ledgerSnapshot == b && !c.engine.held,
               "a fault of A (\(error)) was counted against B, begun while it was classified (\(c.engine.ledgerSnapshot))")
        expect(c.starts == 0 && c.stops == 0 && c.delays.isEmpty && c.count("xray_core_fault", "cause", "os_start") == 0,
               "a fault of A (\(error)) restarted, stopped or journaled B (starts \(c.starts), stops \(c.stops))")
    }
}

// Every check-and-act section the engine has, one at a time: session A lives through a script that reaches all of
// them, and B replaces A right before the i-th one. Whatever of A arrives from there on - the rest of the call it
// landed in, late faults, late "started", every timer A ever installed - changes nothing of B, asks the operations
// for nothing more, and B then restarts its core as a fresh session does.
private func testEngineReplacedBeforeEverySection() {
    typealias Step = (ofA: Bool, run: (FakeCore, UInt64) -> Void)
    let t = FakeError.transient
    let script: [Step] = [
        (true, { c, a in c.engine.noteCoreStarted(tunnel: a) }),
        (true, { c, a in // a stable core dies: two immediate attempts fail, 2 s
            c.advance(60)
            c.fail(next: [t, t, t])
            c.engine.fault(cause: "hev_exit", error: t, tunnel: a)
        }),
        (true, { c, _ in c.fireLast() }),                             // the 2 s attempt fails: 5 s
        (true, { c, _ in c.pathUsable = false; c.fireLast() }),       // the 5 s attempt comes due without a path
        (false, { c, _ in c.pathUsable = true; c.engine.pathBecameUsable() }), // ... and runs: connected
        (false, { c, _ in // a planned restart of a stable core fails; the path goes away before the second immediate attempt
            c.advance(60)
            c.fail(next: [t])
            c.duringStart = { c.duringStart = nil; c.pathUsable = false }
            c.engine.uplinkChanged { _ in }
        }),
        (false, { c, _ in // the path is back: the owed attempt is refused for good - hold
            c.pathUsable = true
            c.fail(next: [FakeError.unreadable])
            c.engine.pathBecameUsable()
        }),
        (true, { c, a in // what may still arrive of A
            c.engine.fault(cause: "hev_exit", error: FakeError.unreadable, tunnel: a)
            c.engine.fault(cause: "hev_exit", error: t, tunnel: a)
            c.engine.noteCoreStarted(tunnel: a)
            c.drain()
            c.fireAll()
        }),
    ]
    // The script alone: which sections it passes through, in order.
    var sections: [String] = []
    do {
        let c = FakeCore()
        c.engine.testHookBeforeSection = { sections.append($0) }
        for step in script { step.run(c, c.tunnel); c.drain() }
        expect(c.engine.held && c.starts == 6, "the script ends in hold after six starts (starts \(c.starts))")
    }
    let all: Set<String> = ["started", "uplink", "core_lost", "path", "hold", "schedule", "timer", "attempt", "fault",
                            "may_restart", "wait_path", "attempt_done", "stopped"]
    expect(Set(sections) == all, "the script reaches every section of the engine: missing \(all.subtracting(sections)), unknown \(Set(sections).subtracting(all))")
    for index in sections.indices {
        let c = FakeCore()
        let a = c.tunnel
        var seen = 0
        var replaced = false
        var b = XrayCoreRecoveryLedger()
        var asked: [Int] = []
        c.engine.testHookBeforeSection = { [unowned c] _ in
            defer { seen += 1 }
            guard seen == index else { return }
            c.engine.testHookBeforeSection = nil
            replaced = true
            replace(c)
            b = c.engine.ledgerSnapshot
            asked = c.asked
        }
        for step in script where step.ofA || !replaced { // "now" events after the replacement would be B's own
            step.run(c, a)
            c.drain()
        }
        let at = "section \(index) (\(sections[index]))"
        expect(replaced && c.tunnel != a && c.engine.serves(c.tunnel), "\(at): B replaced A")
        expect(c.engine.ledgerSnapshot == b && !c.engine.held, "\(at): A changed B's ledger (\(c.engine.ledgerSnapshot))")
        expect(!c.engine.hasPendingAttempt, "\(at): A left a timer or a waiting attempt in B")
        expect(c.engine.restartAllowed(), "\(at): A left B busy")
        expect(c.asked == asked, "\(at): A stopped, started, journaled or scheduled after B began (\(c.asked) vs \(asked))")
        c.pathUsable = true
        c.duringStart = nil
        c.fail(next: [])
        var answer: Error?? = .none
        c.engine.uplinkChanged { answer = .some($0) }
        c.drain()
        expect(c.starts == asked[0] + 1 && answer.map { $0 == nil } == true && !c.engine.engineDown,
               "\(at): B's own restart did not run as a fresh session's")
    }
}

// The answer to a start (the function the provider calls), over the fake core.
private func testAnswerStart() {
    func run(_ outcome: XrayStartOutcome, keep: Bool, os: Bool, current: Bool = true, stopping: Bool = false,
             core: FakeCore) -> [String] {
        var answers: [String] = []
        core.engine.answerStart(outcome, tunnel: core.tunnel, keepTunnel: keep, osStart: os,
                                classify: { ($0 as? FakeError) == .unreadable ? .deterministic
                                            : ($0 as? FakeError) == .superseded ? .superseded : .transient },
                                generationCurrent: { _ in current }, stopping: { stopping }, log: { _ in },
                                answer: { answers.append($0 == nil ? "started" : "error") })
        core.drain()
        return answers
    }
    let failedAfter = XrayStartOutcome.failed(error: FakeError.transient, settingsAppliedByThisStart: true, generation: 7)
    let failedBefore = XrayStartOutcome.failed(error: FakeError.transient, settingsAppliedByThisStart: false, generation: 7)
    let unreadableHeld = XrayStartOutcome.failed(error: FakeError.unreadable, settingsAppliedByThisStart: true, generation: 7)
    let profile: [String: Any] = ["keep_tunnel": 1, "survival_version": 1, "generation": "A"]
    let initial: [String: Any] = ["action": "resume", "generation": "one", "configuration_generation": "A"]
    let expected = XrayCoreRecovery.Binding(profile, initial)!
    for keep in [0, 1] {
        let c = FakeCore()
        let old: [String: Any] = ["keep_tunnel": keep, "generation": "A"]
        var ops = c.ops()
        ops.survival = XrayCoreRecovery.survival(old)
        c.engine.reset(ops: ops, tunnel: c.tunnel)
        let result = run(unreadableHeld, keep: XrayCoreRecovery.keepTunnel(metadata: old), os: true, core: c)
        expect(result == [keep == 1 ? "started" : "error"] && c.engine.held == (keep == 1), "153 start outcome")
    }
    for (field, value) in [("action", "off"), ("action", "pause"), ("generation", "two"), ("configuration_generation", "B")] {
        var changed = initial
        let c = FakeCore()
        var rejected = false
        c.engine.answerStart(unreadableHeld, tunnel: c.tunnel, keepTunnel: true, osStart: true,
            classify: { _ in .deterministic }, generationCurrent: { _ in true }, stopping: { false }, log: { _ in changed[field] = value },
            commit: { reply in
                guard XrayCoreRecovery.startAllowed(profile, changed, expected: expected) else { return FakeError.superseded }
                reply()
                return nil
            },
            answer: { rejected = $0 != nil })
        c.drain()
        expect(rejected && !c.engine.held && c.starts == 0, "superseded OS answer")
    }
    do { // a start that came up
        let c = FakeCore()
        expect(run(.started, keep: true, os: true, core: c) == ["started"] && c.starts == 0, "a good start is answered once")
    }
    do { // S3: one "started" answer, then the recovery
        let c = FakeCore()
        expect(run(failedAfter, keep: true, os: true, core: c) == ["started"], "S3 is answered as started, once")
        expect(c.starts == 1 && !c.engine.engineDown, "then the core is restarted in place")
    }
    do { // S2 with hold settings applied, the profile unreadable: started, then hold
        let c = FakeCore()
        expect(run(unreadableHeld, keep: true, os: true, core: c) == ["started"] && c.engine.held && c.starts == 0, "S2: started, then hold")
    }
    do { // S2': no settings - an error, no hold, nothing scheduled
        let c = FakeCore()
        expect(run(failedBefore, keep: true, os: true, core: c) == ["error"], "S2' is an error")
        expect(c.starts == 0 && !c.engine.held && c.delays.isEmpty && c.stops == 0, "no hold and no recovery without a TUN")
    }
    do { // S1: the app's start
        let c = FakeCore()
        expect(run(failedAfter, keep: true, os: false, core: c) == ["error"] && c.starts == 0, "the app's start gets its error")
    }
    do { // no key
        let c = FakeCore(withOps: false)
        expect(run(failedAfter, keep: false, os: true, core: c) == ["error"] && c.starts == 0, "without the key: the error of build 146")
    }
    do { // generation 0: the start failed before it took one
        let c = FakeCore()
        let early = XrayStartOutcome.failed(error: FakeError.transient, settingsAppliedByThisStart: true, generation: 0)
        expect(run(early, keep: true, os: true, core: c) == ["error"], "a failure without a generation is an error")
    }
    do { // superseded, a stale generation, a stop that began
        let c = FakeCore()
        let sup = XrayStartOutcome.failed(error: FakeError.superseded, settingsAppliedByThisStart: true, generation: 7)
        expect(run(sup, keep: true, os: true, core: c) == ["error"], "superseded")
        expect(run(failedAfter, keep: true, os: true, current: false, core: c) == ["error"], "a stale generation")
        expect(run(failedAfter, keep: true, os: true, stopping: true, core: c) == ["error"], "the stop began")
        expect(c.starts == 0 && c.delays.isEmpty && !c.engine.held, "nothing is restarted, scheduled or held for them")
    }
}

@main
enum XrayCoreRecoveryTests {
    static func main() {
        testNextWithoutTheKeyIsBuild146()
        testNextWithTheKey()
        testLedger()
        testUplinkBudget()
        testGateAndAnswers()
        testEngineFaultAndBackoff()
        testEngineHoldAndGate()
        testEngineNoAttemptWithoutAPath()
        testEngineDropsEventsOfAnotherTunnelSession()
        testEngineHoldOfAReplacedSession()
        testEngineAttemptOfAReplacedSession()
        testEngineTimerOfAReplacedSession()
        testEngineFaultOfAReplacedSession()
        testEngineReplacedBeforeEverySection()
        testAnswerStart()
        if failures > 0 {
            print("XrayCoreRecoveryTests: \(failures) of \(checks) checks FAILED")
            exit(1)
        }
        print("XrayCoreRecoveryTests: all \(checks) checks passed")
    }
}
