// Tribe seamless roaming — executable unit test (no XCTest: compiled by plain swiftc inside the
// conan recipe build, so the adapter package cannot ship with broken roaming logic).
// tribe.9: ladder fresh port -> soft restart -> backoff cycle; path events never restart the
// stall clock; a path that returns after a loss gets a fresh port.
import Foundation

var failures = 0
func check(_ cond: Bool, _ what: String, line: Int = #line) {
    if !cond { failures += 1; print("FAIL line \(line): \(what)") }
}

let seamless = TribeRoamingPolicy.seamless
let legacy = TribeRoamingPolicy.legacy

// --- policy defaults (pinned: these are the shipped fallbacks) ---
check(seamless.keepBackendOnPathLoss, "seamless keeps backend")
check(seamless.pauseAfterUnsatisfiedSeconds == 0, "seamless never pauses by default")
check(seamless.stallProbeSeconds == 4, "stall probe 4s")
check(seamless.stallRebindSeconds == 10, "stall second stage +10s")
check(seamless.stallMinTxBytes == 4096, "min tx 4 KiB")
check(seamless.rebindCoalesceSeconds == 0.1, "coalesce 100ms")
check(!legacy.keepBackendOnPathLoss && legacy.stallProbeSeconds == 0, "legacy = upstream behaviour")

// --- parsing from NE JSON (strings; absent = seamless defaults; junk = defaults; clamps) ---
let parsedDefault = TribeRoamingPolicy.fromConfig(keepBackend: nil, pauseAfterS: nil, stallProbeS: nil, stallRebindS: nil)
check(parsedDefault == seamless, "absent keys -> seamless")
let parsedLegacy = TribeRoamingPolicy.fromConfig(keepBackend: "0", pauseAfterS: nil, stallProbeS: nil, stallRebindS: nil)
check(!parsedLegacy.keepBackendOnPathLoss, "keep=0 -> legacy pause")
check(parsedLegacy.stallProbeSeconds == 4, "keep=0 does not disable watchdog by itself")
let parsedNums = TribeRoamingPolicy.fromConfig(keepBackend: "1", pauseAfterS: "30", stallProbeS: "6", stallRebindS: "0")
check(parsedNums.pauseAfterUnsatisfiedSeconds == 30 && parsedNums.stallProbeSeconds == 6 && parsedNums.stallRebindSeconds == 0, "numbers parsed")
let parsedClamp = TribeRoamingPolicy.fromConfig(keepBackend: "1", pauseAfterS: "99999", stallProbeS: "-5", stallRebindS: "abc")
check(parsedClamp.pauseAfterUnsatisfiedSeconds == 600, "pauseAfter clamped to 600")
check(parsedClamp.stallProbeSeconds == 0, "negative probe clamps to 0 (off)")
check(parsedClamp.stallRebindSeconds == 10, "junk second stage -> default")

// --- path-loss decision ---
check(TribeRoaming.pathLossDecision(policy: legacy, legacyWouldPause: true) == .pauseNow, "legacy pauses")
check(TribeRoaming.pathLossDecision(policy: legacy, legacyWouldPause: false) == .keepBackend, "legacy grace keeps")
check(TribeRoaming.pathLossDecision(policy: seamless, legacyWouldPause: true) == .keepBackend, "seamless never pauses")
var longOffline = seamless; longOffline.pauseAfterUnsatisfiedSeconds = 30
check(TribeRoaming.pathLossDecision(policy: longOffline, legacyWouldPause: true) == .pauseAfter(30), "long-offline fallback schedules pause")
check(TribeRoaming.pathLossDecision(policy: longOffline, legacyWouldPause: false) == .keepBackend, "fallback still honours bootstrap grace")

// --- tribe.9: what a returning path gets ---
check(TribeRoaming.roamRebindAction(realLoss: false, interfaceChanged: false) == .bumpSockets, "path event without a loss = same-port bump (upstream)")
check(TribeRoaming.roamRebindAction(realLoss: true, interfaceChanged: false) == .rebindPort, "path returned after a loss = fresh port")
check(TribeRoaming.roamRebindAction(realLoss: false, interfaceChanged: true) == .rebindPort, "Wi-Fi <-> cellular = fresh port")

// --- UAPI sample parsing (sums peers; unknown handshake -> 0) ---
let uapi = "private_key=aa\nlisten_port=1234\npublic_key=bb\nrx_bytes=100\ntx_bytes=250\nlast_handshake_time_sec=1700000000\npublic_key=cc\nrx_bytes=5\ntx_bytes=7\nlast_handshake_time_sec=0\n"
let sample = TribeRoaming.parseSample(uapi: uapi, at: 12)
check(sample.rxBytes == 105 && sample.txBytes == 257, "peer counters summed: \(sample)")
check(sample.lastHandshakeSec == 1700000000 && sample.at == 12, "max handshake kept")
check(TribeRoaming.parseSample(uapi: "garbage", at: 1) == TribeStallSample(txBytes: 0, rxBytes: 0, lastHandshakeSec: 0, at: 1), "garbage -> zeros")

// --- stall watchdog (tracker alone: tribe.4/5 entry point = fresh port only) ---
func s(_ tx: UInt64, _ rx: UInt64, _ hs: Int64 = 100, _ at: TimeInterval) -> TribeStallSample {
    TribeStallSample(txBytes: tx, rxBytes: rx, lastHandshakeSec: hs, at: at)
}

// idle keepalive-only tunnel: 32 B every 25 s, rx frozen -> never a stall for 30 minutes
do {
    var t = TribeStallTracker(first: s(0, 0, 100, 0))
    var fired: [TribeStallAction] = []
    var tx: UInt64 = 0
    for i in 1...72 { tx += 32; let a = t.observe(s(tx, 0, 100, Double(i) * 25), pathSatisfied: true, policy: seamless); if a != .none { fired.append(a) } }
    check(fired.isEmpty, "idle keepalive never trips watchdog: \(fired)")
}

// real traffic dies (1500 B/s): the FIRST step is the fresh port at 4 s; the plain entry point
// (tribe.4/5 API, persistent=false) does nothing after it.
do {
    var t = TribeStallTracker(first: s(0, 0, 100, 0))
    var actions: [(TimeInterval, TribeStallAction)] = []
    var tx: UInt64 = 0
    for i in 1...60 { tx += 1500; let at = Double(i); let a = t.observe(s(tx, 0, 100, at), pathSatisfied: true, policy: seamless); if a != .none { actions.append((at, a)) } }
    check(actions.count == 1, "exactly one step without persistent heal: \(actions)")
    check(actions.first?.0 == 4 && actions.first?.1 == .rebindPort, "fresh port at 4 s: \(actions)")
    check(t.stage == 2, "fresh port stage")
    // inbound progress re-arms
    check(t.observe(s(tx + 10, 1, 100, 61), pathSatisfied: true, policy: seamless) == .none, "progress = no action")
    check(t.stage == 0, "re-armed after rx progress")
}

// full ladder at 1500 B/s (persistent): fresh port 4 s, soft restart 14 s, then backoff 30/60/120
// alternating fresh port / soft restart.
do {
    var t = TribeStallTracker(first: s(0, 0, 100, 0))
    var actions: [(TimeInterval, TribeStallAction)] = []
    var tx: UInt64 = 0
    for i in 1...400 {
        tx += 1500; let at = Double(i)
        let a = t.observe(s(tx, 0, 100, at), pathSatisfied: true, policy: seamless, persistent: true) { _ in true }
        if a != .none { actions.append((at, a)) }
    }
    check(actions.map { $0.1 } == [.rebindPort, .softRestart, .rebindPort, .softRestart, .rebindPort, .softRestart],
          "ladder fresh port -> soft restart -> cycle: \(actions)")
    check(actions.map { $0.0 } == [4, 14, 44, 104, 224, 344], "at 4, 14, +30, +60, +120, +120 s: \(actions)")
    check(t.stage == 3 && t.persistentSteps == 5, "stage 3 after five steps past the fresh port")
}

// tribe.16: a handshake is not inbound progress (tribe.4-15 counted it, and on the 24.11 path every
// re-key reset the ladder): the stall clock keeps running from 0 s. tribe.17: the re-key's own bytes
// (the session's service traffic) are not demand, the user's 1.5 KB/s is, so the fresh port comes at
// 4 s (tribe.16 counted the demand again from the re-key: 6 s; tribe.15: 7 s, 4 s after it).
do {
    var t = TribeStallTracker(first: s(0, 0, 100, 0))
    var tx: UInt64 = 0
    var rx: UInt64 = 0
    var first: TimeInterval = -1
    for i in 1...20 {
        tx += 1500
        let hs: Int64 = i >= 3 ? 200 : 100
        if i == 3 { rx += 92 } // the response of that handshake is all that comes back
        if t.observe(s(tx, rx, hs, Double(i)), pathSatisfied: true, policy: seamless) != .none && first < 0 { first = Double(i) }
    }
    check(first == 4, "handshake at t=3 does not restart the stall clock: \(first)")
}

// tribe.16: ... but it still proves an IDLE tunnel: keepalives (32 B / 25 s) and a re-key every
// 120 s (559 B out, 92 B in) for two hours never add up to a stall.
do {
    var arbiter = TribeRecoveryArbiter(jitter: 2)
    var tx: UInt64 = 0
    var rx: UInt64 = 0
    var hs: Int64 = 100
    var acted: [(Int, TribeWatchdogOutcome)] = []
    for i in 1...7200 {
        if i % 25 == 0 { tx += 32 }
        if i % 120 == 0 { tx += 559; rx += 92; hs += 120 }
        let o = arbiter.tick(s(tx, rx, hs, Double(i)), pathSatisfied: true, policy: seamless)
        if o != .none { acted.append((i, o)) }
    }
    check(acted.isEmpty, "idle re-keying tunnel: no step and no refusal in 2 h: \(acted.prefix(3))")
}

// path unsatisfied: watchdog stays quiet no matter how stalled
do {
    var t = TribeStallTracker(first: s(0, 0, 100, 0))
    var tx: UInt64 = 0
    var fired = false
    for i in 1...30 { tx += 1500; if t.observe(s(tx, 0, 100, Double(i)), pathSatisfied: false, policy: seamless) != .none { fired = true } }
    check(!fired, "no action while path is unsatisfied")
}

// watchdog disabled by policy
do {
    var off = seamless; off.stallProbeSeconds = 0
    var t = TribeStallTracker(first: s(0, 0, 100, 0))
    var tx: UInt64 = 0
    var fired = false
    for i in 1...30 { tx += 1500; if t.observe(s(tx, 0, 100, Double(i)), pathSatisfied: true, policy: off) != .none { fired = true } }
    check(!fired, "probe=0 disables watchdog")
}

// second stage disabled: only the fresh port ever fires, even with persistent heal
do {
    var noSecond = seamless; noSecond.stallRebindSeconds = 0
    var t = TribeStallTracker(first: s(0, 0, 100, 0))
    var tx: UInt64 = 0
    var actions: [TribeStallAction] = []
    for i in 1...200 { tx += 1500; let a = t.observe(s(tx, 0, 100, Double(i)), pathSatisfied: true, policy: noSecond, persistent: true) { _ in true }; if a != .none { actions.append(a) } }
    check(actions == [.rebindPort], "second stage 0 -> fresh port only: \(actions)")
}

// counter reset (backend restarted) is progress, not a stall
do {
    var t = TribeStallTracker(first: s(100000, 5000, 100, 0))
    check(t.observe(s(10, 0, 0, 5), pathSatisfied: true, policy: seamless) == .none, "counter reset tolerated")
    check(t.stage == 0, "still armed after reset")
}

// tribe.9: a roam FRESH PORT is the episode's fresh port: the stall clock is not restarted, the next
// step is the soft restart at probe+second stage from the last inbound progress.
do {
    var t = TribeStallTracker(first: s(0, 0, 100, 0))
    var tx: UInt64 = 0
    for i in 1...3 { tx += 1500; _ = t.observe(s(tx, 0, 100, Double(i)), pathSatisfied: true, policy: seamless, persistent: true) { _ in true } }
    t.noteExternalStep(.freshPort, at: 3, tx: tx)
    check(t.stage == 2, "roam fresh port recorded as the first step")
    var fired: [(TimeInterval, TribeStallAction)] = []
    for i in 4...30 { tx += 1500; let a = t.observe(s(tx, 0, 100, Double(i)), pathSatisfied: true, policy: seamless, persistent: true) { _ in true }; if a != .none { fired.append((Double(i), a)) } }
    check(fired.first?.1 == .softRestart && fired.first?.0 == 14, "soft restart at 14 s from the last progress, not from the roam: \(fired)")
}

// tribe.9: a same-port roam bump is not a step and does not move the clock either
do {
    var t = TribeStallTracker(first: s(0, 0, 100, 0))
    var tx: UInt64 = 0
    for i in 1...3 { tx += 1500; _ = t.observe(s(tx, 0, 100, Double(i)), pathSatisfied: true, policy: seamless) }
    t.noteExternalStep(.bump, at: 3, tx: tx)
    check(t.stage == 0, "bump is not a ladder step")
    var firstAt: TimeInterval = -1
    for i in 4...20 { tx += 1500; if t.observe(s(tx, 0, 100, Double(i)), pathSatisfied: true, policy: seamless) == .rebindPort { firstAt = Double(i); break } }
    check(firstAt == 4, "fresh port still at 4 s after a bump at 3 s, got \(firstAt)")
}

// counters summary is stable text for logs/diag
do {
    var c = TribeRoamingCounters()
    c.pathLost += 1; c.roamBumps += 2; c.roamFreshPorts += 1; c.stallRebinds += 1
    check(c.summary == "path_lost=1 path_restored=0 roam_bumps=2 roam_fresh_ports=1 stall_bumps=0 stall_rebinds=1 pauses=0 resumes=0", "summary format: \(c.summary)")
    check(c.asDictionary["roam_bumps"] == 2 && c.asDictionary["roam_fresh_ports"] == 1, "dictionary export")
}

// Autonomous bootstrap is bounded without assuming that the GUI exists: fresh port after AWG's own
// 12 s of retries, soft restart after 30 s, then the backoff cycle.
do {
    var tracker = TribeStallTracker(first: s(0, 0, 0, 0))
    check(tracker.observe(s(1024, 0, 0, 4), pathSatisfied: true, policy: seamless) == .none, "bootstrap respects built-in retries")
    check(tracker.observe(s(1024, 0, 0, 12), pathSatisfied: false, policy: seamless) == .none, "offline never heals")
    check(tracker.observe(s(1024, 0, 0, 12), pathSatisfied: true, policy: seamless) == .rebindPort, "bootstrap fresh port after retry grace")
    // tribe.17: samples every second (more than `samplingGapSeconds` between two is not an observation)
    for second in 13...28 { _ = tracker.observe(s(1024 + UInt64(second - 12) * 64, 0, 0, Double(second)), pathSatisfied: true, policy: seamless, persistent: true) { _ in true } }
    check(tracker.observe(s(2048, 0, 0, 29), pathSatisfied: true, policy: seamless, persistent: true) { _ in true } == .none, "second stage not before 30 s")
    check(tracker.observe(s(2048, 0, 0, 30), pathSatisfied: true, policy: seamless, persistent: true) { _ in true } == .softRestart, "bootstrap soft restart after grace")
    var later: [(Int, TribeStallAction)] = []
    for time in 31...200 {
        let a = tracker.observe(s(UInt64(time * 1024), 0, 0, Double(time)), pathSatisfied: true, policy: seamless, persistent: true) { _ in true }
        if a != .none { later.append((time, a)) }
    }
    check(later.map { $0.1 } == [.rebindPort, .softRestart] && later.map { $0.0 } == [60, 120],
          "bootstrap cycle after 30/60 s (next at 240): \(later)")
}
do {
    var budget = TribeRecoveryBudget(jitter: 2)
    check(budget.permit(at: 0, freshPort: false), "NE bump accepted")
    // tribe.7: cooldown only between actions of the same kind; the fresh-port escalation after a
    // bump is not delayed by it (tribe.6 refused it here and burned the watchdog stage).
    check(budget.permit(at: 9, freshPort: true), "fresh port right after a bump is an escalation, not a repeat")
    check(!budget.permit(at: 10, freshPort: true), "one shared fresh port per episode")
    check(budget.lastDenial == .episode, "second fresh port refused as already spent")
    check(!budget.permit(at: 100, freshPort: true), "elapsed time alone does not rearm dead peer")
    budget.observe(s(100, 0, 100, 110))
    check(!budget.permit(at: 110, freshPort: false), "tx/reset alone does not rearm recovery")
    check(budget.denied == 1, "one denial streak counted once: \(budget.denied)")
    budget.observe(s(100, 1, 100, 120)) // tribe.22: a session (a completed handshake) - bytes without one are not data
    check(budget.permit(at: 120, freshPort: true), "real inbound progress rearms")
    check(!budget.permit(at: 140, freshPort: false), "GUI fresh-port repair consumes whole episode")
    check(budget.episodeUsed == 2, "fresh port closes the episode")
}
do {
    var budget = TribeRecoveryBudget()
    budget.observe(s(0, 0, 100, 0))
    for n in 0..<4 {
        budget.observe(s(100, UInt64(n + 1), 100, Double(n * 10)))
        check(budget.permit(at: Double(n * 10), freshPort: true), "progress grants episode within rolling cap")
    }
    budget.observe(s(100, 10, 100, 40))
    check(!budget.permit(at: 40, freshPort: true), "progress cannot bypass rolling energy cap")
    check(budget.lastDenial == .rollingCap, "cap reason")
    check(budget.permit(at: 120, freshPort: true), "rolling cap expires")
}
do {
    // same-kind cooldown survives an episode reset
    var budget = TribeRecoveryBudget(jitter: 0)
    budget.observe(s(0, 0, 100, 0))
    check(budget.request(at: 0, kind: .freshPort) == nil, "fresh port")
    budget.observe(s(100, 1, 100, 2))
    check(budget.request(at: 5, kind: .freshPort) == .cooldown, "second fresh port 5 s later refused by cooldown")
    check(budget.request(at: 8, kind: .freshPort) == nil, "fresh port after cooldown")
}

// --- D1: arbiter (tracker + budget) — the stage moves only on permit ---
func runStall(rate: Double, jitter: Double, from: Int = 1, horizon: Int = 90, stallFrom: Int = 0,
              pre: ((inout TribeRecoveryArbiter) -> Void)? = nil) -> (performed: [(Double, TribeStallAction)], arbiter: TribeRecoveryArbiter) {
    var arbiter = TribeRecoveryArbiter(jitter: jitter)
    pre?(&arbiter)
    var performed: [(Double, TribeStallAction)] = []
    var rx: UInt64 = 5000
    for tick in from...horizon {
        let at = Double(tick)
        if tick <= stallFrom { rx += 1000 }
        let tx = UInt64(rate * at)
        if case .perform(let action) = arbiter.tick(s(tx, rx, 100, at), pathSatisfied: true, policy: seamless) {
            performed.append((at, action))
        }
    }
    return (performed, arbiter)
}

// Matrix: outbound 300 B/s ... 50 KB/s x budget jitter 0..2. The fresh port must be the first step
// in every cell and come by 16 s; VoIP-like rates (>= 1 KB/s) get it within ~5 s of the onset. The
// soft restart follows once the demand doubles; a stage-3 step 30 s after it (horizon 90 s).
for rate in [300.0, 450, 600, 750, 1000, 2000, 5000, 20000, 50000] {
    for jitter in [0.0, 0.5, 1.0, 1.5, 2.0] {
        let run = runStall(rate: rate, jitter: jitter)
        let kinds = run.performed.map { $0.1 }
        if jitter == 2.0 { print("  matrix rate=\(Int(rate)) B/s: \(run.performed.map { "\($0.1)@\(Int($0.0))s" }.joined(separator: " "))") }
        check(Array(kinds.prefix(2)) == [.rebindPort, .softRestart], "rate \(Int(rate)) jitter \(jitter): fresh port then soft restart, got \(run.performed)")
        if let fresh = run.performed.first(where: { $0.1 == .rebindPort }) {
            check(fresh.0 <= 16, "rate \(Int(rate)) jitter \(jitter): fresh port by 16 s, got \(fresh.0)")
            if rate >= 1000 { check(fresh.0 <= 6, "rate \(Int(rate)) jitter \(jitter): VoIP-rate first step <= 6 s, got \(fresh.0)") }
        }
        if let soft = run.performed.first(where: { $0.1 == .softRestart }) {
            check(soft.0 <= 30, "rate \(Int(rate)) jitter \(jitter): soft restart by 30 s, got \(soft.0)")
            let persistent = run.performed.dropFirst(2)
            check(persistent.map { $0.1 } == [.rebindPort] && persistent.first?.0 == soft.0 + 30,
                  "rate \(Int(rate)) jitter \(jitter): stage-3 fresh port 30 s after the soft restart, got \(run.performed)")
        }
        check(run.arbiter.budget.denied == 0, "rate \(Int(rate)) jitter \(jitter): no refusal on the normal path")
    }
}

// Rolling cap refusal is retried after the window frees (tribe.6: stage burned, never healed).
do {
    // tribe.16: inbound data until 45 s outlasts the echo window of the GUI fresh port at 30 s, so the
    // episode is over and the stall from 46 s starts at the first step again.
    let run = runStall(rate: 5000, jitter: 2, from: 31, horizon: 200, stallFrom: 45) { arbiter in
        // Four earlier GUI fresh ports, each after inbound progress: rolling window full until t=120.
        for at in [0.0, 10, 20, 30] {
            _ = arbiter.tick(s(0, UInt64(1000 + at), 100, at), pathSatisfied: true, policy: seamless)
            check(arbiter.requestFreshPort(s(0, UInt64(1000 + at), 100, at), pathSatisfied: true) == .performed, "GUI fresh port at \(at)")
        }
    }
    check(run.performed.prefix(2).map { $0.1 } == [.rebindPort, .softRestart], "cap refusal retried, both steps run: \(run.performed)")
    check(run.performed.first?.0 == 120, "fresh port as soon as the t=0 intervention leaves the window: \(run.performed)")
    check(run.performed.count > 1 && run.performed[1].0 == 130, "soft restart a full second stage after the fresh port (the window has freed by then): \(run.performed)")
    check(run.arbiter.budget.denied == 1, "one denial streak (cap on the fresh port), not one per tick: \(run.arbiter.budget.denied)")
}

// A refusal leaves the stage in place: the outcome says so, the next tick proposes again.
do {
    var arbiter = TribeRecoveryArbiter()
    for at in [0.0, 10, 20, 30] {
        _ = arbiter.tick(s(0, UInt64(1000 + at), 100, at), pathSatisfied: true, policy: seamless)
        _ = arbiter.requestFreshPort(s(0, UInt64(1000 + at), 100, at), pathSatisfied: true)
    }
    // tribe.16: inbound data 11 s after the last GUI fresh port (past its echo window) ends the episode
    // (tribe.17: one sample a second, as the watchdog ticks).
    for at in 31...40 { _ = arbiter.tick(s(0, 1030, 100, Double(at)), pathSatisfied: true, policy: seamless) }
    _ = arbiter.tick(s(0, 2000, 100, 41), pathSatisfied: true, policy: seamless)
    for at in 42...49 { _ = arbiter.tick(s(0, 2000, 100, Double(at)), pathSatisfied: true, policy: seamless) }
    check(arbiter.tick(s(50000, 2000, 100, 50), pathSatisfied: true, policy: seamless) == .denied(.rebindPort, .rollingCap), "cap refusal reported")
    check(arbiter.tracker?.stage == 0, "stage not burned by the refusal")
    check(arbiter.tick(s(51000, 2000, 100, 51), pathSatisfied: true, policy: seamless) == .denied(.rebindPort, .rollingCap), "same step proposed again")
}

// GUI fresh port before the watchdog's own: recorded as the episode's step, the watchdog goes on to
// the soft restart (14 s from the stall onset) and does not ask for a second fresh port.
do {
    var arbiter = TribeRecoveryArbiter(jitter: 2)
    var outcomes: [(Double, TribeWatchdogOutcome)] = []
    for tick in 1...40 {
        let at = Double(tick)
        let sample = s(UInt64(at * 5000), 5000, 100, at)
        if tick == 2 { check(arbiter.requestFreshPort(sample, pathSatisfied: true) == .performed, "GUI fresh port at 2 s") }
        let outcome = arbiter.tick(sample, pathSatisfied: true, policy: seamless)
        if outcome != .none { outcomes.append((at, outcome)) }
    }
    check(outcomes.map { $0.1 } == [.perform(.softRestart)] && outcomes.first?.0 == 15, "only the soft restart after a GUI fresh port: \(outcomes)")
    check(arbiter.requestFreshPort(s(300000, 5000, 100, 60), pathSatisfied: true) == .budget(.episode), "second GUI fresh port in the same episode refused")
    check(arbiter.requestFreshPort(s(300000, 5000, 100, 61), pathSatisfied: false) == .offline, "offline refusal")
    check(arbiter.requestFreshPort(nil, pathSatisfied: true) == .notStarted, "unreadable counters = not started")
}

// tribe.9: a roam fresh port (path returned after a loss) is the episode's fresh port; the watchdog
// continues with the soft restart at 14 s and never restarts the clock on the path event.
do {
    var arbiter = TribeRecoveryArbiter()
    var performed: [(Double, TribeStallAction)] = []
    for tick in -3...40 {
        let at = Double(tick)
        // tribe.20: data until 1 s - the session proved itself right before the roam (no K2 proof restart)
        let sample = s(UInt64(max(0, at) * 5000), 5000 + UInt64(min(tick, 1) + 3) * 1000, 100, at)
        if tick == 2 { arbiter.noteRoamRebind(sample, freshPort: true); continue }
        if case .perform(let action) = arbiter.tick(sample, pathSatisfied: true, policy: seamless) { performed.append((at, action)) }
    }
    check(performed.map { $0.1 } == [.softRestart], "roam fresh port, then the soft restart: \(performed)")
    // tribe.19 (K1): the roam (another network) restarts the stall clock: 14 s from the roam at 2 s (tribe.9-18:
    // from the last inbound progress at 1 s, i.e. 15 s). The session had data at the roam: no K2 restart.
    check(performed.first?.0 == 16, "soft restart 14 s after the roam: \(performed)")
}

// tribe.9: path events WITHOUT a loss (same-port bumps) every 4 s do not starve the ladder
// (tribe.4-8: every rearm zeroed the stall clock and the fresh port needed 14 quiet seconds).
do {
    var arbiter = TribeRecoveryArbiter()
    var performed: [(Double, TribeStallAction)] = []
    for tick in 1...60 {
        let at = Double(tick)
        let sample = s(UInt64(at * 5000), 5000, 100, at)
        if tick % 4 == 0 { arbiter.noteRoamRebind(sample, freshPort: false) }
        if case .perform(let action) = arbiter.tick(sample, pathSatisfied: true, policy: seamless) { performed.append((at, action)) }
    }
    check(performed.map { $0.1 } == [.rebindPort, .softRestart, .rebindPort], "ladder runs under a flapping path: \(performed)")
    check(performed.map { $0.0 } == [5, 15, 45], "fresh port 4 s, soft restart 14 s, stage-3 fresh port +30 s after the last progress (tick 1): \(performed)")
}

// tribe.10: outage then return. The watchdog's own fresh port ran before the outage; on return the
// roam fresh port gets a full second stage (10 s) before the soft restart, and the GUI `rebind`
// right after it is refused as the episode's fresh port.
do {
    var arbiter = TribeRecoveryArbiter()
    var performed: [(Double, TribeStallAction)] = []
    for tick in 1...60 {
        let at = Double(tick)
        let sample = s(UInt64(at * 5000), 5000, 100, at)
        let satisfied = !(6...22).contains(tick)
        if tick == 23 {
            arbiter.noteRoamRebind(sample, freshPort: true)
            check(arbiter.requestFreshPort(sample, pathSatisfied: true) == .budget(.episode), "GUI rebind after the roam fresh port is refused: episode spent")
        }
        if case .perform(let action) = arbiter.tick(sample, pathSatisfied: satisfied, policy: seamless) { performed.append((at, action)) }
    }
    // tribe.22: the roam at 23 s is itself a new device with a new handshake (the adapter restarts the backend), so
    // the arbiter asks for no proof restart of its own (tribe.19/20 K2: one at 23 s); on the new network the ladder
    // keeps its own times: the roam's step, then its soft restart 14 s after the roam (37 s).
    check(performed.map { $0.1 } == [.rebindPort, .softRestart], "fresh port before the outage, the ladder's soft restart after the roam: \(performed)")
    check(performed.map { $0.0 } == [5, 37], "no proof restart at the roam, the ladder's soft restart at 37 s: \(performed)")
}

// tribe.10: a roam fresh port every 4 s (flapping cellular path) does not starve the repair.
// tribe.19 (K1/K2): every such roam is another network, so the ladder's clock starts again each time; the
// repair comes from the roams themselves: a roam with no data since the previous one asks for one soft
// restart, through the shared budget - at most the rolling cap (4) in any 120 s, the same-kind cooldown
// between two (8 s here).
do {
    var arbiter = TribeRecoveryArbiter()
    var performed: [(Double, TribeStallAction)] = []
    for tick in 1...300 {
        let at = Double(tick)
        let sample = s(UInt64(at * 5000), 5000, 100, at)
        if tick % 4 == 0 { arbiter.noteRoamRebind(sample, freshPort: true) }
        if case .perform(let action) = arbiter.tick(sample, pathSatisfied: true, policy: seamless) { performed.append((at, action)) }
    }
    // tribe.22: every such roam is a new device already (the adapter's restart), so inside the series bound (120 s
    // after the first roam at 4 s) the arbiter adds nothing; after the bound the roams no longer restart the clock and
    // the ladder repairs again.
    let inside = performed.filter { $0.0 < 124 }
    check(inside.isEmpty, "no step of the arbiter's own inside the series bound: \(performed)")
    check(performed.contains { $0.0 > 124 && $0.0 < 160 }, "after the bound the ladder repairs again: \(performed)")
    let window = performed.map { first in performed.filter { $0.0 >= first.0 && $0.0 < first.0 + 120 }.count }.max() ?? 0
    check(window <= TribeRecoveryBudget.rollingCap, "within the rolling cap: \(window)")
}

// tribe.10: an `.episode` refusal below stage 3 re-syncs the tracker with the budget (counters
// dropped without a rebase reset the tracker) instead of asking forever.
do {
    var arbiter = TribeRecoveryArbiter()
    _ = arbiter.tick(s(0, 5000, 100, 1), pathSatisfied: true, policy: seamless)
    check(arbiter.requestFreshPort(s(5000, 5000, 100, 2), pathSatisfied: true) == .performed, "GUI fresh port")
    arbiter.resetTracker() // watchdog restarted: tracker forgets the step, budget remembers
    var outcomes: [(Double, TribeWatchdogOutcome)] = []
    for tick in 3...40 {
        let at = Double(tick)
        let o = arbiter.tick(s(UInt64(at * 5000), 5000, 100, at), pathSatisfied: true, policy: seamless)
        if o != .none { outcomes.append((at, o)) }
    }
    check(outcomes.first.map { if case .denied(.rebindPort, .episode) = $0.1 { return true } else { return false } } ?? false, "first: refused as spent: \(outcomes)")
    check(outcomes.contains { if case .perform(.softRestart) = $0.1 { return true } else { return false } }, "then the ladder continues with the soft restart: \(outcomes)")
}

// Late fresh port (after a refusal) still gives the keepalive a few seconds before the soft restart.
do {
    var t = TribeStallTracker(first: s(0, 0, 100, 0))
    var allowFresh = false
    var fired: [(Double, TribeStallAction)] = []
    for i in 1...40 {
        if i == 20 { allowFresh = true }
        let a = t.observe(s(UInt64(i * 5000), 0, 100, Double(i)), pathSatisfied: true, policy: seamless, persistent: true) { step in step == .rebindPort ? allowFresh : true }
        if a != .none { fired.append((Double(i), a)) }
    }
    check(fired.count == 2 && fired[0].0 == 20 && fired[1].0 == 30, "a full second stage after a late fresh port (tribe.10): \(fired)")
}

// --- D7: every recovery step ends with a keepalive (server learns the new endpoint at once) ---
check(TribeRoaming.socketOps(for: .bumpSockets) == [.bumpWithKeepalive], "bump = BindUpdate + keepalive")
// tribe.22 (device round air-G): a new 5-tuple begins with the handshake - the fresh port is a new device, never
// listen_port=0 + a keepalive under the old keys on the live one (tribe.8-21).
check(TribeRoaming.socketOps(for: .rebindPort) == [.restartBackend], "a fresh port is a new device: its first packet is the handshake")
check(TribeRoaming.socketOps(for: .softRestart) == [.restartBackend], "soft restart = backend restart on the same TUN")
check(TribeRoaming.socketOps(for: .none).isEmpty, "no-op")

// --- D7: a short flap never pauses the device ---
let shortPause = TribeRoamingPolicy.fromConfig(keepBackend: "1", pauseAfterS: "3", stallProbeS: nil, stallRebindS: nil)
check(shortPause.pauseAfterUnsatisfiedSeconds == TribeRoamingPolicy.minPauseAfterSeconds, "positive pause below the floor lifted: \(shortPause.pauseAfterUnsatisfiedSeconds)")
check(TribeRoamingPolicy.fromConfig(keepBackend: "1", pauseAfterS: "0", stallProbeS: nil, stallRebindS: nil).pauseAfterUnsatisfiedSeconds == 0, "0 stays never")
check(TribeRoaming.pathLossDecision(policy: seamless, legacyWouldPause: true) == .keepBackend, "default: flap keeps the backend")

// --- D2/K4: provider-message reply for rebind ---
check(TribeRebindResult.performed.responsePayload == ["rebind": "performed"], "performed payload")
check(TribeRebindResult.budget(.rollingCap).responsePayload == ["rebind": "denied", "reason": "budget"], "budget payload")
check(TribeRebindResult.notStarted.responsePayload == ["rebind": "denied", "reason": "not_started"], "not started payload")
check(TribeRebindResult.offline.responsePayload == ["rebind": "denied", "reason": "offline"], "offline payload")

// --- tribe.8/9: stage 3 keeps healing while the GUI sleeps (backoff 30/60/120 s, capped) ---
// Simulated device: outbound grows `rate` B/s, inbound frozen unless listed; a soft restart gives a
// new device whose counters start from zero (the adapter rebases the arbiter with its first sample).
func runPersistent(rate: UInt64, horizon: Int, progressAt: Set<Int> = [], idle: ClosedRange<Int>? = nil,
                   offline: ClosedRange<Int>? = nil, persistentHeal: Bool = true,
                   onTick: ((Int, inout TribeRecoveryArbiter, TribeStallSample) -> Void)? = nil)
    -> (performed: [(Double, TribeStallAction)], outcomes: [(Double, TribeWatchdogOutcome)], arbiter: TribeRecoveryArbiter) {
    var arbiter = TribeRecoveryArbiter(jitter: 2, persistentHeal: persistentHeal)
    var tx: UInt64 = 0
    var rx: UInt64 = 5000
    var hs: Int64 = 100
    var performed: [(Double, TribeStallAction)] = []
    var outcomes: [(Double, TribeWatchdogOutcome)] = []
    for tick in 1...horizon {
        let at = Double(tick)
        if !(idle?.contains(tick) ?? false) { tx += rate }
        if progressAt.contains(tick) {
            if hs == 0 { hs = 100 + Int64(tick); rx += 92 } // data comes only after the new device's handshake
            rx += 1000
        }
        let sample = s(tx, rx, hs, at)
        let outcome = arbiter.tick(sample, pathSatisfied: !(offline?.contains(tick) ?? false), policy: seamless)
        if outcome != .none { outcomes.append((at, outcome)) }
        if case .perform(let action) = outcome {
            performed.append((at, action))
            if action == .softRestart {
                tx = 0; rx = 0; hs = 0
                arbiter.rebaseAfterBackendRestart(s(tx, rx, hs, at))
            }
        }
        onTick?(tick, &arbiter, sample)
    }
    return (performed, outcomes, arbiter)
}
func gaps(_ performed: [(Double, TribeStallAction)]) -> [Double] {
    zip(performed.dropFirst(), performed).map { $0.0 - $1.0 }
}

// 1 KB/s, rx frozen, path satisfied: fresh port at 5 s (4 KB demand), soft restart at 14 s, then
// +30 fresh port, +60 soft restart, +120 fresh port, +120 soft restart ...
do {
    let run = runPersistent(rate: 1000, horizon: 600)
    print("  persistent 1 KB/s: \(run.performed.map { "\($0.1)@\(Int($0.0))s" }.joined(separator: " "))")
    check(run.performed.map { $0.1 } == [.rebindPort, .softRestart, .rebindPort, .softRestart, .rebindPort, .softRestart, .rebindPort, .softRestart],
          "fresh port -> soft restart -> alternating cycle: \(run.performed)")
    check(run.performed.count > 1 && run.performed[0].0 == 6 && run.performed[1].0 == 16, "fresh port at 6 s (4 KB demand), soft restart 10 s later: \(run.performed)")
    check(Array(gaps(run.performed).dropFirst()) == [30, 60, 120, 120, 120, 120], "backoff 30/60/120 s, capped at 120 s: \(gaps(run.performed))")
    check(run.arbiter.budget.denied == 0, "stage-3 pacing stays inside the rolling cap: denied=\(run.arbiter.budget.denied)")
    check(run.arbiter.tracker?.stage == 3 && run.arbiter.tracker?.persistentSteps == 7, "stage 3 with 7 steps past the fresh port")
}

// persistentHeal=false = exhausted after the fresh port.
do {
    let run = runPersistent(rate: 1000, horizon: 600, persistentHeal: false)
    check(run.performed.map { $0.1 } == [.rebindPort], "no persistent heal: nothing after the fresh port: \(run.performed)")
}

// Inbound progress at any point resets the stage AND the backoff: after progress the episode starts
// again (fresh port, soft restart) and the next stage-3 step is 30 s after that soft restart.
do {
    let run = runPersistent(rate: 1000, horizon: 200, progressAt: [130])
    let after = run.performed.filter { $0.0 > 130 }
    check(run.performed.filter { $0.0 <= 130 }.map { $0.1 } == [.rebindPort, .softRestart, .rebindPort, .softRestart], "before progress: \(run.performed)")
    check(after.map { $0.1 } == [.rebindPort, .softRestart, .rebindPort], "after progress: fresh port, soft restart, stage-3 fresh port: \(after)")
    check(after.first.map { $0.0 - 130 <= 6 } ?? false, "fresh episode starts at the probe window: \(after)")
    check(gaps(after).last == 30, "backoff restarted at 30 s: \(after)")
    // tribe.16: inbound bytes 4 s after the stage-3 fresh port at 226 s are its echo: the stage and the
    // backoff stay; inbound bytes 14 s after it are data and end the episode.
    let echoed = runPersistent(rate: 1000, horizon: 232, progressAt: [230]).arbiter
    check(echoed.tracker?.stage == 3 && echoed.tracker?.persistentSteps == 4, "echo of the step: stage 3 and its backoff kept")
    var progressed = runPersistent(rate: 1000, horizon: 242, progressAt: [240]).arbiter
    check(progressed.tracker?.stage == 0 && progressed.tracker?.persistentSteps == 0, "progress: stage 0, backoff reset")
    _ = progressed.tick(s(1, 1, 1, 251), pathSatisfied: true, policy: seamless) // counters reset tolerated
}

// Stage 3 needs demand and a path: idle outbound or an unsatisfied path never triggers it.
// tribe.17: a minute without any demand ends the episode (nothing can prove or disprove a repair
// without user traffic), so when demand returns the ladder starts again at the fresh port, at once
// (tribe.16: it went on with the stage-3 step), and the soft restart follows a second stage later.
do {
    let idleRun = runPersistent(rate: 1000, horizon: 200, idle: 15...150)
    check(idleRun.performed.prefix(4).map { $0.1 } == [.rebindPort, .softRestart, .rebindPort, .softRestart], "idle: no stage-3 step, a new episode after it: \(idleRun.performed)")
    check(idleRun.performed.count > 2 && idleRun.performed[2].0 >= 151 && idleRun.performed[2].0 <= 156, "the first step as soon as outbound grows again: \(idleRun.performed)")
    let offlineRun = runPersistent(rate: 1000, horizon: 200, offline: 17...150)
    check(offlineRun.performed.map { $0.1 } == [.rebindPort, .softRestart, .rebindPort], "offline: no stage-3 step: \(offlineRun.performed)")
    check(offlineRun.performed.last?.0 == 151, "step on the first satisfied tick: \(offlineRun.performed)")
}

// A rolling-cap refusal of a stage-3 step is retried every tick and fires once the window frees;
// the refusal does not advance the sequence or the backoff (rule D1).
do {
    var guiRefusedAt: [Double] = []
    let run = runPersistent(rate: 5000, horizon: 200, progressAt: Set(1...21)) { tick, arbiter, sample in
        // Two GUI fresh ports after inbound progress (10 s apart = the same-kind cooldown). tribe.16:
        // inbound data until 21 s outlasts the echo window of the second one (11 s), the watchdog's
        // own fresh port follows at 26 s (no cooldown refusal is possible any more: the echo window
        // is not shorter than the cooldown), the soft restart at 36 s: the rolling window then holds
        // 4 interventions until t=121.
        if tick == 1 || tick == 11 {
            if arbiter.requestFreshPort(sample, pathSatisfied: true) != .performed { guiRefusedAt.append(sample.at) }
        }
        if tick == 119 {
            check(arbiter.tracker?.persistentSteps == 1 && arbiter.tracker?.stage == 3, "refusals did not burn the stage-3 step")
        }
    }
    check(guiRefusedAt.isEmpty, "GUI fresh ports performed: \(guiRefusedAt)")
    let persistent = run.performed.filter { $0.0 > 40 }
    check(run.performed.prefix(2).map { $0.1 } == [.rebindPort, .softRestart], "episode: \(run.performed)")
    check(persistent.first.map { $0.0 == 121 && $0.1 == .rebindPort } ?? false, "stage-3 fresh port as soon as the t=1 intervention leaves the window: \(run.performed)")
    check(persistent.count > 1 && persistent[1].0 == 181 && persistent[1].1 == .softRestart, "next step 60 s after the late one: \(run.performed)")
    let capDenials = run.outcomes.filter { if case .denied(_, .rollingCap) = $0.1 { return true } else { return false } }
    check(capDenials.first.map { $0.1 == .denied(.rebindPort, .rollingCap) } ?? false, "cap refusal reported when the step fell due: \(capDenials.first.map { "\($0)" } ?? "none")")
    check(run.arbiter.budget.denied == 1, "one denial streak (the cap), not one per tick: \(run.arbiter.budget.denied)")
}

// Tracker level: whatever refuses the step (budget), the step fires later and the backoff counts
// from the late step.
do {
    var t = TribeStallTracker(first: s(0, 0, 100, 0))
    var fired: [(Double, TribeStallAction)] = []
    for i in 1...200 {
        let at = Double(i)
        let persistentPhase = t.stage >= 3
        let a = t.observe(s(UInt64(i * 5000), 0, 100, at), pathSatisfied: true, policy: seamless, persistent: true) { _ in
            !(persistentPhase && at < 80)
        }
        if a != .none { fired.append((at, a)) }
    }
    check(fired.map { $0.0 } == [4, 14, 80, 140], "late stage-3 step at 80 s, next +60 s: \(fired)")
}

// --- tribe.8 U6: soft restart of the backend (provider message `soft_restart`) ---
do {
    var arbiter = TribeRecoveryArbiter()
    _ = arbiter.tick(s(0, 5000, 100, 0), pathSatisfied: true, policy: seamless)
    check(arbiter.requestSoftRestart(s(1000, 5000, 100, 1), pathSatisfied: false) == .offline, "offline refusal")
    check(arbiter.requestSoftRestart(nil, pathSatisfied: true) == .notStarted, "unreadable counters = not started")
    check(arbiter.requestSoftRestart(s(1000, 5000, 100, 2), pathSatisfied: true) == .performed, "GUI soft restart performed")
    check(arbiter.tracker?.stage == 3 && arbiter.tracker?.persistentSteps == 1, "GUI soft restart counts as the second step (stage 3)")
    arbiter.rebaseAfterBackendRestart(s(0, 0, 0, 2))
    check(arbiter.requestSoftRestart(s(500, 0, 0, 20), pathSatisfied: true) == .budget(.episode), "one GUI soft restart per episode")
    check(arbiter.requestFreshPort(s(500, 0, 0, 21), pathSatisfied: true) == .budget(.episode), "a soft restart consumes the fresh port too")
    // A counter drop is not progress; the new device's first inbound bytes are (tribe.7 missed them
    // until rx exceeded the OLD device's total).
    _ = arbiter.tick(s(600, 0, 0, 22), pathSatisfied: true, policy: seamless)
    check(arbiter.tracker?.stage == 3, "rebased counters: no false progress")
    // tribe.16: the new device's handshake response (92 B) is not data: stage and episode stay ...
    _ = arbiter.tick(s(700, 92, 1_700_000_000, 23), pathSatisfied: true, policy: seamless)
    check(arbiter.tracker?.stage == 3 && arbiter.budget.episodeUsed == 3, "new device's handshake alone is not progress")
    // ... its first data bytes (past the soft restart's echo window) are.
    _ = arbiter.tick(s(750, 1092, 1_700_000_000, 24), pathSatisfied: true, policy: seamless)
    check(arbiter.tracker?.stage == 0 && arbiter.budget.episodeUsed == 0, "new device's data = progress, episode re-armed")
    check(arbiter.requestSoftRestart(s(800, 40, 1_700_000_000, 40), pathSatisfied: true) == .performed, "re-armed after progress (cooldown elapsed)")
}
do {
    // Soft restart after the counters reset: stage and backoff survive the rebase.
    var t = TribeStallTracker(first: s(0, 0, 100, 0))
    for i in 1...14 { _ = t.observe(s(UInt64(i * 5000), 0, 100, Double(i)), pathSatisfied: true, policy: seamless, persistent: true) { _ in true } }
    check(t.stage == 3 && t.persistentSteps == 1, "fresh port and soft restart done")
    t.rebaseCounters(s(0, 0, 0, 15))
    check(t.observe(s(100, 0, 0, 16), pathSatisfied: true, policy: seamless, persistent: true) { _ in true } == .none && t.stage == 3,
          "rebase keeps the stage (a counter drop is not progress)")
}
do {
    // Budget: rebase on a counter drop; resume re-arms the episode (review note on tribe.7).
    var budget = TribeRecoveryBudget()
    budget.observe(s(100000, 90000, 100, 0))
    check(budget.request(at: 1, kind: .freshPort) == nil, "fresh port")
    budget.observe(s(10, 0, 0, 2))
    check(budget.episodeUsed == 2, "counter drop alone does not re-arm")
    budget.observe(s(20, 5, 0, 3))
    check(budget.episodeUsed == 2, "tribe.22: bytes on a device without a completed handshake are not data")
    budget.observe(s(400, 300, 103, 4))
    check(budget.episodeUsed == 0, "the first data of the new device (after its handshake) re-arms the episode")
    check(budget.request(at: 20, kind: .freshPort) == nil, "fresh port after re-arm (cooldown elapsed)")
    budget.resetEpisode()
    check(budget.request(at: 40, kind: .freshPort) == nil, "resume re-arms the episode: fresh port permitted again (cooldown elapsed)")
    check(budget.request(at: 41, kind: .softRestart, persistent: true) == nil, "persistent step ignores the episode")
    var paced = TribeRecoveryBudget(jitter: 0)
    check(paced.request(at: 0, kind: .softRestart, persistent: true) == nil, "persistent soft restart")
    check(paced.request(at: 5, kind: .softRestart, persistent: true) == .cooldown, "same-kind cooldown applies to persistent steps")
    check(paced.request(at: 8, kind: .softRestart, persistent: true) == nil, "after the cooldown")
}
do {
    var arbiter = TribeRecoveryArbiter()
    let run = runPersistent(rate: 1000, horizon: 20).arbiter
    arbiter = run
    check(arbiter.budget.freshPortSpent, "episode spent")
    arbiter.noteBackendResumed()
    check(arbiter.tracker == nil && arbiter.budget.episodeUsed == 0, "resume: fresh tracker, episode re-armed")
    _ = arbiter.tick(s(0, 0, 0, 30), pathSatisfied: true, policy: seamless)
    var bootstrap: [TribeWatchdogOutcome] = []
    for i in 31...60 { let o = arbiter.tick(s(UInt64((i - 30) * 1000), 0, 0, Double(i)), pathSatisfied: true, policy: seamless); if o != .none { bootstrap.append(o) } }
    check(bootstrap.first == .perform(.rebindPort), "bootstrap fresh port permitted after resume: \(bootstrap)")
}
check(TribeSoftRestartResult.performed.responsePayload == ["soft_restart": "performed"], "soft restart payload")
check(TribeSoftRestartResult.budget(.episode).responsePayload == ["soft_restart": "denied", "reason": "budget"], "soft restart budget payload")
check(TribeSoftRestartResult.notStarted.responsePayload == ["soft_restart": "denied", "reason": "not_started"], "soft restart not started payload")
check(TribeSoftRestartResult.offline.responsePayload == ["soft_restart": "denied", "reason": "offline"], "soft restart offline payload")
check(TribeSoftRestartResult.failed.responsePayload == ["soft_restart": "denied", "reason": "failed"], "soft restart failure payload")

// BEGIN B1 REPLAY (uses only the API of tribe.15 too: the same section runs against the old file)
// tribe.16, device round 24.11, case B1 (iPhone Air, 5.1.111 / 141, AmneziaWG node 12, LTE -> Wi-Fi):
// at the roam the path changes; from then on every new local port (and every new device) gets about
// one second of data back, then nothing, while the phone keeps sending (1.5 KB/s: the ladder saw 4 KB
// of demand within 4-5 s of each burst) and handshakes keep completing (every 12 s: 92 B in, 422 B
// out). Field counters over the 493 s until the app's failover: roam_fresh_ports 1, stall_rebinds 17,
// soft_restarts 0, stall_persistent 0, recovery_denied 0 -> 15.
struct PathReplay {
    var steps: [(at: Double, action: TribeStallAction)] = []
    var denials = 0
    var freshPorts: Int { steps.filter { $0.action == .rebindPort }.count }
    var softRestarts: [Double] { steps.filter { $0.action == .softRestart }.map { $0.at } }
}
/// 30 s of healthy LTE, the roam fresh port at 0 s, then `horizon` seconds of the new path:
/// `rx(t, s)` = data bytes back in second `t` after the roam, `s` seconds after the last new port or device.
func replayRoam(horizon: Int, demand: UInt64 = 1500, handshakeEvery: Int = 12,
                rx rxAt: (Int, Int) -> UInt64) -> PathReplay {
    var arbiter = TribeRecoveryArbiter(jitter: 2)
    var out = PathReplay()
    var tx: UInt64 = 0, rx: UInt64 = 0
    var hs: Int64 = 1_800_000_000
    var newPortAt = 0
    var deviceHandshakeDue = false
    for t in -30...horizon {
        tx += demand
        if deviceHandshakeDue || (t % handshakeEvery == 0 && hs > 0) {
            deviceHandshakeDue = false
            tx += 422; rx += 92; hs = 1_800_000_000 + Int64(t + 30)
        }
        rx += t < 0 ? 20_000 : rxAt(t, t - newPortAt)
        let sample = s(tx, rx, hs, Double(t))
        if t == 0 { arbiter.noteRoamRebind(sample, freshPort: true); newPortAt = 0; continue }
        switch arbiter.tick(sample, pathSatisfied: true, policy: seamless) {
        case .perform(let action):
            out.steps.append((Double(t), action))
            newPortAt = t
            if action == .softRestart {
                tx = 0; rx = 0; hs = 0; deviceHandshakeDue = true
                arbiter.rebaseAfterBackendRestart(s(tx, rx, hs, Double(t)))
            }
        case .denied:
            out.denials += 1
        case .none:
            break
        }
    }
    return out
}
func describe(_ r: PathReplay) -> String {
    "fresh_ports=\(r.freshPorts) soft_restarts=\(r.softRestarts.count) denied_ticks=\(r.denials) steps=\(r.steps.map { "\($0.action.logName)@+\(Int($0.at))s" }.joined(separator: ","))"
}
do {
    // B1: one second of echo after every new port, then silence, for 493 s (until the field failover).
    let b1 = replayRoam(horizon: 493) { _, sincePort in sincePort == 1 ? 20_000 : 0 }
    print("  B1 replay (493 s): \(describe(b1))")
    check(b1.softRestarts.first.map { $0 <= 20 } ?? false, "B1: the engine restart comes within 20 s of the roam: \(describe(b1))")
    check(b1.steps.first?.action == .softRestart, "B1: the first ladder step after the roam fresh port is the engine restart, not another port: \(describe(b1))")
    check(b1.freshPorts <= 3, "B1: no fresh-port loop (field: 17): \(describe(b1))")
    // Healthy roam: data resumes after the roam fresh port and lasts. Nothing is restarted.
    let healthy = replayRoam(horizon: 600) { _, _ in 20_000 }
    print("  healthy roam (600 s): \(describe(healthy))")
    check(healthy.steps.isEmpty && healthy.denials == 0, "healthy roam: no step at all: \(describe(healthy))")
    // Slow but working: little data with long gaps under 1.5 KB/s of demand (500 B every 7 s, 2 KB every
    // 13 s; a gap of 14 s or more under 8 KB of demand is a stall for tribe.15 as well). Fresh ports
    // within the rolling cap (as tribe.15), never an engine restart.
    for (gap, bytes) in [(7, UInt64(500)), (13, UInt64(2_000))] {
        let slow = replayRoam(horizon: 1200) { t, _ in t % gap == 0 && t > 0 ? bytes : 0 }
        // steps in every rolling 120 s window (each step opens one)
        var perWindow: [Int] = []
        for step in slow.steps {
            let start: Double = step.at
            perWindow.append(slow.steps.filter { (other: (at: Double, action: TribeStallAction)) -> Bool in other.at >= start && other.at < start + 120 }.count)
        }
        print("  slow path every \(gap) s (1200 s): \(describe(slow).prefix(160)) max_steps_per_120s=\(perWindow.max() ?? 0)")
        check(slow.softRestarts.isEmpty, "slow path (data every \(gap) s): no engine restart: \(describe(slow))")
        check(perWindow.allSatisfy { $0 <= TribeRecoveryBudget.rollingCap }, "slow path: within the rolling cap: \(perWindow)")
    }
}
// END B1 REPLAY

// tribe.17 (review of tribe.16): the session's own service traffic, computed from its configuration by
// the function the provider uses (WGConfig.serviceTraffic). The fleet's AmneziaWG 3.1 bundle at its
// maxima (tribe-backend generate_awg_params defaults: Jc 4..6, Jmin 10, Jmax 50, S1=S2=S3=S4 12..64,
// I1 = the fake DNS packet, ContentPaddingAddition 10-100, RandomTrailers off, PersistentKeepalive 25)
// and the review's heavy-junk example (Jc 4, Jmin 800, Jmax 801, S1 86, S2 57, S4 256).
let fleetI1 = "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>"
let fleetTraffic = TribeServiceTraffic.fromConfig(jc: "6", jmax: "50", s1: "64", s4: "64", specialJunk: [fleetI1, nil, nil, nil, nil],
                                                  contentPaddingAddition: "10-100", randomTrailers: "off", mtu: "1280", persistentKeepalive: "25")
let heavyTraffic = TribeServiceTraffic.fromConfig(jc: "4", jmax: "801", s1: "86", s4: "256", specialJunk: [nil, nil, nil, nil, nil],
                                                  contentPaddingAddition: nil, randomTrailers: nil, mtu: "1280", persistentKeepalive: "25")
check(TribeServiceTraffic.specialJunkLength(fleetI1) == 44, "fleet I1 = 2 random + 42 fixed bytes: \(String(describing: TribeServiceTraffic.specialJunkLength(fleetI1)))")
check(fleetTraffic == TribeServiceTraffic(handshakeTxBytes: 44 + 6 * 50 + 64 + 148 + 196, keepaliveTxBytes: 64 + 32 + 100, keepaliveIntervalSeconds: 25),
      "fleet maxima: keepalive 196 B, handshake 752 B: \(fleetTraffic)")
check(heavyTraffic == TribeServiceTraffic(handshakeTxBytes: 4 * 801 + 86 + 148 + 288, keepaliveTxBytes: 256 + 32, keepaliveIntervalSeconds: 25),
      "heavy junk: keepalive 288 B, handshake 3726 B: \(heavyTraffic)")
check(TribeServiceTraffic.specialJunkLength("<b 0xabcd><t><rc 7><rd 3><dz 2><d><ds>") == 2 + 4 + 7 + 3 + 2, "every tag of the engine")
check(TribeServiceTraffic.specialJunkLength("<x 5>") == nil, "unknown tag")
check(TribeServiceTraffic.fromConfig(jc: nil, jmax: nil, s1: nil, s4: nil, specialJunk: ["<x 5>"], contentPaddingAddition: nil,
                                     randomTrailers: "on", mtu: "1400", persistentKeepalive: nil).handshakeTxBytes
      == UInt64(1400 + 1500 + 1500), "unknown spec = one MTU; with random trailers the initiation and the keepalive stay below the UDP window (1500 here)")
func sessionPolicy(_ traffic: TribeServiceTraffic) -> TribeRoamingPolicy {
    var policy = seamless
    policy.serviceTraffic = traffic
    return policy
}

// BEGIN REVIEW REPLAYS (only the API of tribe.16 / 40f74845a besides sessionPolicy: run against both files)
struct IdleSession { let name: String; let keepalive: UInt64; let initiation: UInt64; let policy: TribeRoamingPolicy }
/// A healthy idle tunnel as amneziawg-go counts it: a keepalive every 25 s, a re-key every 125 s (its
/// initiation with junk + the confirming keepalive out, the 92-byte response in), nothing else. `repaired`:
/// it starts right after a soft restart (stage 3, counters rebased), the review's table.
func idleReplay(_ session: IdleSession, seconds: Int, repaired: Bool) -> [(Int, TribeWatchdogOutcome)] {
    var arbiter = TribeRecoveryArbiter(jitter: 2)
    var tx: UInt64 = 0, rx: UInt64 = 50_000
    var hs: Int64 = 1_800_000_000
    var acted: [(Int, TribeWatchdogOutcome)] = []
    _ = arbiter.tick(s(tx, rx, hs, 0), pathSatisfied: true, policy: session.policy)
    if repaired {
        check(arbiter.requestSoftRestart(s(tx, rx, hs, 0), pathSatisfied: true) == .performed, "\(session.name): the repair")
        tx = 0; rx = 0; hs = 0
        arbiter.rebaseAfterBackendRestart(s(tx, rx, hs, 0))
    }
    for t in 1...seconds {
        if t == 1 || t % 125 == 1 { tx += session.initiation + session.keepalive; rx += 92; hs = 1_800_000_000 + Int64(t) }
        if t % 25 == 0 { tx += session.keepalive }
        let o = arbiter.tick(s(tx, rx, hs, Double(t)), pathSatisfied: true, policy: session.policy)
        if o != .none { acted.append((t, o)) }
    }
    if repaired { check(arbiter.tracker?.stage == 0, "\(session.name): a repaired tunnel that sits idle is back at stage 0: \(String(describing: arbiter.tracker?.stage))") }
    return acted
}
do {
    let sessions = [
        IdleSession(name: "plain (review table)", keepalive: 32, initiation: 148, policy: seamless),
        IdleSession(name: "fleet maxima", keepalive: 196, initiation: 556, policy: sessionPolicy(fleetTraffic)),
        IdleSession(name: "heavy junk (review)", keepalive: 288, initiation: 3434, policy: sessionPolicy(heavyTraffic)),
    ]
    for session in sessions {
        let repaired = idleReplay(session, seconds: 3600, repaired: true)
        print("  F1 idle after a repair, \(session.name), 1 h: \(repaired.isEmpty ? "no step" : "\(repaired.prefix(3))")")
        check(repaired.isEmpty, "F1: \(session.name): an idle tunnel after a repair takes no step in 1 h: \(repaired.prefix(3))")
        let fresh = idleReplay(session, seconds: 7200, repaired: false)
        print("  F2 idle from stage 0, \(session.name), 2 h: \(fresh.isEmpty ? "no step" : "\(fresh.prefix(3))")")
        check(fresh.isEmpty, "F2: \(session.name): an idle healthy tunnel takes no step in 2 h: \(fresh.prefix(3))")
    }
}
do {
    // F3, the review's sequence: last data at 0, 1536 B/s out, the ladder repairs (fresh port 4, soft
    // restart 14, handshakes 15 and 30, stage-3 fresh port 44); the repair works: 5120 B/s from 45 s. At the
    // app's probes (12, 24, 36, 48) the extension must not report a quiet path once data is coming in.
    var arbiter = TribeRecoveryArbiter(jitter: 2)
    var tx: UInt64 = 0, rx: UInt64 = 50_000
    var hs: Int64 = 1_800_000_000
    var steps: [(Int, TribeStallAction)] = []
    var reported: [Int: Int64] = [:]
    for t in 0...70 {
        tx += 1536
        if t == 15 || t == 30 { tx += 180; rx += 92; hs = 1_800_000_000 + Int64(t) }
        if t >= 45 { rx += 5120 }
        if case .perform(let a) = arbiter.tick(s(tx, rx, hs, Double(t)), pathSatisfied: true, policy: seamless) {
            steps.append((t, a))
            if a == .softRestart { tx = 0; rx = 0; hs = 0; arbiter.rebaseAfterBackendRestart(s(tx, rx, hs, Double(t))) }
        }
        reported[t] = arbiter.dataQuietSeconds(at: Double(t))
    }
    print("  F3 recovered inside the echo window: steps=\(steps.map { "\($0.1.logName)@\($0.0)" }) reported at 12/24/36/44/48/56: \([12, 24, 36, 44, 48, 56].map { reported[$0] ?? -9 })")
    check(steps.map { $0.0 } == [4, 14, 44], "F3: the review's repair sequence: \(steps)")
    check((reported[44] ?? 0) >= 40, "F3: stalled before the data returns: \(String(describing: reported[44]))")
    check(reported[48] == 0 && reported[56] == 0, "F3: data coming in (echo window or proven) = not reported: \(String(describing: reported[48])) \(String(describing: reported[56]))")
}
do {
    // F4: a stalled path, then 300 s with no sample (the extension suspended while the system is awake),
    // then one tick: no step, no verdict; the next verdict counts only what was observed after the gap.
    var arbiter = TribeRecoveryArbiter(jitter: 2)
    var tx: UInt64 = 0
    let rx: UInt64 = 50_000
    var acted: [(Int, TribeWatchdogOutcome)] = []
    var times = Array(0...6)
    times.append(contentsOf: 306...330)
    var reported: [Int: Int64] = [:]
    for t in times {
        tx += t <= 6 ? 1500 : 300 * 1500 / 25 // the gap's bytes arrive with its first sample
        let o = arbiter.tick(s(tx, rx, 100, Double(t)), pathSatisfied: true, policy: seamless)
        if o != .none && t >= 306 { acted.append((t, o)) }
        reported[t] = arbiter.dataQuietSeconds(at: Double(t))
    }
    print("  F4 300 s gap then ticks: first action after the gap \(acted.first.map { "\($0)" } ?? "none") reported at 306/309/310/330: \([306, 309, 310, 330].map { reported[$0] ?? -9 })")
    check(!acted.contains { $0.0 < 310 }, "F4: no step within the first observation window after the gap: \(acted.prefix(2))")
    check(reported[306] == 0, "F4: no verdict on the first tick after the gap: \(String(describing: reported[306]))")
    check((20...24).contains(reported[330] ?? -9), "F4: the stall is detected again and counts only what was observed after the gap: \(String(describing: reported[330]))")
}
// END REVIEW REPLAYS

// BEGIN REVIEW 2 REPLAYS (the second review's tables; only the API of tribe.17 / 2e641743d: run against both)
func sessionTraffic(_ jc: String, _ jmax: String, _ s: String, cpa: String?, rt: String?) -> TribeServiceTraffic {
    TribeServiceTraffic.fromConfig(jc: jc, jmax: jmax, s1: s, s4: s, specialJunk: [nil, nil, nil, nil, nil],
                                   contentPaddingAddition: cpa, randomTrailers: rt, mtu: "1280", persistentKeepalive: "25")
}
/// Feeds per-second (tx, rx, handshake moved) after 10 s of healthy traffic; returns the ladder's actions.
func sessionReplay(_ policy: TribeRoamingPolicy, _ seconds: [(tx: UInt64, rx: UInt64, hs: Bool)]) -> [(Int, TribeWatchdogOutcome)] {
    var arbiter = TribeRecoveryArbiter(jitter: 2)
    var tx: UInt64 = 0, rx: UInt64 = 0
    var hs: Int64 = 1_800_000_000
    var acted: [(Int, TribeWatchdogOutcome)] = []
    for t in -10...0 { tx += 2000; rx += 2000; _ = arbiter.tick(s(tx, rx, hs, Double(t)), pathSatisfied: true, policy: policy) }
    for (i, sec) in seconds.enumerated() {
        tx += sec.tx; rx += sec.rx
        if sec.hs { hs += 120 }
        let o = arbiter.tick(s(tx, rx, hs, Double(i + 1)), pathSatisfied: true, policy: policy)
        if o != .none { acted.append((i + 1, o)) }
    }
    return acted
}
do {
    // G2: ContentPaddingAddition 64, S 12: one 1280-byte packet out a second (1324 B), its TCP ACK in
    // (52 + 64 + 32 = 148 B), the handshake time unchanged: a working upload.
    let g2 = sessionReplay(sessionPolicy(sessionTraffic("4", "50", "12", cpa: "64", rt: "0")),
                           Array(repeating: (tx: 1324, rx: 148, hs: false), count: 60))
    print("  G2 upload acked by 148-byte ACKs, 60 s: \(g2.isEmpty ? "no step" : "\(g2.prefix(2))")")
    check(g2.isEmpty, "G2: a 148-byte ACK a second is data: no step: \(g2.prefix(2))")
    // G3: RandomTrailers "1" (what our builder writes), no content padding: a re-key at 1 (4 junk of 20 B,
    // a 600-byte initiation, a 1100-byte confirmation), then only keepalives of 1100 B every 25 s.
    var g3seconds: [(tx: UInt64, rx: UInt64, hs: Bool)] = []
    for t in 1...300 { g3seconds.append(t == 1 ? (tx: 1780, rx: 92, hs: true) : (tx: t % 25 == 0 ? 1100 : 0, rx: 0, hs: false)) }
    let g3 = sessionReplay(sessionPolicy(sessionTraffic("4", "50", "12", cpa: nil, rt: "1")), g3seconds)
    print("  G3 trailers \"1\", idle with 1100-byte keepalives, 300 s: \(g3.isEmpty ? "no step" : "\(g3.prefix(2))")")
    check(g3.isEmpty, "G3: keepalives grown by trailers are service traffic: no step: \(g3.prefix(2))")
    // G4: heavy junk; a re-key whose initiation (3434 B) leaves in second 1 next to 1000 B of user traffic,
    // its response arrives in second 2 (with the 288-byte confirmation); 100 B/s of user traffic; the
    // application answers in second 5.
    let heavy = sessionTraffic("4", "801", "86", cpa: nil, rt: nil)
    let g4 = sessionReplay(sessionPolicy(TribeServiceTraffic(handshakeTxBytes: heavy.handshakeTxBytes, keepaliveTxBytes: 288, keepaliveIntervalSeconds: 25)),
                           [(tx: 1000 + 3434, rx: 0, hs: false), (tx: 100 + 288, rx: 92, hs: true), (tx: 100, rx: 0, hs: false),
                            (tx: 100, rx: 0, hs: false), (tx: 100, rx: 1000, hs: false)])
    print("  G4 initiation and response in different samples: \(g4.isEmpty ? "no step" : "\(g4.prefix(2))")")
    check(g4.isEmpty, "G4: 1300 B of user traffic is no stall: \(g4.prefix(2))")
    // ... and with the response 5 s late (a retry window): still nothing before it.
    let g4late = sessionReplay(sessionPolicy(TribeServiceTraffic(handshakeTxBytes: heavy.handshakeTxBytes, keepaliveTxBytes: 288, keepaliveIntervalSeconds: 25)),
                               [(tx: 1000 + 3434, rx: 0, hs: false), (tx: 100, rx: 0, hs: false), (tx: 100, rx: 0, hs: false), (tx: 100, rx: 0, hs: false),
                                (tx: 100, rx: 0, hs: false), (tx: 100 + 288, rx: 92, hs: true), (tx: 100, rx: 1000, hs: false)])
    print("  G4 response 5 s late: \(g4late.isEmpty ? "no step" : "\(g4late.prefix(2))")")
    check(g4late.isEmpty, "G4: an initiation waiting for its response is not demand: \(g4late.prefix(2))")
}
// END REVIEW 2 REPLAYS

// BEGIN AIR-D REPLAYS (device round air-D, 24-25.11; only the API of tribe.18 / 2a705d9c7: run against both files)
// The round's numbers: Германия 1 (AWG, fleet bundle) on Wi-Fi; Wi-Fi off -> LTE, on which AmneziaWG passed NO data and
// completed no handshake that night; Wi-Fi back after 46 / 48 / 61 s (runs 3-5). Field facts the model keeps: on the dead
// LTE the ladder soft-restarted (the new device then has no keypair: only its unanswered initiations go out, 556 B every
// 5 s); after the Wi-Fi return a device started BEFORE it never recovered in place (3 of 3 runs: roam_fresh_ports +1,
// soft_restarts +0, no data), while a device started on the Wi-Fi handshakes within ~1 s and carries data (every prep:
// connected in 2 s). User/app demand 1500 B/s while a keypair can send.
struct AirDRun { var steps: [(at: Int, action: TribeStallAction)] = []; var dataAt: Int?; var reported: [Int: Int64] = [:] }
func airDReplay(backAt: Int, wifiWorks: Bool = true, horizon: Int = 130) -> AirDRun {
    let fleet = TribeServiceTraffic.fromConfig(jc: "6", jmax: "50", s1: "64", s4: "64", specialJunk: ["<r 44>", nil, nil, nil, nil],
                                               contentPaddingAddition: "10-100", randomTrailers: "0", mtu: "1280", persistentKeepalive: "25")
    let policy = sessionPolicy(fleet)
    var arbiter = TribeRecoveryArbiter(jitter: 2)
    var tx: UInt64 = 0, rx: UInt64 = 0
    var hs: Int64 = 1_800_000_000
    var keypair = true          // the current device can send (its handshake is done)
    var deviceOnWifi = false    // the current device was started after the Wi-Fi return
    var handshakeDue: Int?      // a device started on a working network completes its handshake then
    var run = AirDRun()
    for t in -20...horizon {
        let pathWorks = t < 0 || (t >= backAt && wifiWorks && deviceOnWifi)
        if let due = handshakeDue, t >= due {
            handshakeDue = nil; keypair = true; tx += fleet.handshakeTxBytes; rx += 92; hs = 1_800_000_000 + Int64(t + 20)
        }
        if keypair { tx += 1500 } else if t % 5 == 0 { tx += 556 }
        if pathWorks && keypair { rx += 20_000; if t >= backAt && run.dataAt == nil { run.dataAt = t } }
        var sample = s(tx, rx, hs, Double(t))
        // A new device, as the adapter makes one (restartBackendInPlace: counters from zero, no keypair yet).
        func newDevice() {
            tx = 0; rx = 0; hs = 0; keypair = false
            deviceOnWifi = t >= backAt
            arbiter.rebaseAfterBackendRestart(s(0, 0, 0, Double(t)))
            if deviceOnWifi && wifiWorks { handshakeDue = t + 1 }
            sample = s(0, 0, 0, Double(t))
        }
        // tribe.22: the roam's step is that new device (tribe.19-21: a fresh port on the old one, then K2's restart).
        if t == 0 || t == backAt { newDevice(); arbiter.noteRoamRebind(sample, freshPort: true) }
        if case .perform(let a) = arbiter.tick(sample, pathSatisfied: true, policy: policy) {
            if t >= 0 { run.steps.append((t, a)) }
            if TribeRoaming.socketOps(for: a) == [.restartBackend] { newDevice() }
        }
        run.reported[t] = arbiter.dataQuietSeconds(at: Double(t))
    }
    return run
}
do {
    for back in [46, 48, 61] {
        let r = airDReplay(backAt: back)
        let after = r.steps.filter { $0.at >= back }
        let reported = stride(from: back + 4, through: back + 40, by: 4).map { r.reported[$0] ?? -9 }
        print("  air-D Wi-Fi back at \(back) s: on LTE \(r.steps.filter { $0.at < back }.map { "\($0.action.logName)@\($0.at)s" }), after it \(after.map { "\($0.action.logName)@+\($0.at - back)s" }) data at \(r.dataAt.map { "+\($0 - back)s" } ?? "never") data_stall_s at +4..+40 s: \(reported)")
        check(after.isEmpty, "air-D back at \(back): the roam is the new device, no further step: \(after)")
        check(r.dataAt.map { $0 - back <= 2 } ?? false, "air-D back at \(back): data within 2 s of the Wi-Fi return: \(String(describing: r.dataAt))")
        check(reported.allSatisfy { $0 < 45 }, "air-D back at \(back): the extension never reports 45 s of stall on the Wi-Fi: \(reported)")
    }
    // The server really dead on the new network: the ladder goes on, the verdict counts from the roam (not from LTE).
    let dead = airDReplay(backAt: 46, wifiWorks: false, horizon: 160)
    let firstReach = (46...160).first { (dead.reported[$0] ?? 0) >= 45 }
    print("  air-D dead on the Wi-Fi too: steps after the return \(dead.steps.filter { $0.at >= 46 }.map { "\($0.action.logName)@+\($0.at - 46)s" }) data_stall_s >= 45 from \(firstReach.map { "+\($0 - 46)s" } ?? "never")")
    check(firstReach.map { $0 - 46 >= 45 && $0 - 46 <= 60 } ?? false, "air-D dead: the verdict reaches 45 s 45-60 s after the return (counted on the Wi-Fi): \(String(describing: firstReach))")
}
do {
    // (c) Wi-Fi <-> LTE flapping every 20 / 25 / 30 s on a path that passes nothing: every roam may ask for its one soft
    // restart, never more than the rolling cap (4) in any 120 s, never two from one roam.
    for period in [20, 25, 30] {
        var arbiter = TribeRecoveryArbiter(jitter: 2)
        var restarts: [Int] = []
        var roams: [Int] = []
        for t in 1...600 {
            let sample = s(UInt64(t * 1500), 5000, 100, Double(t))
            if t % period == 0 { arbiter.noteRoamRebind(sample, freshPort: true); roams.append(t) }
            if case .perform(.softRestart) = arbiter.tick(sample, pathSatisfied: true, policy: seamless) { restarts.append(t) }
        }
        let window = restarts.map { first in restarts.filter { $0 >= first && $0 < first + 120 }.count }.max() ?? 0
        let perRoam = roams.map { r in restarts.filter { $0 >= r && $0 < r + period }.count }.max() ?? 0
        print("  (c) flapping every \(period) s, dead path, 10 min: \(restarts.count) soft restarts, max \(window) in 120 s, max \(perRoam) per roam interval")
        // tribe.22: the roams are new devices themselves; the arbiter's own restarts stay inside the ladder's cap.
        check(window <= TribeRecoveryBudget.rollingCap && perRoam <= 2, "(c) flapping every \(period) s stays inside the cap: \(restarts)")
    }
}
// END AIR-D REPLAYS

// BEGIN REVIEW 3 REPLAYS (review of tribe.19; only the API of tribe.19 / 28cd57c32: run against both files)
/// Roams every `every` s for `horizon` s with the fleet session: `demand` B/s of user traffic, handshakes complete every
/// 15 s (a new device's 1 s after it starts), `data(t)` = inbound data bytes in second t.
struct RoamSeries { var steps: [(at: Int, action: TribeStallAction)] = []; var reported: [Int: Int64] = [:] }
func roamSeries(every: Int, horizon: Int, demand: (Int) -> UInt64, data: (Int) -> UInt64, rekeyEvery: Int = 15) -> RoamSeries {
    let fleet = TribeServiceTraffic.fromConfig(jc: "6", jmax: "50", s1: "64", s4: "64", specialJunk: ["<r 44>", nil, nil, nil, nil],
                                               contentPaddingAddition: "10-100", randomTrailers: "0", mtu: "1280", persistentKeepalive: "25")
    let policy = sessionPolicy(fleet)
    var arbiter = TribeRecoveryArbiter(jitter: 2)
    var tx: UInt64 = 0, rx: UInt64 = 0
    var hs: Int64 = 1_800_000_000
    var nextHandshake = 1
    var out = RoamSeries()
    for t in -10...horizon {
        tx += demand(t)
        if t % 25 == 0 { tx += fleet.keepaliveTxBytes }
        if t >= nextHandshake { tx += fleet.handshakeTxBytes; rx += 92; hs = 1_800_000_000 + Int64(t + 10); nextHandshake = t + rekeyEvery }
        rx += t < 0 ? 5000 : data(t)
        let sample = s(tx, rx, hs, Double(t))
        if t > 0 && t % every == 0 { arbiter.noteRoamRebind(sample, freshPort: true) }
        if case .perform(let a) = arbiter.tick(sample, pathSatisfied: true, policy: policy) {
            out.steps.append((t, a))
            if a == .softRestart { tx = 0; rx = 0; hs = 0; arbiter.rebaseAfterBackendRestart(s(0, 0, 0, Double(t))); nextHandshake = t + 1 }
        }
        out.reported[t] = arbiter.dataQuietSeconds(at: Double(t))
    }
    return out
}
do {
    // L1: roams every 20 s, 1500 B/s of user traffic, only handshakes come back: the verdict must reach 45 s
    // (the app fails over at its next failed probe) - no later than ~165 s.
    let l1 = roamSeries(every: 20, horizon: 600, demand: { _ in 1500 }, data: { _ in 0 })
    let reach = (1...600).first { (l1.reported[$0] ?? 0) >= 45 }
    // the first roam is at 20 s: the series bound is 140 s, the verdict counts from there
    print("  L1 roams every 20 s under demand, no data: verdict >= 45 s first at \(reach.map { "\($0) s (\($0 - 20) s after the first roam)" } ?? "never")")
    check(reach.map { $0 - 20 <= 168 } ?? false, "L1: the verdict reaches 45 s by ~165 s after the first roam: \(String(describing: reach))")
    // L2: an idle healthy phone roaming every 20 s (keepalives, re-keys every 120 s, no user traffic): at most one
    // proof restart per 60 s; a real stall at 300 s (1500 B/s unanswered) is repaired on the ladder's times.
    let idle = roamSeries(every: 20, horizon: 290, demand: { _ in 0 }, data: { _ in 0 }, rekeyEvery: 120)
    let restarts = idle.steps.filter { $0.action == .softRestart }.map { $0.at }
    let spacing = zip(restarts.dropFirst(), restarts).map { $0 - $1 }.min() ?? 999
    print("  L2 idle roams every 20 s, 290 s: soft restarts at \(restarts), min spacing \(spacing) s")
    check(restarts.isEmpty && spacing >= 60, "L2 (tribe.22): no restart of the arbiter's own on an idle healthy session: \(restarts)")
    let stall = roamSeries(every: 20, horizon: 400, demand: { t in t >= 300 ? 1500 : 0 }, data: { _ in 0 }, rekeyEvery: 120)
    let repair = stall.steps.filter { $0.at >= 300 }
    print("  L2 then a real stall at 300 s: steps \(repair.map { "\($0.action.logName)@\($0.at)" })")
    check(repair.first.map { $0.at <= 320 } ?? false, "L2: the real stall is repaired within ~20 s: \(repair)")
}
// END REVIEW 3 REPLAYS

// tribe.17: B1 with the fleet's and the heavy-junk sessions (their handshakes and keepalives in the
// world, their service traffic in the policy): still the engine restart about 15 s after the roam.
do {
    for (name, traffic) in [("fleet", fleetTraffic), ("heavy junk", heavyTraffic)] {
        var arbiter = TribeRecoveryArbiter(jitter: 2)
        var tx: UInt64 = 0, rx: UInt64 = 0
        var hs: Int64 = 1_800_000_000
        var newPortAt = 0
        var steps: [(Int, TribeStallAction)] = []
        for t in -30...120 {
            tx += 1500
            if t % 25 == 0 { tx += traffic.keepaliveTxBytes }
            if t % 12 == 0 { tx += traffic.handshakeTxBytes; rx += 92; hs = 1_800_000_000 + Int64(t + 30) }
            rx += t < 0 ? 20_000 : (t - newPortAt == 1 ? 20_000 : 0)
            let sample = s(tx, rx, hs, Double(t))
            if t == 0 { arbiter.noteRoamRebind(sample, freshPort: true); continue }
            if case .perform(let a) = arbiter.tick(sample, pathSatisfied: true, policy: sessionPolicy(traffic)) {
                steps.append((t, a)); newPortAt = t
                if a == .softRestart { tx = 0; rx = 0; hs = 0; arbiter.rebaseAfterBackendRestart(s(0, 0, 0, Double(t))) }
            }
        }
        print("  B1 replay, \(name) session: \(steps.map { "\($0.1.logName)@+\($0.0)s" })")
        check(steps.first.map { $0.1 == .softRestart && $0.0 <= 20 } ?? false, "B1 with the \(name) session: engine restart within 20 s: \(steps)")
    }
}
// tribe.18 (G2): a handshake only by its time moving - a 148-byte growth with the time unchanged is data
// (a padded TCP ACK is 148 B too); tribe.17 took it for a server's initiation.
check(TribeDataFlow.dataBytes(rxDelta: 148, handshakeChanged: false) == 148 && TribeDataFlow.dataBytes(rxDelta: 148, handshakeChanged: true) == 0,
      "148 B is data unless the handshake time moved")
// tribe.18 (G3): RandomTrailers as the engine reads it (PacketTunnelSettingsGenerator uapiBool).
check(["on", "1", "true", "t", "yes", " TRUE ", "Yes"].allSatisfy { TribeServiceTraffic.engineBool($0) }
      && !["off", "0", "false", "", "2", "enabled"].contains { TribeServiceTraffic.engineBool($0) } && !TribeServiceTraffic.engineBool(nil),
      "the engine's spellings of on")

// tribe.16: the extension's reading for the app (data_quiet_s): seconds since data last PROVED the
// path; the echo after a step does not refresh it; unknown without a recent sample.
do {
    var arbiter = TribeRecoveryArbiter(jitter: 2)
    check(arbiter.dataQuietSeconds(at: 0) == -1, "no sample yet: unknown")
    var tx: UInt64 = 0, rx: UInt64 = 0
    var quiet: [Int: Int64] = [:]
    for t in 1...60 {
        tx += 1500
        if t <= 10 || t == 12 || t >= 40 { rx += 5000 } // data, the roam at 11 s, its echo at 12 s, data again from 40 s
        let sample = s(tx, rx, 100, Double(t))
        if t == 11 { arbiter.noteRoamRebind(sample, freshPort: true) }
        _ = arbiter.tick(sample, pathSatisfied: true, policy: seamless)
        quiet[t] = arbiter.dataQuietSeconds(at: Double(t))
    }
    check(quiet[10] == 0, "data flowing: 0 s: \(String(describing: quiet[10]))")
    // tribe.17: reported only while stalled now - 0 while the echo arrives (12 s), and once stalled again
    // counted from the last PROOF (10 s), not from the echo.
    // tribe.19 (K1): counted from the roam at 11 s (another network), not from the last proof at 10 s.
    check(quiet[12] == 0 && quiet[20] == 9, "the echo at 12 s does not refresh it: \(String(describing: quiet[12])) \(String(describing: quiet[20]))")
    check(quiet[39] == 28 && quiet[40] == 0, "data 29 s after the roam proves the path again: \(String(describing: quiet[39])) \(String(describing: quiet[40]))")
    check(arbiter.dataQuietSeconds(at: 60 + TribeRecoveryArbiter.quietSampleMaxAgeSeconds + 1) == -1, "stale samples: unknown")
    var counters = TribeRoamingCounters()
    counters.dataQuietSeconds = 7
    check(counters.asDictionary["data_quiet_s"] == nil && !counters.summary.contains("quiet"), "a reading, not a journaled counter")
    // One definition: the data watch deducts the same handshake bytes (its file compiles alone).
    check(TribeDataFlow.dataBytes(rxDelta: 92, handshakeChanged: true) == 0 && TribeDataFlow.dataBytes(rxDelta: 148, handshakeChanged: true) == 0
          && TribeDataFlow.dataBytes(rxDelta: 180, handshakeChanged: true) == 32 && TribeDataFlow.dataBytes(rxDelta: 92, handshakeChanged: false) == 92,
          "handshake bytes are not data")
    check(TribeDataFlow.provesFlow(dataAt: 19.9, lastRepairAt: 10, window: 10) == false && TribeDataFlow.provesFlow(dataAt: 20, lastRepairAt: 10, window: 10)
          && TribeDataFlow.provesFlow(dataAt: 11, lastRepairAt: nil, window: 10) && TribeDataFlow.provesFlow(dataAt: 11, lastRepairAt: 10, window: 0),
          "echo window")
    // A server-set second stage longer than the stage-3 backoff: an echo still moving the stall clock
    // never lets a stage-3 step fire while data is arriving.
    var long = seamless; long.stallRebindSeconds = 60
    var t3 = TribeStallTracker(first: s(0, 0, 100, 0))
    var acts: [(Int, TribeStallAction)] = []
    var rx3: UInt64 = 0
    for i in 1...200 {
        if (70...100).contains(i) { rx3 += 100 } // a trickle 6..36 s after the soft restart at 64 s: its echo
        let a = t3.observe(s(UInt64(i * 2000), rx3, 100, Double(i)), pathSatisfied: true, policy: long, persistent: true) { _ in true }
        if a != .none { acts.append((i, a)) }
    }
    check(acts.prefix(3).map { $0.0 } == [4, 64, 104] && acts.dropFirst(2).first?.1 == .rebindPort,
          "the stage-3 fresh port due at 94 s waits for a stall (104 s), not during the echo: \(acts)")
}

// BEGIN AIR-G REPLAYS (device round air-G, 25.11; the API of tribe.21 / dea025cda only: run against both files)
// What the node saw of the phone's peer (tools/nodewatch.sh, logs/nw-A1.txt) and the extension's own log of round
// air-F (run 2): after the Wi-Fi return every flow that began with a transport packet (the fresh port + keepalive
// of tribe.9-21) carried 25 packets up and then none, while the node kept sending down: the echo of the step (about
// 28 KB within a second or two), then the server's handshake initiations (148 B, about every 5 s, its handshake time
// never moving) and retransmissions (a few hundred bytes every 1-4 s for about half a minute, then fading).
// A flow that began with a handshake (a new device) was not limited.
struct AirGRun { var steps: [(at: Int, action: TribeStallAction)] = []; var dataAt: Int?; var reported: [Int: Int64] = [:] }
/// 20 s of healthy Wi-Fi, the roam at 0 s, `horizon` seconds after it under 3.7 KB/s of demand (the field rate).
/// `handshakeFirstWorks`: a new device's flow is unlimited (the field); false = it also dies after its echo (a path
/// that lets no flow live: the verdict must still reach the app). The world applies what the package's own
/// `TribeRoaming.socketOps` says for an action: a new device, or (the old package) a new port on the live one.
func airGReplay(horizon: Int, handshakeFirstWorks: Bool = true, roamIsNewDevice: Bool) -> AirGRun {
    let fleet = TribeServiceTraffic.fromConfig(jc: "5", jmax: "50", s1: "37", s4: "37", specialJunk: ["<r 44>", nil, nil, nil, nil],
                                               contentPaddingAddition: "10-100", randomTrailers: "0", mtu: "1280", persistentKeepalive: "25")
    var policy = seamless
    policy.serviceTraffic = fleet
    var arbiter = TribeRecoveryArbiter(jitter: 2)
    var tx: UInt64 = 0, rx: UInt64 = 0
    var hs: Int64 = 1_800_000_000
    var flowStart = -100        // when the current 5-tuple began
    var handshakeFirst = true   // the current 5-tuple began with a handshake
    var keypair = true
    var handshakeDue: Int?
    var run = AirGRun()
    for t in -20...horizon {
        var sample = s(tx, rx, hs, Double(t))
        func newDevice() {
            tx = 0; rx = 0; hs = 0; keypair = false
            flowStart = t; handshakeFirst = true; handshakeDue = t + 1
            arbiter.rebaseAfterBackendRestart(s(0, 0, 0, Double(t)))
            sample = s(0, 0, 0, Double(t))
        }
        func newPortOnLiveDevice() { flowStart = t; handshakeFirst = false }
        func apply(_ action: TribeStallAction) {
            if TribeRoaming.socketOps(for: action) == [.restartBackend] { newDevice() } else { newPortOnLiveDevice() }
        }
        if t == 0 {
            if roamIsNewDevice { newDevice() } else { newPortOnLiveDevice() }
            arbiter.noteRoamRebind(sample, freshPort: true)
        }
        let alive = t < 0 || (handshakeFirst && handshakeFirstWorks)
        let age = t - flowStart
        if let due = handshakeDue, t >= due, alive || age <= 1 {
            handshakeDue = nil; keypair = true; tx += fleet.handshakeTxBytes; rx += 92; hs = 1_800_000_000 + Int64(t + 20)
        }
        if keypair { tx += 3700 } else if t % 5 == 0 { tx += 556 }
        if keypair {
            if alive { rx += 20_000; if t >= 0 && run.dataAt == nil && age >= 3 { run.dataAt = t } }
            else if age <= 1 { rx += 14_000 }                     // the echo of the step: 25 packets up, their answers
            else {
                if age % 5 == 2 { rx += 148 }                     // the server's own handshake initiations
                if age < 35 && age % 3 == 0 { rx += 400 }         // its retransmissions, fading after half a minute
            }
        }
        sample = s(tx, rx, hs, Double(t))
        if t != 0, case .perform(let a) = arbiter.tick(sample, pathSatisfied: true, policy: policy) {
            run.steps.append((t, a))
            apply(a)
        }
        run.reported[t] = arbiter.dataQuietSeconds(at: Double(t))
    }
    return run
}
do {
    let newPackage = TribeRoaming.socketOps(for: .rebindPort) == [.restartBackend]
    // 1. The field case as the package under test handles it: the roam's step, then whatever its ladder does.
    let field = airGReplay(horizon: 240, roamIsNewDevice: newPackage)
    let reach = (1...240).first { (field.reported[$0] ?? 0) >= 45 }
    print("  air-G Wi-Fi return: steps \(field.steps.map { "\($0.action.logName)@+\($0.at)s" }) lasting data from \(field.dataAt.map { "+\($0)s" } ?? "never") data_stall_s >= 45 from \(reach.map { "+\($0)s" } ?? "never")")
    check(field.dataAt.map { $0 <= 5 } ?? false, "air-G: lasting data on the same server within 5 s of the Wi-Fi return: \(String(describing: field.dataAt)) steps \(field.steps)")
    check(field.steps.isEmpty, "air-G: the roam's new device needs no further step: \(field.steps)")
    // 2. A path on which every flow dies after its echo, also one that began with a handshake: the stray data
    // (echoes, the server's handshakes and retransmissions) must not start the verdict over - it reaches the app's
    // 45 s within 90 s of the return, and the ladder goes on to its backoff instead of opening a new episode each time.
    let dead = airGReplay(horizon: 240, handshakeFirstWorks: false, roamIsNewDevice: newPackage)
    let deadReach = (1...240).first { (dead.reported[$0] ?? 0) >= 45 }
    let firstMinute = dead.steps.filter { $0.at <= 60 }.count
    print("  air-G no flow lives: steps \(dead.steps.map { "\($0.action.logName)@+\($0.at)s" }) data_stall_s >= 45 from \(deadReach.map { "+\($0)s" } ?? "never")")
    check(deadReach.map { $0 <= 90 } ?? false, "air-G: stray data does not start the verdict over: 45 s reached within 90 s: \(String(describing: deadReach))")
    check(firstMinute <= 3, "air-G: no loop of first steps (field: 5 fresh ports in 2 min): \(dead.steps)")
    // 3. Bytes on a device that has not completed a handshake are never data.
    check(TribeDataFlow.dataBytes(rxDelta: 148, handshakeChanged: false, hasSession: false) == 0
          && TribeDataFlow.dataBytes(rxDelta: 148, handshakeChanged: false, hasSession: true) == 148, "no session, no data")
    var bare = TribeRecoveryArbiter(jitter: 2)
    var bareTx: UInt64 = 0, bareRx: UInt64 = 0
    var bareSteps: [Int] = []
    _ = bare.tick(s(0, 0, 0, 0), pathSatisfied: true, policy: policy(seamless))
    for t in 1...45 {
        bareTx += 600; if t % 5 == 0 { bareRx += 148 }            // only the server's initiations come in
        if case .perform = bare.tick(s(bareTx, bareRx, 0, Double(t)), pathSatisfied: true, policy: policy(seamless)) { bareSteps.append(t) }
    }
    check(!bareSteps.isEmpty && (bare.dataQuietSeconds(at: 45) >= 30), "a device without a handshake is stalled whatever its rx shows: steps \(bareSteps) quiet \(bare.dataQuietSeconds(at: 45))")
    // 4. The verdict counts from the last LASTING data: one sample of data between two stalls does not start it over
    // (tribe.16-21: it did, 10 s after a step), a minute of data without a step and without a stall does.
    var arb = TribeRecoveryArbiter(jitter: 2)
    var vtx: UInt64 = 0, vrx: UInt64 = 50_000
    var quiet: [Int: Int64] = [:]
    for t in 0...200 {
        vtx += 3700
        if t == 30 || t == 31 || (120...200).contains(t) { vrx += 2000 } // stray data 26 s after the first step; lasting from 120 s
        _ = arb.tick(s(vtx, vrx, 100, Double(t)), pathSatisfied: true, policy: seamless)
        quiet[t] = arb.dataQuietSeconds(at: Double(t))
    }
    check((quiet[29] ?? 0) >= 25 && quiet[31] == 0 && (quiet[40] ?? 0) >= 36, "stray data at 30-31 s does not start the verdict over: \([29, 31, 40].map { quiet[$0] ?? -9 })")
    check((quiet[119] ?? 0) >= 100 && quiet[150] == 0, "counted until data comes back: \([119, 150].map { quiet[$0] ?? -9 })")
    var after = arb
    var stalledAgain: [Int: Int64] = [:]
    for t in 201...215 { vtx += 3700; _ = after.tick(s(vtx, vrx, 100, Double(t)), pathSatisfied: true, policy: seamless); stalledAgain[t] = after.dataQuietSeconds(at: Double(t)) }
    check((stalledAgain[215] ?? 99) <= 16, "after a minute of lasting data a new stall counts from its own start: \(String(describing: stalledAgain[215]))")
}
func policy(_ p: TribeRoamingPolicy) -> TribeRoamingPolicy { p }
// END AIR-G REPLAYS

// BEGIN REVIEW R53 REPLAYS (review of tribe.22, round 53)
// Item 2: a phone at the edge of Wi-Fi alternating Wi-Fi <-> LTE every `period` s for 300 s; the server is dead on both
// paths (a handshake completes on every new device, or never; no application data), 1500 B/s of demand while a keypair
// can send; every roam is a new device (rebaseAfterBackendRestart, then noteRoamRebind), as the adapter does it.
// The claim under test: the rebase of every restart zeroes the demand counts, so the verdict would start from zero
// on every roam for ever. It does not: inside the series (120 s from the first roam without lasting data) a roam
// restarts the verdict by design (K1/L1, the app's own bound is the same); after it `observedSince` and the stall
// clock no longer move, the demand of the new device reaches the ladder's threshold again within seconds of each
// roam, and the verdict passes the app's 45 s at 120 + 45 s and stays there.
struct EdgeRun { var reported: [Int: Int64] = [:]; var steps: [(Int, TribeStallAction)] = [] }
func edgeReplay(period: Int, handshakeCompletes: Bool, traffic: TribeServiceTraffic, horizon: Int = 300) -> EdgeRun {
    var policy = seamless
    policy.serviceTraffic = traffic
    var arbiter = TribeRecoveryArbiter(jitter: 2)
    var tx: UInt64 = 0, rx: UInt64 = 0
    var hs: Int64 = 1_800_000_000
    var keypair = true
    var deviceStart = -100
    var run = EdgeRun()
    let initiation = traffic.handshakeTxBytes - traffic.keepaliveTxBytes
    for t in -20...horizon {
        var sample = s(tx, rx, hs, Double(t))
        func newDevice() {
            tx = 0; rx = 0; hs = 0; keypair = false; deviceStart = t
            arbiter.rebaseAfterBackendRestart(s(0, 0, 0, Double(t)))
            sample = s(0, 0, 0, Double(t))
        }
        if t >= 0 && t % period == 0 { newDevice(); arbiter.noteRoamRebind(sample, freshPort: true) }
        let age = t - deviceStart
        if !keypair {
            if handshakeCompletes && age == 1 { keypair = true; tx += traffic.handshakeTxBytes; rx += 92; hs = 1_800_000_000 + Int64(t + 20) }
            else if age % 5 == 0 { tx += initiation }            // the engine's own retries of an unanswered initiation
        }
        if keypair { tx += 1500 }
        if t < 0 { rx += 20_000 }
        sample = s(tx, rx, hs, Double(t))
        if !(t >= 0 && t % period == 0), case .perform(let a) = arbiter.tick(sample, pathSatisfied: true, policy: policy) {
            run.steps.append((t, a))
            if TribeRoaming.socketOps(for: a) == [.restartBackend] { newDevice() }
        }
        run.reported[t] = arbiter.dataQuietSeconds(at: Double(t))
    }
    return run
}
do {
    let fleet = TribeServiceTraffic.fromConfig(jc: "6", jmax: "50", s1: "64", s4: "64", specialJunk: ["<r 44>", nil, nil, nil, nil],
                                               contentPaddingAddition: "10-100", randomTrailers: "0", mtu: "1280", persistentKeepalive: "25")
    for period in [15, 20, 30, 40] {
        for completes in [true, false] {
            let r = edgeReplay(period: period, handshakeCompletes: completes, traffic: fleet)
            let reach = (0...300).first { (r.reported[$0] ?? 0) >= 45 }
            let late = (200...300).filter { (r.reported[$0] ?? 0) >= 45 }.count
            let inside = (0...119).map { r.reported[$0] ?? 0 }.max() ?? 0
            print("  R53 edge of Wi-Fi, a roam every \(period) s, handshake \(completes ? "completes" : "never"): data_stall_s >= 45 first at \(reach.map { "\($0) s" } ?? "never"), seconds >= 45 in 200..300: \(late), max inside the series \(inside)")
            check(reach.map { $0 <= 120 + 45 + 3 } ?? false, "R53 edge \(period) s / \(completes): the verdict reaches the app's 45 s at the series bound + 45 s: \(String(describing: reach))")
            check(late >= 60, "R53 edge \(period) s / \(completes): and stays reported between the roams, it does not start over: \(late) of 101 s")
            check(inside < 45, "R53 edge \(period) s / \(completes): inside the series a roam is another network: \(inside)")
        }
    }
    // The lead's exact case with a plain WireGuard session as well (roams at 0, 20, ..., 300).
    for completes in [true, false] {
        let r = edgeReplay(period: 20, handshakeCompletes: completes, traffic: .plain)
        let reach = (0...300).first { (r.reported[$0] ?? 0) >= 45 }
        check(reach.map { $0 <= 180 } ?? false, "R53 edge 20 s, plain session / \(completes): reached by 180 s: \(String(describing: reach))")
    }
}

// Item 1: the in-place restart with its retries (TribeRestartDriver, the code the adapter runs). A start that keeps
// failing ends in the engine-down fact; a start that succeeds on a retry never raises it and tells `started` once.
final class RestartWorld {
    var startResults: [Bool]
    var stops = 0, starts = 0, pausedCalls = 0, engineDownCalls = 0
    var startedCalls: [Bool] = []
    var delays: [Double] = []
    var paused = false
    var queue: [() -> Void] = []
    init(_ results: [Bool]) { startResults = results }
    func driver() -> TribeRestartDriver {
        TribeRestartDriver(
            stopBackend: { self.stops += 1 },
            startBackend: { self.starts += 1; let ok = self.startResults.isEmpty ? false : self.startResults.removeFirst(); if ok { self.paused = false }; return ok },
            started: { self.startedCalls.append($0) },
            paused: { self.pausedCalls += 1; self.paused = true },
            stillPaused: { self.paused },
            engineDown: { self.engineDownCalls += 1 },
            later: { seconds, work in self.delays.append(seconds); self.queue.append(work) })
    }
    func drain() { while !queue.isEmpty { queue.removeFirst()() } }
}
do {
    // the start fails and the 3 retries fail: no backend, and the engine-down owner is told, once
    let dead = RestartWorld([false, false, false, false])
    let ran = dead.driver().run()
    check(!ran && dead.engineDownCalls == 0 && dead.pausedCalls == 1, "a failed start: paused, nothing said during the retries")
    dead.drain()
    check(dead.starts == 1 + TribeRestartDriver.retries && dead.delays == [2, 2, 2], "three retries, 2 s apart: \(dead.starts) \(dead.delays)")
    check(dead.engineDownCalls == 1 && dead.startedCalls.isEmpty, "retries spent: engine down told once, never 'started': \(dead.engineDownCalls) \(dead.startedCalls)")
    // the start fails once, the first retry succeeds: no engine-down, the new device is told once (one rebase)
    let healed = RestartWorld([false, true])
    check(!healed.driver().run(), "the step itself did not leave a backend")
    healed.drain()
    check(healed.engineDownCalls == 0 && healed.startedCalls == [true] && healed.starts == 2 && healed.delays == [2],
          "a retry that starts the backend: no engine-down, 'started' once: \(healed.engineDownCalls) \(healed.startedCalls) \(healed.starts)")
    // the ordinary case: one stop, one start, the arbiter rebased once, no pause
    let ok = RestartWorld([true])
    check(ok.driver().run() && ok.stops == 1 && ok.starts == 1 && ok.startedCalls == [false] && ok.pausedCalls == 0 && ok.queue.isEmpty,
          "a restart that starts at once: \(ok.startedCalls)")
    // a path event resumed the adapter (or a stop ended it) while a retry was waiting: the retry does nothing
    let resumed = RestartWorld([false, false])
    _ = resumed.driver().run()
    resumed.paused = false
    resumed.drain()
    check(resumed.starts == 1 && resumed.engineDownCalls == 0 && resumed.startedCalls.isEmpty, "a resumed adapter is left alone: \(resumed.starts)")
    // ... also when that happens before the last retry's verdict
    let late = RestartWorld([false, false, false, false])
    _ = late.driver().run()
    late.queue.removeFirst()(); late.queue.removeFirst()()
    late.paused = false
    late.drain()
    check(late.engineDownCalls == 0, "no engine-down for an adapter that is no longer paused by this restart")
    check(TribeRebindResult.failed.responsePayload == ["rebind": "denied", "reason": "failed"], "a fresh port whose new device did not start is not 'performed'")
}
// END REVIEW R53 REPLAYS

// patch 0015: the backend hook runs the callback first, then the operation; nil changes nothing.
do {
    var events: [String] = []
    let hook: (TribeBackendRestart) -> Void = { events.append("hook:\($0.rawValue)") }
    for reason in [TribeBackendRestart.pause, .restart, .rebind, .stop] {
        events.removeAll()
        let r = TribeBackendHook.before(reason, hook) { () -> Int in events.append("op"); return 7 }
        check(events == ["hook:\(reason.rawValue)", "op"] && r == 7, "hook fires before \(reason.rawValue): \(events)")
        events.removeAll()
        let n = TribeBackendHook.before(reason, nil) { () -> Int in events.append("op"); return 9 }
        check(events == ["op"] && n == 9, "nil hook: only the operation (\(reason.rawValue))")
    }
    struct Boom: Error {}
    var threw = false
    do { try TribeBackendHook.before(.restart, nil) { throw Boom() } } catch { threw = true }
    check(threw, "the operation's error passes through")
}

// --- tribe.26 (iOS background stall 15.12): the stage-3 soft restart is a re-up in place ---
// The ladder as the packaged adapter drives it (review F10): every step that makes a new device - the fresh port and the
// soft restart since tribe.22, the re-up in place once its settings are confirmed - starts from zero counters and no
// handshake (bootstrap thresholds), and the step's kind is read from the tracker's own count after the tick.
func reupLadder(horizon: Int, inboundAt: Set<Int> = []) -> (ops: [(Int, [TribeSocketOp])], arbiter: TribeRecoveryArbiter, last: TribeStallSample) {
    var arbiter = TribeRecoveryArbiter(jitter: 2, persistentHeal: true)
    var tx: UInt64 = 0
    var rx: UInt64 = 5000
    var hs: Int64 = 100
    var ops: [(Int, [TribeSocketOp])] = []
    var last = s(0, rx, hs, 0)
    for tick in 1...horizon {
        tx += 1000
        if inboundAt.contains(tick) { rx += 1000 }
        last = s(tx, rx, hs, Double(tick))
        guard case .perform(let action) = arbiter.tick(last, pathSatisfied: true, policy: seamless) else { continue }
        let step = TribeRoaming.ladderSocketOps(for: action, persistentSteps: arbiter.tracker?.persistentSteps ?? 0,
                                                reassertSupported: true)
        ops.append((tick, step))
        if step.contains(.restartBackend) || step.contains(.reassertBackend) {
            tx = 0; rx = 0; hs = 0
            arbiter.rebaseAfterBackendRestart(s(tx, rx, hs, Double(tick)))
            last = s(tx, rx, hs, Double(tick))
        }
    }
    return (ops, arbiter, last)
}

do {
    // What each ladder step does, by the tracker's count after the step.
    check(TribeRoaming.ladderSocketOps(for: .rebindPort, persistentSteps: 0, reassertSupported: true) == [.restartBackend], "first step: a new device")
    check(TribeRoaming.ladderSocketOps(for: .softRestart, persistentSteps: 1, reassertSupported: true) == [.restartBackend], "second stage: a new device, settings untouched")
    check(TribeRoaming.ladderSocketOps(for: .rebindPort, persistentSteps: 2, reassertSupported: true) == [.restartBackend], "stage-3 fresh port: a new device")
    check(TribeRoaming.ladderSocketOps(for: .softRestart, persistentSteps: 3, reassertSupported: true) == [.reassertBackend], "stage-3 soft restart: re-up in place")
    check(TribeRoaming.ladderSocketOps(for: .bumpSockets, persistentSteps: 5, reassertSupported: true) == [.bumpWithKeepalive], "a roam bump is never a re-up")
    check(TribeRoaming.socketOps(for: .softRestart) == [.restartBackend], "the GUI soft restart (soft_restart message) is unchanged")
    // Review F9: the macOS extension builds the same package and keeps tribe.25's ladder.
    check(TribeRoaming.ladderSocketOps(for: .softRestart, persistentSteps: 3, reassertSupported: false) == [.restartBackend], "no re-up where it is not supported")
    check(!TribeRoaming.reassertSupported, "this host test runs on macOS: the default is off there")

    // The 15.12 trace (device 269, node 20): outbound keeps growing, nothing comes in.
    let run = reupLadder(horizon: 600)
    print("  re-up ladder 1 KB/s: \(run.ops.map { "\($0.1 == [.reassertBackend] ? "reup" : "dev")@\($0.0)s" }.joined(separator: " "))")
    check(run.ops.count >= 6, "the ladder keeps healing: \(run.ops)")
    check(run.ops.prefix(3).allSatisfy { $0.1 == [.restartBackend] }, "fresh port, soft restart, stage-3 fresh port: new devices: \(run.ops)")
    let kinds = run.ops.dropFirst(3).map { $0.1 }
    check(kinds.enumerated().allSatisfy { $0.element == ($0.offset % 2 == 0 ? [.reassertBackend] : [.restartBackend]) },
          "stage 3 alternates re-up in place and a new device: \(run.ops)")
    if let first = run.ops.first(where: { $0.1 == [.reassertBackend] })?.0 {
        check(first <= 150, "the first re-up in place within 150 s of the stall: \(first) s")
    } else {
        check(false, "no re-up in place: \(run.ops)")
    }

    // Review F5: the app's request is judged on the adapter's queue, on a sample read there.
    var stalled = run.arbiter
    check(stalled.tracker?.stalledNow == true, "the ladder sees a stall at the end of the trace")
    let nextAt = run.last.at + 1
    var withData = stalled
    check(withData.requestReassert(s(run.last.txBytes + 500, run.last.rxBytes + 92, run.last.lastHandshakeSec, nextAt),
                                   pathSatisfied: true, policy: seamless) == .notStalled, "inbound data since the judgement: nothing is touched")
    var switched = stalled
    check(switched.requestReassert(s(run.last.txBytes + 500, run.last.rxBytes, run.last.lastHandshakeSec, nextAt), pathSatisfied: true,
                                   policy: seamless, peerSwitchAge: 3) == .notStalled, "a peer switch 3 s old: its node is not judged yet")
    var fresh = TribeRecoveryArbiter(jitter: 0)
    _ = fresh.tick(s(0, 5000, 100, 1), pathSatisfied: true, policy: seamless)
    check(fresh.requestReassert(s(10, 5000, 100, 2), pathSatisfied: true, policy: seamless) == .notStalled, "10 bytes out and no established stall: not stalled")
    var off = seamless; off.stallRebindSeconds = 0
    check(stalled.requestReassert(run.last, pathSatisfied: true, policy: off) == .off, "the ladder's switch also covers the app's request")
    var probeOff = seamless; probeOff.stallProbeSeconds = 0
    check(stalled.requestReassert(run.last, pathSatisfied: true, policy: probeOff) == .off, "watchdog off: no re-up either")
    check(stalled.requestReassert(run.last, pathSatisfied: false, policy: seamless) == .offline, "no path: nothing to re-up on")
    check(stalled.requestReassert(nil, pathSatisfied: true, policy: seamless) == .notStarted, "no counters: not started")
    // Not limited by the episode (the ladder spent its soft restart): only the cooldown between two new devices.
    let later = s(run.last.txBytes + 500, run.last.rxBytes, run.last.lastHandshakeSec, run.last.at + 25)
    check(stalled.budget.softRestartSpent, "the ladder spent the episode's soft restart")
    check(stalled.requestReassert(later, pathSatisfied: true, policy: seamless, peerSwitchAge: 300) == .performed, "a stalled session: performed")
    check(stalled.tracker?.stage == 3, "recorded as the episode's soft restart: the ladder's backoff counts from it")
    check(stalled.requestReassert(s(later.txBytes + 10, later.rxBytes, later.lastHandshakeSec, later.at + 1), pathSatisfied: true,
                                  policy: seamless) != .performed, "a second request right after it is not performed")

    check(TribeReassertResult.performed.responsePayload == ["reassert": "performed"], "reply performed")
    check(TribeReassertResult.budget(.rollingCap).responsePayload == ["reassert": "denied", "reason": "budget"], "reply budget")
    check(TribeReassertResult.unconfirmed.responsePayload == ["reassert": "denied", "reason": "unconfirmed"], "reply unconfirmed")
    check(TribeReassertResult.notStalled.responsePayload == ["reassert": "denied", "reason": "not_stalled"], "reply not stalled")
    var c = TribeRoamingCounters(); c.reasserts = 2
    check(c.asDictionary["reasserts"] == 2 && !c.summary.contains("reasserts"), "counted in the status reply, the adapter's log summary unchanged")
}

// --- tribe.26 (reviews of PR 49, F1-F4, F8, N5, N6): the re-up in place as one owned transaction ---
// A fake adapter: one device runs on the settings in force; the system answers the settings call when the test says.
// The invariant checked after every event: a device runs unless a replacement on confirmed settings failed, and the
// device is never replaced before its settings were confirmed.
final class FakeReup {
    var events: [String] = []
    var deviceRuns = true
    var device = "old"
    var settings = "old"
    var current = true
    var prepareOK = true
    var replaceOK = true
    var lateConfirms = 0
    var answers: [(Bool) -> Void] = []
    var bounds: [() -> Void] = []
    var violations: [String] = []

    func steps() -> TribeReassertDriver.Steps {
        TribeReassertDriver.Steps(
            prepare: { self.events.append("prepare"); return self.prepareOK },
            applySettings: { answer in self.events.append("apply"); self.answers.append(answer) },
            isCurrent: { self.current },
            replaceBackend: {
                self.events.append("replace")
                if self.settings != "new" { self.violations.append("device replaced before its settings were confirmed") }
                self.device = "new"
                self.deviceRuns = self.replaceOK
                return self.replaceOK
            },
            lateConfirmed: { self.lateConfirms += 1 },
            later: { seconds, work in
                if seconds != TribeReassertDriver.answerBound { self.violations.append("unexpected delay \(seconds)") }
                self.bounds.append(work)
            })
    }
    func answer(refused: Bool) {
        let next = answers.removeFirst()
        if !refused { settings = "new" }
        next(refused)
        checkInvariant()
    }
    func elapse() {
        let next = bounds.removeFirst()
        next()
        checkInvariant()
    }
    func checkInvariant() {
        if !deviceRuns && !events.contains("replace") { violations.append("no device and no replacement: \(events)") }
    }
}

do {
    // Confirmed: the device is replaced on the new settings, once.
    let f = FakeReup(); let d = TribeReassertDriver(); var got: [TribeReassertResult] = []
    d.run(f.steps()) { got.append($0) }
    check(d.open && f.events == ["prepare", "apply"] && f.device == "old" && f.deviceRuns, "the device runs untouched while the system applies")
    f.answer(refused: false)
    f.elapse() // the bound of a finished transaction does nothing
    check(got == [.performed] && f.device == "new" && f.violations.isEmpty && d.idle, "confirmed: performed once: \(got) \(f.violations)")
}
do {
    // Refused (F3): nothing else happens - the previous settings and the running device stay.
    let f = FakeReup(); let d = TribeReassertDriver(); var got: [TribeReassertResult] = []
    d.run(f.steps()) { got.append($0) }
    f.answer(refused: true)
    check(got == [.refused] && f.device == "old" && f.deviceRuns && !f.events.contains("replace") && f.violations.isEmpty,
          "refused: the running device kept: \(got) \(f.events)")
}
do {
    // No answer within the bound (F1, F2, F8): the transaction ends unconfirmed with the device untouched; the call stays
    // owned - no second re-up on top of it - and its late answer is reconciled once.
    let f = FakeReup(); let d = TribeReassertDriver(); var got: [TribeReassertResult] = []
    d.run(f.steps()) { got.append($0) }
    f.elapse()
    check(got == [.unconfirmed] && f.device == "old" && f.deviceRuns && !d.open && d.outstanding, "unconfirmed: nothing replaced, the call still owned")
    var second: [TribeReassertResult] = []
    d.run(f.steps()) { second.append($0) }
    check(second == [.busy] && f.events.filter { $0 == "apply" }.count == 1, "no second settings call on top of an unanswered one")
    f.answer(refused: false)
    check(f.lateConfirms == 1 && got == [.unconfirmed] && d.idle && f.violations.isEmpty, "the late confirmation is reconciled once, the outcome unchanged")
}
do {
    // A late refusal changes nothing; a late answer after the session changed is dropped.
    let f = FakeReup(); let d = TribeReassertDriver()
    d.run(f.steps(), completion: nil)
    f.elapse()
    f.answer(refused: true)
    check(f.lateConfirms == 0 && f.device == "old" && d.idle, "a late refusal changes nothing")
    let g = FakeReup(); let e = TribeReassertDriver()
    e.run(g.steps(), completion: nil)
    g.elapse()
    g.current = false
    g.answer(refused: false)
    check(g.lateConfirms == 0 && e.idle, "a late answer for a session that is no longer current is dropped")
}
do {
    // Superseded (F2, F7 in the extension): a stop, a pause, a switch or another settings write while the call runs.
    let f = FakeReup(); let d = TribeReassertDriver(); var got: [TribeReassertResult] = []
    d.run(f.steps()) { got.append($0) }
    d.supersede()
    f.answer(refused: false)
    f.elapse()
    check(got == [.superseded] && !f.events.contains("replace") && f.lateConfirms == 0 && d.idle, "superseded: its answer is dropped: \(got)")
    let g = FakeReup(); let e = TribeReassertDriver(); var gotG: [TribeReassertResult] = []
    e.run(g.steps()) { gotG.append($0) }
    g.current = false // the session changed without a settings write (a stop)
    g.answer(refused: false)
    check(gotG == [.superseded] && !g.events.contains("replace"), "the session changed: nothing replaced")
}
do {
    // Unresolved endpoints (F4): nothing is applied or touched.
    let f = FakeReup(); f.prepareOK = false; let d = TribeReassertDriver(); var got: [TribeReassertResult] = []
    d.run(f.steps()) { got.append($0) }
    check(got == [.unresolved] && f.events == ["prepare"] && d.idle && f.bounds.isEmpty, "unresolved: nothing applied")
}
do {
    // The new device does not start on confirmed settings: failed (the in-place restart's retries own it).
    let f = FakeReup(); f.replaceOK = false; let d = TribeReassertDriver(); var got: [TribeReassertResult] = []
    d.run(f.steps()) { got.append($0) }
    f.answer(refused: false)
    check(got == [.failed] && f.violations.isEmpty, "failed only after a replacement on confirmed settings")
}
do {
    // One recovery (F6 in the extension): the app's request joins the ladder's re-up that runs; both end together.
    let f = FakeReup(); let d = TribeReassertDriver(); var app: [TribeReassertResult] = []
    d.run(f.steps(), completion: nil)
    check(d.join { app.append($0) }, "the request joins the running re-up")
    f.answer(refused: false)
    check(app == [.performed] && f.events.filter { $0 == "replace" }.count == 1, "one replacement, one outcome for the app")
    check(!d.join { _ in }, "nothing to join once it ended")
}

if failures == 0 { print("TribeRoamingTests: OK") } else { print("TribeRoamingTests: \(failures) failure(s)"); exit(1) }
