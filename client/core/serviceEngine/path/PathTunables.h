// client/core/serviceEngine/path/PathTunables.h
// AVPN path engine (design 2026-11-17 "one mechanism to choose a path", stage 1) - every number of the path
// core in one place. [header-only, no Qt]
//
// ALL DEFAULTS BELOW ARE PRELIMINARY - TO BE CALIBRATED ON DEVICE (design §2 and §8 stage 0: iPhone Air on the
// owner's Wi-Fi and on cellular). They become server numbers later (design §6: "probe, quarantine and budget
// terms are server numbers"); until then the integration passes these defaults.
//
#pragma once

#include <array>

namespace avpn::path {

// One connect attempt (AttemptOwner.h). Server-tunable through TuningStore (ConnectTunables.h::
// attemptTimingsTuned); these are the compiled defaults.
struct AttemptTimings {
    // Start deadline per path kind: from "start path" to "tunnel up" (AmneziaWG: handshake confirmed; Xray and
    // provider: the native side reports connected). Measured on iPhone Air 17-18.11: a working AmneziaWG start
    // reaches data in 4.0-5.7 s in total, own Xray in 2.6-4.6 s, a provider profile in 2.4-3.4 s.
    int awgStartMs = 4500;      // to be calibrated on device
    int xrayStartMs = 5000;     // to be calibrated on device
    int providerStartMs = 6000; // to be calibrated on device (the native start after the seat lease)
    // A provider leg has two phases inside its one start deadline (review E6 of 18.11): the seat lease (its
    // acquisition is bounded by this, ConnectTunables.h::upstreamAcquireTimeoutMsTuned reads the same number;
    // 0.2-0.6 s observed) and then the native start (providerStartMs). With the direct API blocked the cached
    // profile starts only after the lease timed out - the leg's deadline still covers its whole native start.
    // A provider profile that has a standby-pack entry does not wait providerLeaseMs for the DIRECT lease before its
    // provisional start (device round 10: 5.7 s of a 7.8 s provider leg were that wait on a network where the direct
    // API is dead): the direct request keeps its chance for this hedge - the time a healthy API needs - and goes on
    // living after it (a grant that lands later is the lease ledger's: UpstreamLeaseOwner::lateGrant). A profile
    // WITHOUT a pack entry keeps the full providerLeaseMs.
    int providerLeaseHedgeMs = 1200;
    int providerLeaseMs = 6000; // device round 4: the server granted in 3.8-4.2 s - sized against that, tunable
    // The one in-tunnel data check: from "tunnel up" to "data proven".
    int dataCheckMs = 4000; // to be calibrated on device
    // The check itself answers by dataCheckMs (complete payload = works, possibly slow; nothing = no data). The
    // owner's own deadline is only a backstop for a check that never answers: dataCheckMs + this. A payload that
    // completed is always judged before a timeout (review E4 of 18.11).
    int checkGraceMs = 1500;
    // A check that could not decide (inconclusive, not interrupted by a suspension) runs again on the same tunnel
    // at most this many times before the leg is given up (nothing recorded either way).
    int maxRechecks = 1;
    // Overall budget of the attempt on one network: nothing proven within it -> honest failure. Stage 1 walks
    // the candidates one at a time, so one tap must be able to walk a hostile network (coordinator 18.11);
    // the 20 s target of the design applies once the probe race exists (stage 2).
    int budgetMs = 45000; // to be calibrated on device
    // At most this many paths are brought up per attempt and network (design §4 "limit of candidates"; it also
    // bounds the provider seats one tap can take).
    int maxPaths = 12;
    // Network-key churn guard (F8 / verification H4, 12.12.2026; server switch features.attempt_churn_guard, default
    // off = the rules above only). Every network change used to restart the walk from scratch - the budget, the tried
    // set and the per-network count - and the leg in flight went down unrecorded, so a key that flapped (a Windows PC
    // whose key followed our own Wintun adapter: A, B, A, B, A, C, A) restarted the same first path forever (simulator
    // 153 legs in 180 s, the same first path 150/150; prod: one PC re-took the same provider seat 474 times). With the
    // guard: an attempt-wide cap of paths and of time that no network change resets; the paths tried on a network are
    // remembered per network key for the whole attempt (a key that comes back does not try them again: the walk moves
    // on); and a network change that follows another one within churnWindowMs holds the next leg for churnSettleMs,
    // doubled per further change up to churnSettleMaxMs (backoff while the key is unstable).
    bool churnGuard = false;
    int maxPathsTotal = 24;
    int attemptWallMs = 120000;
    int churnWindowMs = 10000;
    int churnSettleMs = 2000;
    int churnSettleMaxMs = 15000;
    // A stop that is never confirmed must not block the attempt: after this long the platform is taken as
    // stopped (an outcome of the platform, never of the path - nothing is recorded). The native stop deadline
    // (IosNativePolicy.h NativeTimings: 10 s).
    int stopConfirmMs = 10000;
    // A gap between two events longer than this is a suspension (the app was suspended, the main thread was
    // stopped): none of it counts against deadlines (review E3 of 18.11). Must exceed the platform tick period
    // (1 s). After it, the leg in flight gets at least resumeGraceMs for the platform's answers to arrive, and a
    // data check that was running is run again on the same tunnel (it did not happen - design R12).
    int clockJumpMs = 2500;
    int resumeGraceMs = 2000;
    // The device's own tunnel construction (AttemptOwner.h "Local build"): a platform that reports "building the
    // tunnel interface" / "built" stops the leg's start clock in between - that time is the device's, never evidence
    // about the server. This bounds a build that never finishes: the leg ends with a LOCAL outcome (nothing recorded
    // against the path) and the next candidate is tried. Emulator round 20.11 (Android, «Доступ к сайтам РФ» on:
    // ~10 800 routes per VpnService.establish()): builds of 7-10 s.
    int localBuildMs = 20000;
};

// The evidence store (PathLedger.h).
struct LedgerTunables {
    // Quarantine of a path that failed again on a network: 2 min -> 10 min -> 1 h -> 6 h (design §3); the
    // first failure only makes the path "suspect", the second starts the ladder.
    std::array<long long, 4> quarantineMs { 2LL * 60 * 1000, 10LL * 60 * 1000, 60LL * 60 * 1000,
                                            6LL * 60 * 60 * 1000 };
    // How long a proof through the tunnel ("data ok") and a light probe ("probe ok") count as "working".
    long long dataOkTtlMs = 7LL * 24 * 3600 * 1000;
    long long probeOkTtlMs = 10LL * 60 * 1000;
    // Freshness of a data proof (owner 12.12.2026, reliability audit F6: a data proof of a week ago outranked a
    // Scanner proof of two minutes ago). A data ok not older than this is FRESH; an older one, still inside
    // dataOkTtlMs, is STALE: the path stays "working", but with rankByFreshness on it goes behind every fresh proof
    // (PathLedger.h "Proof tier"). The live session keeps the proof of its own path fresh (PathLedger::noteLiveData).
    // The failover's start reads the same line (PathSelect.h decideFailoverStart) whatever rankByFreshness says.
    long long dataFreshMs = 30LL * 60 * 1000;
    // Server switch features.path_fresh_rank_<platform> (ConnectTunables.h::ledgerTunablesTuned), compiled default
    // off: false = the order of working paths exactly as before (every data proof ahead of every probe proof).
    bool rankByFreshness = false;
    // An entry nothing touched for this long is ignored and pruned (the network or the fleet has changed).
    long long evidenceTtlMs = 7LL * 24 * 3600 * 1000;
    // Failure evidence (the streak, a tunnel "no data", an ended quarantine) is void once its quarantine is over and
    // its newest failure is this old (PathLedger::settled) - the top of the quarantine ladder: a failure is never held
    // longer than the longest quarantine, and a path at the top step is clean exactly when that quarantine ends
    // (coordinator, 26.11). The key of a mobile network covers the whole operator, while the cause of a failure (a
    // whitelist zone, a frozen path) is local in place and time; device round R 26.11: an own Xray row stayed «не
    // удалось» for days because the scans' probes kept the entry fresh. Compile-time, as the rest here.
    long long failureTtlMs = quarantineMs.back();
    // A server refusal or "no free seat" keeps the path out of the first places for this long, without
    // touching the quarantine ladder (it says nothing about the network).
    long long refusalCooldownMs = 2LL * 60 * 1000;
    // Speed of a working path (PathLedger.h "Speed"): the weight of a new time-to-data sample in the decayed average
    // and the half-life of the older value's weight.
    double speedWeight = 0.5;
    long long speedHalfLifeMs = 6LL * 3600 * 1000;
    // Bound of the store (entries = network x path).
    int maxEntries = 512;
};

} // namespace avpn::path
