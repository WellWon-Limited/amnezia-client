// client/core/serviceEngine/ScanTunables.h
// AVPN serviceEngine - the Scanner's server-driven numbers. [header-only, QtCore; pure]
//
// Source: the signed scan manifest `numbers` (openapi ScanManifest.numbers = the server's
// SCAN_CLIENT_NUMBERS, operator override app_config.client_numbers). Conventions of REMOTE-TUNING.md: a
// key that is absent uses the compiled default, a value outside the range is clamped, a non-finite one
// falls back to the default; the clamp lives here, in code, so an operator typo cannot switch a rule off.
//
// Three groups of keys:
//  1. published by the server (contract 1.5.0, upstream-scan/src/tribe_backend/config.py SCAN_CLIENT_NUMBERS,
//     incl. the plan's G5 numbers): defaults and ranges copied from the server's own clamps;
//  2. being added with the AWG probe (awg-probe-plan.md §6.1, contract 1.6.0): read by those exact names;
//  3. proposed by this lane (not published): read by these names - listed in the lane report so the backend
//     lane can add them.
// scan_shade_ms also has a compiled fallback outside a manifest (ShadeQueue.h::shadeTimingFrom).
// scanTunableTable() enumerates every key with its default and range (tests and the REMOTE-TUNING registry).
//
// Upstream Amnezia has no counterpart. Tests: tests/scan_core_check.cpp (build_scan_core.sh).
#pragma once

#include <QJsonObject>
#include <QList>
#include <QMap>
#include <QString>

#include <cmath>

namespace avpn {

struct ScanTunables {
    // 1. published (SCAN_CLIENT_NUMBERS)
    int ownFailureTtlS = 180;              // scan_own_failure_ttl_s
    int cacheWorksTtlS = 600;              // scan_cache_works_ttl_s
    int cacheFailTtlS = 180;               // scan_cache_fail_ttl_s
    int stage1Sockets = 16;                // scan_stage1_sockets
    int stage1StaggerMs = 50;              // scan_stage1_stagger_ms
    int stage1PerEntryIp = 2;              // scan_stage1_per_entry_ip
    int stage1TimeoutMs = 1500;            // scan_stage1_timeout_ms
    int stage2Bytes = 65536;               // scan_stage2_bytes
    int stage2ConcurrencyCellular = 4;     // scan_stage2_concurrency_cellular
    int stage2ConcurrencyWifi = 6;         // scan_stage2_concurrency_wifi
    int stage2TtfbMs = 3000;               // scan_stage2_ttfb_ms
    int stage2StallMs = 1500;              // scan_stage2_stall_ms
    int stage2StallAfterBytes = 16384;     // scan_stage2_stall_after_bytes
    int stage2TotalMs = 5000;              // scan_stage2_total_ms
    int stopWorks = 10;                    // scan_stop_works
    int stopMs = 8000;                     // scan_stop_ms
    int listTargetWorks = 10;              // scan_list_target_works
    int budgetScanBytes = 1572864;         // scan_budget_scan_bytes (1.5 MiB)
    int budgetCellularBytesPerHour = 5242880; // scan_budget_cellular_bytes_per_hour (5 MiB)
    int manualCooldownS = 30;              // scan_manual_cooldown_s
    int autoRaceAlternates = 3;            // scan_auto_race_alternates (ScanAutoRace.h)
    int autoRaceStaggerMs = 250;           // scan_auto_race_stagger_ms
    int autoCommitBytes = 24576;           // scan_auto_commit_bytes
    int classFastMs = 400;                 // scan_class_fast_ms
    int classSlowMs = 1200;                // scan_class_slow_ms (never below classFastMs)
    int warmBytes = 1024;                  // scan_warm_bytes
    int unverifiedRowsMax = 2;             // scan_unverified_rows_max
    int checkSpeedBytes = 1048576;         // scan_check_speed_bytes
    int pollMs = 300;                      // scan_poll_ms
    int wifiRescanWindowS = 1800;          // scan_wifi_rescan_window_s
    int shadeMs = 1500;                    // scan_shade_ms
    // 2. AWG probe (awg-probe-plan.md)
    int awgConcurrency = 0;                // scan_awg_concurrency: awg_mini sessions at once; 0 = no AWG probe
    int awgHandshakeMs = 1500;             // scan_awg_handshake_ms: handshake wait of one session
    int awgPrimeEchoes = 1;                // scan_awg_prime_echoes: ICMP echoes before the data (S4 first packet)
    // 3. this lane
    int slowTtfbMs = 1500;                 // scan_slow_ttfb_ms: first request slower than this = «Медленно»
    int slowT64Ms = 3000;                  // scan_slow_t64_ms: 64 KB body slower than this = «Медленно»
    int entryIpSpacingMs = 300;            // scan_entry_ip_spacing_ms: two opens to one entry IP (R8)
    int lightTimeoutMs = 7000;             // scan_light_timeout_ms: bound of the light checks (stage S4)
    int attemptHintTtlS = 120;             // scan_attempt_hint_ttl_s: life of the tap's attempt order
    int followUpMinLeftMs = 3000;          // scan_followup_min_left_ms: a full follow-up of a provider leg
                                           // starts only with this much of the scan's time left
    int autoRaceTotalMs = 5000;            // scan_auto_race_total_ms: limit of one race probe

    static ScanTunables fromNumbers(const QMap<QString, double> &numbers);
    static ScanTunables fromJson(const QJsonObject &numbers);
};

struct ScanTunableSpec {
    const char *key;
    int ScanTunables::*field;
    int def;
    int lo;
    int hi;
    int group; // 1 published (1.5.0), 2 AWG probe (being added), 3 this lane
};

inline const QList<ScanTunableSpec> &scanTunableTable()
{
    static const QList<ScanTunableSpec> t = {
        {"scan_own_failure_ttl_s", &ScanTunables::ownFailureTtlS, 180, 30, 3600, 1},
        {"scan_cache_works_ttl_s", &ScanTunables::cacheWorksTtlS, 600, 60, 3600, 1},
        {"scan_cache_fail_ttl_s", &ScanTunables::cacheFailTtlS, 180, 30, 3600, 1},
        {"scan_stage1_sockets", &ScanTunables::stage1Sockets, 16, 1, 64, 1},
        {"scan_stage1_stagger_ms", &ScanTunables::stage1StaggerMs, 50, 0, 1000, 1},
        {"scan_stage1_per_entry_ip", &ScanTunables::stage1PerEntryIp, 2, 1, 16, 1},
        {"scan_stage1_timeout_ms", &ScanTunables::stage1TimeoutMs, 1500, 200, 10000, 1},
        {"scan_stage2_bytes", &ScanTunables::stage2Bytes, 65536, 16384, 1048576, 1},
        {"scan_stage2_concurrency_cellular", &ScanTunables::stage2ConcurrencyCellular, 4, 1, 16, 1},
        {"scan_stage2_concurrency_wifi", &ScanTunables::stage2ConcurrencyWifi, 6, 1, 32, 1},
        {"scan_stage2_ttfb_ms", &ScanTunables::stage2TtfbMs, 3000, 500, 15000, 1},
        {"scan_stage2_stall_ms", &ScanTunables::stage2StallMs, 1500, 200, 10000, 1},
        {"scan_stage2_stall_after_bytes", &ScanTunables::stage2StallAfterBytes, 16384, 1024, 262144, 1},
        {"scan_stage2_total_ms", &ScanTunables::stage2TotalMs, 5000, 1000, 30000, 1},
        {"scan_stop_works", &ScanTunables::stopWorks, 10, 1, 48, 1},
        {"scan_stop_ms", &ScanTunables::stopMs, 8000, 1000, 60000, 1},
        {"scan_list_target_works", &ScanTunables::listTargetWorks, 10, 1, 48, 1},
        {"scan_budget_scan_bytes", &ScanTunables::budgetScanBytes, 1572864, 65536, 16 * 1024 * 1024, 1},
        {"scan_budget_cellular_bytes_per_hour", &ScanTunables::budgetCellularBytesPerHour, 5242880, 262144,
         256 * 1024 * 1024, 1},
        {"scan_manual_cooldown_s", &ScanTunables::manualCooldownS, 30, 5, 3600, 1},
        {"scan_auto_race_alternates", &ScanTunables::autoRaceAlternates, 3, 0, 8, 1},
        {"scan_auto_race_stagger_ms", &ScanTunables::autoRaceStaggerMs, 250, 0, 5000, 1},
        {"scan_auto_commit_bytes", &ScanTunables::autoCommitBytes, 24576, 4096, 262144, 1},
        {"scan_class_fast_ms", &ScanTunables::classFastMs, 400, 50, 10000, 1},
        {"scan_class_slow_ms", &ScanTunables::classSlowMs, 1200, 100, 30000, 1},
        {"scan_warm_bytes", &ScanTunables::warmBytes, 1024, 1024, 65536, 1},
        {"scan_unverified_rows_max", &ScanTunables::unverifiedRowsMax, 2, 0, 10, 1},
        {"scan_check_speed_bytes", &ScanTunables::checkSpeedBytes, 1048576, 65536, 4 * 1024 * 1024, 1},
        {"scan_poll_ms", &ScanTunables::pollMs, 300, 100, 5000, 1},
        {"scan_wifi_rescan_window_s", &ScanTunables::wifiRescanWindowS, 1800, 60, 86400, 1},
        {"scan_shade_ms", &ScanTunables::shadeMs, 1500, 500, 10000, 1},
        {"scan_awg_concurrency", &ScanTunables::awgConcurrency, 0, 0, 8, 2},
        {"scan_awg_handshake_ms", &ScanTunables::awgHandshakeMs, 1500, 300, 5000, 2},
        {"scan_awg_prime_echoes", &ScanTunables::awgPrimeEchoes, 1, 0, 3, 2},
        {"scan_slow_ttfb_ms", &ScanTunables::slowTtfbMs, 1500, 300, 10000, 3},
        {"scan_slow_t64_ms", &ScanTunables::slowT64Ms, 3000, 500, 20000, 3},
        {"scan_entry_ip_spacing_ms", &ScanTunables::entryIpSpacingMs, 300, 0, 2000, 3},
        {"scan_light_timeout_ms", &ScanTunables::lightTimeoutMs, 7000, 2000, 20000, 3},
        {"scan_attempt_hint_ttl_s", &ScanTunables::attemptHintTtlS, 120, 10, 600, 3},
        {"scan_followup_min_left_ms", &ScanTunables::followUpMinLeftMs, 3000, 1000, 30000, 3},
        {"scan_auto_race_total_ms", &ScanTunables::autoRaceTotalMs, 5000, 1000, 30000, 3},
    };
    return t;
}

inline int scanClampNumber(double v, int def, int lo, int hi)
{
    if (!std::isfinite(v))
        return def;
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return int(v);
}

inline ScanTunables ScanTunables::fromNumbers(const QMap<QString, double> &numbers)
{
    ScanTunables t;
    for (const ScanTunableSpec &s : scanTunableTable()) {
        const auto it = numbers.constFind(QLatin1String(s.key));
        t.*(s.field) = it == numbers.constEnd() ? s.def : scanClampNumber(it.value(), s.def, s.lo, s.hi);
    }
    // Cross rules: the "slow" boundary is never below the "fast" one.
    if (t.classSlowMs < t.classFastMs)
        t.classSlowMs = t.classFastMs;
    return t;
}

inline ScanTunables ScanTunables::fromJson(const QJsonObject &numbers)
{
    QMap<QString, double> m;
    for (auto it = numbers.constBegin(); it != numbers.constEnd(); ++it)
        if (it.value().isDouble())
            m.insert(it.key(), it.value().toDouble());
    return fromNumbers(m);
}

} // namespace avpn
