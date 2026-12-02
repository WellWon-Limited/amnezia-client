// client/core/serviceEngine/ScanBudget.h
// AVPN serviceEngine - bytes accounting of the Scanner: the cost of one probe, the projection of a
// schedule, the rolling-hour ledger and the decision whether a scan may start and how much it may spend.
// [header-only, QtCore; pure]
//
// Plan scanner-client-plan.md §1.2, §2.9, A11; manifest numbers scan_budget_scan_bytes (1.5 MiB per
// cellular scan), scan_budget_cellular_bytes_per_hour (5 MiB per rolling hour on cellular), and the
// manifest's device_budget.bytes_per_hour (the server's per-device budget on every network).
// Rules (each one a test in tests/scan_core_check.cpp):
//  - Cost of a full data probe = warm request + data body + 2 TLS handshakes (8 KiB each: the path's
//    own handshake and the TLS to the probe base); a reach socket costs kScanReachCostBytes; an awg_mini
//    session adds the AmneziaWG handshake and its prime echoes (about 85 KB in all).
//  - A cellular scan may start only when the bytes left in the rolling hour cover the scan's projection
//    (capped at the per-scan budget); it may then spend at most min(per-scan budget, hour left). The same
//    holds for the server's device budget on every network when the manifest names one. Wi-Fi without a
//    device budget = no cap (-1).
//  - Blocked: retryInMs = when enough ledger entries age out of the hour (the button «через N мин»).
//  - The ledger only grows by actual bytes the host reported (bytes_spent); nothing is ever negative;
//    entries older than one hour are pruned; an entry stamped in the future (clock moved back) still
//    counts until it is an hour old by the current clock (conservative).
// Persistence: toJson()/fromJson() (QSettings avpn/scanBudget, written by the coordinator on the
// PersistBudget action).
//
// Upstream Amnezia has no counterpart.
#pragma once

#include "ScanTunables.h"
#include "ScanTypes.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QList>

#include <algorithm>

namespace avpn {

inline constexpr qint64 kScanTlsOverheadBytes = 8192;
// A seat release chain has room for this many sends (review pass 13, R2: one byte budget for the whole chain). One
// send already counts about one scan_cost_api_bytes (the TLS estimate), and a connect right after the probes resets the
// app's API connections TWICE - the old tunnel down, the new one up (AvpnEngineQml::applyNativeState, newApiGeneration):
// each reset can cut one send, the third one lands. With room for one send (the Scanner's own release before 02.12:
// macmini 12:52:12, a row tapped as the scan ended - cut at the old tunnel's Disconnected, its resend then cut at the
// byte budget, "gave_up=1 tries=2") or two, the seats stayed held ~60 s on the provider's subscription. The same number
// for every chain: the race's probe seat (ScanPathProber.cpp raceCostsOf), the batch owner's release by operation id
// and the Scanner's ReleaseProbeLeases (ScanMachine::releaseIds and its "release" reservation).
inline constexpr int kScanSeatReleaseSends = 3;
// The ONE number for a seat release chain: what it may spend in all and what the race holds for it (PathRace::Costs::providerTail).
inline constexpr long long scanSeatReleaseAllowance(int costApiBytes) { return static_cast<long long>(kScanSeatReleaseSends) * costApiBytes; }
inline constexpr qint64 kScanReachCostBytes = 512;
inline constexpr qint64 kScanAwgHandshakeBytes = 2048; // AmneziaWG junk packets + handshake
inline constexpr qint64 kScanAwgEchoBytes = 300;       // one prime ICMP echo both ways
inline constexpr qint64 kScanHourMs = 3600 * 1000;
inline constexpr int kScanLedgerMaxEntries = 256;

inline qint64 scanProbeCostBytes(ScanProbeKind kind, bool hasReach, const ScanTunables &t)
{
    qint64 c = hasReach ? kScanReachCostBytes : 0;
    if (kind == ScanProbeKind::XrayFull || kind == ScanProbeKind::XrayLeg)
        c += qint64(t.warmBytes) + qint64(t.stage2Bytes) + 2 * kScanTlsOverheadBytes;
    else if (kind == ScanProbeKind::AwgMini) // awg-probe-plan.md §3: ~82-84 KB measured on loopback
        c += kScanAwgHandshakeBytes + qint64(t.awgPrimeEchoes) * kScanAwgEchoBytes + qint64(t.warmBytes)
             + qint64(t.stage2Bytes) + 2 * kScanTlsOverheadBytes;
    return c;
}

struct ScanLedgerEntry {
    qint64 atMs = 0;
    qint64 bytes = 0;
    bool cellular = false;
};

class ScanBudgetLedger
{
public:
    void add(qint64 atMs, qint64 bytes, bool cellular)
    {
        if (bytes <= 0)
            return;
        m_entries << ScanLedgerEntry{atMs, bytes, cellular};
        while (m_entries.size() > kScanLedgerMaxEntries)
            m_entries.removeFirst();
    }

    void prune(qint64 nowMs)
    {
        m_entries.erase(std::remove_if(m_entries.begin(), m_entries.end(),
                                       [nowMs](const ScanLedgerEntry &e) { return nowMs - e.atMs >= kScanHourMs; }),
                        m_entries.end());
    }

    // Bytes inside the rolling hour ending at nowMs.
    qint64 spentInHour(qint64 nowMs, bool cellularOnly) const
    {
        qint64 s = 0;
        for (const ScanLedgerEntry &e : m_entries)
            if (nowMs - e.atMs < kScanHourMs && (!cellularOnly || e.cellular))
                s += e.bytes;
        return s;
    }

    qint64 leftInHour(qint64 nowMs, qint64 capBytes, bool cellularOnly) const
    {
        return qMax<qint64>(0, capBytes - spentInHour(nowMs, cellularOnly));
    }

    // Milliseconds until at least `needed` bytes are left in the hour (0 = now; -1 = never: needed > cap).
    qint64 msUntilLeft(qint64 nowMs, qint64 capBytes, qint64 needed, bool cellularOnly) const
    {
        if (needed > capBytes)
            return -1;
        if (leftInHour(nowMs, capBytes, cellularOnly) >= needed)
            return 0;
        QList<ScanLedgerEntry> in;
        for (const ScanLedgerEntry &e : m_entries)
            if (nowMs - e.atMs < kScanHourMs && (!cellularOnly || e.cellular))
                in << e;
        std::stable_sort(in.begin(), in.end(), [](const ScanLedgerEntry &a, const ScanLedgerEntry &b) { return a.atMs < b.atMs; });
        qint64 spent = 0;
        for (const ScanLedgerEntry &e : in)
            spent += e.bytes;
        for (const ScanLedgerEntry &e : in) {
            spent -= e.bytes;
            if (capBytes - spent >= needed)
                return qMax<qint64>(0, e.atMs + kScanHourMs - nowMs);
        }
        return 0;
    }

    const QList<ScanLedgerEntry> &entries() const { return m_entries; }

    QJsonArray toJson() const
    {
        QJsonArray a;
        for (const ScanLedgerEntry &e : m_entries) {
            QJsonObject o;
            o.insert(QStringLiteral("at_ms"), double(e.atMs));
            o.insert(QStringLiteral("bytes"), double(e.bytes));
            o.insert(QStringLiteral("cellular"), e.cellular);
            a << o;
        }
        return a;
    }

    static ScanBudgetLedger fromJson(const QJsonArray &a)
    {
        ScanBudgetLedger l;
        for (const QJsonValue &v : a) {
            const QJsonObject o = v.toObject();
            const qint64 at = qint64(o.value(QLatin1String("at_ms")).toDouble(0));
            const qint64 b = storedBytes(o.value(QLatin1String("bytes")));
            if (at > 0 && b > 0)
                l.add(at, b, o.value(QLatin1String("cellular")).toBool(false));
        }
        return l;
    }

    // The one guard on a byte count read back from the store (the ledger's entries, the last plan's projection -
    // review of f0cca9dbb): a value outside (0, 2^40) is no count - 0.
    static qint64 storedBytes(const QJsonValue &v)
    {
        const double d = v.toDouble(0);
        return d > 0 && d < double(qint64(1) << 40) ? qint64(d) : 0;
    }

private:
    QList<ScanLedgerEntry> m_entries;
};

struct ScanBudgetDecision {
    bool allowed = true;
    qint64 capBytes = -1;     // most this scan may spend; -1 = no cap
    qint64 retryInMs = 0;     // blocked: when the scan can start (-1 = not within an hour)
    bool hourly = false;      // blocked by an hourly budget (the «через N мин» button)
    bool cellularHour = false; // ... and the cellular hour is one of them (else only the device hour blocks)
};

// projectedBytes = the schedule's projection (ScanPlan). deviceBytesPerHour = manifest device budget
// (0 = unknown, ignored).
inline ScanBudgetDecision decideScanBudget(const ScanBudgetLedger &ledger, qint64 nowMs, ScanNetKind net,
                                           qint64 projectedBytes, qint64 deviceBytesPerHour, const ScanTunables &t)
{
    ScanBudgetDecision d;
    const bool cellular = net == ScanNetKind::Cellular;
    qint64 needed = qMax<qint64>(0, projectedBytes);
    if (cellular)
        needed = qMin<qint64>(needed, t.budgetScanBytes);
    qint64 cap = cellular ? qint64(t.budgetScanBytes) : -1;
    const auto block = [&d](qint64 retry) {
        d.allowed = false;
        d.hourly = true;
        d.retryInMs = qMax(d.retryInMs, retry);
    };
    // A projection larger than a whole hourly cap is judged against the cap itself (otherwise it could
    // never start).
    if (cellular) {
        const qint64 hourCap = t.budgetCellularBytesPerHour;
        const qint64 need = qMin(needed, hourCap);
        const qint64 left = ledger.leftInHour(nowMs, hourCap, true);
        cap = qMin(cap, left);
        if (need > 0 && left < need) {
            const qint64 wait = ledger.msUntilLeft(nowMs, hourCap, need, true);
            block(wait < 0 ? kScanHourMs : wait);
            d.cellularHour = true;
        }
    }
    if (deviceBytesPerHour > 0) {
        const qint64 need = qMin(needed, deviceBytesPerHour);
        const qint64 left = ledger.leftInHour(nowMs, deviceBytesPerHour, false);
        cap = cap < 0 ? left : qMin(cap, left);
        if (need > 0 && left < need) {
            const qint64 wait = ledger.msUntilLeft(nowMs, deviceBytesPerHour, need, false);
            block(wait < 0 ? kScanHourMs : wait);
        }
    }
    d.capBytes = cap;
    return d;
}

// S3 (owner road 26.11, J8; review C2): THE allowance rule of a scan start - the button's gate and the start check
// alike. needBytes = a plan's projection with the app side at its worst cases and the host's access attempts
// (ScanMachine::startNeed): the start passes the plan it just built, the gate the last plan's projection, persisted with
// the ledger and restored at construction (none known yet: the smallest need, the app side alone). The start stores
// its plan's projection before it judges, so a start that blocks because the plan grew leaves the gate blocked from
// then on - at most one spent request per growth of the plan, never a false block of a scan that fits.
inline ScanBudgetDecision decideScanStart(const ScanBudgetLedger &ledger, qint64 nowMs, ScanNetKind net, qint64 needBytes,
                                          qint64 deviceBytesPerHour, const ScanTunables &t)
{
    return decideScanBudget(ledger, nowMs, net, needBytes, deviceBytesPerHour, t);
}

// --- per-path charging (Android probe process, android-scan-process-plan.md v3 §3.7, amendment A-2) -------------
// Only under the policy flag splitPathBudget (ScanTypes.h ScanProcessPolicy); with it off every request of a scan is
// charged by the one network kind, exactly as before.
//  - appCellularAt(t): the app path (the system default physical network) is cellular, or (cellularLinger) t is
//    within scan_cellular_linger_s after the default network was SEEN leaving cellular - a connection opened on
//    cellular may still carry a request sent right after the switch.
//  - A request that rides Tribe's own tunnel (the tunnel is up) is attributed to the tunnel's outer path:
//    tunnelPathCellular = the default network was cellular when the tunnel's current outer transport was
//    established (unknown counts as cellular). While it holds the request is cellular whatever the default network
//    and the linger say. It never makes a request NON-cellular: the tunnel may have moved to cellular without being
//    re-established (roaming), so the app path's own rule still applies (over-charged, never under-charged).
struct ScanAppPath {
    ScanNetKind defaultKind = ScanNetKind::Unknown; // the default physical network now (ScanNetwork.kind)
    qint64 leftCellularAtMs = -1;                   // when the default network left cellular (-1 = never seen)
    bool linger = false;                            // policy cellularLinger
    int lingerS = 30;                               // scan_cellular_linger_s (clamped 0..120 by ScanTunables)
    bool tunnelUp = false;                          // the request rides Tribe's own tunnel
    bool tunnelPathCellular = true;                 // amendment A-2 (unknown = cellular)
};

inline bool scanAppCellularAt(const ScanAppPath &p, qint64 nowMs)
{
    if (p.defaultKind == ScanNetKind::Cellular)
        return true;
    return p.linger && p.leftCellularAtMs >= 0 && nowMs < p.leftCellularAtMs + qint64(qMax(0, p.lingerS)) * 1000;
}

inline bool scanAppRequestCellular(const ScanAppPath &p, qint64 nowMs)
{
    if (p.tunnelUp && p.tunnelPathCellular)
        return true;
    return scanAppCellularAt(p, nowMs);
}

// The host's bytes: by the network its sockets are pinned to; a host that did not say (Unknown) follows the app path.
inline bool scanHostPathCellular(ScanNetKind hostKind, bool appPathCellular)
{
    if (hostKind == ScanNetKind::Unknown)
        return appPathCellular;
    return hostKind == ScanNetKind::Cellular;
}

// Whole minutes for the «Повторить через N мин» button (at least 1 while blocked).
inline int scanRetryMinutes(qint64 retryInMs)
{
    if (retryInMs <= 0)
        return 0;
    return int(qMax<qint64>(1, (retryInMs + 59999) / 60000));
}

} // namespace avpn
