// client/core/serviceEngine/path/PathLedger.h
// AVPN path engine (design 2026-11-17, §3 "Evidence ledger") - the single persistent store of "how did this
// path do on this network". Keyed by (local network key, path identity); every entry carries the parameters
// revision it was recorded with, and a different revision resets it. [header-only, QtCore; pure]
//
// What is recorded - only outcomes that belong to the path itself (design Р12):
//   probe ok       a light check next to the tunnel passed (weak proof: may raise the path, never "Connected";
//                  it never clears a live tunnel "no data" - only a data ok does, noDataMarkHolds), with its time
//                  to proof when known;
//   data ok        data passed through the raised tunnel, with time to tunnel and time to first byte (strong);
//   no handshake   the path did not come up within its start deadline (AmneziaWG handshake, Xray connect);
//   no data        the tunnel came up, no data passed within the check deadline;
//   refused        the server refused this path (lease refused, config rejected);
//   no seat        the provider had no free seat.
// "The check did not happen" (offline, app asleep, cancelled, our API unreachable, the attempt budget cut the
// leg) is Inconclusive and is NOT recorded: record() returns false and nothing changes.
//
// State of a path on a network (view()):
//   working   the newest attributable outcome is a success and it is still fresh (data ok: dataOkTtlMs; probe
//             ok: probeOkTtlMs). Strength: data > probe;
//   unknown   nothing valid is known (no entry, another revision, everything expired);
//   suspect   one failure since the last success (one lost handshake must not kill a path - design §10);
//   dead      two or more failures in a row. Quarantine ladder from the second failure: 2 min -> 10 min ->
//             1 h -> 6 h (LedgerTunables), counted from the newest failure. A dead path whose quarantine is
//             over is offered again after the others (PathSelect.h), and its next failure climbs the ladder;
//             any success resets streak and ladder.
//   Refused / no seat do not touch the streak or the ladder (they say nothing about the network): they keep
//   the path "dead, in quarantine" for refusalCooldownMs only.
// Failure evidence expires by its own age (settled(), device round R 26.11): once the quarantine is over and the
// newest failure is failureTtlMs old (6 h, the ladder's top), the streak, the no-data time and the ended quarantine
// are void - for record() (a later failure starts a new streak at 1) and for every reader (view(),
// tunnelNoDataHere()). A data proof is voided with them only when a tunnel that carried no data superseded it: such
// a path is unknown, or working by probe after a recent probe pass. Lost handshakes alone are forgotten with the
// data proof kept, as a probe pass right after a lost handshake lifts the path back to its earlier state (record(),
// probe ok). Probe facts are always kept.
// Speed (device round 19.11, iPhone Air on LTE: repeats kept landing on Estonia 3 AmneziaWG, median 5.0 s, while
// Finland 1 Xray proven on the same network connected in 3.7 s - "newest proof first" made the last path win for
// ever): a measured time is evidence like any other. dataMs = time to tunnel + time to first byte of the data oks of
// this path here, a decayed average (the weight of the older value halves every speedHalfLifeMs); probeMs = the
// newest probe's time to proof. The view carries the one of its strength (speedMs); PathSelect orders working
// paths by it.
// Proof tier (owner 12.12.2026, reliability audit F6 - "a 7-day-old proof must not beat a 2-minute-old Scanner
// result"): what a success is worth for the ORDER of working paths decays with its age. view() names the tier:
//   3 fresh data   data passed through the real tunnel not longer than dataFreshMs ago;
//   2 probe        a light probe (the race, the Scanner) passed within probeOkTtlMs - its figure (pingMs) counts
//                  only here, i.e. only while the probe proof itself holds;
//   1 stale data   a data ok older than dataFreshMs and still inside dataOkTtlMs, with no probe proof in force;
//   0 none.
// With LedgerTunables::rankByFreshness off (the compiled default) every valid data proof is tier 3 - the order is
// exactly the one before this rule ("data proof before probe proof"). The STATE of a path does not change with the
// tier: a stale proof is still "working", it only stops outranking fresher evidence. The path of the live session
// keeps its proof fresh while it carries data (noteLiveData): its data ok is otherwise the moment it connected.
// Bounded: entries untouched for evidenceTtlMs are dropped, then the oldest beyond maxEntries.
// Persistence: toJson()/fromJson(), versioned ({"v":1,...}); another version or garbage reads as empty.
//
// Replaced (and removed with it): network memory (avpn/netMemory), transport history (avpn/transportHistory), the
// engine's failed-this-session and attempt
// exclusions, the AmneziaWG ban, the extension's watch evidence and the Scanner's failure caches
// (SELECTION-MAP M12, M15-M21).
#pragma once

#include "PathId.h"
#include "PathTunables.h"

#include <QByteArray>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QList>
#include <QString>

#include <algorithm>
#include <cmath>
#include <vector>

namespace avpn::path {

enum class PathOutcome { Inconclusive, ProbeOk, DataOk, NoHandshake, NoData, Refused, NoSeat };

inline const char *pathOutcomeName(PathOutcome o)
{
    switch (o) {
    case PathOutcome::Inconclusive: return "inconclusive";
    case PathOutcome::ProbeOk: return "probe_ok";
    case PathOutcome::DataOk: return "data_ok";
    case PathOutcome::NoHandshake: return "no_handshake";
    case PathOutcome::NoData: return "no_data";
    case PathOutcome::Refused: return "refused";
    case PathOutcome::NoSeat: return "no_seat";
    }
    return "";
}

inline PathOutcome pathOutcomeFromName(const QString &s)
{
    for (PathOutcome o : { PathOutcome::ProbeOk, PathOutcome::DataOk, PathOutcome::NoHandshake, PathOutcome::NoData,
                           PathOutcome::Refused, PathOutcome::NoSeat })
        if (s == QLatin1String(pathOutcomeName(o)))
            return o;
    return PathOutcome::Inconclusive;
}

inline bool isAttributable(PathOutcome o) { return o != PathOutcome::Inconclusive; }
inline bool isSuccess(PathOutcome o) { return o == PathOutcome::ProbeOk || o == PathOutcome::DataOk; }

enum class PathState { Unknown, Working, Suspect, Dead };

inline const char *pathStateName(PathState s)
{
    switch (s) {
    case PathState::Unknown: return "unknown";
    case PathState::Working: return "working";
    case PathState::Suspect: return "suspect";
    case PathState::Dead: return "dead";
    }
    return "";
}

enum class EvidenceStrength { None, Probe, Data };

struct PathView {
    PathState state = PathState::Unknown;
    bool inQuarantine = false; // dead and still inside its quarantine (or a refusal cooldown)
    bool refused = false;      // a server refusal / no seat cooldown is running
    EvidenceStrength strength = EvidenceStrength::None;
    qint64 lastSuccessMs = 0;  // newest still-valid success
    qint64 dataOkMs = 0;       // newest still-valid data ok through the real tunnel (0 = none)
    int connectMs = -1;        // of the newest data ok
    int ttfbMs = -1;
    int speedMs = -1;          // measured time to proof of this strength (data: dataMs, probe: probeMs); -1 unknown
    // The Scanner's look at this path here, while the probe proof it came with is the newest (review of PR #34): scanned =
    // the Scanner proved it (works / slow), pingMs = the ms its row shows (-1 none: a QUIC path), pingSlow = its row is in
    // the slow class. Auto ranks probe-proven paths with these exactly as the Scanner's list does (PathSelect.h).
    bool scanned = false;
    int pingMs = -1;
    bool pingSlow = false;
    int pingSpeed = 3;         // its speed class (scanSpeedRank: 0 fast, 1 medium, 2 slow, 3 none): the list's tie-break
    int failStreak = 0;
    qint64 lastFailureMs = 0;
    qint64 quarantineUntilMs = 0;
    // "Proof tier" (the header): what the newest valid success is worth for the order of working paths.
    int tier = 0;              // kTierFreshData / kTierProbe / kTierStaleData / kTierNone
    bool dataFresh = false;    // a data ok not older than dataFreshMs (whatever rankByFreshness says)
    bool probeValid = false;   // a probe ok within probeOkTtlMs
    // A proof the failover may trust without probing again: fresh data or a probe pass in force.
    bool freshProof() const { return state == PathState::Working && (dataFresh || probeValid); }
};

constexpr int kTierNone = 0;
constexpr int kTierStaleData = 1;
constexpr int kTierProbe = 2;
constexpr int kTierFreshData = 3;

// The tier of a view's proofs - pure (the header, "Proof tier").
inline int proofTier(bool dataValid, bool dataFresh, bool probeValid, bool rankByFreshness)
{
    if (dataValid && (dataFresh || !rankByFreshness))
        return kTierFreshData;
    if (probeValid)
        return kTierProbe;
    return dataValid ? kTierStaleData : kTierNone;
}

struct LedgerEntry {
    QString network;
    QString path;
    QString revision;
    qint64 dataOkMs = 0;
    qint64 probeOkMs = 0;
    qint64 noDataMs = 0;       // newest tunnel "no data" (stage 2: a probe ok does not clear it)
    int connectMs = -1;
    int ttfbMs = -1;
    int dataMs = -1;           // decayed average of connect + ttfb over the data oks (a real start only)
    int probeMs = -1;          // the newest probe ok's time to proof
    int pingMs = -1;           // the Scanner's newest figure of this path here (owner question 12.12: Auto ranks probe-proven
                               // paths as the Scanner's list does); -1 none
    bool pingSlow = false;     // ...and its row was in the slow class (review of PR #34: slow after the others, as the list)
    int pingSpeed = 3;         // ...its speed class (scanSpeedRank), the list's order between equal figures (follow-up review)
    qint64 pingAtMs = 0;       // the probe proof (probeOkMs) the figure came with: a later probe proof without one (an
                               // Auto race, a re-scan without a figure) leaves it stale, and view() no longer shows it
    int failStreak = 0;
    qint64 lastFailureMs = 0;
    PathOutcome lastFailure = PathOutcome::Inconclusive;
    qint64 quarantineUntilMs = 0;
    qint64 refusedUntilMs = 0;
    qint64 touchedMs = 0;
};

class PathLedger {
public:
    static constexpr int kJsonVersion = 1;

    explicit PathLedger(LedgerTunables t = {}) : m_t(t) {}

    const LedgerTunables &tunables() const { return m_t; }
    // The server's numbers (ConnectTunables.h::ledgerTunablesTuned), applied by the engine before every choice. Only
    // the readers change: no entry is rewritten, so a number set back restores the earlier reading.
    void setTunables(const LedgerTunables &t) { m_t = t; }
    int size() const { return int(m_entries.size()); }

    // The live session carried data on this network just now (a live probe through the tunnel passed): the data proof
    // of its path is fresh as of now ("Proof tier" in the header). A data ok without a measured start: the speed
    // figures of the real start are kept, the failure streak ends as with any data ok. false = nothing kept.
    bool noteLiveData(const QString &network, const PathId &path, qint64 nowMs)
    {
        if (network.isEmpty() || !path.isValid())
            return false;
        LedgerEntry &e = m_entries[keyOf(network, path.id)];
        if (e.network.isEmpty() || e.revision != path.revision) {
            e = LedgerEntry{};
            e.network = network;
            e.path = path.id;
            e.revision = path.revision;
        }
        e = settled(e, nowMs, m_t);
        e.dataOkMs = nowMs;
        e.failStreak = 0;
        e.quarantineUntilMs = 0;
        e.refusedUntilMs = 0;
        e.touchedMs = nowMs;
        if (size() > m_t.maxEntries)
            prune(nowMs);
        return true;
    }

    // The Scanner's look at a path it just proved on this network (owner question 12.12: «why does the sort not use the
    // ping»; review of PR #34): the ms its row shows (-1 none) and its speed class (scanSpeedRank; 2 = slow), tied to the probe proof just
    // recorded (record(ProbeOk) first), so Auto orders probe-proven paths as the Scanner's list. Only on an entry that
    // holds a probe proof of this revision; false = nothing kept.
    bool notePing(const QString &network, const PathId &path, int pingMs, int speedRank, qint64 nowMs)
    {
        if (network.isEmpty() || !path.isValid())
            return false;
        const auto it = m_entries.find(keyOf(network, path.id));
        if (it == m_entries.end() || it->revision != path.revision || it->probeOkMs <= 0)
            return false;
        it->pingMs = pingMs < 0 ? -1 : pingMs;
        it->pingSpeed = speedRank < 0 || speedRank > 3 ? 3 : speedRank;
        it->pingSlow = it->pingSpeed == 2;
        it->pingAtMs = it->probeOkMs;
        it->touchedMs = std::max(it->touchedMs, nowMs);
        return true;
    }

    // Records one attributable outcome; false = nothing recorded (inconclusive, no network, no path).
    // DataOk: connectMs (start -> tunnel up; 0 = an adopted tunnel, no start measured) + ttfbMs. ProbeOk: connectMs =
    // the probe's time to proof (-1 unknown).
    bool record(const QString &network, const PathId &path, PathOutcome o, qint64 nowMs, int connectMs = -1,
                int ttfbMs = -1)
    {
        if (network.isEmpty() || !path.isValid() || !isAttributable(o))
            return false;
        LedgerEntry &e = m_entries[keyOf(network, path.id)];
        if (e.network.isEmpty() || e.revision != path.revision) {
            e = LedgerEntry{};
            e.network = network;
            e.path = path.id;
            e.revision = path.revision;
        }
        e = settled(e, nowMs, m_t); // expired failure evidence is not counted with the new observation
        switch (o) {
        case PathOutcome::DataOk:
            if (connectMs > 0 && ttfbMs >= 0)
                e.dataMs = decayedMs(e.dataMs, e.dataOkMs, connectMs + ttfbMs, nowMs);
            e.dataOkMs = nowMs;
            e.connectMs = connectMs;
            e.ttfbMs = ttfbMs;
            e.refusedUntilMs = 0;
            [[fallthrough]];
        case PathOutcome::ProbeOk:
            if (o == PathOutcome::ProbeOk) {
                e.probeOkMs = nowMs;
                if (connectMs >= 0)
                    e.probeMs = connectMs;
                // Stage 2: a tunnel that came up and carried no data outranks a light probe (device round 18.11:
                // own Xray 15 on LTE probes fine, the real tunnel passes nothing). While the mark holds
                // (noDataMarkHolds) only a data ok through the tunnel clears the failure; the probe is kept, the
                // path stays suspect / dead, so the race does not pick it again and again.
                if (noDataMarkHolds(e))
                    break;
            }
            e.failStreak = 0;
            e.quarantineUntilMs = 0;
            break;
        case PathOutcome::NoHandshake:
        case PathOutcome::NoData: {
            ++e.failStreak;
            e.lastFailureMs = nowMs;
            e.lastFailure = o;
            if (o == PathOutcome::NoData)
                e.noDataMs = nowMs;
            if (e.failStreak >= 2) {
                const int level = std::min<int>(e.failStreak - 2, int(m_t.quarantineMs.size()) - 1);
                e.quarantineUntilMs = nowMs + m_t.quarantineMs[size_t(level)];
            }
            break;
        }
        case PathOutcome::Refused:
        case PathOutcome::NoSeat:
            e.lastFailure = o;
            e.refusedUntilMs = nowMs + m_t.refusalCooldownMs;
            break;
        case PathOutcome::Inconclusive: break;
        }
        e.touchedMs = nowMs;
        if (size() > m_t.maxEntries)
            prune(nowMs);
        return true;
    }

    PathView view(const QString &network, const PathId &path, qint64 nowMs) const
    {
        PathView v;
        const auto it = m_entries.constFind(keyOf(network, path.id));
        if (it == m_entries.constEnd())
            return v;
        if (it->revision != path.revision || nowMs - it->touchedMs > m_t.evidenceTtlMs)
            return v;
        const LedgerEntry e = settled(it.value(), nowMs, m_t);
        v.failStreak = e.failStreak;
        v.lastFailureMs = e.lastFailureMs;
        v.quarantineUntilMs = e.quarantineUntilMs;
        const bool dataValid = e.dataOkMs > 0 && nowMs - e.dataOkMs <= m_t.dataOkTtlMs;
        const bool probeValid = e.probeOkMs > 0 && nowMs - e.probeOkMs <= m_t.probeOkTtlMs;
        if (dataValid) {
            v.strength = EvidenceStrength::Data;
            v.dataOkMs = e.dataOkMs;
            v.connectMs = e.connectMs;
            v.ttfbMs = e.ttfbMs;
            v.speedMs = e.dataMs;
        } else if (probeValid) {
            v.strength = EvidenceStrength::Probe;
            v.speedMs = e.probeMs;
        }
        if (probeValid && e.pingAtMs > 0 && e.pingAtMs == e.probeOkMs) { // the Scanner's look at the newest probe proof
            v.scanned = true;
            v.pingMs = e.pingMs;
            v.pingSlow = e.pingSlow;
            v.pingSpeed = e.pingSpeed;
        }
        v.dataFresh = dataValid && nowMs - e.dataOkMs <= m_t.dataFreshMs;
        v.probeValid = probeValid;
        v.tier = proofTier(dataValid, v.dataFresh, probeValid, m_t.rankByFreshness);
        v.lastSuccessMs = std::max(dataValid ? e.dataOkMs : 0, probeValid ? e.probeOkMs : 0);
        if (e.failStreak >= 2) {
            v.state = PathState::Dead;
            v.inQuarantine = nowMs < e.quarantineUntilMs;
        } else if (e.failStreak == 1) {
            v.state = PathState::Suspect;
        } else if (v.strength != EvidenceStrength::None) {
            v.state = PathState::Working;
        }
        if (nowMs < e.refusedUntilMs) {
            v.refused = true;
            v.state = PathState::Dead;
            v.inQuarantine = true;
        }
        return v;
    }

    // The view of every path of the pool on one network, keyed by path identity (what PathSelect reads).
    QHash<QString, PathView> viewOf(const QString &network, const QList<PathCandidate> &pool, qint64 nowMs) const
    {
        QHash<QString, PathView> out;
        for (const PathCandidate &c : pool)
            out.insert(c.id.id, view(network, c.id, nowMs));
        return out;
    }

    const LedgerEntry *entry(const QString &network, const QString &pathId) const
    {
        const auto it = m_entries.constFind(keyOf(network, pathId));
        return it == m_entries.constEnd() ? nullptr : &it.value();
    }

    // "The real tunnel of this path carried no data on this network" (the Scanner's «Не удалось», via
    // ServiceEngine::failedInTunnelHere): the probe-pass block's own rule, on an entry view() still reads (this
    // revision, touched within evidenceTtlMs).
    bool tunnelNoDataHere(const QString &network, const PathId &path, qint64 nowMs) const
    {
        const auto it = m_entries.constFind(keyOf(network, path.id));
        if (it == m_entries.constEnd())
            return false;
        if (it->revision != path.revision || nowMs - it->touchedMs > m_t.evidenceTtlMs)
            return false;
        return noDataMarkHolds(settled(it.value(), nowMs, m_t));
    }

    // The time of the streak's newest failure: lastFailureMs (every no handshake / no data sets it; persisted as "lf"
    // since the ledger's first version); an entry without it falls back to the no-data time - never to touchedMs,
    // which probe passes refresh. 0 = no failure time known.
    static qint64 lastFailureAt(const LedgerEntry &e) { return e.lastFailureMs > 0 ? e.lastFailureMs : e.noDataMs; }

    // The one settle rule over an entry (device round R 26.11, review of 1ff3cf163): failure evidence is void once
    // the quarantine is over and the newest failure is at least failureTtlMs old - the streak, the no-data time and
    // the ended quarantine. The data proof goes with it only when the forgotten evidence holds a tunnel that carried
    // no data not older than that proof (noDataMarkHolds; review of 863c9d8e8): a no-data superseded the proof, and
    // forgetting the failure for age does not bring the proof back. Lost handshakes alone, of any count, are
    // forgotten with the proof kept - forgetting by age is never harsher than the probe lift (one lost handshake
    // must not kill a path). Probe facts are kept. A live failure is never shortened or extended by a probe
    // pass: the pass changes neither the newest failure's time nor the quarantine. A streak with no failure time at
    // all (a hand-made entry) is left to the entry's evidenceTtlMs. Applied to the stored entry at the top of
    // record() and to a copy in every const reader.
    static LedgerEntry settled(LedgerEntry e, qint64 nowMs, const LedgerTunables &t)
    {
        if (e.failStreak <= 0)
            return e;
        const qint64 last = lastFailureAt(e);
        if (last <= 0 || nowMs < e.quarantineUntilMs || nowMs - last < t.failureTtlMs)
            return e;
        const bool supersededProof = noDataMarkHolds(e); // only a tunnel that carried no data supersedes a data proof
        e.failStreak = 0;
        e.noDataMs = 0;
        e.quarantineUntilMs = 0;
        if (supersededProof) {
            e.dataOkMs = 0;
            e.connectMs = -1;
            e.ttfbMs = -1;
            e.dataMs = -1;
        }
        return e;
    }

    // The tunnel "no data" mark on a settled entry - the probe-pass block (record) and tunnelNoDataHere: the tunnel
    // came up and carried no data, and nothing carried data through it since.
    static bool noDataMarkHolds(const LedgerEntry &e)
    {
        return e.failStreak > 0 && e.noDataMs > 0 && e.noDataMs >= e.dataOkMs;
    }

    // Drops entries untouched for evidenceTtlMs, then the oldest beyond maxEntries.
    void prune(qint64 nowMs)
    {
        for (auto it = m_entries.begin(); it != m_entries.end();)
            it = nowMs - it->touchedMs > m_t.evidenceTtlMs ? m_entries.erase(it) : std::next(it);
        trimToSize();
    }

    QByteArray toJson() const
    {
        QJsonArray arr;
        for (const QString &k : sortedKeys()) {
            const LedgerEntry e = m_entries.value(k);
            arr.append(QJsonObject{
                { QStringLiteral("n"), e.network }, { QStringLiteral("p"), e.path }, { QStringLiteral("r"), e.revision },
                { QStringLiteral("d"), double(e.dataOkMs) }, { QStringLiteral("pr"), double(e.probeOkMs) }, { QStringLiteral("nd"), double(e.noDataMs) },
                { QStringLiteral("c"), e.connectMs }, { QStringLiteral("t"), e.ttfbMs }, { QStringLiteral("f"), e.failStreak },
                { QStringLiteral("dm"), e.dataMs }, { QStringLiteral("pm"), e.probeMs }, { QStringLiteral("gm"), e.pingMs }, { QStringLiteral("gs"), e.pingSlow }, { QStringLiteral("gr"), e.pingSpeed }, { QStringLiteral("ga"), double(e.pingAtMs) },
                { QStringLiteral("lf"), double(e.lastFailureMs) },
                { QStringLiteral("lo"), QString::fromLatin1(pathOutcomeName(e.lastFailure)) },
                { QStringLiteral("q"), double(e.quarantineUntilMs) }, { QStringLiteral("ru"), double(e.refusedUntilMs) },
                { QStringLiteral("u"), double(e.touchedMs) } });
        }
        const QJsonObject root{ { QStringLiteral("v"), kJsonVersion }, { QStringLiteral("e"), arr } };
        return QJsonDocument(root).toJson(QJsonDocument::Compact);
    }

    static PathLedger fromJson(const QByteArray &json, LedgerTunables t = {})
    {
        PathLedger l(t);
        const QJsonDocument doc = QJsonDocument::fromJson(json);
        if (!doc.isObject() || doc.object().value(QStringLiteral("v")).toInt(-1) != kJsonVersion)
            return l;
        for (const QJsonValue &v : doc.object().value(QStringLiteral("e")).toArray()) {
            const QJsonObject o = v.toObject();
            LedgerEntry e;
            e.network = o.value(QStringLiteral("n")).toString();
            e.path = o.value(QStringLiteral("p")).toString();
            if (e.network.isEmpty() || e.path.isEmpty())
                continue;
            e.revision = o.value(QStringLiteral("r")).toString();
            e.dataOkMs = qint64(o.value(QStringLiteral("d")).toDouble());
            e.probeOkMs = qint64(o.value(QStringLiteral("pr")).toDouble());
            e.noDataMs = qint64(o.value(QStringLiteral("nd")).toDouble());
            e.connectMs = o.value(QStringLiteral("c")).toInt(-1);
            e.ttfbMs = o.value(QStringLiteral("t")).toInt(-1);
            e.dataMs = o.value(QStringLiteral("dm")).toInt(-1);
            e.probeMs = o.value(QStringLiteral("pm")).toInt(-1);
            e.pingMs = o.value(QStringLiteral("gm")).toInt(-1);
            e.pingSlow = o.value(QStringLiteral("gs")).toBool(false);
            e.pingSpeed = o.value(QStringLiteral("gr")).toInt(e.pingSlow ? 2 : 3);
            e.pingAtMs = qint64(o.value(QStringLiteral("ga")).toDouble()); // absent (a ledger before it): no Scanner look
            e.failStreak = std::max(0, o.value(QStringLiteral("f")).toInt());
            e.lastFailureMs = qint64(o.value(QStringLiteral("lf")).toDouble());
            e.lastFailure = pathOutcomeFromName(o.value(QStringLiteral("lo")).toString());
            e.quarantineUntilMs = qint64(o.value(QStringLiteral("q")).toDouble());
            e.refusedUntilMs = qint64(o.value(QStringLiteral("ru")).toDouble());
            e.touchedMs = qint64(o.value(QStringLiteral("u")).toDouble());
            l.m_entries.insert(keyOf(e.network, e.path), e);
        }
        l.trimToSize();
        return l;
    }

private:
    // The decayed average: the older value weighs (1 - speedWeight), halved for every speedHalfLifeMs since it was
    // measured; the new sample weighs speedWeight.
    int decayedMs(int oldMs, qint64 oldAtMs, int sampleMs, qint64 nowMs) const
    {
        if (oldMs < 0 || oldAtMs <= 0)
            return sampleMs;
        const double age = double(std::max<qint64>(0, nowMs - oldAtMs));
        const double wOld = (1.0 - m_t.speedWeight) * std::pow(0.5, age / double(std::max<long long>(1, m_t.speedHalfLifeMs)));
        return int(std::lround((wOld * oldMs + m_t.speedWeight * sampleMs) / (wOld + m_t.speedWeight)));
    }

    static QString keyOf(const QString &network, const QString &pathId)
    {
        return network + QChar(0x1f) + pathId;
    }

    QStringList sortedKeys() const
    {
        QStringList keys = m_entries.keys();
        std::sort(keys.begin(), keys.end());
        return keys;
    }

    void trimToSize()
    {
        if (size() <= m_t.maxEntries)
            return;
        std::vector<std::pair<qint64, QString>> order;
        for (auto it = m_entries.constBegin(); it != m_entries.constEnd(); ++it)
            order.emplace_back(it->touchedMs, it.key());
        std::sort(order.begin(), order.end());
        const size_t drop = size_t(size() - std::max(0, m_t.maxEntries));
        for (size_t i = 0; i < drop; ++i)
            m_entries.remove(order[i].second);
    }

    LedgerTunables m_t;
    QHash<QString, LedgerEntry> m_entries;
};

} // namespace avpn::path
