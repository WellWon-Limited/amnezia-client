// AVPN (Android userspace RU split, CONNECT-INVARIANTS §28 extended to Android, lane A: own Xray): the RU split list as a
// FILE the tunnel reads instead of OS routes. [header-only, QtCore]
//
// Why: on Android 13+ the route budget is 0 (RouteBudget.h: 10,841 excludeRoutes broke connects - 0 of 3 connects,
// FAILED BINDER TRANSACTION, 38-42 s builds), so RU sites went through the VPN and only the apps layer worked. Every
// Xray / sing-box client (v2rayNG, Happ, sing-box) takes everything into one tun and routes the RU destinations to a
// direct outbound inside the core, with protected sockets. iOS does the same behind features.ios_userspace_split
// (XrayDirectSplit.swift, awg-apple patch 0009). Here the Android twin, behind features.android_userspace_split
// (missing = false):
//   - the engine's seed writes the FULL list (the RU sites list with its foreign endpoints when the mode is on, the
//     Li Auto ranges when that switch is on; never_bypass filtered at ingest, the control plane carved out - exactly the
//     ranges the route seed starts from, never cut to a budget) to <app files dir>/direct-split.txt, one range per line,
//     trailing newline - the iOS format (ios_controller.mm writeDirectSplitList);
//   - an OWN Xray start whose list matches the switches gets the key directSplit = "1" and NO OS route of the split
//     (RuSplitPolicy.h RuSplitMech::Core: the store's site split is off for that start); Xray.kt reads the file and
//     injects one freedom outbound "tribe-direct" (last) and one ip rule (first) - XrayDirectSplit.kt, the Kotlin twin
//     of XrayDirectSplit.swift. Its dials are protected like every core dial (libxray patch 0003 controller slot);
//   - an OWN AmneziaWG start (lane B, awg-android tribe.2 patch 0002) takes the same mechanism: the key goes in its
//     envelope, Wireguard.kt hands the file to libwg-go, whose gVisor userspace stack terminates the listed TCP/UDP
//     flows and re-dials them through protected sockets (directsplit.go - the twin of awg-apple 0009);
//   - a provider (upstream) session and an imported config are never touched;
//   - flag off: nothing is written, nothing decided differently - the behaviour before, byte for byte
//     (tests/direct_split_list_check.cpp, tests/ru_split_policy_check.cpp P6).
// Pure apart from the file write; unit tests: tests/build_direct_split_list.sh.
#pragma once

#include <QByteArray>
#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QJsonObject>
#include <QList>
#include <QSaveFile>
#include <QString>
#include <QStringList>

#include <atomic>
#include <optional>

namespace avpn {

// The server switch (/v1/config features; missing = false). Android only - no other platform reads it.
inline const QString kAndroidUserspaceSplitFlag = QStringLiteral("android_userspace_split");
// The file in the app's files dir (Qt AppDataLocation on Android = Context.getFilesDir(), the dir Xray.kt reads).
inline constexpr const char *kDirectSplitListFile = "direct-split.txt";
// What the tunnel really applied for the start that carried directSplit (review of PR #27, F1): written by the tunnel
// side next to the list - Android: Xray.kt in the files dir; iOS: the extension in the App Group (and the app itself
// when it fell back to routes). Text: "<ranges>\n" (> 0 = the rule holds that many ranges, <= 0 = nothing applied,
// everything through the tunnel) or "routes\n" (iOS: the list went as system routes). The app removes it before each
// such start, so a file present after the start belongs to it.
inline constexpr const char *kDirectSplitAppliedFile = "direct-split-applied.txt";
// Follow-up review of PR #27 (R2): the envelope key of a Core start whose RU resolver mask stands only on the core rule -
// the resolvers of a plain start {dns1, dns2}. The tunnel side (XrayDirectSplit.kt settleDns) installs them instead of the
// RU pair unless the list it loaded sends both RU resolvers direct.
inline constexpr const char *kDirectSplitDnsKey = "directSplitDns";

// What the last seed wrote (one per process; the GUI thread writes it, the tunnel control reads it on the same thread).
struct DirectSplitListState {
    bool written = false; // the file holds exactly the list below
    int ranges = 0;       // lines written
    bool sites = false;   // it includes the RU sites list (the mode «Доступ к сайтам РФ» with its right)
    bool liAuto = false;  // it includes the Li Auto ranges
    QByteArray revision; // Android: exact bytes committed by the last successful seed
};

class DirectSplitListStore
{
public:
    static void set(const DirectSplitListState &s) { slot() = s; }
    static void clear() { slot() = DirectSplitListState{}; }
    static DirectSplitListState get() { return slot(); }

private:
    static DirectSplitListState &slot()
    {
        static DirectSplitListState s;
        return s;
    }
};

// The file's text: one range per line, trailing newline, in the order given; an empty list is an empty file.
inline QByteArray directSplitListText(const QStringList &ranges)
{
    QByteArray text;
    text.reserve(int(ranges.size()) * 20);
    for (const QString &r : ranges) {
        const QString t = r.trimmed();
        if (t.isEmpty())
            continue;
        text.append(t.toLatin1());
        text.append('\n');
    }
    return text;
}

inline int directSplitListLines(const QByteArray &text)
{
    return int(text.count('\n'));
}

// Atomic write (QSaveFile: the reader never sees half a list). false = nothing usable was written.
inline bool writeDirectSplitListFile(const QString &path, const QByteArray &text)
{
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly))
        return false;
    if (f.write(text) != text.size()) {
        f.cancelWriting();
        return false;
    }
    return f.commit();
}

// Whether the list file may exist at all: the server switch on and at least one of the two switches on. Otherwise the
// file must not be on disk - it is the authorization a replayed envelope reads (review of PR #27, F2).
inline bool directSplitWanted(bool flagOn, bool sitesModeOn, bool liAutoOn)
{
    return flagOn && (sitesModeOn || liAutoOn);
}

// Follow-up review of PR #27 (R1): a refresh outside a start (the server config, the switches) may WRITE the list only
// once the signed bypass list of this process is loaded (BypassListService::start, its LKG) - before that the source
// would be the compiled defaults, put over the server's list that an Always-on replay then reads. The removal (list not
// wanted) always runs at once.
inline bool directSplitRefreshMayRun(bool listsLoaded, bool wanted)
{
    return listsLoaded || !wanted;
}

// The revocation of the list (follow-up review of PR #27, F2): removed; if the removal fails, truncated to an empty file -
// the tunnel reads no range from it (Xray.kt NO_RANGES: everything through the VPN). true = no range can be read any
// more (no file, or an empty one).
inline bool revokeDirectSplitListFile(const QString &path)
{
    if (!QFile::exists(path) || QFile::remove(path))
        return true;
    QFile f(path);
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        f.close();
        return QFileInfo(path).size() == 0;
    }
    return false;
}

// THE gate of the core mechanism for one start: Android, the server switch on, an OWN session of either transport (own
// Xray - XrayDirectSplit.kt; own AmneziaWG - libwg-go directsplit.go, lane B; never a provider's), and a written,
// non-empty list that matches the switches of this start (a list seeded for other switches would send a range direct
// the user did not ask for, or miss one he did). Anything else = false: the start is decided exactly as before (routes
// within the budget, the apps layer). The transport argument stays for the call sites' clarity: both own transports
// take the mechanism since awg-android tribe.2.
inline bool directSplitCoreApplies(bool android, bool flagOn, bool /*xray*/, bool provider,
                                   const DirectSplitListState &list, bool sitesModeOn, bool liAutoOn)
{
    if (!android || !flagOn || provider)
        return false;
    if (!(sitesModeOn || liAutoOn))
        return false;
    return list.written && list.ranges > 0 && list.sites == sitesModeOn && list.liAuto == liAutoOn;
}

// The applied result of the running start (review of PR #27, F1): the decision before the start is not what runs when
// the tunnel side could not apply it. Unknown = no report (yet, or the platform has none: the system applies its routes
// itself); NotApplied = the tunnel runs every RU site through the VPN; Applied = confirmed.
enum class RuSplitApplied { Unknown, Applied, NotApplied };

// One per process, reset by every start (VpnConnectionTunnelControl::invokeConnect). Writers: macOS/Windows
// XrayProtocol (in the app process: the ranges placed or not), the engine from the applied file (Android, iOS).
class RuSplitAppliedStore
{
public:
    static void reset() { slot().store(int(RuSplitApplied::Unknown)); }
    static void set(RuSplitApplied v) { slot().store(int(v)); }
    static RuSplitApplied get() { return RuSplitApplied(slot().load()); }

private:
    static std::atomic<int> &slot()
    {
        static std::atomic<int> v{int(RuSplitApplied::Unknown)};
        return v;
    }
};

// The applied file's text -> the result: nullopt (no file / empty / unreadable text) = not reported yet.
inline std::optional<RuSplitApplied> directSplitAppliedFrom(const QByteArray &text)
{
    const QByteArray t = text.trimmed();
    if (t.isEmpty())
        return std::nullopt;
    if (t == "routes")
        return RuSplitApplied::Applied;
    bool ok = false;
    const int n = t.split('\n').first().trimmed().toInt(&ok);
    if (!ok)
        return std::nullopt;
    return n > 0 ? RuSplitApplied::Applied : RuSplitApplied::NotApplied;
}

// Android (AND-SW9, DirectSplitRevision.kt): lowercase SHA-256 of the file bytes including
// the final LF. The first line remains the range count for older readers.
inline QByteArray directSplitRevision(const QByteArray &text)
{
    return QCryptographicHash::hash(text, QCryptographicHash::Sha256).toHex();
}

inline QByteArray directSplitAppliedRevision(const std::optional<QByteArray> &text)
{
    if (!text || directSplitAppliedFrom(*text) != RuSplitApplied::Applied)
        return {};
    const auto lines = text->split('\n');
    if (lines.size() != 2 && !(lines.size() == 3 && lines.last().isEmpty()))
        return {};
    const auto &rev = lines.at(1);
    return rev.size() == 64 && QByteArray::fromHex(rev).toHex() == rev ? rev : QByteArray{};
}

// The live fact "this session sends RU SITES direct" from the running start's config report
// (VpnConnectionTunnelControl::lastConfigReport, RuSplitPolicy.h insertRuSplitReport) and its applied result: a split
// mechanism is on and it carries the sites list (sites_direct; Li Auto alone does not count), and the tunnel side did
// not report it unapplied. A start that hands the list to the tunnel as a file (userspace_split: the Android core rule,
// the iOS extension) counts only once the tunnel CONFIRMED it - a list it could not read means everything goes through
// the VPN. Empty report (no start of this process, e.g. an adopted session) = false - never a guess. The caller adds
// "connected".
inline bool sessionSitesDirect(const QJsonObject &configReport, RuSplitApplied applied)
{
    if (!(configReport.value(QStringLiteral("split_on")).toBool()
          && configReport.value(QStringLiteral("sites_direct")).toBool()))
        return false;
    if (applied == RuSplitApplied::NotApplied)
        return false;
    if (configReport.value(QStringLiteral("userspace_split")).toBool())
        return applied == RuSplitApplied::Applied;
    return true;
}

// Follow-up review of PR #27 (F3): the live fact of a session this process did not start (the app's process restarted while
// the VPN service kept the tunnel: an adopted session, an empty report). On Android the service writes the applied file
// for every start that asked for the core split - a replay included - and the app removes it before every start it
// makes, so a file present while connected belongs to the running session. The sites are in its list while the mode is
// on (a change of the mode restarts the tunnel: reapplyBypass). Elsewhere the store stays Unknown for an adopted session:
// false, never a guess.
inline bool adoptedSitesDirect(RuSplitApplied applied, bool sitesModeOn)
{
    return applied == RuSplitApplied::Applied && sitesModeOn;
}

// Final follow-up review of PR #27 (R3): the applied result is READ, never remembered - the engine calls this on every
// change and every tick while connected with the applied file's text (nullopt = no file). A replay by the system (Always-on,
// a restart of the service) rewrites the file without the app, so a first answer kept in a cache would outlive the
// tunnel it described. No file: for an adopted session (no start of this process) the running session did not ask for the
// core split - NotApplied; for a start of this process the tunnel has not reported yet - Unknown.
inline RuSplitApplied appliedFromFile(const std::optional<QByteArray> &text, bool adopted)
{
    if (!text.has_value())
        return adopted ? RuSplitApplied::NotApplied : RuSplitApplied::Unknown;
    return directSplitAppliedFrom(*text).value_or(adopted ? RuSplitApplied::NotApplied : RuSplitApplied::Unknown);
}

// Final follow-up review of PR #27 (F1, Windows): the service's seeding status, polled while the session runs
// (VpnConnectionTunnelControl::pollXrayRuntimeStatus) - the result follows every poll once XrayProtocol has put the
// session's first answer (a session that handed no split leaves the store Unknown and is never touched). placed = routes
// on the uplink and no refused permit (avpn::winxray::splitPlaced).
inline RuSplitApplied followServiceSeeding(RuSplitApplied current, bool placed)
{
    if (current == RuSplitApplied::Unknown)
        return current;
    return placed ? RuSplitApplied::Applied : RuSplitApplied::NotApplied;
}

// The engine's live fact while connected: the running start's report, or - no start of this process - the adopted rule.
inline bool liveSitesDirect(const QJsonObject &configReport, RuSplitApplied applied, bool sitesModeOn)
{
    if (configReport.isEmpty())
        return adoptedSitesDirect(applied, sitesModeOn);
    return sessionSitesDirect(configReport, applied);
}

// Reliability audit 12.12.2026 (F10; device round 12.12 ROUND-1212 "Observations"): a session this process did not start
// (the app's process came back to a tunnel the VPN service started alone - Always-on, boot, a restart of the service) runs
// the split of the SAVED start envelope, which can differ from what a start now would do: the server switch
// android_userspace_split or the list changed while the app was away (the replay of an envelope saved with the switch off
// splits nothing; one saved with it on keeps splitting after the switch went off). The app then only kept the honest
// caption and never applied the current state until a manual reconnect. With features.android_split_reapply_adopted
// (default false) the engine restarts such a session ONCE through the switches' own path (reapplyBypass - what a change of
// the mode does), so the running session follows the switches like an own start would.
//   flagOn          features.android_split_reapply_adopted;
//   connected/adopted the engine is connected to a session with no start report of this process (an adopted one);
//   ownSessionKnown the service named an own node of ours (tribeSessionMetadata node_id present, upstream != 1) - a
//                   provider session or an imported config is never touched;
//   applied         the adopted session's applied result (appliedFromFile with adopted = true: no file = NotApplied);
//   startWouldSplit directSplitCoreApplies(...) for a start now (the list written and matching the switches);
//   alreadyAsked    asked once for this adopted session (the restart is our own start: its report ends "adopted").
// true = call reapplyBypass() now.
inline bool adoptedSplitNeedsReapply(bool flagOn, bool connected, bool adopted, bool ownSessionKnown, RuSplitApplied applied,
                                     bool startWouldSplit, bool alreadyAsked, const QByteArray &running = {},
                                     const QByteArray &current = {})
{
    if (!flagOn || !connected || !adopted || !ownSessionKnown || alreadyAsked)
        return false;
    if (applied == RuSplitApplied::Unknown)
        return false; // nothing known about the running session: never a guess
    if ((applied == RuSplitApplied::Applied) != startWouldSplit)
        return true;
    return startWouldSplit && !running.isEmpty() && !current.isEmpty() && running != current;
}

// Review of PR #27 (F3): where the RU sites go direct for the checks that probe them (the Doctor's RU-sites stage and its
// direct-speed comparison, the RU-sites check RuSplitSentinel): the OS site routes (bypassSitesOn) or, at a route budget of
// 0, the running session's live fact (the core rule of the Android userspace split). Off Android = bypassSitesOn.
inline bool ruSitesProbeDirect(bool routeSitesOn, bool sessionSitesDirectNow)
{
    return routeSitesOn || sessionSitesDirectNow;
}

} // namespace avpn
