// AVPN (reliability audit 12.12.2026 F4; CONNECT-INVARIANTS §20a): the server switch of the Android VPN service's own dead-
// tunnel watch (TribeServiceWatch.kt), handed to the service process as a FILE. [header-only, QtCore]
//
// Why a file: the app's engine and its config live in the UI process; the VPN service runs in its own process
// (:amneziaAwgService) and keeps running while Android freezes or kills the UI process - exactly when the watch matters.
// The service reads this file on every look (every 5 s), so the server's "off" reaches a running session at once, and an
// Always-on / boot start (no app) finds the last applied state. The app writes it on every config it applies (the LKG at
// start and each fetch) - the pattern of the RU split's list file (DirectSplitList.h).
//
// Contract with TribeServiceWatch.kt ServiceWatchConfig.parse (same clamps both sides):
//   {"on":true,"start_deadline_s":20,"stall_s":20,"backoff_s":30,"backoff_max_s":120}
//   on = features.android_service_watch (missing = false); numbers from client_numbers android_sw_* (missing = defaults):
//   start_deadline_s 10..120 (20) - a start / rebuild without a first handshake this long, and the app's grace after it
//                                   left, before the service may act;
//   stall_s          8..120 (20)  - the AmneziaWG stall verdict (demand out, nothing back) that counts as dead;
//   backoff_s        15..600 (30) - the wait after the first re-up, doubled per re-up up to backoff_max_s;
//   backoff_max_s    15..1800 (120), never below backoff_s.
//   The switch off: {"on":false} (a failed write removes the file; no file = off).
// Pure apart from the write; unit tests: tests/build_android_service_watch.sh.
#pragma once

#include <QByteArray>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QString>

#include <functional>

namespace avpn {

inline const QString kAndroidServiceWatchFlag = QStringLiteral("android_service_watch");
inline constexpr const char *kAndroidServiceWatchFile = "tribe-service-watch.json"; // = ServiceWatchConfig.FILE

struct AndroidServiceWatchTunables {
    bool on = false;
    int startDeadlineS = 20;
    int stallS = 20;
    int backoffS = 30;
    int backoffMaxS = 120;
};

inline int androidServiceWatchClamp(double v, int lo, int hi)
{
    if (!(v == v)) // NaN
        return lo;
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return int(v);
}

// From the applied config: the switch and the numbers, clamped. flag(key) / number(key, default) are the TuningStore
// readers (TuningStore::flag(key, false), TuningStore::numberOr) - parameters so the test feeds its own.
inline AndroidServiceWatchTunables androidServiceWatchTunables(const std::function<bool(const QString &)> &flag,
                                                               const std::function<double(const QString &, double)> &number)
{
    AndroidServiceWatchTunables t;
    t.on = flag(kAndroidServiceWatchFlag);
    t.startDeadlineS = androidServiceWatchClamp(number(QStringLiteral("android_sw_start_deadline_s"), 20), 10, 120);
    t.stallS = androidServiceWatchClamp(number(QStringLiteral("android_sw_stall_s"), 20), 8, 120);
    t.backoffS = androidServiceWatchClamp(number(QStringLiteral("android_sw_backoff_s"), 30), 15, 600);
    t.backoffMaxS = androidServiceWatchClamp(number(QStringLiteral("android_sw_backoff_max_s"), 120), 15, 1800);
    if (t.backoffMaxS < t.backoffS)
        t.backoffMaxS = t.backoffS;
    return t;
}

// The file's text: the switch off carries nothing else (the service reads "off" and nothing more).
inline QByteArray androidServiceWatchJson(const AndroidServiceWatchTunables &t)
{
    QJsonObject o;
    o.insert(QStringLiteral("on"), t.on);
    if (t.on) {
        o.insert(QStringLiteral("start_deadline_s"), t.startDeadlineS);
        o.insert(QStringLiteral("stall_s"), t.stallS);
        o.insert(QStringLiteral("backoff_s"), t.backoffS);
        o.insert(QStringLiteral("backoff_max_s"), t.backoffMaxS);
    }
    return QJsonDocument(o).toJson(QJsonDocument::Compact);
}

// Atomic write (the service never reads half a file). A failed write removes the file: no file = off, never a stale "on".
// true = the file now says what [t] says (or, no file left, "off" when t.on is false).
inline bool writeAndroidServiceWatchFile(const QString &path, const AndroidServiceWatchTunables &t)
{
    const QByteArray text = androidServiceWatchJson(t);
    QFile current(path);
    if (current.open(QIODevice::ReadOnly) && current.readAll() == text)
        return true; // unchanged: no write on every config apply
    current.close();
    QSaveFile f(path);
    if (f.open(QIODevice::WriteOnly) && f.write(text) == text.size() && f.commit())
        return true;
    QFile::remove(path);
    // "off" is reported only when no file is left: a stale "on" that could not be removed is a failure (review of PR #38,
    // Neon F4)
    return !t.on && !QFile::exists(path);
}

} // namespace avpn
