// AVPN developer tools of the TEST build (-DAVPN_DEV_TOOLS=ON; env AVPN_DEV_TOOLS=1 for the dev scripts).
// One reader for the two control files, shared by every platform that has a test build (iOS, Android):
//   <controlDir>/tribe-dev-flags.json  {"path_race": true, ...}  client feature flags forced over the server's
//   <controlDir>/tribe-reset-ledger    existence = the next start begins with an empty path ledger (consumed once)
// controlDir: iOS = Documents (the iPhone tester reads/writes the app container); Android = the app's files dir
// (QStandardPaths AppDataLocation = /data/data/<pkg>/files), which the Mac reaches through `adb shell run-as <pkg>`
// of a debuggable build and which needs no storage permission and is not world-readable; other platforms = Documents.
// Everything below exists only when AVPN_DEV_TOOLS is defined: a release build compiles none of it.
#pragma once

#ifdef AVPN_DEV_TOOLS
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QSettings>
#include <QStandardPaths>
#include <QString>

namespace avpn::devtools {

inline constexpr bool kEnabled = true;

inline QString controlDir()
{
#ifdef Q_OS_ANDROID
    return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
#else
    return QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation);
#endif
}

inline QString controlPath(const QString &name)
{
    return controlDir() + QLatin1Char('/') + name;
}

// The flags of tribe-dev-flags.json (boolean values only); empty when the file is missing or unreadable.
inline QMap<QString, bool> readDevFlags(const QString &dir = controlDir())
{
    QMap<QString, bool> flags;
    QFile f(dir + QStringLiteral("/tribe-dev-flags.json"));
    if (f.open(QIODevice::ReadOnly)) {
        const QJsonObject o = QJsonDocument::fromJson(f.read(16384)).object();
        for (auto it = o.constBegin(); it != o.constEnd(); ++it)
            if (it.value().isBool())
                flags.insert(it.key(), it.value().toBool());
    }
    return flags;
}

// True once when tribe-reset-ledger exists: the file is removed (consumed) and the caller empties its ledger.
inline bool consumeResetLedger(const QString &dir = controlDir())
{
    const QString control = dir + QStringLiteral("/tribe-reset-ledger");
    if (!QFile::exists(control))
        return false;
    QFile::remove(control);
    return true;
}

} // namespace avpn::devtools
#else
namespace avpn::devtools {
inline constexpr bool kEnabled = false;
}
#endif
