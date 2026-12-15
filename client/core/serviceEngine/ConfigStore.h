#pragma once
#include <QString>
#include <QStringList>
#include <QVersionNumber>

namespace avpn {

enum class UpdateVerdict { Ok, Recommend, Block };

// Чистая логика (тестируется без Settings).
// Пустой порог отсекается isNull(); 0.0.0 не блокирует, т.к. ни одна реальная версия не ниже нуля.
inline UpdateVerdict compareVersions(const QString &appVer, const QString &minVer,
                                     const QString &recVer)
{
    const QVersionNumber app = QVersionNumber::fromString(appVer);
    const QVersionNumber mn = QVersionNumber::fromString(minVer);
    const QVersionNumber rc = QVersionNumber::fromString(recVer);
    if (!mn.isNull() && QVersionNumber::compare(app, mn) < 0)
        return UpdateVerdict::Block;
    if (!rc.isNull() && QVersionNumber::compare(app, rc) < 0)
        return UpdateVerdict::Recommend;
    return UpdateVerdict::Ok;
}

} // namespace avpn

#ifndef AVPN_CONFIGSTORE_TEST
#include "version.h"
#include "secureQSettings.h" // client/secureQSettings.h (путь core/SecureQSettings.h из PR #1 не существует — ломал сборку)

namespace avpn {

class ConfigStore
{
public:
    static constexpr QLatin1String kLkgConfigKey{"avpn/lkgConfig"};
    static constexpr QLatin1String kLkgConfigAtKey{"avpn/lkgConfigAtMs"};
    static constexpr QLatin1String kLkgEdgesKey{"avpn/lkgEdges"};

    // receivedAtMs (5.1.109) - when this signed body was received and verified: the cached
    // xray_client=true is honoured only for a bounded time after it (ConfigCachePolicy.h).
    static void saveConfig(const QByteArray &body, qint64 receivedAtMs)
    {
        settings().setValue(kLkgConfigKey, body);
        settings().setValue(kLkgConfigAtKey, receivedAtMs);
    }
    static QByteArray loadConfig() { return settings().value(kLkgConfigKey).toByteArray(); }
#ifdef Q_OS_IOS
    static void saveSignature(const QByteArray &sig) { settings().setValue(QStringLiteral("avpn/lkgConfigSig"), sig); }
    static QByteArray signature() { return settings().value(QStringLiteral("avpn/lkgConfigSig")).toByteArray(); }
#endif
    // 0 = unknown: a cache written by a build before 139 carries no receive time.
    static qint64 configReceivedAtMs() { return settings().value(kLkgConfigAtKey).toLongLong(); }

    static void saveEdges(const QStringList &edges)
    {
        settings().setValue(kLkgEdgesKey, edges.join(QLatin1Char('\n')));
    }
    static QStringList loadEdges()
    {
        const QString s = settings().value(kLkgEdgesKey).toString();
        return s.isEmpty() ? QStringList() : s.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    }

    // R1a (device round 4): no stored active edge any more - every run starts at the Russian entry.

private:
    static SecureQSettings &settings()
    {
        static SecureQSettings s(QStringLiteral(ORGANIZATION_NAME), QStringLiteral(APPLICATION_NAME));
        return s;
    }
};

} // namespace avpn
#endif // AVPN_CONFIGSTORE_TEST
