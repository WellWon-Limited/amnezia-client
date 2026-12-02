// Tribe subscription request contract shared by synchronous and asynchronous callers.
#pragma once

#include <QDebug>
#include <QRegularExpression>
#include <QUrl>
#include <QUrlQuery>

#include "TierAccess.h" // AVPN two tiers: distributionChannel (contract 1.23.0, Android channel=play|apk)

namespace avpn {

inline QUrl versionedSubscriptionUrl(const QString &baseUrl,
                                     const QString &applicationVersion)
{
    QUrl url(baseUrl + QStringLiteral("/v1/subscription"));
    static const QRegularExpression version(
        QStringLiteral("^[0-9]+(?:\\.[0-9]+){2,3}$"));
    if (!version.match(applicationVersion).hasMatch()
        || applicationVersion.size() > 32) {
        // Never turn a packaging/version regression into an empty URL and a
        // broken subscription. The backend keeps the legacy request compatible.
        qWarning() << "invalid application version; using unversioned subscription URL";
        const QString channel = distributionChannel();
        if (!channel.isEmpty()) {
            QUrlQuery q;
            q.addQueryItem(QStringLiteral("channel"), channel);
            url.setQuery(q);
        }
        return url;
    }
    QUrlQuery query;
    query.addQueryItem(QStringLiteral("app_version"), applicationVersion);
    // AVPN two tiers (contract 1.23.0): Android tells its distribution channel; elsewhere nothing is added
    const QString channel = distributionChannel();
    if (!channel.isEmpty())
        query.addQueryItem(QStringLiteral("channel"), channel);
    url.setQuery(query);
    return url;
}

} // namespace avpn
