#ifndef AVPN_XRAYIPV6ENDPOINT_H
#define AVPN_XRAYIPV6ENDPOINT_H

// AVPN (release 159, H-16): does the session dial a server by an IPv6 address? On macOS the refusing ::/1 and 8000::/1
// also turn away a socket bound to the physical interface (check/mac-v6-refusal: EHOSTUNREACH; the IPv4 half of the same
// kernel rule is why RouterMac::routeAddXray exists). Such a session keeps the pf block alone, as before 159. A server
// given by name needs nothing: its IPv6 answer fails at once and the IPv4 one is dialled.
// Pure (QtCore + QHostAddress): service/server/tests/xray_ipv6_endpoint_check.cpp.

#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QString>

namespace avpn {

inline bool namesIpv6Address(const QJsonValue &v)
{
    if (v.isArray()) {
        for (const QJsonValue &e : v.toArray())
            if (namesIpv6Address(e))
                return true;
        return false;
    }
    const QJsonObject o = v.toObject();
    for (auto it = o.begin(); it != o.end(); ++it) {
        if (it->isString()) {
            // "address": a server of vnext / servers; "endpoint": "[2001:db8::1]:51820" of a WireGuard outbound.
            if (it.key() != QLatin1String("address") && it.key() != QLatin1String("endpoint"))
                continue;
            QString a = it->toString().trimmed();
            if (a.startsWith(QLatin1Char('[')))
                a = a.mid(1, a.indexOf(QLatin1Char(']')) - 1);
            if (QHostAddress(a).protocol() == QAbstractSocket::IPv6Protocol)
                return true;
        } else if (namesIpv6Address(*it)) {
            return true;
        }
    }
    return false;
}

inline bool xrayDialsIpv6Address(const QString &config)
{
    return namesIpv6Address(QJsonDocument::fromJson(config.toUtf8()).object().value(QLatin1String("outbounds")));
}

} // namespace avpn

#endif // AVPN_XRAYIPV6ENDPOINT_H
