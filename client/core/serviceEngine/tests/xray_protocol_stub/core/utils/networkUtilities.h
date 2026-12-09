#ifndef NETWORKUTILITIES_H
#define NETWORKUTILITIES_H
// Test stand-in for client/core/utils/networkUtilities.h (xray_protocol_end_check): no lookups.
#include <QHostAddress>
#include <QNetworkInterface>
#include <QPair>
#include <QString>
class NetworkUtilities
{
public:
    static QString getIPAddress(const QString &host) { return host; }
    // The uplink gateway the lookups return; a test changes it to play a network change (release 147, review round 2 F3).
    static QString &testGateway()
    {
        static QString gw = QStringLiteral("192.0.2.254");
        return gw;
    }
    static QPair<QString, QNetworkInterface> getGatewayAndIface() { return { testGateway(), QNetworkInterface() }; }
    static int AdapterIndexTo(const QHostAddress &) { return -1; }
};
#endif
