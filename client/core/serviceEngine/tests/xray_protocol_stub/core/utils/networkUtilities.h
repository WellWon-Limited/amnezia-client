#ifndef NETWORKUTILITIES_H
#define NETWORKUTILITIES_H
// Test stand-in for client/core/utils/networkUtilities.h (xray_protocol_end_check): no lookups.
#include <QHostAddress>
#include <QNetworkInterface>
#include <QPair>
#include <QString>
#ifdef AVPN_TEST_WIN
#include "core/utils/constants/protocolConstants.h"
struct TestAdapter {
    static inline int lookups = 0;
    static QList<TestAdapter> allInterfaces() { ++lookups; return { TestAdapter() }; }
    int index() const { return 7; }
    QList<QNetworkAddressEntry> addressEntries() const
    {
        QNetworkAddressEntry entry;
        entry.setIp(QHostAddress(amnezia::protocols::xray::defaultLocalAddr));
        return { entry };
    }
};
#endif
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
#ifdef AVPN_TEST_WIN
    static bool checkIpSubnetFormat(const QString &ip) { return !QHostAddress(ip).isNull(); }
    static int AdapterIndexTo(const QHostAddress &) { return 3; }
#else
    static int AdapterIndexTo(const QHostAddress &) { return -1; }
#endif
};
#endif
