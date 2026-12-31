#ifndef ROUTERMAC_H
#define ROUTERMAC_H

#include <QTimer>
#include <QString>
#include <QSettings>
#include <QHash>
#include <QDebug>
#include <QObject>

#include "../client/platforms/macos/daemon/dnsutilsmacos.h"

/**
 * @brief The Router class - General class for handling ip routing
 */
class RouterMac : public QObject
{
    Q_OBJECT
public:    
    static RouterMac& Instance();

    struct Route {
        QString dst;
        QString gw;
    };

    bool routeAdd(const QString &ip, const QString &gw);
    int routeAddList(const QString &gw, const QStringList &ips);
    bool clearSavedRoutes();
    bool routeDelete(const QString &ip, const QString &gw);
    bool routeDeleteList(const QString &gw, const QStringList &ips);
    bool flushDns();
    bool createTun(const QString &dev, const QString &subnet);
    bool deleteTun(const QString &dev);
    bool updateResolvers(const QString& ifname, const QList<QHostAddress>& resolvers);
    bool restoreResolvers();
    bool StartRoutingIpv6(); // AVPN (H-16)
    bool StopRoutingIpv6();  // AVPN (H-16)
    void setSessionDialsIpv6(bool on) { m_dialsIpv6 = on; } // AVPN (H-16): xrayipv6endpoint.h
    bool routeAddXray(const QString& ifname, const QString& gateway);
    bool routeDeleteXray(const QString& ifname, const QString& gateway);
    
public slots:

private:
    RouterMac() {m_dnsUtil = new DnsUtilsMacos(this);}
    RouterMac(RouterMac const &) = delete;
    RouterMac& operator= (RouterMac const&) = delete;

    QList<Route> m_addedRoutes;
    bool m_dialsIpv6 = false; // AVPN (H-16)
    bool m_refusalPlaced = false; // AVPN (H-16): StopRoutingIpv6 put its routes
    QString m_sessionTun; // AVPN (H-16): the tun of the session being up; the IPv6 refusal goes on it, and away with it
    DnsUtilsMacos *m_dnsUtil;    
};

#endif // ROUTERMAC_H
