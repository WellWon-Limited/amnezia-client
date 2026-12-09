#ifndef IPCSERVER_H
#define IPCSERVER_H

#include <QLocalServer>
#include <QObject>
#include <QRemoteObjectNode>
#include <QJsonObject>
#include "../client/daemon/interfaceconfig.h"
#include "../client/mozilla/pinghelper.h"

#include "ipc.h"
#include "ipcserverprocess.h"

#include "rep_ipc_interface_source.h"
#include "tribe_scan.h" // AVPN (Scanner): the probe host's own QtRO source (ipc_scan_interface.rep)

class IpcServer : public IpcInterfaceSource
{
public:
    explicit IpcServer(QObject *parent = nullptr);
#ifndef Q_OS_WIN
    ~IpcServer() override; // AVPN
#endif
    virtual int createPrivilegedProcess() override;

    virtual int routeAddList(const QString &gw, const QStringList &ips) override;
    virtual bool clearSavedRoutes() override;
    virtual bool routeDeleteList(const QString &gw, const QStringList &ips) override;
    virtual bool flushDns() override;
    virtual void resetIpStack() override;
    virtual bool checkAndInstallDriver() override;
    virtual QStringList getTapList() override;
    virtual void cleanUp() override;
    virtual void clearLogs() override;
    virtual void setLogsEnabled(bool enabled) override;
    virtual bool createTun(const QString &dev, const QString &subnet) override;
    virtual bool deleteTun(const QString &dev) override;
    virtual bool StartRoutingIpv6() override;
    virtual bool StopRoutingIpv6() override;
    virtual bool disableAllTraffic() override;
    virtual bool addKillSwitchAllowedRange(QStringList ranges) override;
    virtual bool resetKillSwitchAllowedRange(QStringList ranges) override;
    virtual bool enablePeerTraffic(const QJsonObject &configStr) override;
    virtual bool enableKillSwitch(const QJsonObject &excludeAddr, int vpnAdapterIndex) override;
    virtual bool disableKillSwitch() override;
    virtual bool refreshKillSwitch( bool enabled ) override;
    virtual bool setKillSwitchHold(int ttlMs, const QStringList &controlPlaneAddrs) override; // AVPN (round mac-D3)
    virtual bool updateResolvers(const QString& ifname, const QList<QHostAddress>& resolvers) override;
    virtual bool restoreResolvers() override;
    virtual bool xrayStart(const QString& cfg) override;
    virtual bool xrayStop() override;
    virtual QJsonObject xrayRuntimeStatus(const QString& iface) override; // AVPN
    virtual bool startNetworkCheck(const QString& serverIpv4Gateway, const QString& deviceIpv4Address) override;
    virtual bool stopNetworkCheck() override;

    // AVPN (Scanner): the IpcScanInterface source, remoted next to this one (localserver.cpp).
    avpn::TribeScanHost *scanHost() { return &m_scanHost; }

private:
#ifndef Q_OS_WIN
    void onProcessControllerLost(IpcServerProcess *process); // AVPN
    bool m_closing = false; // AVPN: the service shuts down - its own sockets close, no client was lost
#endif

    int m_localpid = 0;
    avpn::TribeScanHost m_scanHost{avpn::tribeScanServiceDeps()}; // AVPN (Scanner)
#ifdef Q_OS_MACOS
    // AVPN (release 148): the routes the app places through this service belong to the service's Xray session and end
    // with it (service/server/xraysessionroutes.h); built in the constructor, which starts the recovery of a previous
    // instance's (run on the event loop).
    avpn::XraySessionRoutes m_sessionRoutes;
#endif

    struct ProcessDescriptor {
        ProcessDescriptor (QObject *parent = nullptr) {
            serverNode = QSharedPointer<QRemoteObjectHost>(new QRemoteObjectHost(parent));
            ipcProcess = QSharedPointer<IpcServerProcess>(new IpcServerProcess(parent));
            localServer = QSharedPointer<QLocalServer>(new QLocalServer(parent));
        }

        QSharedPointer<IpcServerProcess> ipcProcess;
        QSharedPointer<QRemoteObjectHost> serverNode;
        QSharedPointer<QLocalServer> localServer;
    };

    QMap<int, ProcessDescriptor> m_processes;
    PingHelper m_pingHelper;
};

#endif // IPCSERVER_H
