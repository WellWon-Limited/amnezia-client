#include "router_mac.h"
#include "helper_route_mac.h"

#include <QProcess>
#include <QThread>

#include <core/utils/networkUtilities.h>

RouterMac &RouterMac::Instance()
{
    static RouterMac s;
    return s;
}

bool RouterMac::routeAdd(const QString &ipWithSubnet, const QString &gw)
{
    QString ip = NetworkUtilities::ipAddressFromIpWithSubnet(ipWithSubnet);
    QString mask = NetworkUtilities::netMaskFromIpWithSubnet(ipWithSubnet);

#ifdef MZ_DEBUG
    qDebug().noquote() << "RouterMac::routeAdd: " << ipWithSubnet << gw;
#endif

    if (!NetworkUtilities::checkIPv4Format(ip) || !NetworkUtilities::checkIPv4Format(gw)) {
        qCritical().noquote() << "Critical, trying to add invalid route: " << ip << gw;
        return false;
    }

    QString cmd;
    if (mask == "255.255.255.255") {
        cmd = QString("route add -host %1 %2").arg(ip).arg(gw);
    }
    else {
        cmd = QString("route add -net %1 %2 %3").arg(ip).arg(gw).arg(mask);
    }

    QStringList parts = cmd.split(" ");

    int argc = parts.size();
    char **argv = new char*[argc];

    for (int i = 0; i < argc; i++) {
        argv[i] = new char[parts.at(i).toStdString().length() + 1];
        strcpy(argv[i], parts.at(i).toStdString().c_str());
    }

    // TODO refactor
    mainRouteIface(argc, argv);
    m_addedRoutes.append({ipWithSubnet, gw});

    for (int i = 0; i < argc; i++) {
        delete [] argv[i];
    }
    delete[] argv;
    return true;
}

int RouterMac::routeAddList(const QString &gw, const QStringList &ips)
{
    int cnt = 0;
    for (const QString &ip: ips) {
        if (routeAdd(ip, gw)) cnt++;
    }
    return cnt;
}

bool RouterMac::clearSavedRoutes()
{
    int cnt = 0;
    for (const Route &r: m_addedRoutes) {
        if (routeDelete(r.dst, r.gw)) cnt++;
    }
    bool ret = (cnt == m_addedRoutes.count());
    m_addedRoutes.clear();
    return ret;
}

bool RouterMac::routeDelete(const QString &ipWithSubnet, const QString &gw)
{
    QString ip = NetworkUtilities::ipAddressFromIpWithSubnet(ipWithSubnet);
    QString mask = NetworkUtilities::netMaskFromIpWithSubnet(ipWithSubnet);

#ifdef MZ_DEBUG
    qDebug().noquote() << "RouterMac::routeDelete: " << ipWithSubnet << gw;
#endif

    if (!NetworkUtilities::checkIPv4Format(ip) || !NetworkUtilities::checkIPv4Format(gw)) {
        qCritical().noquote() << "Critical, trying to remove invalid route: " << ip << gw;
        return false;
    }

    if (ipWithSubnet == "0.0.0.0/0") {
        qDebug().noquote() << "Warning, trying to remove default route, skipping: " << ip << gw;
        return true;
    }

    QString cmd;
    if (mask == "255.255.255.255") {
        cmd = QString("route delete -host %1 %2").arg(ip).arg(gw);
    }
    else {
        cmd = QString("route delete -net %1 %2 %3").arg(ip).arg(gw).arg(mask);
    }

    QStringList parts = cmd.split(" ");

    int argc = parts.size();
    char **argv = new char*[argc];

    for (int i = 0; i < argc; i++) {
        argv[i] = new char[parts.at(i).toStdString().length() + 1];
        strcpy(argv[i], parts.at(i).toStdString().c_str());
    }

    mainRouteIface(argc, argv);

    for (int i = 0; i < argc; i++) {
        delete [] argv[i];
    }
    delete[] argv;
    return true;
}

bool RouterMac::routeDeleteList(const QString &gw, const QStringList &ips)
{
    int cnt = 0;
    for (const QString &ip: ips) {
        if (routeDelete(ip, gw)) cnt++;
    }
    return cnt;
}

bool RouterMac::createTun(const QString &dev, const QString &subnet) {
    qDebug().noquote() << "createTun start";

    QProcess process;
    QStringList commands;

    commands << "ifconfig" << dev << "inet" << subnet << subnet << "up";
    process.start("sudo", commands);
    if (!process.waitForStarted(1000))
    {
        qDebug().noquote() << "Could not start activate tun device!\n";
        return false;
    }
    else if (!process.waitForFinished(2000))
    {
        qDebug().noquote() << "Could not activate tun device!\n";
        return false;
    }
    commands.clear();

    m_sessionTun = dev; // AVPN (H-16)
    return true;
}

// AVPN (H-16): the session carries no IPv6 (CONNECT-INVARIANTS section 24), so the route itself refuses it: connect()
// gets ENETUNREACH. A pf block alone lies to the program - macOS returns a positive number from connect() with errno 0,
// and Go takes the socket for connected. The AmneziaWG session does the same (WireguardUtilsMacos::updateRoutePrefix).
// On the session's own utun, so a service that dies leaves nothing: the routes go with the interface. The kernel takes an
// IPv6 route only on an interface with an IPv6 address, hence the AmneziaWG session's own one (localsocketcontroller.cpp:
// a private address that leads nowhere). Never fails the session: without the routes the pf block still holds, as before.
static bool avpnRunQuiet(const QString &program, const QStringList &args)
{
    QProcess p;
    p.setProcessChannelMode(QProcess::MergedChannels);
    p.start(program, args);
    const bool done = p.waitForFinished(2000) && p.exitStatus() == QProcess::NormalExit && p.exitCode() == 0;
    const QByteArray out = p.readAll().trimmed();
    // route(8) exits 0 when the kernel refused the route: the refusal is only in its words.
    if (done && !out.contains("writing to routing socket"))
        return true;
    qDebug().noquote() << "IPv6 refusal:" << args.join(QLatin1Char(' ')) << "failed:" << out;
    return false;
}

static bool avpnIpv6Refusal(const char *action, const QString &tun)
{
    bool ok = true;
    for (const char *half : { "::/1", "8000::/1" })
        ok = avpnRunQuiet(QStringLiteral("/sbin/route"), { "-q", "-n", action, "-inet6", half, "-interface", tun, "-reject" }) && ok;
    return ok;
}

bool RouterMac::StopRoutingIpv6()
{
    if (m_sessionTun.isEmpty())
        return true;
    if (m_dialsIpv6) {
        qInfo().noquote() << "IPv6 refusal: not placed - the session's server has an IPv6 address";
        return true;
    }
    m_refusalPlaced = true;
    const bool on = avpnRunQuiet(QStringLiteral("/sbin/ifconfig"), { m_sessionTun, "inet6", "fd58:baa6:dead::1", "prefixlen", "128" })
            && avpnIpv6Refusal("add", m_sessionTun);
    qInfo().noquote() << "IPv6 refusal on" << m_sessionTun << (on ? "placed" : "NOT placed - the pf block alone");
    return true;
}

bool RouterMac::StartRoutingIpv6()
{
    if (m_refusalPlaced) // the kernel looks at the destination alone: never another program's route of the same shape
        avpnIpv6Refusal("delete", m_sessionTun);
    m_refusalPlaced = false;
    m_sessionTun.clear();
    return true;
}

bool RouterMac::updateResolvers(const QString& ifname, const QList<QHostAddress>& resolvers)
{
    return m_dnsUtil->updateResolvers(ifname, resolvers);
}

bool RouterMac::restoreResolvers() {
    return m_dnsUtil->restoreResolvers();
}

bool RouterMac::routeAddXray(const QString& ifname, const QString& gateway)
{
    if (ifname.isEmpty() || gateway.isEmpty()) {
        qWarning().noquote() << "routeAddXray: invalid iface/gateway:" << ifname << gateway;
        return false;
    }

    QString cmd = QString("route add -net 0.0.0.0/1 %1 -ifscope %2").arg(gateway).arg(ifname);
    QStringList parts = cmd.split(" ");

    int argc = parts.size();
    char **argv = new char*[argc];
    for (int i = 0; i < argc; i++) {
        argv[i] = new char[parts.at(i).toStdString().length() + 1];
        strcpy(argv[i], parts.at(i).toStdString().c_str());
    }
    mainRouteIface(argc, argv);
    for (int i = 0; i < argc; i++) {
        delete [] argv[i];
    }
    delete[] argv;

    cmd = QString("route add -net 128.0.0.0/1 %1 -ifscope %2").arg(gateway).arg(ifname);
    parts = cmd.split(" ");

    argc = parts.size();
    argv = new char*[argc];
    for (int i = 0; i < argc; i++) {
        argv[i] = new char[parts.at(i).toStdString().length() + 1];
        strcpy(argv[i], parts.at(i).toStdString().c_str());
    }
    mainRouteIface(argc, argv);
    for (int i = 0; i < argc; i++) {
        delete [] argv[i];
    }
    delete[] argv;

    qDebug().noquote() << "Installed xray routes via" << gateway << "on" << ifname;
    return true;
}

bool RouterMac::routeDeleteXray(const QString& ifname, const QString& gateway)
{
    if (ifname.isEmpty()) {
        return false;
    }

    QString cmd;
    if (!gateway.isEmpty()) {
        cmd = QString("route delete -net 0.0.0.0/1 %1 -ifscope %2").arg(gateway).arg(ifname);
    } else {
        cmd = QString("route delete -net 0.0.0.0/1 -ifscope %1").arg(ifname);
    }
    QStringList parts = cmd.split(" ");

    int argc = parts.size();
    char **argv = new char*[argc];
    for (int i = 0; i < argc; i++) {
        argv[i] = new char[parts.at(i).toStdString().length() + 1];
        strcpy(argv[i], parts.at(i).toStdString().c_str());
    }
    mainRouteIface(argc, argv);
    for (int i = 0; i < argc; i++) {
        delete [] argv[i];
    }
    delete[] argv;

    if (!gateway.isEmpty()) {
        cmd = QString("route delete -net 128.0.0.0/1 %1 -ifscope %2").arg(gateway).arg(ifname);
    } else {
        cmd = QString("route delete -net 128.0.0.0/1 -ifscope %1").arg(ifname);
    }
    parts = cmd.split(" ");

    argc = parts.size();
    argv = new char*[argc];
    for (int i = 0; i < argc; i++) {
        argv[i] = new char[parts.at(i).toStdString().length() + 1];
        strcpy(argv[i], parts.at(i).toStdString().c_str());
    }
    mainRouteIface(argc, argv);
    for (int i = 0; i < argc; i++) {
        delete [] argv[i];
    }
    delete[] argv;

    qDebug().noquote() << "Removed xray routes on" << ifname;
    return true;
}

bool RouterMac::deleteTun(const QString &dev)
{
    qDebug().noquote() << "deleteTun start";

    return true;
}

bool RouterMac::flushDns()
{
    // sudo killall -HUP mDNSResponder
    QProcess p;
    p.setProcessChannelMode(QProcess::MergedChannels);

    p.start("killall", QStringList() << "-HUP" << "mDNSResponder");
    p.waitForFinished();
    
    qDebug().noquote() << "OUTPUT killall -HUP mDNSResponder: " + p.readAll();
    return true;
}
