// Disposable Windows runner only. The installed service opens its own sockets.
// Repeat the service's loopback fixture through the real desktop scanner adapter.
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QJsonDocument>
#include <QTcpServer>
#include <QTcpSocket>
#include <QNetworkInterface>
#include <QTimer>
#include "core/serviceEngine/DaemonScanHost.h"
#include "core/serviceEngine/XrayPlatformGate.h"
#include "core/serviceEngine/ScanHostContract.h"

using namespace avpn;

static int closedLoopbackPort()
{
    QTcpServer server;
    if (!server.listen(QHostAddress::LocalHost, 0)) qFatal("Loopback bind failed");
    return server.serverPort();
}

static QJsonObject vless(const QString &tag, int port, const QString &address = QStringLiteral("127.0.0.1"))
{
    return QJsonObject{{"tag", tag},
                       {"protocol", "vless"},
                       {"settings",
                        QJsonObject{{"vnext", QJsonArray{QJsonObject{{"address", address},
                                                                     {"port", port},
                                                                     {"users", QJsonArray{QJsonObject{{"id", "6b0e6e1c-0f5b-4e1e-9d1a-2a3b4c5d6e7f"},
                                                                                                      {"encryption", "none"}}}}}}}}}};
}
static ScanStartRequest fixture(int n, int holdPort, const QString &address) {
    const int vlessPort = closedLoopbackPort();
    const int probePort = closedLoopbackPort();
    ScanStartRequest req;
    req.scanId = QStringLiteral("local-qa-%1").arg(n);
    req.deadlineMs = 16000;
    req.probeBase = QStringLiteral("https://127.0.0.1:%1").arg(probePort);
    req.token = QStringLiteral("smoke-token-0123456789abcdef");
    req.limits.concurrency = 1;
    req.limits.legConcurrency = 1;
    req.limits.entryIpSpacingMs = 0;
    req.limits.stage1StaggerMs = 0;
    ScanHostCandidate full;
    full.id = QStringLiteral("full-1");
    full.kind = ScanProbeKind::XrayFull;
    full.config = QString::fromUtf8(QJsonDocument(QJsonObject{
                                                      {"log", QJsonObject{{"loglevel", "warning"}}},
                                                      {"inbounds", QJsonArray{QJsonObject{{"tag", "socks-in"},
                                                                                          {"listen", "127.0.0.1"},
                                                                                          {"port", closedLoopbackPort()},
                                                                                          {"protocol", "socks"}}}},
                                                      {"outbounds", QJsonArray{QJsonObject{{"tag", "block"}, {"protocol", "blackhole"}},
                                                                               vless("proxy", vlessPort)}},
                                                      {"routing", QJsonObject{{"rules", QJsonArray{QJsonObject{{"type", "field"},
                                                                                                             {"inboundTag", QJsonArray{"socks-in"}},
                                                                                                             {"outboundTag", "proxy"}}}}}}})
                                        .toJson(QJsonDocument::Compact));
    full.entryIp = QStringLiteral("127.0.0.1");
    full.entryPort = vlessPort;
    full.reachAtMs = -1; // no reach stage: the data probe itself dials through the instance
    full.costBytes = 83456;
    ScanHostCandidate reach = full;
    reach.id = QStringLiteral("reach-1");
    reach.reachAtMs = 0; // the reach dial (refused: final, no data probe)
    ScanHostCandidate leg;
    leg.id = QStringLiteral("leg-1");
    leg.kind = ScanProbeKind::XrayLeg;
    leg.config = QString::fromUtf8(QJsonDocument(QJsonObject{{"outbound", vless("leg", holdPort ? holdPort : vlessPort, address)}, {"dns", QJsonArray()}})
                                       .toJson(QJsonDocument::Compact));
    leg.costBytes = 83456;
    req.candidates = {full, reach, leg};
    return req;
}

static ScanHostReply ask(DaemonScanHost &host, const QJsonObject &obj)
{
    QEventLoop loop;
    QByteArray bytes;
    host.sendMessage(scanCompact(obj), [&](const QByteArray &v) { bytes = v; loop.quit(); });
    loop.exec();
    const auto r = scanDecodeReply(bytes);
    if (r.kind == ScanHostReplyKind::Error) {
        qFatal("Failed %s, error=%s detail=%s length=%d", qPrintable(obj["action"].toString()),
               qPrintable(r.errorCode), qPrintable(r.detail), int(bytes.size()));
    }
    return r;
}

static void pauseMs(int ms)
{
    QEventLoop loop;
    QTimer::singleShot(ms, &loop, &QEventLoop::quit);
    loop.exec();
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    qInstallMessageHandler([](QtMsgType severity, const QMessageLogContext &, const QString &msg) {
        fprintf(stderr, "Qt %d %s\n", int(severity), qPrintable(msg));
        fflush(stderr);
    });
    if (qEnvironmentVariable("GITHUB_ACTIONS") != "true" || qEnvironmentVariable("AVPN_API_URL") != "http://127.0.0.1:9")
        return 2;
    auto install = qEnvironmentVariable("ProgramFiles") + "/TribeVPN";
    if (!windowsXrayRuntimePresentIn(install) || !windowsUpstreamGeoPresentIn(install)) {
        qCritical() << "Incomplete runtime or mismatched provider geo data";
        return 13;
    }
    qInfo() << "Installed Xray runtime and provider geo files verified";
    DaemonScanHost host(DaemonScanHost::serviceTransport());
    for (int i = 0; i < 80 && host.availability() != ScanHostAvailability::Available; ++i) pauseMs(50);
    if (host.availability() != ScanHostAvailability::Available) qFatal("Adapter: %s", qPrintable(host.unavailableReason()));
    auto caps = ask(host, scanEncodeCaps());
    qInfo() << "Service caps" << caps.caps.platform << caps.kinds << "needs VPN" << caps.caps.needsVpn;
    if (caps.kind != ScanHostReplyKind::Caps || caps.caps.needsVpn || !caps.kinds.contains("xray_full") ||
        !caps.kinds.contains("xray_leg")) return 3;
    // IP_UNICAST_IF pins service probes to the Windows default adapter.
    // Bind only to an address verified on this very VM, never to a remote target.
    const QHostAddress local(qEnvironmentVariable("QA_LOCAL_V4"));
    if (local.protocol() != QAbstractSocket::IPv4Protocol || local.isNull()
        || !QNetworkInterface::allAddresses().contains(local)) return 14;
    for (int n = 1; n <= 6; ++n) {
        // Observe an actual stalled connection before cancellation. No bytes are
        // forwarded. A completed cancel must release the socket on the service side.
        const bool interrupt = n % 2 == 0;
        QTcpServer holder;
        if (interrupt && !holder.listen(local, 0)) return 10;
        auto req = fixture(n, interrupt ? holder.serverPort() : 0, interrupt ? local.toString() : QStringLiteral("127.0.0.1"));
        auto ack = ask(host, scanEncodeStart(req));
        if (ack.kind != ScanHostReplyKind::Ack || ack.scanId != req.scanId || ack.accepted != 3) return 4;
        QTcpSocket *peer = nullptr;
        if (interrupt) {
            for (int i = 0; i < 100 && !holder.hasPendingConnections(); ++i) pauseMs(50);
            peer = holder.nextPendingConnection();
            if (!peer || peer->state() != QAbstractSocket::ConnectedState) {
                auto p = ask(host, scanEncodePoll(req.scanId, 0));
                for (const auto &item : p.progress.items)
                    qInfo() << item.id << scanProbeErrorName(item.error) << item.durationMs;
                qCritical() << "No local connection before cancellation" << p.progress.reason;
                return 11;
            }
        }
        bool final = false, cancelled = false, attempted = false;
        QSet<QString> seen;
        QElapsedTimer clock;
        clock.start();
        qint64 since = 0;
        while (!final && clock.elapsed() < 20000) {
            pauseMs(120);
            auto p = ask(host, scanEncodePoll(req.scanId, since));
            if (p.kind != ScanHostReplyKind::Progress || p.progress.scanId != req.scanId) return 5;
            for (const auto &item : p.progress.items) {
                since = qMax(since, item.seq);
                seen.insert(item.id);
                if (item.httpStatus || item.reachOk) return 6;
            }
            attempted |= p.progress.access.attempted;
            final = p.progress.finalTotals;
            if (!final && !cancelled && (interrupt || p.progress.done)) {
                if (interrupt && peer->state() != QAbstractSocket::ConnectedState) {
                    qCritical() << "Local server disconnected before cancellation";
                    return 15;
                }
                if (ask(host, scanEncodeFreeze(req.scanId)).kind != ScanHostReplyKind::FreezeAck) return 7;
                auto cancel = ask(host, scanEncodeCancel(req.scanId));
                if (cancel.kind != ScanHostReplyKind::Ack) return 8;
                cancelled = true;
                final = cancel.finalTotals;
            }
        }
        if (interrupt) {
            for (int i = 0; i < 80 && peer->state() != QAbstractSocket::UnconnectedState; ++i) pauseMs(50);
            if (peer->state() != QAbstractSocket::UnconnectedState || holder.hasPendingConnections()) {
                qCritical() << "Local socket remained after cancellation";
                return 12;
            }
            qInfo() << "Confirmed local socket open and released, cycle" << n;
        }
        qInfo() << "Local scan" << n << "early cancel" << interrupt << "final" << final << "items" << seen.size()
                << "attempted" << attempted << "elapsed ms" << clock.elapsed();
        if (!final || !cancelled || (!interrupt && (seen.size() != 3 || !attempted)) || host.pendingCount()) return 9;
    }
    return 0;
}
