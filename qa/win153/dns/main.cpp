#include <QCoreApplication>
#include <QDebug>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QRemoteObjectPendingCallWatcher>
#include <QThread>
#include <QTimer>
#include <QUuid>
#include <QtNetwork/QLocalServer>
#include <iostream>
#include <memory>
#include <optional>
#include <type_traits>
#include <utility>
#include "rep_fake_merged.h"

// Adapted from qa/windows-restore-921c39a00:deploy/tribe/qa-restore-routes/case.cpp.
// Both cases keep the same active and selected Xray profile, no sites split.
#include "profiles.inc"
struct Protocol : QObject {
    QString vpnGateway() const { return "192.0.2.1"; }
    QString routeGateway() const { return "198.51.100.1"; }
};
struct XrayProtocol : Protocol {};
struct NullAccess {};
struct Handle {
    std::unique_ptr<Protocol> ptr = std::make_unique<XrayProtocol>();
    Protocol *data() const { return ptr.get(); }
    Protocol *operator->() const {
        if (!ptr) throw NullAccess{}; // Stop before any invalid memory access.
        return ptr.get();
    }
};

struct Service : ProbeDnsSource {
    int calls = 0;
    bool flushDns() override { ++calls; return true; }
};

struct IpcInterfaceReplica {
    ProbeDnsReplica *remote = nullptr;
    QRemoteObjectPendingReply<bool> pending;
    int resets = 0, adds = 0, unexpected = 0, waits = 0;
    bool validRoute = false;
    bool waitForSource(int ms) { ++waits; return remote->waitForSource(ms); }
    bool isReplicaValid() const { return remote->isReplicaValid(); }
    void resetIpStack() { ++resets; }
    QRemoteObjectPendingReply<bool> flushDns() {
        pending = remote->flushDns();
        return pending;
    }
    QRemoteObjectPendingReply<bool> clearSavedRoutes() { ++unexpected; return {}; }
    void routeDeleteList(const QString &, const QStringList &) { ++unexpected; }
    void routeAddList(const QString &gw, const QStringList &targets) {
        ++adds;
        validRoute = gw == "192.0.2.1" && targets == QStringList{"192.0.2.53", "192.0.2.54"};
    }
};
static QSharedPointer<IpcInterfaceReplica> ipc;
struct IpcClient {
    QSharedPointer<IpcInterfaceReplica> &m_interface = ipc;
    static IpcClient &Instance() { static IpcClient client; return client; }
    static QSharedPointer<IpcInterfaceReplica> InterfaceIfReady();
    // Identical withInterface and InterfaceIfReady in both revisions.
#include "ipc.inc"

namespace old151 {
#include "connection.inc"
#include "handler151.inc"
}
namespace fixed153 {
#include "connection.inc"
#include "handler153.inc"
}

template<class Connection>
bool run(Service &service, ProbeDnsReplica *replica, int version, bool cancel) {
    const bool old = version == 151;
    const bool expectNull = old && cancel;
    const int before = service.calls;
    ipc = QSharedPointer<IpcInterfaceReplica>::create();
    ipc->remote = replica;
    bool inHandler = false, delivered = false, nested = false, pendingAtCancel = false;
    bool nullAccess = false;
    Connection vpn;
    if (cancel) {
        // Queue before the request. Both endpoints use this thread. The event
        // can only run early if the callback itself pumps the event loop.
        QTimer::singleShot(0, &vpn, [&] {
            delivered = true;
            nested = inHandler;
            pendingAtCancel = !ipc->pending.isFinished();
            vpn.m_vpnProtocol.ptr.reset();
        });
    }
    inHandler = true;
    try {
        vpn.onConnectionStateChanged(Vpn::ConnectionState::Connected);
    } catch (const NullAccess &) {
        nullAccess = true;
    }
    inHandler = false;
    const bool finishedAtReturn = ipc->pending.isFinished();
    const auto watchers = vpn.template findChildren<QRemoteObjectPendingCallWatcher *>().size();
    QElapsedTimer clock;
    clock.start();
    while ((!ipc->pending.isFinished() || (cancel && !delivered)) && clock.elapsed() < 2000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(1);
    }
    const bool replyOk = service.calls == before + 1 && ipc->pending.isFinished()
        && ipc->pending.error() == QRemoteObjectPendingCall::NoError && ipc->pending.returnValue();
    const bool ok = replyOk && ipc->resets == 1 && ipc->unexpected == 0
        && ipc->waits == int(old) && finishedAtReturn == old && watchers == int(!old)
        && delivered == cancel && nested == expectNull && nullAccess == expectNull
        && (!cancel || pendingAtCancel)
        && ipc->adds == int(!expectNull) && ipc->validRoute == !expectNull;
    std::cout << "build=" << version << " case=" << (cancel ? "cancel" : "control")
              << " replyOK=" << replyOk << " finishedAtReturn=" << finishedAtReturn
              << " watchers=" << watchers << " waitForSource=" << ipc->waits
              << " delivered=" << delivered << " nested=" << nested
              << " pendingAtCancel=" << pendingAtCancel << " nullGatewayAccess=" << nullAccess
              << " dnsRoute=" << ipc->validRoute << " result="
              << (!ok ? "MISMATCH" : expectNull ? "RED_REPRODUCED" : "GREEN") << std::endl;
    return ok;
}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    std::cout << "Qt " << qVersion() << " 98a6a1e49 vs aafe086c4" << std::endl;
    Service service;
    const QUrl endpoint("local:probe836-" + QUuid::createUuid().toString(QUuid::Id128));
    QRemoteObjectHost host(endpoint);
    QRemoteObjectNode node;
    if (host.lastError() != QRemoteObjectNode::NoError || !host.enableRemoting(&service)
        || !node.connectToNode(endpoint)) {
        qCritical() << "Local setup failed" << host.lastError() << node.lastError();
        return 2;
    }
    std::unique_ptr<ProbeDnsReplica> replica(node.acquire<ProbeDnsReplica>());
    if (!replica || !replica->waitForSource(3000) || !replica->isReplicaValid()) {
        qCritical() << "Local source not ready" << host.lastError() << node.lastError();
        return 3;
    }
    bool ok = true;
    for (bool cancel : {false, true}) {
        ok &= run<old151::VpnConnection>(service, replica.get(), 151, cancel);
        ok &= run<fixed153::VpnConnection>(service, replica.get(), 153, cancel);
    }
    ipc.clear();
    return ok ? 0 : 1;
}
