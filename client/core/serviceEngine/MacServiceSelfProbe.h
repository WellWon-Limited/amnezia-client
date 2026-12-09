#pragma once
// AVPN (macOS desktop, release 149 review F1): the service's own ready round trip. The service heals its install's
// "pending:<token>" marker (MacServiceDiag.h healMacServiceMarker) only after its event loop has actually served a ready
// request - a listening socket proves nothing about a loop that may never run. So, right after its ready probe listens
// (service/server/localserver.cpp), the service connects to that probe itself, on the same event loop, sends
// kMacServiceReadyRequest and waits for "ready pid=<its pid>": the server side's accept, read and reply, and this side's
// read, all need the loop to run. Only that answer heals; anything else (no answer within the bound, another pid,
// "not_ready", an error) does not. Works without the installer (the case the heal exists for: the installer gave up).
// QtCore + QtNetwork; tests: tests/mac_service_diag_check.cpp selfProbe.
#include <QByteArray>
#include <QLocalSocket>
#include <QObject>
#include <QString>
#include <QTimer>

#include <functional>
#include <memory>

#include "MacServiceDiag.h"

namespace avpn {

// The answer that proves THIS instance served its ready request: exactly "ready pid=<pid>".
inline bool macServiceSelfProbeServed(const QByteArray &replyLine, qint64 pid)
{
    return replyLine.trimmed() == QByteArrayLiteral("ready pid=") + QByteArray::number(pid);
}

// One round trip to the ready probe at `path` on the caller's event loop. `done(served, detail)` runs exactly once -
// never before the event loop has run (the reply needs it) unless the connection fails at once (served = false) -
// with served = the reply was this instance's ready, else detail names why not. Bounded by timeoutMs.
inline void macServiceSelfProbe(QObject *owner, const QString &path, qint64 pid, int timeoutMs,
                                std::function<void(bool served, const QString &detail)> done)
{
    auto *s = new QLocalSocket(owner);
    auto fired = std::make_shared<bool>(false);
    auto finish = [s, fired, done](bool served, const QString &detail) {
        if (*fired)
            return;
        *fired = true;
        QObject::disconnect(s, nullptr, nullptr, nullptr);
        s->abort();
        s->deleteLater();
        done(served, detail);
    };
    // A whole reply line: the verdict. false = no line yet.
    auto take = [s, pid, finish]() {
        if (!s->canReadLine()) {
            if (s->bytesAvailable() > 64)
                finish(false, QStringLiteral("self_probe=overlong"));
            return false;
        }
        const QByteArray line = s->readLine(65).trimmed();
        const bool served = macServiceSelfProbeServed(line, pid);
        finish(served, served ? QString() : QStringLiteral("self_probe_reply=") + QString::fromLatin1(line.left(40)));
        return true;
    };
    QObject::connect(s, &QLocalSocket::connected, s, [s]() {
        s->write(QByteArray(kMacServiceReadyRequest) + '\n');
        s->flush();
    });
    QObject::connect(s, &QLocalSocket::readyRead, s, [take]() { take(); });
    QObject::connect(s, &QLocalSocket::disconnected, s, [take, finish]() {
        if (!take())
            finish(false, QStringLiteral("self_probe=closed"));
    });
    QObject::connect(s, &QLocalSocket::errorOccurred, s, [s, take, finish](QLocalSocket::LocalSocketError) {
        if (!take())
            finish(false, QStringLiteral("self_probe_error=") + s->errorString());
    });
    QTimer::singleShot(timeoutMs, s, [finish]() { finish(false, QStringLiteral("self_probe=timeout")); });
    s->connectToServer(path);
}

} // namespace avpn
