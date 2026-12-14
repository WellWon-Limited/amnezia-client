#include "../QualityProbe.h"
#include "../ReportDelivery.h"
#include "../NetAwait.h"
#include <QEventLoop>
#include <QNetworkProxy>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>
#include <cstdlib>
#include <QCoreApplication>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPointer>
#include <cstdio>

using avpn::QualityRound;
using avpn::qualityRound;
static_assert(qualityRound({false, false, 2, 4000}, 100000, 0) == QualityRound::Standard);
static_assert(qualityRound({true, true, 0, 4000}, 100000, 0) == QualityRound::Fresh);
static_assert(qualityRound({true, true, 0, 4000}, 100000, 50000) == QualityRound::LatencyOnly);
static_assert(qualityRound({true, true, 0, 4000}, 100000, 40000) == QualityRound::Fresh);
static_assert(qualityRound({true, true, 0, 35000}, 100000, 65000) == QualityRound::Fresh);
static_assert(qualityRound({true, true, 0, 4000}, 100000, 100001) == QualityRound::Fresh);
static_assert(qualityRound({true, false, 0, 4000}, 100000, 99000) == QualityRound::Fresh);
static_assert(qualityRound({true, true, 1, 4000}, 100000, 99000) == QualityRound::Fresh);

class Reply final : public QNetworkReply {
public:
    Reply(const QNetworkRequest &request, QObject *parent) : QNetworkReply(parent) {
        setRequest(request); setUrl(request.url()); open(QIODevice::ReadOnly);
    }
    void abort() override {
        setError(OperationCanceledError, QStringLiteral("cancelled"));
        emit finished(); // synchronous abort is the cancellation race under test.
    }
    void complete(int status = 204) {
        setAttribute(QNetworkRequest::HttpStatusCodeAttribute, status);
        emit metaDataChanged();
        emit finished();
    }
protected:
    qint64 readData(char *, qint64) override { return -1; }
};
class Nam final : public QNetworkAccessManager {
public:
    QList<QPointer<Reply>> replies;
protected:
    QNetworkReply *createRequest(Operation, const QNetworkRequest &request, QIODevice *) override {
        auto *reply = new Reply(request, this);
        replies.append(reply);
        return reply;
    }
};
int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    Nam nam;
    avpn::TribeNetworkAccessManager xray;
    avpn::QualityProbe probe(&nam, xray);
    int results = 0;
    bool reachable = false;
    QObject::connect(&probe, &avpn::QualityProbe::result, [&](int, bool ok) { ++results; reachable = ok; });
    const auto check = [](bool ok, const char *label) { if (!ok) { std::fprintf(stderr,"FAIL %s\n",label); std::exit(1); } };
    probe.setEndpoints({QStringLiteral("https://probe.invalid/one"), QStringLiteral("https://probe.invalid/two")});
    probe.measure();
    auto old = nam.replies.last();
    probe.cancel();
    check(!probe.inFlight() && results == 0 && nam.replies.size() == 1, "abort cannot emit failure or start fallback");
    probe.measure();
    old->complete();
    check(probe.inFlight() && results == 0, "old completion cannot finish new round");
    nam.replies.last()->complete();
    check(results == 1 && reachable && !probe.inFlight(), "new session receives its own result");
    probe.measure();
    old = nam.replies.last();
    probe.setEndpoints({QStringLiteral("https://probe.invalid/new")});
    old->complete();
    check(results == 1 && !probe.inFlight(), "endpoint replacement cancels old round");
    probe.setEndpoints({QStringLiteral("https://probe.invalid/one"), QStringLiteral("https://probe.invalid/two")});
    probe.measure();
    const int before = nam.replies.size();
    nam.replies.last()->complete(500);
    check(nam.replies.size() == before + 1 && probe.inFlight(), "failure advances within current generation");
    probe.cancel();
    check(results == 1, "cancelled fallback is silent");
    probe.measure();
    nam.replies.last()->complete(500);
    nam.replies.last()->complete(500);
    check(results == 2 && !reachable && !probe.inFlight(), "current round failure is reported once");
    const QByteArray receipt = R"({"id":"0a450529-6a3c-49cc-bd19-70c18307955c"})";
    check(!avpn::reportAcknowledgement(201, true, receipt).isEmpty(), "persisted server receipt accepts delivery");
    check(avpn::reportAcknowledgement(201, false, receipt).isEmpty(), "aborted response is not delivery");
    check(avpn::reportAcknowledgement(200, true, "{}").isEmpty(), "bare 2xx without receipt keeps outbox");
    check(avpn::reportAcknowledgement(429, true, receipt).isEmpty(), "429 keeps outbox");
    check(avpn::reportContentId("report") == avpn::reportContentId("report")
          && avpn::reportContentId("report") != avpn::reportContentId("new report"), "stable content dedup");
    // The first TCP connection keeps working. New ones fail, including a same-host fallback.
    QNetworkProxy::setApplicationProxy(QNetworkProxy::NoProxy);
    QTcpServer server;
    check(server.listen(QHostAddress::LocalHost), "listen on loopback");
    int sockets = 0;
    bool recovered = false;
    QObject::connect(&server, &QTcpServer::newConnection, &server, [&]() {
        while (auto *s = server.nextPendingConnection()) {
            const int id = ++sockets;
            QObject::connect(s, &QTcpSocket::readyRead, s, [&, s, id]() {
                while (s->canReadLine()) {
                    if (s->readLine() != "\r\n") continue;
                    s->write(id == 1 || recovered
                        ? "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n"
                        : "HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n");
                }
            });
        }
    });
    const auto base = QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort());
    probe.setEndpoints({base + "/v1/ping", base + "/fallback"});
    QualityRound seen = QualityRound::Standard;
    QEventLoop loop;
    QTimer::singleShot(10000, &loop, []() { std::exit(2); }); // Bound the entire loopback test.
    QObject::connect(&probe, &avpn::QualityProbe::result, &loop, [&](int, bool, QualityRound round) {
        seen = round;
        loop.quit();
    });
    const auto run = [&](bool visible, int streak, QualityRound expected, bool ok, int count) {
        const int beforeRun = results;
        probe.measure({true, visible, streak, 4000}, 1000);
        loop.exec();
        check(results == beforeRun + 1 && seen == expected && reachable == ok, "one classified result");
        check(sockets == count, "TCP connection count");
    };
    run(true, 0, QualityRound::Fresh, true, 1);
    run(true, 0, QualityRound::LatencyOnly, true, 1);
    run(false, 0, QualityRound::Fresh, false, 3);
    run(true, 1, QualityRound::Fresh, false, 5);
    run(true, 2, QualityRound::Fresh, false, 7);
    recovered = true;
    run(true, 0, QualityRound::Fresh, true, 8);
    probe.cancel();
    run(true, 0, QualityRound::Fresh, true, 9);
    std::puts("quality_probe_generation_check: OK");
}
