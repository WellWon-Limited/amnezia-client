// Test client of the Windows silent self-update (CI only, see CMakeLists.txt next to this file).
//   AmneziaVPN.exe <config url> <outcome file> asked|background
//       runs WinSelfUpdate the way AvpnEngineQml::startWindowsSelfUpdate does: the offer from the signed
//       config, the download from the site, stage, the server's answer to the challenge, commit. Writes one
//       line: "committed <id>" | "failed <code>" | "settled <state>", and exits (the app quits for the runner).
//   AmneziaVPN.exe
//       what the runner's relaunch starts: appends "relaunched session=<n> user=<name>" to the file
//       %ProgramData%\tribe-update-e2e\relaunched.txt and exits.
#include "platforms/windows/avpn_selfupdate_win.h"

#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QTimer>
#include <QUrlQuery>

#include <cstdio>

#include <windows.h>

namespace avpn {
// Referenced by the shared policy header only on the service's side; this client never judges a signature.
bool verifyDetached(const QString &, const QByteArray &, const QByteArray &) { return false; }
} // namespace avpn


static void put(const QString &path, const QByteArray &line, bool append = false)
{
    QFile f(path);
    if (f.open(append ? (QIODevice::WriteOnly | QIODevice::Append) : (QIODevice::WriteOnly | QIODevice::Truncate)))
        f.write(line + "\n");
    std::printf("%s\n", line.constData());
    std::fflush(stdout);
}

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("TribeUpdateE2E"));
    const QStringList args = app.arguments();
    if (args.size() < 4) {
        DWORD session = 0;
        ProcessIdToSessionId(GetCurrentProcessId(), &session);
        const QString dir = qEnvironmentVariable("ProgramData") + QStringLiteral("/tribe-update-e2e");
        put(dir + QStringLiteral("/relaunched.txt"),
            QByteArray("relaunched session=") + QByteArray::number(qulonglong(session)) + " user=" + qgetenv("USERNAME"), true);
        return 0;
    }
    const QString configUrl = args.at(1), out = args.at(2);
    const bool asked = args.at(3) == QLatin1String("asked");

    QNetworkAccessManager nam;
    using Answer = avpn::WinSelfUpdate::ConfigAnswer;
    const auto fetch = [&nam, configUrl](const QString &nonce, Answer done) {
        QUrl url(configUrl);
        if (!nonce.isEmpty()) {
            QUrlQuery q;
            q.addQueryItem(QStringLiteral("windows_update_nonce"), nonce);
            url.setQuery(q);
        }
        QNetworkReply *reply = nam.get(QNetworkRequest(url));
        QObject::connect(reply, &QNetworkReply::finished, reply, [reply, done]() {
            reply->deleteLater();
            const bool ok = reply->error() == QNetworkReply::NoError;
            const QByteArray body = ok ? reply->readAll() : QByteArray();
            done(body, ok ? reply->rawHeader("X-Tribe-Sig") : QByteArray());
        });
    };

    auto *up = avpn::WinSelfUpdate::instance();
    QObject::connect(up, &avpn::WinSelfUpdate::progress, &app, [](const QString &t) { qInfo().noquote() << "progress:" << t; });
    QObject::connect(up, &avpn::WinSelfUpdate::failed, &app, [&](const QString &, int code) {
        put(out, "failed " + QByteArray::number(code) + (up->lastFailureDeferred() ? " deferred" : ""));
        QTimer::singleShot(300, &app, [] { QCoreApplication::exit(10); }); // the "forget it" question may still leave
    });
    QObject::connect(up, &avpn::WinSelfUpdate::settled, &app, [&](const QString &state, const QString &, const QString &) {
        put(out, "settled " + state.toLatin1());
        QCoreApplication::exit(11);
    });
    QString requestId;
    QObject::connect(up, &avpn::WinSelfUpdate::committed, &app, [&]() {
        put(out, "committed " + requestId.toLatin1());
        QTimer::singleShot(500, &app, [] { QCoreApplication::exit(0); });
    });

    QByteArray body, signature;
    fetch(QString(), [&](const QByteArray &b, const QByteArray &s) {
        body = b;
        signature = s;
        avpn::WinSelfUpdate::Request rq;
        rq.offer = avpn::WinUpdate::parseOffer(body);
        rq.ownVersion = QStringLiteral("5.1.100.1");
        const avpn::WinUpdate::Code verdict = avpn::WinUpdate::judgeOffer(rq.offer, rq.ownVersion);
        if (verdict != avpn::WinUpdate::Code::Staged) {
            put(out, "no-offer " + QByteArray::number(int(verdict)));
            QCoreApplication::exit(12);
            return;
        }
        rq.mayCommit = [] { return true; }; // the service's own gate is what is tested here
        rq.asked = [asked] { return asked; };
        rq.currentConfig = [&](QByteArray *cb, QByteArray *cs) { *cb = body; *cs = signature; };
        rq.authorize = [&](const QString &nonce, Answer done) { fetch(nonce, done); };
        rq.aboutToCommit = [&](const QString &id) { requestId = id; };
        up->start(rq);
    });
    QTimer::singleShot(9 * 60 * 1000, &app, [&] { put(out, "timeout"); QCoreApplication::exit(13); });
    return app.exec();
}
