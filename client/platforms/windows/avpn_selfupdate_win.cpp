// AVPN (release 148): Windows silent self-update, the app half. See the header and
// core/serviceEngine/WinUpdatePolicy.h for the invariants.
#include "avpn_selfupdate_win.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QLocalSocket>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QStandardPaths>
#include <QTimer>

#include <iterator>
#include <memory>

namespace avpn {

namespace {
constexpr int kProbeMs = 10000;         // the service answers in well under a second when it has the endpoint
constexpr int kFreshConfigMs = 25000;   // the config asked again before the hand-off
constexpr int kStageReplyMs = 120000;   // copy + hash of ~120 MB + Task Scheduler, generous
constexpr int kReconcileRounds = 6;     // a stage request without an answer: its status is asked this many times
constexpr int kReconcileAskMs = 20000;
constexpr int kReconcileGapMs = 10000;
constexpr int kRetryDelayMs[] = {2000, 5000};

QString winTr(const char *text)
{
    return QCoreApplication::translate("AvpnWinUpdate", text);
}
} // namespace

WinSelfUpdate *WinSelfUpdate::instance()
{
    static WinSelfUpdate *s = new WinSelfUpdate(QCoreApplication::instance());
    return s;
}

WinSelfUpdate::WinSelfUpdate(QObject *parent) : QObject(parent) {}

WinSelfUpdate::~WinSelfUpdate() = default;

QString WinSelfUpdate::workDir() const
{
    return QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + QStringLiteral("/update");
}

// One request, one answer, one connection to the service's update pipe. done(false, ..) = no such
// pipe (an older service), a broken connection or no answer within timeoutMs. The request carries
// nothing about this process: the service reads who we are from the connection itself.
void WinSelfUpdate::call(const QJsonObject &request, int timeoutMs, std::function<void(bool, const WinUpdate::Answer &)> done)
{
    auto *socket = new QLocalSocket(this);
    auto buffer = std::make_shared<QByteArray>();
    auto finished = std::make_shared<bool>(false);
    const auto finish = [socket, finished, done](bool answered, const WinUpdate::Answer &answer) {
        if (*finished)
            return;
        *finished = true;
        const auto callback = done; // this closure dies with the socket's connections
        socket->disconnect();
        // Closed from the event loop: this runs inside the socket's own signals (also inside connectToServer).
        QMetaObject::invokeMethod(socket, [socket]() {
            socket->abort();
            socket->deleteLater();
        }, Qt::QueuedConnection);
        callback(answered, answer);
    };
    const auto read = [socket, buffer, finish](bool last) {
        if (socket->isOpen())
            buffer->append(socket->readAll());
        QJsonObject message;
        const int got = WinUpdate::takeFrame(*buffer, &message);
        if (got == 0 && !last)
            return;
        const WinUpdate::Answer answer = got > 0 ? WinUpdate::parseAnswer(message) : WinUpdate::Answer();
        finish(answer.valid, answer);
    };
    connect(socket, &QLocalSocket::connected, socket, [socket, request]() {
        socket->write(WinUpdate::frameOf(request));
        socket->flush();
    });
    connect(socket, &QLocalSocket::readyRead, socket, [read]() { read(false); });
    connect(socket, &QLocalSocket::disconnected, socket, [read]() { read(true); });
    connect(socket, &QLocalSocket::errorOccurred, socket, [read](QLocalSocket::LocalSocketError) { read(true); });
    QTimer::singleShot(timeoutMs, socket, [finish]() { finish(false, WinUpdate::Answer()); });
    socket->connectToServer(QString::fromLatin1(WinUpdate::kPipeName));
}

void WinSelfUpdate::queryStatus(const QString &requestId, std::function<void(bool, const WinUpdate::Status &)> done,
                                int timeoutMs)
{
    call(WinUpdate::statusRequest(requestId), timeoutMs, [done](bool answered, const WinUpdate::Answer &answer) {
        done(answered && answer.code == WinUpdate::Code::Staged, answer.status);
    });
}

void WinSelfUpdate::fail(WinUpdate::Code code, bool deferred)
{
    ++m_generation;
    if (m_reply) {
        m_reply->disconnect(this);
        m_reply->abort();
        m_reply->deleteLater();
    }
    if (m_file) {
        m_file->remove();
        delete m_file;
        m_file = nullptr;
    }
    m_running = false;
    m_handedOff = false;
    m_deferred = deferred;
    qWarning() << "[selfupdate-win] failed, code" << int(code) << (deferred ? "(deferred)" : "");
    emit failed(WinUpdate::codeText(code), int(code));
}

void WinSelfUpdate::cancel()
{
    if (m_running && !m_handedOff)
        fail(WinUpdate::Code::Download, /*deferred=*/true);
}

void WinSelfUpdate::start(const Request &rq)
{
    if (m_running)
        return;
    m_rq = rq;
    m_running = true;
    m_deferred = false;
    m_handedOff = false;
    m_attempt = 0;
    const quint64 gen = ++m_generation;
    emit progress(winTr("Готовим обновление…"));
    // An older service has no update pipe: find out before downloading ~120 MB. The empty id asks for
    // the last status and commits to nothing.
    queryStatus(QString(), [this, gen](bool answered, const WinUpdate::Status &) {
        if (gen != m_generation || !m_running)
            return;
        if (!answered) {
            fail(WinUpdate::Code::ServiceOld);
            return;
        }
        qInfo() << "[selfupdate-win] downloading" << m_rq.offer.url << "->" << m_rq.offer.version;
        emit progress(winTr("Скачиваем обновление…"));
        beginDownload();
    }, kProbeMs);
}

void WinSelfUpdate::beginDownload()
{
    const QString dir = workDir();
    QDir().mkpath(dir);
    // Never named TribeVPN.exe: the legacy uninstaller takes a process of that name for the running app.
    const QString name = QStringLiteral("TribeVPN-Setup-%1.exe.part").arg(WinUpdate::marketingVersion(m_rq.offer.version));
    m_file = new QFile(dir + QLatin1Char('/') + name);
    if (!m_file->open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        delete m_file;
        m_file = nullptr;
        fail(WinUpdate::Code::FileError);
        return;
    }
    m_hash.reset();
    if (!m_nam)
        m_nam = new QNetworkAccessManager(this);
    QNetworkRequest req{QUrl(m_rq.offer.url)};
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);
    req.setTransferTimeout(60'000); // inactivity, not total time
    m_reply = m_nam->get(req);

    connect(m_reply, &QNetworkReply::readyRead, this, [this] {
        if (!m_reply || !m_file)
            return;
        const QByteArray chunk = m_reply->readAll();
        m_hash.addData(chunk);
        if (m_file->write(chunk) != chunk.size()) {
            fail(WinUpdate::Code::FileError);
            return;
        }
        if (m_file->size() > WinUpdate::kMaxInstallerBytes)
            fail(WinUpdate::Code::HashMismatch);
    });
    connect(m_reply, &QNetworkReply::downloadProgress, this, [this](qint64 got, qint64 total) {
        if (total > WinUpdate::kMaxInstallerBytes) {
            fail(WinUpdate::Code::HashMismatch);
            return;
        }
        if (total > 0)
            emit downloadProgress(int(got * 100 / total));
    });
    connect(m_reply, &QNetworkReply::finished, this, &WinSelfUpdate::onDownloadFinished);
}

void WinSelfUpdate::onDownloadFinished()
{
    if (!m_reply || !m_file)
        return;
    QNetworkReply *reply = m_reply;
    m_reply = nullptr;
    reply->deleteLater();
    const int http = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    if (reply->error() != QNetworkReply::NoError || http != 200) {
        qWarning() << "[selfupdate-win] download error" << reply->error() << http << reply->errorString();
        // A network-level failure (no HTTP answer at all) is retried quietly: three attempts in all,
        // as on Android.
        if (http == 0 && m_attempt < int(std::size(kRetryDelayMs))) {
            const int delay = kRetryDelayMs[m_attempt++];
            m_file->remove();
            delete m_file;
            m_file = nullptr;
            const quint64 gen = m_generation;
            QTimer::singleShot(delay, this, [this, gen] {
                if (gen == m_generation && m_running && !m_reply)
                    beginDownload();
            });
            return;
        }
        fail(WinUpdate::Code::Download, /*deferred=*/http == 0);
        return;
    }
    // Redirects stay on our host and keep https (NoLessSafe + the same guard as the link itself).
    if (!WinUpdate::urlAllowed(reply->url())) {
        qWarning() << "[selfupdate-win] redirected off our host:" << reply->url().toString();
        fail(WinUpdate::Code::HashMismatch);
        return;
    }
    const QByteArray tail = reply->readAll();
    m_hash.addData(tail);
    m_file->write(tail);
    m_file->close();
    const QString got = QString::fromLatin1(m_hash.result().toHex());
    if (!WinUpdate::sha256Equal(got, m_rq.offer.sha256)) {
        qWarning() << "[selfupdate-win] sha256 mismatch" << got << "signed" << m_rq.offer.sha256;
        fail(WinUpdate::Code::HashMismatch);
        return;
    }
    QString path = m_file->fileName();
    path.chop(5); // ".part"
    QFile::remove(path);
    const bool renamed = m_file->rename(path);
    if (!renamed) {
        fail(WinUpdate::Code::FileError);
        return;
    }
    delete m_file;
    m_file = nullptr;
    handOff(QDir::toNativeSeparators(path));
}

void WinSelfUpdate::handOff(const QString &path)
{
    if (m_rq.mayCommit && !m_rq.mayCommit()) {
        QFile::remove(path);
        fail(WinUpdate::Code::Download, /*deferred=*/true);
        return;
    }
    emit progress(winTr("Проверяем и устанавливаем…"));
    // The download took minutes. The server may have switched the update off or recalled this version
    // meanwhile, and the service accepts only a body signed minutes ago: ask the config again and go
    // on only if it still offers exactly the file we hold.
    const quint64 gen = m_generation;
    auto answered = std::make_shared<bool>(false);
    const auto withConfig = [this, gen, path, answered](const QByteArray &body, const QByteArray &signature) {
        if (*answered)
            return;
        *answered = true;
        if (gen != m_generation || !m_running) {
            QFile::remove(path);
            return;
        }
        const WinUpdate::Offer now = WinUpdate::parseOffer(body);
        WinUpdate::Code verdict = WinUpdate::Code::Stale; // no answer from the server in time
        if (!body.isEmpty() && !signature.isEmpty()) {
            verdict = WinUpdate::judgeOfferNow(now, m_rq.ownVersion, QDateTime::currentSecsSinceEpoch());
            if (verdict == WinUpdate::Code::Staged && !WinUpdate::sameInstaller(now, m_rq.offer))
                verdict = WinUpdate::Code::Stale; // another target now: the next attempt downloads that one
        }
        if (verdict != WinUpdate::Code::Staged) {
            qWarning() << "[selfupdate-win] the config asked again does not authorize this file, code" << int(verdict);
            QFile::remove(path);
            fail(verdict, /*deferred=*/verdict == WinUpdate::Code::Stale);
            return;
        }
        stage(path, body, signature);
    };
    if (!m_rq.freshConfig) {
        withConfig(QByteArray(), QByteArray());
        return;
    }
    QTimer::singleShot(kFreshConfigMs, this, [withConfig]() { withConfig(QByteArray(), QByteArray()); });
    m_rq.freshConfig(withConfig);
}

void WinSelfUpdate::stage(const QString &path, const QByteArray &body, const QByteArray &signature)
{
    const QString id = WinUpdate::newRequestId();
    // From here the outcome belongs to the service: it is learned by this id, now or at the next start.
    m_handedOff = true;
    if (m_rq.aboutToStage)
        m_rq.aboutToStage(id);
    const quint64 gen = m_generation;
    call(WinUpdate::stageRequest(id, path, body, signature), kStageReplyMs,
         [this, gen, path, id](bool answered, const WinUpdate::Answer &answer) {
             if (gen != m_generation)
                 return;
             if (!answered) {
                 // No answer is not a refusal: the service may have committed (it starts the task before
                 // it answers). Ask by id before anything else is offered to the person.
                 qWarning() << "[selfupdate-win] no answer to the stage request" << id << "- asking its status";
                 reconcile(id, path, 0);
                 return;
             }
             qInfo() << "[selfupdate-win] service answered" << int(answer.code);
             QFile::remove(path); // the service holds its own verified copy, or refused ours
             if (answer.code != WinUpdate::Code::Staged) {
                 fail(answer.code);
                 return;
             }
             // running() stays true: the app quits next and the card keeps showing the install instead
             // of the "Update" button.
             ++m_generation;
             emit installed();
         });
}

void WinSelfUpdate::reconcile(const QString &requestId, const QString &path, int round)
{
    const quint64 gen = m_generation;
    queryStatus(requestId, [this, gen, requestId, path, round](bool answered, const WinUpdate::Status &status) {
        if (gen != m_generation)
            return;
        switch (WinUpdate::reconcileUnanswered(answered, status)) {
        case WinUpdate::Reconcile::Committed:
            qInfo() << "[selfupdate-win] request" << requestId << "is committed:" << WinUpdate::stateName(status.state);
            QFile::remove(path);
            ++m_generation;
            emit installed();
            return;
        case WinUpdate::Reconcile::NotCommitted:
            // The service has not committed this id and, having been asked, never will.
            QFile::remove(path);
            fail(WinUpdate::Code::TaskError);
            return;
        case WinUpdate::Reconcile::Unconfirmed:
            break;
        }
        if (round + 1 < kReconcileRounds) {
            QTimer::singleShot(kReconcileGapMs, this, [this, gen, requestId, path, round]() {
                if (gen == m_generation)
                    reconcile(requestId, path, round + 1);
            });
            return;
        }
        // Still nothing. A request that is read late must not find the file; the durable record stays
        // and the next start asks again. No download link: an install may be running as SYSTEM.
        QFile::remove(path);
        fail(WinUpdate::Code::Unconfirmed);
    }, kReconcileAskMs);
}

} // namespace avpn
