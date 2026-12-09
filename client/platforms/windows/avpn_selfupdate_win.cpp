// AVPN (release 148): Windows silent self-update, the app half. See the header and
// core/serviceEngine/WinUpdatePolicy.h for the invariants.
#include "avpn_selfupdate_win.h"

#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QRemoteObjectNode>
#include <QRemoteObjectPendingCall>
#include <QStandardPaths>
#include <QTimer>

#include <iterator>

#include "ipc.h"
#include "rep_ipc_update_interface_replica.h"

namespace avpn {

namespace {
constexpr int kReplicaWaitMs = 10000;   // the service answers in well under a second when it has the interface
constexpr int kStageReplyMs = 120000;   // copy + hash of ~120 MB + Task Scheduler, generous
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

void WinSelfUpdate::ensureReplica()
{
    if (m_rep)
        return;
    m_node = std::make_unique<QRemoteObjectNode>();
    m_node->connectToNode(QUrl(QStringLiteral("local:") + amnezia::getIpcServiceUrl()));
    m_rep.reset(m_node->acquire<IpcUpdateInterfaceReplica>());
}

bool WinSelfUpdate::replicaReady() const
{
    return m_rep && m_rep->isReplicaValid() && m_rep->updateIpcVersion() >= WinUpdate::kIpcVersion;
}

// then(true) once the service's update interface answers; then(false) when it has none (older service,
// SignatureMismatch) or no service answers within timeoutMs.
void WinSelfUpdate::whenReplicaReady(std::function<void(bool)> then, int timeoutMs)
{
    ensureReplica();
    if (replicaReady()) {
        QTimer::singleShot(0, this, [then] { then(true); });
        return;
    }
    auto *ctx = new QObject(this);
    auto done = std::make_shared<bool>(false);
    auto finish = [ctx, done, then](bool ok) {
        if (*done)
            return;
        *done = true;
        ctx->deleteLater();
        then(ok);
    };
    connect(m_rep.get(), &QRemoteObjectReplica::stateChanged, ctx, [this, finish](QRemoteObjectReplica::State s) {
        if (s == QRemoteObjectReplica::SignatureMismatch)
            finish(false);
        else if (replicaReady())
            finish(true);
    });
    QTimer::singleShot(timeoutMs, ctx, [this, finish] { finish(replicaReady()); });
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
    m_deferred = deferred;
    qWarning() << "[selfupdate-win] failed, code" << int(code) << (deferred ? "(deferred)" : "");
    emit failed(WinUpdate::codeText(code), int(code));
}

void WinSelfUpdate::cancel()
{
    if (m_running)
        fail(WinUpdate::Code::Download, /*deferred=*/true);
}

void WinSelfUpdate::start(const Request &rq)
{
    if (m_running)
        return;
    m_rq = rq;
    m_running = true;
    m_deferred = false;
    m_attempt = 0;
    const quint64 gen = ++m_generation;
    emit progress(winTr("Готовим обновление…"));
    // An older service has no update interface: find out before downloading ~120 MB.
    whenReplicaReady([this, gen](bool ok) {
        if (gen != m_generation || !m_running)
            return;
        if (!ok) {
            fail(WinUpdate::Code::ServiceOld);
            return;
        }
        qInfo() << "[selfupdate-win] downloading" << m_rq.offer.url << "->" << m_rq.offer.version;
        emit progress(winTr("Скачиваем обновление…"));
        beginDownload();
    }, kReplicaWaitMs);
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
    const quint64 gen = m_generation;
    whenReplicaReady([this, gen, path](bool ok) {
        if (gen != m_generation || !m_running)
            return;
        if (!ok) {
            QFile::remove(path);
            fail(WinUpdate::Code::ServiceOld);
            return;
        }
        QRemoteObjectPendingReply<int> r =
            m_rep->updateStage(path, m_rq.signedBody, m_rq.signature, QCoreApplication::applicationPid());
        auto *w = new QRemoteObjectPendingCallWatcher(r, this);
        auto *timeout = new QTimer(w);
        timeout->setSingleShot(true);
        connect(timeout, &QTimer::timeout, w, [this, w, gen, path] {
            w->deleteLater();
            if (gen != m_generation)
                return;
            QFile::remove(path);
            fail(WinUpdate::Code::TaskError);
        });
        timeout->start(kStageReplyMs);
        connect(w, &QRemoteObjectPendingCallWatcher::finished, this, [this, w, gen, path](QRemoteObjectPendingCallWatcher *) {
            w->deleteLater();
            if (gen != m_generation)
                return;
            const int code = w->error() == QRemoteObjectPendingCall::NoError ? w->returnValue().toInt()
                                                                              : int(WinUpdate::Code::ServiceOld);
            qInfo() << "[selfupdate-win] service answered" << code;
            if (code != int(WinUpdate::Code::Staged)) {
                QFile::remove(path);
                fail(WinUpdate::Code(code));
                return;
            }
            // The service holds its own verified copy now; ours goes. running() stays true: the app quits
            // next and the card keeps showing the install instead of the "Update" button.
            QFile::remove(path);
            ++m_generation;
            emit installed();
        });
    }, kReplicaWaitMs);
}

void WinSelfUpdate::fetchLastResult(std::function<void(const QString &)> done)
{
    whenReplicaReady([this, done](bool ok) { done(ok ? m_rep->lastUpdateResult() : QString()); }, 20000);
}

} // namespace avpn
