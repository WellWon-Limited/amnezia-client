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

#include <windows.h>

#include <iterator>
#include <memory>
#include <string>

namespace avpn {

namespace {
constexpr int kProbeMs = 10000;         // the service answers in well under a second when it has the endpoint
constexpr int kStageReplyMs = 120000;   // copy + hash of ~120 MB, generous
constexpr int kAuthorizeMs = 30000;     // /v1/config asked with the service's challenge (it lives kChallengeMaxAgeMs)
constexpr int kCommitReplyMs = 150000;  // signature check + Task Scheduler + the runner's claim (WinUpdate::kRunnerClaimMs)
constexpr int kDropMs = 5000;           // telling the service a prepared request is given up
constexpr int kReconcileRounds = 6;     // a commit request without an answer: its status is asked this many times
constexpr int kReconcileAskMs = 20000;
constexpr int kReconcileGapMs = 10000;
constexpr int kRetryDelayMs[] = {2000, 5000};

QString winTr(const char *text)
{
    return QCoreApplication::translate("AvpnWinUpdate", text);
}

// What the app can read about the process on the other end of the pipe and about Tribe-service
// (WinUpdatePolicy.h serverIsTribeService judges it). The service manager answers an ordinary user.
WinUpdate::ServerFacts serverFacts(HANDLE pipe)
{
    WinUpdate::ServerFacts f;
    f.expectedBinary = QDir::toNativeSeparators(QCoreApplication::applicationDirPath()) + QLatin1Char('\\')
                       + QLatin1String(WinUpdate::kServiceExe);
    ULONG serverPid = 0;
    if (GetNamedPipeServerProcessId(pipe, &serverPid))
        f.pipeServerPid = serverPid;
    if (SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        const std::wstring name = QString::fromLatin1(WinUpdate::kServiceName).toStdWString();
        if (SC_HANDLE service = OpenServiceW(scm, name.c_str(), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)) {
            SERVICE_STATUS_PROCESS status = {};
            DWORD needed = 0;
            if (QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status), &needed)) {
                f.serviceRunning = status.dwCurrentState == SERVICE_RUNNING;
                f.servicePid = status.dwProcessId;
            }
            needed = 0;
            if (!QueryServiceConfigW(service, nullptr, 0, &needed) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && needed > 0) {
                QByteArray buffer(int(needed), '\0');
                auto *config = reinterpret_cast<QUERY_SERVICE_CONFIGW *>(buffer.data());
                if (QueryServiceConfigW(service, config, needed, &needed)) {
                    if (config->lpBinaryPathName)
                        f.serviceBinary = QString::fromWCharArray(config->lpBinaryPathName);
                    if (config->lpServiceStartName)
                        f.serviceAccount = QString::fromWCharArray(config->lpServiceStartName);
                }
            }
            CloseServiceHandle(service);
        }
        CloseServiceHandle(scm);
    }
    // The image of the server process, where an ordinary process is allowed to look (a LocalSystem
    // process usually refuses; then the service manager's word above stands alone).
    if (f.pipeServerPid != 0) {
        if (HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, f.pipeServerPid)) {
            wchar_t path[MAX_PATH * 2] = {};
            DWORD length = DWORD(std::size(path));
            if (QueryFullProcessImageNameW(process, 0, path, &length)) {
                f.imageKnown = true;
                f.image = QString::fromWCharArray(path, int(length));
            }
            CloseHandle(process);
        }
    }
    return f;
}

// Opens the service's update pipe and proves who serves it BEFORE anything is written to it (a pipe
// server can act as its client only after it has read the client's data). INVALID_HANDLE_VALUE = no
// pipe, or a pipe that is not served by this installation's Tribe-service; *why says which.
HANDLE openServicePipe(QString *why)
{
    const std::wstring name = WinUpdate::pipePath().toStdWString();
    HANDLE pipe = INVALID_HANDLE_VALUE;
    DWORD error = 0;
    for (int attempt = 0; attempt < 3; ++attempt) {
        // GENERIC_READ | FILE_WRITE_DATA, never GENERIC_WRITE: the pipe's DACL withholds the right to
        // create instances from us (WinUpdatePolicy.h kPipeSddl). SECURITY_IMPERSONATION: the service
        // opens our installer file as us, and nothing above that level is given.
        pipe = CreateFileW(name.c_str(), GENERIC_READ | FILE_WRITE_DATA, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION, nullptr);
        if (pipe != INVALID_HANDLE_VALUE)
            break;
        error = GetLastError();
        if (error != ERROR_PIPE_BUSY)
            break;
        WaitNamedPipeW(name.c_str(), 500);
    }
    if (pipe == INVALID_HANDLE_VALUE) {
        *why = QStringLiteral("no update pipe (error %1)").arg(error);
        return INVALID_HANDLE_VALUE;
    }
    const WinUpdate::ServerFacts facts = serverFacts(pipe);
    if (!WinUpdate::serverIsTribeService(facts)) {
        CloseHandle(pipe);
        *why = QStringLiteral("the update pipe is not served by this installation's Tribe-service (pipe pid %1, service pid %2, running %3, binary %4)")
                   .arg(facts.pipeServerPid).arg(facts.servicePid).arg(facts.serviceRunning ? 1 : 0).arg(facts.serviceBinary);
        return INVALID_HANDLE_VALUE;
    }
    return pipe;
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
// pipe (an older service), a pipe served by anybody but the Tribe service, a broken connection, an
// answer about another request, or no answer within timeoutMs. The request carries nothing about
// this process: the service reads who we are from the connection itself. done is never called from
// inside this call.
void WinSelfUpdate::call(const QJsonObject &request, const QString &askedId, int timeoutMs,
                         std::function<void(bool, const WinUpdate::Answer &)> done)
{
    QString why;
    const HANDLE pipe = openServicePipe(&why);
    if (pipe == INVALID_HANDLE_VALUE) {
        qWarning() << "[selfupdate-win]" << why;
        QTimer::singleShot(0, this, [done]() { done(false, WinUpdate::Answer()); });
        return;
    }
    auto *socket = new QLocalSocket(this);
    if (!socket->setSocketDescriptor(reinterpret_cast<qintptr>(pipe), QLocalSocket::ConnectedState, QIODevice::ReadWrite)) {
        CloseHandle(pipe);
        socket->deleteLater();
        QTimer::singleShot(0, this, [done]() { done(false, WinUpdate::Answer()); });
        return;
    }
    auto buffer = std::make_shared<QByteArray>();
    auto finished = std::make_shared<bool>(false);
    const auto finish = [socket, finished, done](bool answered, const WinUpdate::Answer &answer) {
        if (*finished)
            return;
        *finished = true;
        const auto callback = done; // this closure dies with the socket's connections
        socket->disconnect();
        // Closed from the event loop: this runs inside the socket's own signals.
        QMetaObject::invokeMethod(socket, [socket]() {
            socket->abort();
            socket->deleteLater();
        }, Qt::QueuedConnection);
        callback(answered, answer);
    };
    const auto read = [socket, buffer, finish, askedId](bool last) {
        if (socket->isOpen())
            buffer->append(socket->readAll());
        QJsonObject message;
        const int got = WinUpdate::takeFrame(*buffer, &message);
        if (got == 0 && !last)
            return;
        const WinUpdate::Answer answer = got > 0 ? WinUpdate::parseAnswer(message) : WinUpdate::Answer();
        // An answer counts only when it names the request that was asked about.
        finish(WinUpdate::answerFor(answer, askedId), answer);
    };
    connect(socket, &QLocalSocket::readyRead, socket, [read]() { read(false); });
    connect(socket, &QLocalSocket::disconnected, socket, [read]() { read(true); });
    connect(socket, &QLocalSocket::errorOccurred, socket, [read](QLocalSocket::LocalSocketError) { read(true); });
    QTimer::singleShot(timeoutMs, socket, [finish]() { finish(false, WinUpdate::Answer()); });
    socket->write(WinUpdate::frameOf(request));
    socket->flush();
}

void WinSelfUpdate::queryStatus(const QString &requestId, std::function<void(bool, const WinUpdate::Status &)> done,
                                int timeoutMs)
{
    call(WinUpdate::statusRequest(requestId), requestId, timeoutMs, [done](bool answered, const WinUpdate::Answer &answer) {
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
    m_commitSent = false;
    m_deferred = deferred;
    qWarning() << "[selfupdate-win] failed, code" << int(code) << (deferred ? "(deferred)" : "");
    emit failed(WinUpdate::codeText(code), int(code));
}

void WinSelfUpdate::cancel()
{
    if (m_running && !m_commitSent)
        fail(WinUpdate::Code::Download, /*deferred=*/true);
}

void WinSelfUpdate::start(const Request &rq)
{
    if (m_running)
        return;
    m_rq = rq;
    m_running = true;
    m_deferred = false;
    m_commitSent = false;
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
    // The download took minutes: the app's config may have changed meanwhile. The service is shown
    // the config as it is NOW, and only if that still offers exactly the file we hold. (Whether the
    // server still stands by it at the moment of the install is asked in authorize().)
    QByteArray body, signature;
    if (m_rq.currentConfig)
        m_rq.currentConfig(&body, &signature);
    WinUpdate::Code verdict = WinUpdate::Code::Stale; // no fresh signed config in this run any more
    if (!body.isEmpty() && !signature.isEmpty()) {
        const WinUpdate::Offer now = WinUpdate::parseOffer(body);
        verdict = WinUpdate::judgeOffer(now, m_rq.ownVersion);
        if (verdict == WinUpdate::Code::Staged && !WinUpdate::sameInstaller(now, m_rq.offer))
            verdict = WinUpdate::Code::Stale; // another target now: the next attempt downloads that one
    }
    if (verdict != WinUpdate::Code::Staged) {
        qWarning() << "[selfupdate-win] the config no longer offers this file, code" << int(verdict);
        QFile::remove(path);
        fail(verdict, /*deferred=*/verdict == WinUpdate::Code::Stale);
        return;
    }
    stage(path, body, signature);
}

// Step 1: the service verifies and copies the file and answers with its challenge. Nothing is
// committed by this step, whatever happens to its answer.
void WinSelfUpdate::stage(const QString &path, const QByteArray &body, const QByteArray &signature)
{
    const QString id = WinUpdate::newRequestId();
    const quint64 gen = m_generation;
    call(WinUpdate::stageRequest(id, path, body, signature), id, kStageReplyMs,
         [this, gen, path, id](bool answered, const WinUpdate::Answer &answer) {
             QFile::remove(path); // the service holds its own verified copy, or refused ours, or is not there
             if (gen != m_generation) {
                 drop(id); // cancelled meanwhile: the service forgets what it prepared
                 return;
             }
             if (!answered) {
                 // Not committed and it cannot be: a commit needs the challenge we never got. The
                 // service is told to forget what it may have prepared.
                 qWarning() << "[selfupdate-win] no answer to the stage request" << id;
                 drop(id);
                 fail(WinUpdate::Code::NoAnswer);
                 return;
             }
             qInfo() << "[selfupdate-win] service answered the stage request with" << int(answer.code);
             if (answer.code != WinUpdate::Code::Challenged || answer.nonce.isEmpty()) {
                 fail(answer.code == WinUpdate::Code::Challenged || answer.code == WinUpdate::Code::Staged
                          ? WinUpdate::Code::BadRequest : answer.code);
                 return;
             }
             authorize(id, answer.nonce);
         });
}

// Step 2: the server's word of this moment - /v1/config asked with the service's challenge.
void WinSelfUpdate::authorize(const QString &requestId, const QString &nonce)
{
    const quint64 gen = m_generation;
    auto answered = std::make_shared<bool>(false);
    const auto withConfig = [this, gen, requestId, nonce, answered](const QByteArray &body, const QByteArray &signature) {
        if (*answered)
            return;
        *answered = true;
        if (gen != m_generation || !m_running) {
            drop(requestId);
            return;
        }
        // The service judges the body itself; this is only so that a "no" is told to the person at
        // once and nothing is sent that the service would refuse.
        WinUpdate::Code verdict = WinUpdate::Code::Stale; // the server did not answer in time
        if (!body.isEmpty() && !signature.isEmpty()) {
            const WinUpdate::Offer now = WinUpdate::parseOffer(body);
            verdict = WinUpdate::judgeOffer(now, m_rq.ownVersion);
            if (verdict == WinUpdate::Code::Staged && (now.nonce != nonce || !WinUpdate::sameInstaller(now, m_rq.offer)))
                verdict = WinUpdate::Code::Stale;
        }
        if (verdict == WinUpdate::Code::Staged && m_rq.mayCommit && !m_rq.mayCommit()) {
            drop(requestId);
            fail(WinUpdate::Code::Download, /*deferred=*/true); // the person connected meanwhile
            return;
        }
        if (verdict != WinUpdate::Code::Staged) {
            qWarning() << "[selfupdate-win] the server does not authorize this install now, code" << int(verdict);
            drop(requestId);
            fail(verdict, /*deferred=*/verdict == WinUpdate::Code::Stale);
            return;
        }
        commit(requestId, body, signature);
    };
    if (!m_rq.authorize) {
        withConfig(QByteArray(), QByteArray());
        return;
    }
    QTimer::singleShot(kAuthorizeMs, this, [withConfig]() { withConfig(QByteArray(), QByteArray()); });
    m_rq.authorize(nonce, withConfig);
}

// Step 3: the commit. From here the outcome belongs to the service: it is learned by this id, now or
// at the next start.
void WinSelfUpdate::commit(const QString &requestId, const QByteArray &body, const QByteArray &signature)
{
    m_commitSent = true;
    if (m_rq.aboutToCommit)
        m_rq.aboutToCommit(requestId);
    const quint64 gen = m_generation;
    call(WinUpdate::commitRequest(requestId, body, signature, m_rq.asked ? m_rq.asked() : false), requestId, kCommitReplyMs,
         [this, gen, requestId](bool answered, const WinUpdate::Answer &answer) {
             if (gen != m_generation)
                 return;
             if (!answered) {
                 // No answer is not a refusal: the service may have committed (it starts the task before
                 // it answers). Ask by id before anything else is offered to the person.
                 qWarning() << "[selfupdate-win] no answer to the commit request" << requestId << "- asking its status";
                 reconcile(requestId, 0);
                 return;
             }
             qInfo() << "[selfupdate-win] service answered the commit request with" << int(answer.code);
             if (answer.code != WinUpdate::Code::Staged) {
                 const WinUpdate::Code c = answer.code == WinUpdate::Code::Challenged ? WinUpdate::Code::BadRequest : answer.code;
                 fail(c, WinUpdate::deferral(c));
                 return;
             }
             // running() stays true: the app quits next and the card keeps showing the install instead
             // of the "Update" button.
             ++m_generation;
             emit committed();
         });
}

// The service is told that a prepared (never committed) request is given up: the status question
// about its id ends its challenge. Nothing depends on the answer.
void WinSelfUpdate::drop(const QString &requestId)
{
    queryStatus(requestId, [](bool, const WinUpdate::Status &) {}, kDropMs);
}

void WinSelfUpdate::reconcile(const QString &requestId, int round)
{
    const quint64 gen = m_generation;
    queryStatus(requestId, [this, gen, requestId, round](bool answered, const WinUpdate::Status &status) {
        if (gen != m_generation)
            return;
        const WinUpdate::Reconcile outcome = WinUpdate::reconcileUnanswered(answered, status);
        if (WinUpdate::quitForRunner(outcome)) {
            qInfo() << "[selfupdate-win] request" << requestId << "is committed:" << WinUpdate::stateName(status.state);
            ++m_generation;
            emit committed();
            return;
        }
        if (WinUpdate::settledInProcess(outcome)) {
            // The runner has finished and has had its relaunch: quitting now would leave no app. The
            // engine shows what the next start would have shown for this state.
            qInfo() << "[selfupdate-win] request" << requestId << "is finished:" << WinUpdate::stateName(status.state);
            ++m_generation;
            m_running = false;
            m_commitSent = false;
            emit settled(WinUpdate::stateName(status.state), status.version, status.detail);
            return;
        }
        if (outcome == WinUpdate::Reconcile::NotCommitted) {
            // The service has not committed this id and, having been asked, never will.
            fail(WinUpdate::Code::TaskError);
            return;
        }
        if (round + 1 < kReconcileRounds) {
            QTimer::singleShot(kReconcileGapMs, this, [this, gen, requestId, round]() {
                if (gen == m_generation)
                    reconcile(requestId, round + 1);
            });
            return;
        }
        // Still nothing. The durable record stays and the next start asks again. No download link: an
        // install may be running as SYSTEM.
        fail(WinUpdate::Code::Unconfirmed);
    }, kReconcileAskMs);
}

} // namespace avpn
