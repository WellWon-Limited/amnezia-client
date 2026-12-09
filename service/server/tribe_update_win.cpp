// service/server/tribe_update_win.cpp - see the header. Windows only (service/server/CMakeLists.txt).
#include "tribe_update_win.h"

#include "version.h"

#include "../../client/core/serviceEngine/ConfigPubKey.h"
#include "../../client/core/serviceEngine/WinUpdatePolicy.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QProcess>
#include <QTimer>

#include <windows.h>

#include <aclapi.h>
#include <sddl.h>

#include <iterator>
#include <memory>
#include <string>

namespace avpn {

namespace {

using WinUpdate::Code;

constexpr int kRequestReadMs = 15000; // a connection that has not sent its request by then is dropped
constexpr int kMaxConnections = 8;    // at once; the app opens one at a time
constexpr int kMaxBurnedIds = 256;

QString systemDir()
{
    wchar_t buf[MAX_PATH] = {};
    const UINT n = GetSystemDirectoryW(buf, MAX_PATH);
    return (n > 0 && n < MAX_PATH) ? QString::fromWCharArray(buf, int(n)) : QStringLiteral("C:\\Windows\\System32");
}

QString windowsDir()
{
    wchar_t buf[MAX_PATH] = {};
    const UINT n = GetWindowsDirectoryW(buf, MAX_PATH);
    return (n > 0 && n < MAX_PATH) ? QString::fromWCharArray(buf, int(n)) : QStringLiteral("C:\\Windows");
}

// SYSTEM + Administrators full control, inherited by everything inside; protected (no ACE from the
// parent). Nobody else can read, write, rename or delete in the stage directory.
constexpr wchar_t kStageSddl[] = L"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

bool ownerTrusted(const QString &path)
{
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const std::wstring p = path.toStdWString();
    if (GetNamedSecurityInfoW(p.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr,
                              nullptr, &sd) != ERROR_SUCCESS)
        return false;
    const bool ok = owner && (IsWellKnownSid(owner, WinLocalSystemSid) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid));
    LocalFree(sd);
    return ok;
}

// Creates the directory with the protected DACL, or (already there) checks its owner and resets
// its DACL. false = do not use it.
bool ensureProtectedDir(const QString &path)
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(kStageSddl, SDDL_REVISION_1, &sd, nullptr))
        return false;
    const std::wstring p = QDir::toNativeSeparators(path).toStdWString();
    SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), sd, FALSE};
    bool ok = false;
    if (CreateDirectoryW(p.c_str(), &sa)) {
        ok = true;
    } else if (GetLastError() == ERROR_ALREADY_EXISTS) {
        const DWORD attrs = GetFileAttributesW(p.c_str());
        // A junction or symlink here would redirect SYSTEM's writes: never follow one.
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) && !(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
            && ownerTrusted(path)) {
            BOOL present = FALSE, defaulted = FALSE;
            PACL dacl = nullptr;
            GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
            ok = SetNamedSecurityInfoW(const_cast<wchar_t *>(p.c_str()), SE_FILE_OBJECT,
                                       DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                                       nullptr, dacl, nullptr) == ERROR_SUCCESS;
        }
    }
    LocalFree(sd);
    return ok;
}

// The calling thread acts as the pipe's client from the constructor to end() / the destructor.
// A thread that cannot return to the service's own identity must not go on: the process ends and
// the service manager starts it again.
class AsPipeClient
{
public:
    explicit AsPipeClient(HANDLE pipe) : m_on(ImpersonateNamedPipeClient(pipe) != 0) {}
    ~AsPipeClient() { end(); }
    AsPipeClient(const AsPipeClient &) = delete;
    AsPipeClient &operator=(const AsPipeClient &) = delete;
    bool on() const { return m_on; }
    void end()
    {
        if (!m_on)
            return;
        m_on = false;
        if (!RevertToSelf())
            qFatal("[update] RevertToSelf failed, error %lu", static_cast<unsigned long>(GetLastError()));
    }

private:
    bool m_on = false;
};

// Who is on the other end of the pipe. sid and session come from the client's token and cannot be
// chosen by the client; pid is what the pipe recorded at connect and only names the process the
// runner waits for (it is checked against the same token below, never trusted alone).
struct Peer
{
    QString sid;
    DWORD session = 0;
    DWORD pid = 0;
    QString image;
};

bool sidText(PSID sid, QString *out)
{
    LPWSTR text = nullptr;
    if (!sid || !ConvertSidToStringSidW(sid, &text))
        return false;
    *out = QString::fromWCharArray(text);
    LocalFree(text);
    return true;
}

bool tokenUserSid(HANDLE token, QString *out)
{
    DWORD len = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &len);
    if (len == 0)
        return false;
    QByteArray buf(int(len), Qt::Uninitialized);
    if (!GetTokenInformation(token, TokenUser, buf.data(), len, &len))
        return false;
    return sidText(reinterpret_cast<const TOKEN_USER *>(buf.constData())->User.Sid, out);
}

// The user, session and image of process pid.
bool processIdentity(DWORD pid, QString *sid, DWORD *session, QString *image)
{
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc)
        return false;
    bool ok = false;
    wchar_t path[MAX_PATH * 2] = {};
    DWORD pathLen = DWORD(std::size(path));
    if (QueryFullProcessImageNameW(proc, 0, path, &pathLen))
        *image = QString::fromWCharArray(path, int(pathLen));
    HANDLE token = nullptr;
    if (OpenProcessToken(proc, TOKEN_QUERY, &token)) {
        ok = tokenUserSid(token, sid);
        CloseHandle(token);
    }
    CloseHandle(proc);
    return ok && ProcessIdToSessionId(pid, session);
}

// The identity of the connected pipe client. Call after the request was read from the pipe.
bool peerOf(HANDLE pipe, Peer *out, QString *why)
{
    {
        AsPipeClient as(pipe);
        if (!as.on()) {
            *why = QStringLiteral("cannot impersonate the pipe client");
            return false;
        }
        HANDLE token = nullptr;
        if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
            *why = QStringLiteral("no client token");
            return false;
        }
        DWORD len = 0;
        SECURITY_IMPERSONATION_LEVEL level = SecurityAnonymous;
        const bool gotLevel = GetTokenInformation(token, TokenImpersonationLevel, &level, sizeof(level), &len);
        const bool gotSession = GetTokenInformation(token, TokenSessionId, &out->session, sizeof(out->session), &len);
        const bool gotSid = tokenUserSid(token, &out->sid);
        CloseHandle(token);
        // Below "impersonation" the service could not open the caller's file as the caller.
        if (!gotLevel || !gotSession || !gotSid || level < SecurityImpersonation) {
            *why = QStringLiteral("client token unusable");
            return false;
        }
    }
    ULONG pid = 0;
    if (!GetNamedPipeClientProcessId(pipe, &pid) || pid == 0) {
        *why = QStringLiteral("no client process");
        return false;
    }
    out->pid = pid;
    QString procSid;
    DWORD procSession = 0;
    if (!processIdentity(pid, &procSid, &procSession, &out->image) || procSid != out->sid || procSession != out->session) {
        *why = QStringLiteral("client process does not match the client token");
        return false;
    }
    return true;
}

// Opens the caller's installer AS THE CALLER - with the caller's rights, the caller's view of links
// and drive letters, the caller's network identity - never as LocalSystem; the last component is
// not followed if it is a reparse point. Then proves on the handle (not on the path text) that this
// is a plain file on a local drive. INVALID_HANDLE_VALUE = refused, *why says where.
HANDLE openCallerInstaller(HANDLE pipe, const QString &path, qint64 *size, QString *why)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    {
        AsPipeClient as(pipe);
        if (!as.on()) {
            *why = QStringLiteral("cannot impersonate the pipe client");
            return INVALID_HANDLE_VALUE;
        }
        const std::wstring p = QDir::toNativeSeparators(path).toStdWString();
        // Readers only while it is copied; FILE_FLAG_OPEN_REPARSE_POINT: a link here is opened itself.
        file = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    }
    if (file == INVALID_HANDLE_VALUE) {
        *why = QStringLiteral("installer not readable by the caller");
        return INVALID_HANDLE_VALUE;
    }
    BY_HANDLE_FILE_INFORMATION info = {};
    wchar_t finalPath[2048] = {};
    const DWORD n = GetFinalPathNameByHandleW(file, finalPath, DWORD(std::size(finalPath)), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    const DWORD notAFile = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE;
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info) || (info.dwFileAttributes & notAFile)) {
        *why = QStringLiteral("installer is a link, a directory or a device");
    } else if (n == 0 || n >= DWORD(std::size(finalPath)) || !WinUpdate::finalPathLocal(QString::fromWCharArray(finalPath, int(n)))) {
        *why = QStringLiteral("installer is not on a local drive");
    } else {
        *size = (qint64(info.nFileSizeHigh) << 32) | qint64(info.nFileSizeLow);
        return file;
    }
    CloseHandle(file);
    return INVALID_HANDLE_VALUE;
}

bool writeFile(const QString &path, const QByteArray &bytes)
{
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate))
        return false;
    const bool ok = f.write(bytes) == bytes.size();
    f.close();
    return ok;
}

// Task Scheduler XML files are UTF-16 LE with a BOM (the declaration says UTF-16).
QByteArray utf16Bom(const QString &text)
{
    QByteArray out("\xFF\xFE", 2);
    out.append(reinterpret_cast<const char *>(text.utf16()), text.size() * 2);
    return out;
}

int runTool(const QString &exe, const QStringList &args, QString *output = nullptr)
{
    QProcess p;
    p.setProcessChannelMode(QProcess::MergedChannels);
    p.start(exe, args);
    if (!p.waitForStarted(5000))
        return -1;
    if (!p.waitForFinished(30000)) {
        p.kill();
        p.waitForFinished(2000);
        return -2;
    }
    if (output)
        *output = QString::fromLocal8Bit(p.readAll()).trimmed();
    return p.exitStatus() == QProcess::NormalExit ? p.exitCode() : -3;
}

QString readFirstLine(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return QString();
    return QString::fromUtf8(f.readLine(4096)).trimmed();
}

} // namespace

QString TribeUpdateHost::stageRoot()
{
    return systemDir() + QStringLiteral("\\config\\systemprofile\\AppData\\Local\\TribeVPN\\update");
}

TribeUpdateHost::TribeUpdateHost(QObject *parent) : QObject(parent) {}

bool TribeUpdateHost::listen()
{
    if (m_server)
        return m_server->isListening();
    m_server = new QLocalServer(this);
    // Every local user may connect (as to the main IPC socket); what a connection may do is decided
    // per request from the client's token and the signed body.
    m_server->setSocketOptions(QLocalServer::WorldAccessOption);
    QObject::connect(m_server, &QLocalServer::newConnection, this, [this]() { onNewConnection(); });
    if (!m_server->listen(QString::fromLatin1(WinUpdate::kPipeName))) {
        qWarning() << "[update] no update endpoint:" << m_server->errorString();
        return false;
    }
    return true;
}

void TribeUpdateHost::onNewConnection()
{
    while (QLocalSocket *socket = m_server->nextPendingConnection()) {
        if (m_connections >= kMaxConnections) {
            socket->abort();
            socket->deleteLater();
            continue;
        }
        ++m_connections;
        QObject::connect(socket, &QObject::destroyed, this, [this]() { --m_connections; });
        QObject::connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
        auto *deadline = new QTimer(socket);
        deadline->setSingleShot(true);
        QObject::connect(deadline, &QTimer::timeout, socket, [socket]() { socket->abort(); });
        deadline->start(kRequestReadMs);
        auto buffer = std::make_shared<QByteArray>();
        auto served = std::make_shared<bool>(false);
        QObject::connect(socket, &QLocalSocket::readyRead, this, [this, socket, deadline, buffer, served]() {
            if (*served) {
                socket->readAll(); // one request per connection
                return;
            }
            buffer->append(socket->readAll());
            QJsonObject message;
            const int got = WinUpdate::takeFrame(*buffer, &message);
            if (got == 0 && buffer->size() <= WinUpdate::kMaxFrameBytes + 4)
                return;
            *served = true;
            if (got <= 0) {
                // not from inside the socket's own signal
                QMetaObject::invokeMethod(socket, [socket]() { socket->abort(); }, Qt::QueuedConnection);
                return;
            }
            // The answer may take minutes (copy + hash); the deadline for an idle peer starts over
            // and then only bounds how long the answer may sit unread.
            deadline->stop();
            const QByteArray answer = WinUpdate::frameOf(serve(socket, message));
            if (socket->state() != QLocalSocket::ConnectedState)
                return; // the caller left; what was committed stays committed and is asked by id
            socket->write(answer);
            socket->flush();
            deadline->start(kRequestReadMs);
            socket->disconnectFromServer();
        });
    }
}

void TribeUpdateHost::burn(const QString &requestId)
{
    if (m_burned.contains(requestId))
        return;
    m_burned.append(requestId);
    while (m_burned.size() > kMaxBurnedIds)
        m_burned.removeFirst();
}

// Read from the files at the moment of the question: the runner writes its verdict after it has
// restarted this service, so nothing read earlier can be the answer.
WinUpdate::Status TribeUpdateHost::statusOf(const QString &requestId) const
{
    const QString root = stageRoot();
    WinUpdate::StageRecord record;
    QFile st(root + QStringLiteral("\\stage.json"));
    if (st.open(QIODevice::ReadOnly))
        record = WinUpdate::parseStageRecord(st.readAll());
    return WinUpdate::durableStatus(record, WinUpdate::parseRunResult(readFirstLine(root + QStringLiteral("\\result.txt"))),
                                    requestId, QDateTime::currentSecsSinceEpoch());
}

QJsonObject TribeUpdateHost::serve(QLocalSocket *socket, const QJsonObject &message)
{
    const WinUpdate::Request rq = WinUpdate::parseRequest(message);
    switch (rq.op) {
    case WinUpdate::Op::Status: {
        const WinUpdate::Status st = statusOf(rq.id);
        // "Not committed" must stay true after it was said: this id is never staged from now on.
        if (!rq.id.isEmpty() && st.state == WinUpdate::State::Unknown)
            burn(rq.id);
        return WinUpdate::answerOf(Code::Staged, st);
    }
    case WinUpdate::Op::Stage: {
        const Code code = stage(rq, socket);
        WinUpdate::Status st;
        st.requestId = rq.id;
        if (code == Code::Staged)
            st = statusOf(rq.id);
        return WinUpdate::answerOf(code, st);
    }
    case WinUpdate::Op::Invalid:
        break;
    }
    qWarning() << "[update] malformed request dropped";
    return WinUpdate::answerOf(Code::BadRequest, WinUpdate::Status());
}

WinUpdate::Code TribeUpdateHost::stage(const WinUpdate::Request &rq, QLocalSocket *socket)
{
    const auto answer = [&rq](Code c, const QString &why) {
        if (c == Code::Staged)
            qInfo() << "[update] staged" << rq.id << why;
        else
            qWarning() << "[update] refused" << rq.id << "code" << int(c) << why;
        return c;
    };
    if (m_burned.contains(rq.id))
        return answer(Code::BadRequest, QStringLiteral("the caller gave this request up"));

    // 1. Who asks: the connected pipe client, by its token. Nothing in the request says it.
    const HANDLE pipe = reinterpret_cast<HANDLE>(socket->socketDescriptor());
    Peer peer;
    QString why;
    if (!pipe || pipe == INVALID_HANDLE_VALUE || !peerOf(pipe, &peer, &why))
        return answer(Code::BadRequest, QStringLiteral("caller: ") + why);
    if (peer.session == 0 || !WinUpdate::interactiveUserSid(peer.sid))
        return answer(Code::BadRequest, QStringLiteral("caller is not a person in a desktop session: ") + peer.sid);
    const QString installDir = QDir::toNativeSeparators(QCoreApplication::applicationDirPath());
    const QString appExe = installDir + QStringLiteral("\\AmneziaVPN.exe");
    if (QDir::toNativeSeparators(peer.image).compare(appExe, Qt::CaseInsensitive) != 0)
        return answer(Code::BadRequest, QStringLiteral("caller is not this installation's app: ") + peer.image);

    // 2. Trust: the production key, the offer from the signed body only, signed recently.
    WinUpdate::Offer offer;
    const Code verdict = WinUpdate::verifySignedOffer(QString::fromLatin1(kConfigProdPubKeyHex), rq.body, rq.sig,
                                                      QStringLiteral(APP_VERSION), QDateTime::currentSecsSinceEpoch(), &offer);
    if (verdict != Code::Staged)
        return answer(verdict, QStringLiteral("offer"));
    if (!WinUpdate::installerPathText(rq.path))
        return answer(Code::BadRequest, QStringLiteral("installer path"));

    // 3. One at a time.
    const QString root = stageRoot();
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    {
        QFile st(root + QStringLiteral("\\stage.json"));
        if (st.open(QIODevice::ReadOnly)) {
            const WinUpdate::StageRecord prev = WinUpdate::parseStageRecord(st.readAll());
            const WinUpdate::RunResult last = WinUpdate::parseRunResult(readFirstLine(root + QStringLiteral("\\result.txt")));
            // "installing" holds the rollback copy: only the runner (or its boot trigger) may end it.
            if (!WinUpdate::stageReplaceable(last.status))
                return answer(Code::Busy, QStringLiteral("an install is not finished"));
            const bool finished = prev.valid && last.status != WinUpdate::RunStatus::None && last.requestId == prev.requestId
                                  && last.stagedAt == prev.stagedAt;
            if (WinUpdate::stageBusy(prev.stagedAt, now) && !finished)
                return answer(Code::Busy, QStringLiteral("a stage is in progress"));
        }
    }

    // 4. The SYSTEM-only directory, fresh for this stage - except the rollback copy of the previous
    //    installation, which only the runner may remove (after a health check, or when it has made
    //    a newer complete copy).
    const QString parent = QFileInfo(root).absolutePath();
    if (!ensureProtectedDir(parent) || !ensureProtectedDir(root))
        return answer(Code::FileError, QStringLiteral("stage directory"));
    for (const QString &name : QDir(root).entryList(QDir::Files | QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System)) {
        if (WinUpdate::stageEntryKept(name))
            continue;
        const QString p = root + QLatin1Char('\\') + name;
        if (QFileInfo(p).isDir() && !QFileInfo(p).isSymLink())
            QDir(p).removeRecursively();
        else
            QFile::remove(p);
    }

    // 5. Copy once by the handle opened as the caller, hash the copy.
    const QString copy = root + QStringLiteral("\\TribeVPN-Setup.exe");
    {
        qint64 size = 0;
        const HANDLE src = openCallerInstaller(pipe, rq.path, &size, &why);
        if (src == INVALID_HANDLE_VALUE)
            return answer(Code::FileError, why);
        if (size <= 0 || size > WinUpdate::kMaxInstallerBytes) {
            CloseHandle(src);
            return answer(Code::FileError, QStringLiteral("installer empty or too large"));
        }
        QFile dst(copy);
        if (!dst.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            CloseHandle(src);
            return answer(Code::FileError, QStringLiteral("cannot write the copy"));
        }
        QCryptographicHash hash(QCryptographicHash::Sha256);
        QByteArray chunk(1 << 20, Qt::Uninitialized);
        qint64 total = 0;
        bool copied = true;
        for (;;) {
            DWORD got = 0;
            if (!ReadFile(src, chunk.data(), DWORD(chunk.size()), &got, nullptr)) {
                copied = false;
                break;
            }
            if (got == 0)
                break;
            total += got;
            if (total > WinUpdate::kMaxInstallerBytes || dst.write(chunk.constData(), qint64(got)) != qint64(got)) {
                copied = false;
                break;
            }
            hash.addData(QByteArrayView(chunk.constData(), qsizetype(got)));
        }
        CloseHandle(src);
        dst.close();
        if (!copied) {
            QFile::remove(copy);
            return answer(Code::FileError, QStringLiteral("copy failed"));
        }
        const QString got = QString::fromLatin1(hash.result().toHex());
        if (!WinUpdate::sha256Equal(got, offer.sha256)) {
            QFile::remove(copy);
            return answer(Code::HashMismatch, QStringLiteral("sha256 %1, signed %2").arg(got, offer.sha256));
        }
    }

    // 6. What the runner needs; all of it decided here. The person (SID, session, process) is the
    //    pipe client found in step 1.
    const QJsonObject stageJson{{QStringLiteral("requestId"), rq.id},
                                {QStringLiteral("version"), WinUpdate::marketingVersion(offer.version)},
                                {QStringLiteral("sha256"), offer.sha256},
                                {QStringLiteral("guiPid"), qint64(peer.pid)},
                                {QStringLiteral("userSid"), peer.sid},
                                {QStringLiteral("sessionId"), qint64(peer.session)},
                                {QStringLiteral("stagedAt"), now},
                                {QStringLiteral("installDir"), installDir},
                                {QStringLiteral("fromVersion"), QStringLiteral(APP_VERSION)}};
    QFile runnerSrc(QStringLiteral(":/tribe/tribe-update-runner.ps1"));
    if (!runnerSrc.open(QIODevice::ReadOnly)) {
        QFile::remove(copy);
        return answer(Code::FileError, QStringLiteral("runner resource missing"));
    }
    const QString runner = root + QStringLiteral("\\runner.ps1");
    const QString powershell = systemDir() + QStringLiteral("\\WindowsPowerShell\\v1.0\\powershell.exe");
    const QString explorer = windowsDir() + QStringLiteral("\\explorer.exe");
    const QString taskXml = root + QStringLiteral("\\task.xml");
    const QString stageFile = root + QStringLiteral("\\stage.json");
    if (!writeFile(runner, runnerSrc.readAll())
        || !writeFile(taskXml, utf16Bom(WinUpdate::runnerTaskXml(powershell, runner, root)))
        || !writeFile(root + QStringLiteral("\\relaunch.xml"),
                      utf16Bom(WinUpdate::relaunchTaskXml(peer.sid, explorer, appExe, installDir)))
        || !writeFile(root + QStringLiteral("\\download.xml"),
                      utf16Bom(WinUpdate::downloadTaskXml(peer.sid, explorer, offer.storeUrl)))) {
        QFile::remove(copy);
        return answer(Code::FileError, QStringLiteral("stage files"));
    }

    // 7. Commit. The copy and the hash took time: the authorization must still be current NOW, and
    //    the caller must not have given the request up meanwhile. stage.json makes it committed;
    //    it is taken back if the task cannot be started.
    if (!WinUpdate::offerFresh(offer.issuedAt, QDateTime::currentSecsSinceEpoch()) || m_burned.contains(rq.id)) {
        QFile::remove(copy);
        return answer(Code::Stale, QStringLiteral("authorization expired before the commit"));
    }
    if (!writeFile(stageFile, QJsonDocument(stageJson).toJson(QJsonDocument::Compact))) {
        QFile::remove(stageFile);
        QFile::remove(copy);
        return answer(Code::FileError, QStringLiteral("stage record"));
    }
    // The one-shot SYSTEM task: not a child of this service, so it outlives the installer stopping us.
    const QString schtasks = systemDir() + QStringLiteral("\\schtasks.exe");
    const QString task = QString::fromLatin1(WinUpdate::kRunnerTaskName);
    QString out;
    int rc = runTool(schtasks, {QStringLiteral("/Create"), QStringLiteral("/TN"), task, QStringLiteral("/XML"), taskXml,
                                QStringLiteral("/F")}, &out);
    if (rc == 0) {
        rc = runTool(schtasks, {QStringLiteral("/Run"), QStringLiteral("/TN"), task}, &out);
        if (rc != 0)
            runTool(schtasks, {QStringLiteral("/Delete"), QStringLiteral("/TN"), task, QStringLiteral("/F")});
    }
    if (rc != 0) {
        QFile::remove(stageFile);
        QFile::remove(copy);
        return answer(Code::TaskError, QStringLiteral("task %1: %2").arg(rc).arg(out));
    }
    return answer(Code::Staged, QStringLiteral("%1 -> %2 for %3").arg(QStringLiteral(APP_VERSION), offer.version, peer.sid));
}

} // namespace avpn
