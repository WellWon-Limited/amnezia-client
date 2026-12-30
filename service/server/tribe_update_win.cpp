// service/server/tribe_update_win.cpp - see the header. Windows only (service/server/CMakeLists.txt).
#include "tribe_update_win.h"

#include "version.h"
#include "xray.h"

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
#include <QLocalSocket>
#include <QProcess>
#include <QRandomGenerator>
#include <QThread>
#include <QTimer>
#include <QWinEventNotifier>

#include <windows.h>

#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <softpub.h>
#include <tlhelp32.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <winver.h>

#include <iterator>
#include <memory>
#include <string>

namespace avpn {

namespace {

using WinUpdate::Code;

#ifndef TUNNEL_SERVICE_NAME
#define TUNNEL_SERVICE_NAME L"AmneziaWGTunnel$TribeVPN" // client/platforms/windows/daemon/windowsdaemon.h
#endif

constexpr int kRequestReadMs = 15000; // a connection that has not sent its request by then is dropped
constexpr int kMaxConnections = 8;    // at once; the app opens one at a time
constexpr int kReopenMs = 5000;       // a listener that could not be created is tried again this often
constexpr DWORD kPipeBufferBytes = 64 * 1024;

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

// "" = unknown.
QString programFilesDir()
{
    PWSTR path = nullptr;
    QString out;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &path)) && path)
        out = QString::fromWCharArray(path);
    CoTaskMemFree(path);
    return out;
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

// Who is on the other end of the pipe: WinUpdate::Caller. sid and session come from the client's
// token and cannot be chosen by the client; pid is what the pipe recorded at connect and only names
// the process the runner waits for (it is checked against the same token below, never trusted alone).
using Peer = WinUpdate::Caller;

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
        DWORD session = 0;
        const bool gotSession = GetTokenInformation(token, TokenSessionId, &session, sizeof(session), &len);
        out->session = session;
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

// The file appears under its name complete and on disk, or not at all: written beside, flushed,
// renamed in. A reader (the status question, the runner) never meets half a record.
bool writeFileDurable(const QString &path, const QByteArray &bytes)
{
    const std::wstring target = QDir::toNativeSeparators(path).toStdWString();
    const std::wstring beside = target + L".new";
    HANDLE f = CreateFileW(beside.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE)
        return false;
    DWORD written = 0;
    const bool ok = WriteFile(f, bytes.constData(), DWORD(bytes.size()), &written, nullptr) && written == DWORD(bytes.size())
                    && FlushFileBuffers(f);
    CloseHandle(f);
    if (!ok || !MoveFileExW(beside.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(beside.c_str());
        return false;
    }
    return true;
}

// "a.b.c.d" from the version resource of a file; "" = none.
QString fileVersionOf(const QString &path)
{
    const std::wstring p = QDir::toNativeSeparators(path).toStdWString();
    DWORD ignored = 0;
    const DWORD size = GetFileVersionInfoSizeW(p.c_str(), &ignored);
    if (size == 0)
        return QString();
    QByteArray block(int(size), Qt::Uninitialized);
    VS_FIXEDFILEINFO *info = nullptr;
    UINT len = 0;
    if (!GetFileVersionInfoW(p.c_str(), 0, size, block.data()) || !VerQueryValueW(block.constData(), L"\\", reinterpret_cast<LPVOID *>(&info), &len)
        || !info || len < sizeof(VS_FIXEDFILEINFO))
        return QString();
    return QStringLiteral("%1.%2.%3.%4")
        .arg(HIWORD(info->dwFileVersionMS)).arg(LOWORD(info->dwFileVersionMS))
        .arg(HIWORD(info->dwFileVersionLS)).arg(LOWORD(info->dwFileVersionLS));
}

QString subjectPart(PCCERT_CONTEXT cert, const char *oid)
{
    wchar_t text[256] = {};
    const DWORD n = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, const_cast<char *>(oid), text, DWORD(std::size(text)));
    return n > 1 ? QString::fromWCharArray(text) : QString(); // n counts the terminator; 1 = no such part
}

// The Authenticode signer of a file, as the system verifies it (hash of the PE, chain to a root this PC
// trusts for code signing, time stamp). WinUpdatePolicy.h publisherTrusted judges who it is. No
// revocation request: the signed config names this very file and is the recall. A root this PC has not
// used yet is fetched by the system from Windows Update; without it the verdict is "not verified".
WinUpdate::Publisher publisherOf(const QString &path)
{
    WinUpdate::Publisher out;
    const std::wstring p = QDir::toNativeSeparators(path).toStdWString();
    WINTRUST_FILE_INFO file = {};
    file.cbStruct = sizeof(file);
    file.pcwszFilePath = p.c_str();
    WINTRUST_DATA data = {};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_REVOCATION_CHECK_NONE;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const HWND noWindow = static_cast<HWND>(INVALID_HANDLE_VALUE);
    if (WinVerifyTrust(noWindow, &action, &data) == ERROR_SUCCESS) {
        CRYPT_PROVIDER_DATA *provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        CRYPT_PROVIDER_SGNR *signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
        CRYPT_PROVIDER_CERT *cert = signer ? WTHelperGetProvCertFromChain(signer, 0) : nullptr;
        if (cert && cert->pCert) {
            out.verified = true;
            out.commonName = subjectPart(cert->pCert, szOID_COMMON_NAME);
            out.organization = subjectPart(cert->pCert, szOID_ORGANIZATION_NAME);
            out.country = subjectPart(cert->pCert, szOID_COUNTRY_NAME);
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(noWindow, &action, &data);
    return out;
}

// A tunnel of ours is up (or on its way up) right now: the AmneziaWG tunnel service, or this service's
// own Xray session.
bool vpnUp()
{
    bool up = Xray::getInstance().runtimeStatus(QString()).value(QStringLiteral("running")).toBool();
    if (SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        if (SC_HANDLE service = OpenServiceW(scm, TUNNEL_SERVICE_NAME, SERVICE_QUERY_STATUS)) {
            SERVICE_STATUS status = {};
            if (QueryServiceStatus(service, &status) && status.dwCurrentState != SERVICE_STOPPED)
                up = true;
            CloseServiceHandle(service);
        }
        CloseServiceHandle(scm);
    }
    return up;
}

// Every running copy of our app, whoever started it.
QList<WinUpdate::RunningApp> runningApps()
{
    QList<WinUpdate::RunningApp> out;
    const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return out;
    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
        if (QString::fromWCharArray(entry.szExeFile).compare(QLatin1String(WinUpdate::kAppExe), Qt::CaseInsensitive) != 0)
            continue;
        QString sid, image;
        DWORD session = 0;
        if (processIdentity(entry.th32ProcessID, &sid, &session, &image))
            out.append({QDir::toNativeSeparators(image), quint32(session)});
    }
    CloseHandle(snapshot);
    return out;
}

// The runner of an earlier update is still at work (it relaunches the app before it cleans up): it
// holds its lock file open for as long as its process lives.
bool runnerActive(const QString &root)
{
    const std::wstring p = (root + QLatin1Char('\\') + QLatin1String(WinUpdate::kRunnerLockFile)).toStdWString();
    const HANDLE h = CreateFileW(p.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_SHARING_VIOLATION;
    CloseHandle(h);
    return false;
}

std::wstring stagePath(const QString &root, const char *name)
{
    return (root + QLatin1Char('\\') + QLatin1String(name)).toStdWString();
}

// Takes the permission back by the same rename the runner would have made. false = the runner has it (or it
// cannot be said that it does not): the request then stays with the runner and is asked about by its id.
bool permissionTakenBack(const QString &root)
{
    return MoveFileExW(stagePath(root, WinUpdate::kGoFile).c_str(), stagePath(root, WinUpdate::kRevokedFile).c_str(),
                       MOVEFILE_REPLACE_EXISTING) != 0;
}

// Waits for the runner to claim the request (WinUpdatePolicy.h invariant 11). false = it did not and now
// cannot.
bool runnerClaimed(const QString &root)
{
    const std::wstring started = stagePath(root, WinUpdate::kStartedFile);
    const ULONGLONG until = GetTickCount64() + ULONGLONG(WinUpdate::kRunnerClaimMs);
    while (GetTickCount64() < until) {
        if (GetFileAttributesW(started.c_str()) != INVALID_FILE_ATTRIBUTES)
            return true;
        QThread::msleep(200);
    }
    return !permissionTakenBack(root);
}

// What this service sees of its own installation right now (WinUpdatePolicy.h installationHealthy).
WinUpdate::InstallFacts installFacts(const QString &installDir)
{
    WinUpdate::InstallFacts f;
    const QString app = installDir + QLatin1Char('\\') + QLatin1String(WinUpdate::kAppExe);
    const QString standard = programFilesDir();
    f.standardDir = !standard.isEmpty() && installDir.compare(standard + QStringLiteral("\\TribeVPN"), Qt::CaseInsensitive) == 0;
    f.appExe = QFileInfo(app).isFile();
    f.serviceExe = QFileInfo(installDir + QLatin1Char('\\') + QLatin1String(WinUpdate::kServiceExe)).isFile();
    f.maintenanceTool = QFileInfo(installDir + QLatin1Char('\\') + QLatin1String(WinUpdate::kMaintenanceExe)).isFile();
    f.appVersion = fileVersionOf(app);
    f.serviceVersion = QStringLiteral(APP_VERSION);
    return f;
}

// stage.json as it is on disk now: none, unreadable, or its content.
WinUpdate::StageRecord readStageRecord(const QString &root)
{
    QFile f(root + QStringLiteral("\\stage.json"));
    if (!f.exists())
        return WinUpdate::StageRecord();
    if (!f.open(QIODevice::ReadOnly))
        return WinUpdate::unreadableStageRecord();
    return WinUpdate::parseStageRecord(f.readAll());
}

// 128 bits from the system's cryptographic generator, as 32 lower-case hex.
QString newNonce()
{
    quint32 words[4] = {};
    QRandomGenerator::system()->fillRange(words);
    return QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(words), sizeof(words)).toHex());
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

// The Win32 side of the listener: the one instance of the pipe that waits for the next client.
struct TribeUpdateHost::Pipe
{
    HANDLE listener = INVALID_HANDLE_VALUE;
    HANDLE event = nullptr; // manual reset; signalled when a client connected to the listener
    OVERLAPPED overlapped = {};
    QWinEventNotifier *notifier = nullptr;
    QTimer *reopen = nullptr; // runs only while there is no listener
    DWORD lastCreateError = 0; // said once per change, not at every retry
};

namespace {

// The runner and its task as this build has them, in the protected directory.
bool writeRunnerFiles(const QString &root)
{
    QFile source(QStringLiteral(":/tribe/tribe-update-runner.ps1"));
    if (!source.open(QIODevice::ReadOnly))
        return false;
    const QString runner = root + QStringLiteral("\\runner.ps1");
    const QString powershell = systemDir() + QStringLiteral("\\WindowsPowerShell\\v1.0\\powershell.exe");
    return writeFile(runner, source.readAll())
           && writeFile(root + QStringLiteral("\\task.xml"), utf16Bom(WinUpdate::runnerTaskXml(powershell, runner, root)));
}

int runnerTask(const QStringList &verb, QString *output = nullptr)
{
    return runTool(systemDir() + QStringLiteral("\\schtasks.exe"),
                   QStringList{verb.first(), QStringLiteral("/TN"), QString::fromLatin1(WinUpdate::kRunnerTaskName)} + verb.mid(1), output);
}

int createRunnerTask(const QString &root, QString *output = nullptr)
{
    return runnerTask({QStringLiteral("/Create"), QStringLiteral("/XML"), root + QStringLiteral("\\task.xml"), QStringLiteral("/F")}, output);
}

// A permission nobody has claimed when this service starts belongs to a commit that died with the service
// before it (a commit is answered only after the claim). It is taken back, so that the app that asks about it
// hears "not committed" and does not quit for a runner that is not there.
void dropUnclaimedCommit(const QString &root)
{
    const auto there = [&root](const char *name) { return GetFileAttributesW(stagePath(root, name).c_str()) != INVALID_FILE_ATTRIBUTES; };
    if (there(WinUpdate::kGoFile) && !permissionTakenBack(root))
        return;
    if (there(WinUpdate::kStartedFile) || there(WinUpdate::kInstallingFile) || !readStageRecord(root).present
        || WinUpdate::parseRunResult(readFirstLine(root + QStringLiteral("\\result.txt"))).status != WinUpdate::RunStatus::None)
        return;
    qWarning() << "[update] a request of the previous service was never started: dropped";
    QFile::remove(root + QStringLiteral("\\stage.json"));
    QFile::remove(root + QStringLiteral("\\TribeVPN-Setup.exe"));
    runnerTask({QStringLiteral("/Delete"), QStringLiteral("/F")});
}

// The new version's app is up and asks about its update: the copy of the version before it is not needed any
// more. The "complete" mark goes first, so a half-deleted copy is never taken for a usable one.
void dropKeptCopy(const QString &root)
{
    for (const char *name : {"previous", "previous.old", "previous.new"}) {
        const QString copy = root + QLatin1Char('\\') + QLatin1String(name);
        if (!QFileInfo::exists(copy))
            continue;
        QFile::remove(copy + QStringLiteral("\\complete"));
        QDir(copy).removeRecursively();
        qInfo() << "[update] the new version has started:" << name << "removed";
    }
    QFile::remove(root + QStringLiteral("\\previous-restore-attempts.txt"));
}

} // namespace

bool updateLetsTunnelStart()
{
    const QString root = TribeUpdateHost::stageRoot();
    const bool yielded = MoveFileExW(stagePath(root, WinUpdate::kStartedFile).c_str(), stagePath(root, WinUpdate::kYieldedFile).c_str(),
                                     MOVEFILE_REPLACE_EXISTING) != 0;
    const bool pastReturn = !yielded && GetFileAttributesW(stagePath(root, WinUpdate::kInstallingFile).c_str()) != INVALID_FILE_ATTRIBUTES;
    const bool may = WinUpdate::tunnelMayStart(yielded, pastReturn,
                                               pastReturn ? WinUpdate::parseRunResult(readFirstLine(root + QStringLiteral("\\result.txt"))).status
                                                          : WinUpdate::RunStatus::None,
                                               pastReturn && runnerActive(root));
    if (yielded || !may)
        qInfo() << "[update] a tunnel is starting:" << (may ? "a pending update gives way" : "refused, the installer is at work");
    return may;
}

QString TribeUpdateHost::stageRoot()
{
    return systemDir() + QStringLiteral("\\config\\systemprofile\\AppData\\Local\\TribeVPN\\update");
}

TribeUpdateHost::TribeUpdateHost(QObject *parent) : QObject(parent) {}

TribeUpdateHost::~TribeUpdateHost()
{
    if (!m_pipe)
        return;
    delete m_pipe->notifier;
    if (m_pipe->listener != INVALID_HANDLE_VALUE) {
        CancelIo(m_pipe->listener);
        CloseHandle(m_pipe->listener);
    }
    if (m_pipe->event)
        CloseHandle(m_pipe->event);
    delete m_pipe;
}

bool TribeUpdateHost::listen()
{
    if (m_pipe)
        return m_pipe->listener != INVALID_HANDLE_VALUE;
    dropUnclaimedCommit(stageRoot());
    m_pipe = new Pipe;
    m_pipe->event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!m_pipe->event) {
        qWarning() << "[update] no update endpoint: no event, error" << GetLastError();
        return false;
    }
    m_pipe->notifier = new QWinEventNotifier(m_pipe->event, this);
    QObject::connect(m_pipe->notifier, &QWinEventNotifier::activated, this, [this](HANDLE) { onPipeEvent(); });
    // Without a listener the name is asked for again as "the first instance": while connections of ours
    // are still open, or another process holds the name, that fails and is tried again; it succeeds only
    // when the name is free - so the endpoint comes back by itself and never joins somebody else's pipe.
    m_pipe->reopen = new QTimer(this);
    m_pipe->reopen->setInterval(kReopenMs);
    QObject::connect(m_pipe->reopen, &QTimer::timeout, this, [this]() {
        if (openListener(/*holdingInstance=*/false))
            m_pipe->reopen->stop();
    });
    // This process holds no instance of the name yet: it must be the first one anywhere.
    if (openListener(/*holdingInstance=*/false))
        return true;
    m_pipe->reopen->start();
    return false;
}

// Creates the next instance of the pipe and waits for a client on it. holdingInstance = this process
// has another instance of the name open at this very moment (the one a client just connected to), so
// the name cannot have changed hands. Otherwise the instance must be the FIRST of its name on the
// machine: if another process created the name before us (to pose as the service to the app), the call
// fails and there is no update endpoint - we never become one more server of somebody else's pipe.
bool TribeUpdateHost::openListener(bool holdingInstance)
{
    Pipe &p = *m_pipe;
    if (p.listener != INVALID_HANDLE_VALUE)
        return true;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const std::wstring sddl = QString::fromLatin1(WinUpdate::kPipeSddl).toStdWString();
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
        qWarning() << "[update] no update endpoint: bad security descriptor, error" << GetLastError();
        return false;
    }
    SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), sd, FALSE};
    const DWORD openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (holdingInstance ? 0 : FILE_FLAG_FIRST_PIPE_INSTANCE);
    const std::wstring name = WinUpdate::pipePath().toStdWString();
    const HANDLE h = CreateNamedPipeW(name.c_str(), openMode, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                      PIPE_UNLIMITED_INSTANCES, kPipeBufferBytes, kPipeBufferBytes, 0, &sa);
    const DWORD createError = GetLastError();
    LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE) {
        if (createError != p.lastCreateError)
            qWarning() << "[update] no update endpoint: the pipe cannot be created, error" << createError
                       << (createError == ERROR_ACCESS_DENIED ? "(the name is in use: by connections of ours, or by another process)" : "");
        p.lastCreateError = createError;
        return false;
    }
    p.lastCreateError = 0;
    ResetEvent(p.event);
    p.overlapped = OVERLAPPED{};
    p.overlapped.hEvent = p.event;
    if (ConnectNamedPipe(h, &p.overlapped)) {
        SetEvent(p.event);
    } else {
        const DWORD e = GetLastError();
        if (e == ERROR_PIPE_CONNECTED) {
            SetEvent(p.event); // a client connected between the two calls
        } else if (e != ERROR_IO_PENDING) {
            qWarning() << "[update] the pipe cannot wait for a client, error" << e;
            CloseHandle(h);
            return false;
        }
    }
    p.listener = h;
    return true;
}

// A client connected to the listener.
void TribeUpdateHost::onPipeEvent()
{
    Pipe &p = *m_pipe;
    ResetEvent(p.event);
    const HANDLE connected = p.listener;
    if (connected == INVALID_HANDLE_VALUE)
        return;
    DWORD ignored = 0;
    const bool ok = GetOverlappedResult(connected, &p.overlapped, &ignored, FALSE) || GetLastError() == ERROR_PIPE_CONNECTED;
    p.listener = INVALID_HANDLE_VALUE;
    // The next instance is created while this one is still open: the name never leaves this process.
    if (!openListener(/*holdingInstance=*/true))
        m_pipe->reopen->start();
    if (!ok) {
        CloseHandle(connected);
        return;
    }
    adopt(connected);
}

// One connected instance of the pipe: one request, one answer.
void TribeUpdateHost::adopt(void *connectedPipe)
{
    const HANDLE pipe = static_cast<HANDLE>(connectedPipe);
    if (m_connections >= kMaxConnections) {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        return;
    }
    auto *socket = new QLocalSocket(this);
    if (!socket->setSocketDescriptor(reinterpret_cast<qintptr>(pipe), QLocalSocket::ConnectedState, QIODevice::ReadWrite)) {
        delete socket;
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        return;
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

// The pending challenge is over and so is what was prepared for it. Nothing was committed.
void TribeUpdateHost::endChallenge(const QString &why)
{
    if (!m_challenge.live())
        return;
    qInfo() << "[update] request" << m_challenge.id << "ended before its commit:" << why;
    m_challenge = WinUpdate::Challenge();
    m_pendingStage = QJsonObject();
    QFile::remove(stageRoot() + QStringLiteral("\\TribeVPN-Setup.exe"));
}

// Read from the files at the moment of the question: the runner writes its verdict after it has
// restarted this service, so nothing read earlier can be the answer.
WinUpdate::Status TribeUpdateHost::statusOf(const QString &requestId) const
{
    const QString root = stageRoot();
    return WinUpdate::durableStatus(readStageRecord(root), WinUpdate::parseRunResult(readFirstLine(root + QStringLiteral("\\result.txt"))),
                                    requestId, QDateTime::currentSecsSinceEpoch());
}

namespace {

// The connected pipe client, if it is a person's app of THIS installation in a desktop session.
bool callerOf(QLocalSocket *socket, const QString &appExe, Peer *peer, QString *why)
{
    const HANDLE pipe = reinterpret_cast<HANDLE>(socket->socketDescriptor());
    if (!pipe || pipe == INVALID_HANDLE_VALUE || !peerOf(pipe, peer, why)) {
        *why = QStringLiteral("caller: ") + *why;
        return false;
    }
    if (peer->session == 0 || !WinUpdate::interactiveUserSid(peer->sid)) {
        *why = QStringLiteral("caller is not a person in a desktop session: ") + peer->sid;
        return false;
    }
    peer->image = QDir::toNativeSeparators(peer->image);
    if (peer->image.compare(appExe, Qt::CaseInsensitive) != 0) {
        *why = QStringLiteral("caller is not this installation's app: ") + peer->image;
        return false;
    }
    return true;
}

} // namespace

QJsonObject TribeUpdateHost::serve(QLocalSocket *socket, const QJsonObject &message)
{
    const WinUpdate::Request rq = WinUpdate::parseRequest(message);
    switch (rq.op) {
    case WinUpdate::Op::Status: {
        // "Not committed" must stay true after it was said: the challenge of the id that is asked about
        // ends here, and without it no commit of that id is ever accepted.
        if (WinUpdate::statusQuestionEnds(m_challenge, rq.id))
            endChallenge(QStringLiteral("its status was asked"));
        const WinUpdate::Status st = statusOf(rq.id);
        if (st.state == WinUpdate::State::Ok && !rq.id.isEmpty()) {
            Peer peer;
            QString why;
            const QString app = QDir::toNativeSeparators(QCoreApplication::applicationDirPath()) + QLatin1Char('\\') + QLatin1String(WinUpdate::kAppExe);
            if (callerOf(socket, app, &peer, &why))
                dropKeptCopy(stageRoot());
        }
        return WinUpdate::answerOf(Code::Staged, st);
    }
    case WinUpdate::Op::Stage: {
        QString nonce;
        const Code code = stage(rq, socket, &nonce);
        WinUpdate::Status st;
        st.requestId = rq.id;
        return WinUpdate::answerOf(code, st, nonce);
    }
    case WinUpdate::Op::Commit: {
        const Code code = commit(rq, socket);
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

// Phase 1: who, what, over what, the file. Ends with a challenge; commits nothing.
WinUpdate::Code TribeUpdateHost::stage(const WinUpdate::Request &rq, QLocalSocket *socket, QString *nonce)
{
    const auto answer = [&rq](Code c, const QString &why) {
        if (c == Code::Challenged)
            qInfo() << "[update] prepared" << rq.id << why;
        else
            qWarning() << "[update] refused" << rq.id << "code" << int(c) << why;
        return c;
    };

    // 1. Who asks: the connected pipe client, by its token. Nothing in the request says it.
    const HANDLE pipe = reinterpret_cast<HANDLE>(socket->socketDescriptor());
    const QString installDir = QDir::toNativeSeparators(QCoreApplication::applicationDirPath());
    const QString appExe = installDir + QLatin1Char('\\') + QLatin1String(WinUpdate::kAppExe);
    Peer peer;
    QString why;
    if (!callerOf(socket, appExe, &peer, &why))
        return answer(Code::BadRequest, why);

    // 2. What: the production key, the offer from the signed body only. (Whether it may be installed
    //    NOW is asked of the server in phase 2; no clock is read here.)
    WinUpdate::Offer offer;
    const Code verdict = WinUpdate::verifySignedOffer(QString::fromLatin1(kConfigProdPubKeyHex), rq.body, rq.sig,
                                                      QStringLiteral(APP_VERSION), &offer);
    if (verdict != Code::Staged)
        return answer(verdict, QStringLiteral("offer"));
    if (!WinUpdate::installerPathText(rq.path))
        return answer(Code::BadRequest, QStringLiteral("installer path"));

    // 3. Over what, and one at a time. "installing" holds the rollback copy: only the runner (or its
    //    boot trigger) may end it. After anything else - a failed or rolled-back update included, and
    //    while a copy of a previous installation is still kept - a new stage starts only over an
    //    installation proven healthy, so the runner never takes its rollback copy of damaged files.
    const QString root = stageRoot();
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    {
        const WinUpdate::StageRecord prev = readStageRecord(root);
        const WinUpdate::RunResult last = WinUpdate::parseRunResult(readFirstLine(root + QStringLiteral("\\result.txt")));
        const bool retainedBackup = QFileInfo::exists(root + QStringLiteral("\\previous"))
                                    || QFileInfo::exists(root + QStringLiteral("\\previous.old"));
        switch (WinUpdate::stageGate(last.status, retainedBackup, WinUpdate::installationHealthy(installFacts(installDir)))) {
        case WinUpdate::StageGate::Installing:
            // Its runner was killed (an antivirus, a person): it is started again and finishes - keeps a
            // healthy new version, puts the previous one back otherwise. It would do so at the next boot.
            // Not under a tunnel: a restore would end it.
            if (!runnerActive(root) && !vpnUp() && writeRunnerFiles(root) && createRunnerTask(root) == 0)
                runnerTask({QStringLiteral("/Run")});
            return answer(Code::Busy, QStringLiteral("an install is not finished"));
        case WinUpdate::StageGate::Unhealthy:
            return answer(Code::Unhealthy, QStringLiteral("the installation is not proven healthy (last result %1, kept copy %2)")
                                               .arg(int(last.status)).arg(retainedBackup ? 1 : 0));
        case WinUpdate::StageGate::Open:
            break;
        }
        // A record that cannot be read has no stage time: the time of the file stands in for it.
        const qint64 prevAt = prev.valid ? prev.stagedAt
                              : prev.present ? QFileInfo(root + QStringLiteral("\\stage.json")).lastModified().toSecsSinceEpoch() : 0;
        const bool finished = prev.valid && last.status != WinUpdate::RunStatus::None && last.requestId == prev.requestId
                              && last.stagedAt == prev.stagedAt;
        if (WinUpdate::stageBusy(prevAt, now) && !finished)
            return answer(Code::Busy, QStringLiteral("a stage is in progress"));
        if (runnerActive(root))
            return answer(Code::Busy, QStringLiteral("the runner of the last update is still at work"));
    }
    // This request takes the place of a pending one (the caller is this installation's app).
    endChallenge(QStringLiteral("a newer request took its place"));

    // 4. The SYSTEM-only directory, fresh for this stage - except the rollback copies of the previous
    //    installation (previous*), which only the runner may remove or rotate, and the record of the
    //    last request (stage.json, result.txt), which only a commit replaces.
    const QString parent = QFileInfo(root).absolutePath();
    if (!ensureProtectedDir(parent) || !ensureProtectedDir(root))
        return answer(Code::FileError, QStringLiteral("stage directory"));
    for (const QString &name : QDir(root).entryList(QDir::Files | QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System)) {
        if (WinUpdate::stageEntryKept(name) || WinUpdate::stageEntryKeptUntilCommit(name))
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
        // ... and it is signed by us (the second anchor: invariant 9).
        const WinUpdate::Publisher publisher = publisherOf(copy);
        if (!WinUpdate::publisherTrusted(publisher)) {
            QFile::remove(copy);
            return answer(Code::Publisher, QStringLiteral("signature verified %1, signer CN=%2 O=%3 C=%4")
                                               .arg(publisher.verified ? 1 : 0).arg(publisher.commonName, publisher.organization, publisher.country));
        }
    }

    // 6. What the runner needs; all of it decided here. The person (SID, session, process) is the
    //    pipe client found in step 1. The stage record itself is written by the commit.
    const QString explorer = windowsDir() + QStringLiteral("\\explorer.exe");
    if (!writeRunnerFiles(root)
        || !writeFile(root + QStringLiteral("\\relaunch.xml"),
                      utf16Bom(WinUpdate::relaunchTaskXml(peer.sid, explorer, appExe, installDir)))
        || !writeFile(root + QStringLiteral("\\download.xml"),
                      utf16Bom(WinUpdate::downloadTaskXml(peer.sid, explorer, offer.storeUrl)))) {
        QFile::remove(copy);
        return answer(Code::FileError, QStringLiteral("stage files"));
    }

    // 7. The challenge. The file is verified; whether it may be installed is the server's to say, now:
    //    the caller asks /v1/config with this nonce and brings the signed answer in a commit request.
    m_pendingStage = QJsonObject{{QStringLiteral("requestId"), rq.id},
                                 {QStringLiteral("version"), WinUpdate::marketingVersion(offer.version)},
                                 {QStringLiteral("sha256"), offer.sha256},
                                 {QStringLiteral("guiPid"), qint64(peer.pid)},
                                 {QStringLiteral("userSid"), peer.sid},
                                 {QStringLiteral("sessionId"), qint64(peer.session)},
                                 {QStringLiteral("installDir"), installDir},
                                 {QStringLiteral("fromVersion"), QStringLiteral(APP_VERSION)}};
    m_challenge.id = rq.id;
    m_challenge.nonce = newNonce();
    m_challenge.madeAtMs = qint64(GetTickCount64());
    m_challenge.offer = offer;
    m_challenge.caller = peer;
    *nonce = m_challenge.nonce;
    return answer(Code::Challenged, QStringLiteral("%1 -> %2 for %3").arg(QStringLiteral(APP_VERSION), offer.version, peer.sid));
}

// Phase 2: the server's word of this moment, then the commit.
WinUpdate::Code TribeUpdateHost::commit(const WinUpdate::Request &rq, QLocalSocket *socket)
{
    const auto answer = [&rq](Code c, const QString &why) {
        if (c == Code::Staged)
            qInfo() << "[update] staged" << rq.id << why;
        else
            qWarning() << "[update] commit refused" << rq.id << "code" << int(c) << why;
        return c;
    };
    // Only the request that holds the pending challenge can use it up; any other id touches nothing.
    if (!WinUpdate::commitTakes(m_challenge, rq.id))
        return answer(Code::BadRequest, QStringLiteral("no pending request with this id"));
    const WinUpdate::Challenge taken = WinUpdate::takeChallenge(m_challenge);
    QJsonObject stageJson = m_pendingStage;
    m_pendingStage = QJsonObject();
    const QString root = stageRoot();
    const QString copy = root + QStringLiteral("\\TribeVPN-Setup.exe");
    const QString stageFile = root + QStringLiteral("\\stage.json");

    const QString installDir = QDir::toNativeSeparators(QCoreApplication::applicationDirPath());
    Peer peer;
    QString why;
    if (!callerOf(socket, installDir + QLatin1Char('\\') + QLatin1String(WinUpdate::kAppExe), &peer, &why)) {
        QFile::remove(copy);
        return answer(Code::BadRequest, why);
    }
    // The body must be /v1/config asked with OUR nonce: signed by the production key, repeating the
    // nonce, still offering the copied file, within kChallengeMaxAgeMs of monotonic time, same caller.
    const Code verdict = WinUpdate::judgeCommit(taken, rq.id, peer, QString::fromLatin1(kConfigProdPubKeyHex), rq.body, rq.sig,
                                                QStringLiteral(APP_VERSION), qint64(GetTickCount64()));
    if (verdict != Code::Staged) {
        QFile::remove(copy);
        return answer(verdict, QStringLiteral("authorization"));
    }
    if (WinUpdate::vpnForbidsCommit(rq.asked, vpnUp())) {
        QFile::remove(copy);
        return answer(Code::VpnUp, QStringLiteral("a tunnel is up and nobody asked for the update"));
    }
    if (WinUpdate::openForAnotherPerson(runningApps(), installDir + QLatin1Char('\\') + QLatin1String(WinUpdate::kAppExe), peer.session)) {
        QFile::remove(copy);
        return answer(Code::OtherPerson, QStringLiteral("the app is open in another session"));
    }

    // Commit. The last request's result goes first (the runner reads result.txt as the state of the
    // stage it finds), then stage.json makes this one committed; it is taken back if the task cannot
    // be started.
    const QString resultFile = root + QStringLiteral("\\result.txt");
    if (QFile::exists(resultFile) && !QFile::remove(resultFile)) {
        QFile::remove(copy);
        return answer(Code::FileError, QStringLiteral("the last result cannot be replaced"));
    }
    const WinUpdate::Offer authorized = WinUpdate::parseOffer(rq.body);
    stageJson.insert(QStringLiteral("stagedAt"), QDateTime::currentSecsSinceEpoch());
    stageJson.insert(QStringLiteral("issuedAt"), authorized.issuedAt); // the server's clock at its answer: for the record
    // The permission the runner claims by renaming it; then the record.
    const QString goFile = root + QLatin1Char('\\') + QLatin1String(WinUpdate::kGoFile);
    if (!writeFileDurable(goFile, rq.id.toLatin1()) || !writeFileDurable(stageFile, QJsonDocument(stageJson).toJson(QJsonDocument::Compact))) {
        QFile::remove(goFile);
        QFile::remove(copy);
        return answer(Code::FileError, QStringLiteral("stage record"));
    }
    // The one-shot SYSTEM task: not a child of this service, so it outlives the installer stopping us.
    // "Committed" is said only for a runner that is really there. A PC that does not let it start (a policy
    // against PowerShell scripts, say) ends here with nothing touched and the app still open. A /Run that
    // reports a failure (or answers too late) decides nothing by itself: the permission does.
    QString out;
    int rc = createRunnerTask(root, &out);
    bool claimed = false;
    if (rc == 0) {
        rc = runnerTask({QStringLiteral("/Run")}, &out);
        claimed = rc == 0 ? runnerClaimed(root) : !permissionTakenBack(root);
    } else {
        QFile::remove(goFile);
    }
    if (!claimed) {
        runnerTask({QStringLiteral("/End")});
        runnerTask({QStringLiteral("/Delete"), QStringLiteral("/F")});
        QFile::remove(stageFile);
        QFile::remove(copy);
        return answer(Code::TaskError, QStringLiteral("the runner did not start (task %1: %2)").arg(rc).arg(out));
    }
    return answer(Code::Staged, QStringLiteral("%1 -> %2 for %3").arg(QStringLiteral(APP_VERSION), taken.offer.version, peer.sid));
}

} // namespace avpn
