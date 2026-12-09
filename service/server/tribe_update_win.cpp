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
#include <QProcess>
#include <QRegularExpression>

#include <windows.h>

#include <aclapi.h>
#include <sddl.h>

#include <iterator>

namespace avpn {

namespace {

using WinUpdate::Code;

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

struct Caller
{
    QString sid;
    QString image;
    DWORD session = 0;
};

// Who runs the app process guiPid: its user SID, session and image (never trusted for anything but
// "whose session gets the app back").
bool callerOf(qint64 pid, Caller *out)
{
    if (pid <= 0 || pid > 0xFFFFFFFFLL)
        return false;
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, DWORD(pid));
    if (!proc)
        return false;
    bool ok = false;
    wchar_t image[MAX_PATH * 2] = {};
    DWORD imageLen = DWORD(std::size(image));
    if (QueryFullProcessImageNameW(proc, 0, image, &imageLen))
        out->image = QString::fromWCharArray(image, int(imageLen));
    HANDLE token = nullptr;
    if (OpenProcessToken(proc, TOKEN_QUERY, &token)) {
        DWORD len = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &len);
        QByteArray buf(int(len), Qt::Uninitialized);
        if (len > 0 && GetTokenInformation(token, TokenUser, buf.data(), len, &len)) {
            const auto *tu = reinterpret_cast<const TOKEN_USER *>(buf.constData());
            LPWSTR sidText = nullptr;
            if (ConvertSidToStringSidW(tu->User.Sid, &sidText)) {
                out->sid = QString::fromWCharArray(sidText);
                LocalFree(sidText);
                ok = true;
            }
        }
        CloseHandle(token);
    }
    CloseHandle(proc);
    if (ok && !ProcessIdToSessionId(DWORD(pid), &out->session))
        ok = false;
    return ok;
}

// A local absolute file path ("C:\..."), never UNC or a device path: SYSTEM must not open a network
// share on the caller's behalf (that would hand out the machine account's credentials).
bool localPath(const QString &path)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z]:[\\\\/][^\\x00-\\x1f]*$"));
    return re.match(path).hasMatch() && !path.contains(QLatin1String("..")) && QFileInfo(path).suffix().compare(QLatin1String("exe"), Qt::CaseInsensitive) == 0;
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

TribeUpdateHost::TribeUpdateHost(QObject *parent) : IpcUpdateInterfaceSimpleSource(parent)
{
    setUpdateIpcVersion(WinUpdate::kIpcVersion);
    setLastUpdateResult(readFirstLine(stageRoot() + QStringLiteral("\\result.txt")));
}

int TribeUpdateHost::updateStage(const QString &installerPath, const QByteArray &signedBody, const QByteArray &sigB64,
                                 qint64 guiPid)
{
    const auto answer = [](Code c, const QString &why) {
        if (c == Code::Staged)
            qInfo() << "[update] staged:" << why;
        else
            qWarning() << "[update] refused, code" << int(c) << why;
        return int(c);
    };

    // 1. Trust: the production key, the offer from the signed body only.
    WinUpdate::Offer offer;
    const Code verdict = WinUpdate::verifySignedOffer(QString::fromLatin1(kConfigProdPubKeyHex), signedBody, sigB64,
                                                      QStringLiteral(APP_VERSION), &offer);
    if (verdict != Code::Staged)
        return answer(verdict, QStringLiteral("offer"));

    // 2. The request itself.
    if (!localPath(installerPath))
        return answer(Code::BadRequest, QStringLiteral("installer path"));
    Caller caller;
    if (!callerOf(guiPid, &caller) || caller.session == 0 || !WinUpdate::interactiveUserSid(caller.sid))
        return answer(Code::BadRequest, QStringLiteral("caller process"));
    const QString installDir = QDir::toNativeSeparators(QCoreApplication::applicationDirPath());
    const QString appExe = installDir + QStringLiteral("\\AmneziaVPN.exe");
    if (QDir::toNativeSeparators(caller.image).compare(appExe, Qt::CaseInsensitive) != 0)
        return answer(Code::BadRequest, QStringLiteral("caller is not this installation's app: ") + caller.image);

    // 3. One at a time.
    const QString root = stageRoot();
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    {
        QFile st(root + QStringLiteral("\\stage.json"));
        if (st.open(QIODevice::ReadOnly)) {
            const qint64 stagedAt = QJsonDocument::fromJson(st.readAll()).object().value(QLatin1String("stagedAt")).toVariant().toLongLong();
            const WinUpdate::RunResult last = WinUpdate::parseRunResult(readFirstLine(root + QStringLiteral("\\result.txt")));
            // "installing" holds the rollback copy: only the runner (or its boot trigger) may end it.
            if (last.status == WinUpdate::RunStatus::Installing)
                return answer(Code::Busy, QStringLiteral("an install is not finished"));
            const bool finished = last.stagedAt == stagedAt && last.status != WinUpdate::RunStatus::None;
            if (WinUpdate::stageBusy(stagedAt, now) && !finished)
                return answer(Code::Busy, QStringLiteral("a stage is in progress"));
        }
    }

    // 4. The SYSTEM-only directory, fresh for this stage.
    const QString parent = QFileInfo(root).absolutePath();
    if (!ensureProtectedDir(parent) || !ensureProtectedDir(root))
        return answer(Code::FileError, QStringLiteral("stage directory"));
    for (const QString &name : QDir(root).entryList(QDir::Files | QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System)) {
        const QString p = root + QLatin1Char('\\') + name;
        if (QFileInfo(p).isDir() && !QFileInfo(p).isSymLink())
            QDir(p).removeRecursively();
        else
            QFile::remove(p);
    }

    // 5. Copy once, hash the copy.
    const QString copy = root + QStringLiteral("\\TribeVPN-Setup.exe");
    {
        QFile src(installerPath);
        if (!src.open(QIODevice::ReadOnly) || src.size() <= 0 || src.size() > WinUpdate::kMaxInstallerBytes)
            return answer(Code::FileError, QStringLiteral("installer unreadable or too large"));
        QFile dst(copy);
        if (!dst.open(QIODevice::WriteOnly | QIODevice::Truncate))
            return answer(Code::FileError, QStringLiteral("cannot write the copy"));
        QCryptographicHash hash(QCryptographicHash::Sha256);
        qint64 total = 0;
        while (!src.atEnd()) {
            const QByteArray chunk = src.read(1 << 20);
            if (chunk.isEmpty() && src.error() != QFileDevice::NoError)
                break;
            total += chunk.size();
            if (total > WinUpdate::kMaxInstallerBytes || dst.write(chunk) != chunk.size()) {
                dst.close();
                QFile::remove(copy);
                return answer(Code::FileError, QStringLiteral("copy failed"));
            }
            hash.addData(chunk);
        }
        dst.close();
        const QString got = QString::fromLatin1(hash.result().toHex());
        if (!WinUpdate::sha256Equal(got, offer.sha256)) {
            QFile::remove(copy);
            return answer(Code::HashMismatch, QStringLiteral("sha256 %1, signed %2").arg(got, offer.sha256));
        }
    }

    // 6. What the runner needs; all of it decided here, none of it from the caller but the SID.
    const QJsonObject stage{{QStringLiteral("version"), WinUpdate::marketingVersion(offer.version)},
                            {QStringLiteral("sha256"), offer.sha256},
                            {QStringLiteral("guiPid"), guiPid},
                            {QStringLiteral("userSid"), caller.sid},
                            {QStringLiteral("stagedAt"), now},
                            {QStringLiteral("installDir"), installDir},
                            {QStringLiteral("fromVersion"), QStringLiteral(APP_VERSION)}};
    QFile runnerSrc(QStringLiteral(":/tribe/tribe-update-runner.ps1"));
    if (!runnerSrc.open(QIODevice::ReadOnly))
        return answer(Code::FileError, QStringLiteral("runner resource missing"));
    const QString runner = root + QStringLiteral("\\runner.ps1");
    const QString powershell = systemDir() + QStringLiteral("\\WindowsPowerShell\\v1.0\\powershell.exe");
    const QString taskXml = root + QStringLiteral("\\task.xml");
    if (!writeFile(root + QStringLiteral("\\stage.json"), QJsonDocument(stage).toJson(QJsonDocument::Compact))
        || !writeFile(runner, runnerSrc.readAll())
        || !writeFile(taskXml, utf16Bom(WinUpdate::runnerTaskXml(powershell, runner, root)))
        || !writeFile(root + QStringLiteral("\\relaunch.xml"),
                      utf16Bom(WinUpdate::relaunchTaskXml(caller.sid, windowsDir() + QStringLiteral("\\explorer.exe"),
                                                          appExe, installDir)))) {
        QFile::remove(copy);
        return answer(Code::FileError, QStringLiteral("stage files"));
    }

    // 7. The one-shot SYSTEM task: not a child of this service, so it outlives the installer stopping us.
    const QString schtasks = systemDir() + QStringLiteral("\\schtasks.exe");
    const QString task = QString::fromLatin1(WinUpdate::kRunnerTaskName);
    QString out;
    int rc = runTool(schtasks, {QStringLiteral("/Create"), QStringLiteral("/TN"), task, QStringLiteral("/XML"), taskXml,
                                QStringLiteral("/F")}, &out);
    if (rc != 0) {
        QFile::remove(copy);
        return answer(Code::TaskError, QStringLiteral("create %1: %2").arg(rc).arg(out));
    }
    rc = runTool(schtasks, {QStringLiteral("/Run"), QStringLiteral("/TN"), task}, &out);
    if (rc != 0) {
        runTool(schtasks, {QStringLiteral("/Delete"), QStringLiteral("/TN"), task, QStringLiteral("/F")});
        QFile::remove(copy);
        return answer(Code::TaskError, QStringLiteral("run %1: %2").arg(rc).arg(out));
    }
    setLastUpdateResult(QString());
    return answer(Code::Staged, QStringLiteral("%1 -> %2 for %3").arg(QStringLiteral(APP_VERSION), offer.version, caller.sid));
}

} // namespace avpn
