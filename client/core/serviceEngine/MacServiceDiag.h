#pragma once
// AVPN (macOS desktop, release 148; device 205, 09.12.2026): why the root service Tribe-service is not running, read by
// the app WITHOUT root, for the support and bug reports. Three sources, all world-readable:
//   - the installer's record   kMacServiceInstallFile  (deploy/tribe/tribe-svc-install.sh: the stage it reached, the
//                                                      launchd error), and its log kMacServiceInstallLog (review F4:
//                                                      in the root-owned state directory, never a shared /tmp path);
//   - the service's own record kMacServiceStartFile    (service/server/localserver.cpp: starting / ready /
//                                                      listen_failed / daemon_init_failed, with its pid);
//   - launchd's job facts      `launchctl print system/Tribe-service` (unprivileged read: loaded, state, runs, last
//                                                      exit code, last terminating signal).
// And the installer's marker protocol: VERSION reads "pending" from the moment an install stops the old service until
// the new one has answered its ready probe (kMacServiceReadyProbe, a round trip - review F1); only then the bundled
// version is written (macServiceMarkerKind). The app reads every file here only through readMacServiceOwnFile.
// Pure (QtCore only) except writeMacServiceStartRecord (best effort file I/O); tests: tests/mac_service_match_check.cpp.
// The writer is also compiled into the service (service/server/localserver.cpp includes this header).
#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonObject>
#include <QMap>
#include <QSaveFile>
#include <QString>
#include <QStringList>

#include <fcntl.h>
#include <stdio.h> // renamex_np (release 149)
#include <sys/stat.h>
#include <unistd.h>

namespace avpn {

inline constexpr char kMacServiceStateDir[] = "/Library/Application Support/TribeVPN";
inline constexpr char kMacServiceStartFile[] = "/Library/Application Support/TribeVPN/service-start";
inline constexpr char kMacServiceInstallFile[] = "/Library/Application Support/TribeVPN/install-state";
inline constexpr char kMacServiceInstallLog[] = "/Library/Application Support/TribeVPN/install.log";
inline constexpr char kMacServicePendingMarker[] = "pending";
// Release 149 (review F3): an install's "pending" names its generation - "pending:<token>" (tribe-svc-install.sh writes
// it, and VERSION.staged carries the same token). A bare "pending" is an installer from before 149. Both read as an
// install that did not prove its service (macServiceMarkerKind, MacServiceInstaller.mm macServiceRepairDue).
inline constexpr char kMacServicePendingPrefix[] = "pending:";
inline bool macServiceMarkerIsPending(const QString &m)
{
    const QString t = m.trimmed();
    return t == QLatin1String(kMacServicePendingMarker) || t.startsWith(QLatin1String(kMacServicePendingPrefix));
}
// Review F1 (release 148): the service's ready probe - a root-only Unix socket in the state directory, served by the
// service only after its IPC socket listens and its daemon initialised (service/server/localserver.cpp). The installer
// sends one line kMacServiceReadyRequest and accepts only "ready pid=<launchd's pid>" (tribe-svc-install.sh
// probe_ready): a round trip proves the instance, a socket file or a record does not.
inline constexpr char kMacServiceReadyProbe[] = "/Library/Application Support/TribeVPN/ready.sock";
inline constexpr char kMacServiceReadyRequest[] = "ready?";

// The probe's answer to one request line: "ready pid=<pid>" while the IPC socket listens, "not_ready pid=<pid>"
// otherwise, "error unknown_request" for anything else.
inline QByteArray macServiceReadyReply(const QByteArray &requestLine, qint64 pid, bool ipcListening)
{
    if (requestLine.trimmed() != QByteArray(kMacServiceReadyRequest))
        return QByteArrayLiteral("error unknown_request\n");
    return (ipcListening ? QByteArrayLiteral("ready pid=") : QByteArrayLiteral("not_ready pid=")) + QByteArray::number(pid)
        + '\n';
}

// Review F4: a record or the log of the state directory is read only when it is what its writer left there - a
// regular file of `owner` (root for the app) with exactly one link, opened without following a symlink and checked on
// the open descriptor (no swap between the check and the read). Read only; at most the last `cap` bytes. Anything else
// (a symlink, a hard link, another owner, a directory, missing) reads as nothing.
inline QByteArray readMacServiceOwnFile(const QString &path, qint64 cap, uint owner, bool *trusted = nullptr)
{
    if (trusted)
        *trusted = false;
    const int fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return QByteArray();
    QByteArray out;
    struct stat st {};
    if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == owner && st.st_nlink == 1 && cap > 0) {
        const qint64 size = qint64(st.st_size);
        const qint64 from = size > cap ? size - cap : 0;
        if (::lseek(fd, off_t(from), SEEK_SET) == off_t(from)) {
            out.resize(qsizetype(size - from));
            qsizetype got = 0;
            while (got < out.size()) {
                const ssize_t n = ::read(fd, out.data() + got, size_t(out.size() - got));
                if (n <= 0)
                    break;
                got += qsizetype(n);
            }
            out.truncate(got);
            if (trusted)
                *trusted = true;
        }
    }
    ::close(fd);
    return out;
}

// The installed marker against this app's bundled one: "missing" (no file: a service from before the markers, or a
// plist without files), "pending" (an install that did not prove the new service), "current", "other" (older or newer
// service), "unknown" (this build carries no marker of its own).
inline QString macServiceMarkerKind(const QString &installed, const QString &bundled)
{
    const QString i = installed.trimmed(), b = bundled.trimmed();
    if (i.isEmpty())
        return QStringLiteral("missing");
    if (macServiceMarkerIsPending(i))
        return QStringLiteral("pending");
    if (b.isEmpty())
        return QStringLiteral("unknown");
    return i == b ? QStringLiteral("current") : QStringLiteral("other");
}

// One value of a record: one line, printable, at most 300 characters (a record is data from a root file, never trusted
// to be short or clean).
inline QString macServiceStateValue(const QString &v)
{
    QString out;
    out.reserve(qMin<qsizetype>(v.size(), 300));
    for (const QChar c : v) {
        if (out.size() >= 300)
            break;
        out.append(c.isPrint() ? c : QLatin1Char(' '));
    }
    return out.trimmed();
}

// The records' format (both files): `key=value` lines. At most 16 keys of [a-z_] up to 24 characters; anything else is
// skipped. The first occurrence of a key wins.
inline QMap<QString, QString> parseMacServiceState(const QByteArray &bytes)
{
    QMap<QString, QString> out;
    const QList<QByteArray> lines = bytes.left(8192).split('\n');
    for (const QByteArray &raw : lines) {
        if (out.size() >= 16)
            break;
        const int eq = raw.indexOf('=');
        if (eq <= 0 || eq > 24)
            continue;
        const QByteArray key = raw.left(eq).trimmed();
        bool okKey = !key.isEmpty();
        for (const char c : key)
            okKey = okKey && ((c >= 'a' && c <= 'z') || c == '_');
        if (!okKey || out.contains(QString::fromLatin1(key)))
            continue;
        out.insert(QString::fromLatin1(key), macServiceStateValue(QString::fromUtf8(raw.mid(eq + 1))));
    }
    return out;
}

// The service's own start record (written by the service as root; the app reads it).
inline QByteArray macServiceStartRecord(const QString &stage, const QString &detail, qint64 pid, qint64 nowMs)
{
    QByteArray b;
    b += "stage=" + macServiceStateValue(stage).toUtf8() + '\n';
    b += "pid=" + QByteArray::number(pid) + '\n';
    b += "time_ms=" + QByteArray::number(nowMs) + '\n';
    if (!detail.isEmpty())
        b += "detail=" + macServiceStateValue(detail).toUtf8() + '\n';
    return b;
}

// Best effort and never fatal: a missing or unwritable directory costs the record, never the service's start
// (the caller ignores the result except for its log line). The directory is created when missing (the installer
// creates it root:wheel 755 as well); the file is replaced atomically and readable by everyone (0644).
inline bool writeMacServiceStartRecord(const QString &path, const QByteArray &bytes)
{
    const QString dir = QFileInfo(path).absolutePath();
    if (!QDir().mkpath(dir))
        return false;
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly))
        return false;
    if (f.write(bytes) != bytes.size()) {
        f.cancelWriting();
        return false;
    }
    if (!f.commit())
        return false;
    QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup
                                    | QFileDevice::ReadOther);
    return true;
}

// launchd's facts about the job, from `launchctl print system/Tribe-service` run WITHOUT root. known = the command
// answered something we can read; loaded = launchd holds the job (exit 113 / "Could not find service" = not loaded).
// The first occurrence of a key is the job's own (nested dictionaries such as endpoints repeat "state").
struct LaunchdJobFacts {
    bool known = false;
    bool loaded = false;
    QString state;      // "running", "not running", "spawn scheduled", ...
    qint64 pid = 0;
    int runs = -1;
    QString lastExit;   // "(never exited)", "0", "78: EX_CONFIG", ...
    QString lastSignal; // "Killed: 9", "Segmentation fault: 11", ...
};
inline LaunchdJobFacts parseLaunchdPrint(const QString &out, int exitCode, bool finished)
{
    LaunchdJobFacts f;
    if (!finished)
        return f;
    if (exitCode == 113 || out.contains(QLatin1String("Could not find service"))) {
        f.known = true;
        return f;
    }
    if (exitCode != 0)
        return f;
    f.known = true;
    f.loaded = true;
    for (const QString &raw : out.split(QLatin1Char('\n'))) {
        const QString line = raw.trimmed();
        const int eq = line.indexOf(QLatin1String(" = "));
        if (eq <= 0)
            continue;
        const QString key = line.left(eq);
        const QString value = macServiceStateValue(line.mid(eq + 3));
        if (key == QLatin1String("state") && f.state.isEmpty())
            f.state = value;
        else if (key == QLatin1String("pid") && f.pid == 0)
            f.pid = value.toLongLong();
        else if (key == QLatin1String("runs") && f.runs < 0)
            f.runs = value.toInt();
        else if (key == QLatin1String("last exit code") && f.lastExit.isEmpty())
            f.lastExit = value;
        else if (key == QLatin1String("last terminating signal") && f.lastSignal.isEmpty())
            f.lastSignal = value;
    }
    return f;
}

// The last lines of a text (the installer's log), at most maxLines lines and maxBytes bytes, cut at a line start.
inline QString macServiceTail(const QByteArray &text, int maxLines, int maxBytes)
{
    QByteArray t = text;
    while (t.endsWith('\n'))
        t.chop(1);
    QList<QByteArray> lines = t.split('\n');
    if (lines.size() > maxLines)
        lines = lines.mid(lines.size() - maxLines);
    QByteArray out = lines.join('\n');
    if (out.size() > maxBytes) {
        out = out.right(maxBytes);
        const int nl = out.indexOf('\n');
        if (nl >= 0)
            out = out.mid(nl + 1);
    }
    return QString::fromUtf8(out);
}

// One word for "why is the service not answering", in the order the facts prove it:
//   running             - the process runs (the IPC may still be refused - service_off then means the socket);
//   install_<stage>     - the installer's marker is "pending": the install stopped at <stage> (its record), or
//   install_interrupted   it never wrote a final stage (killed, the Mac slept or restarted mid-install);
//   launchd_not_loaded  - launchd does not hold the job (booted out and never bootstrapped again: a restart loads it);
//   crashed             - launchd's last terminating signal (a crash at start: the signal is in the details);
//   <service stage>     - the service said why it gave up (listen_failed, daemon_init_failed);
//   exited              - launchd's last exit code is not 0;
//   not_running         - nothing above proves more.
inline QString macServiceStopReason(const QString &markerKind, bool running, const LaunchdJobFacts &launchd,
                                    const QMap<QString, QString> &install, const QMap<QString, QString> &start)
{
    if (markerKind == QLatin1String("pending")) {
        const QString stage = install.value(QStringLiteral("stage"));
        if (!stage.isEmpty() && stage != QLatin1String("ok") && stage != QLatin1String("replacing"))
            return QStringLiteral("install_") + stage;
        return QStringLiteral("install_interrupted");
    }
    if (running)
        return QStringLiteral("running");
    if (launchd.known && !launchd.loaded)
        return QStringLiteral("launchd_not_loaded");
    if (!launchd.lastSignal.isEmpty())
        return QStringLiteral("crashed");
    const QString stage = start.value(QStringLiteral("stage"));
    if (stage == QLatin1String("listen_failed") || stage == QLatin1String("daemon_init_failed"))
        return stage;
    if (!launchd.lastExit.isEmpty() && launchd.lastExit != QLatin1String("0")
        && !launchd.lastExit.startsWith(QLatin1String("(never")))
        return QStringLiteral("exited");
    return QStringLiteral("not_running");
}

// The report's object (benchExtra "mac_service"; its summary line goes to the app log).
inline QJsonObject macServiceDiagJson(const QString &markerKind, bool installed, bool running, const LaunchdJobFacts &launchd,
                                      const QMap<QString, QString> &install, const QMap<QString, QString> &start,
                                      const QString &installLogTail)
{
    QJsonObject o;
    o.insert(QStringLiteral("reason"), macServiceStopReason(markerKind, running, launchd, install, start));
    o.insert(QStringLiteral("installed"), installed);
    o.insert(QStringLiteral("running"), running);
    o.insert(QStringLiteral("marker"), markerKind);
    QJsonObject l;
    l.insert(QStringLiteral("known"), launchd.known);
    if (launchd.known) {
        l.insert(QStringLiteral("loaded"), launchd.loaded);
        if (!launchd.state.isEmpty())
            l.insert(QStringLiteral("state"), launchd.state);
        if (launchd.pid > 0)
            l.insert(QStringLiteral("pid"), double(launchd.pid));
        if (launchd.runs >= 0)
            l.insert(QStringLiteral("runs"), launchd.runs);
        if (!launchd.lastExit.isEmpty())
            l.insert(QStringLiteral("last_exit"), launchd.lastExit);
        if (!launchd.lastSignal.isEmpty())
            l.insert(QStringLiteral("last_signal"), launchd.lastSignal);
    }
    o.insert(QStringLiteral("launchd"), l);
    auto toJson = [](const QMap<QString, QString> &m) {
        QJsonObject j;
        for (auto it = m.constBegin(); it != m.constEnd(); ++it)
            j.insert(it.key(), it.value());
        return j;
    };
    if (!install.isEmpty())
        o.insert(QStringLiteral("install"), toJson(install));
    if (!start.isEmpty())
        o.insert(QStringLiteral("start"), toJson(start));
    if (!installLogTail.isEmpty())
        o.insert(QStringLiteral("install_log_tail"), installLogTail);
    return o;
}

// ---- Release 149: a slow first start is a start, not a failure ----
// Release 148's installer gave the new instance ~11 s to answer ready; a slow Mac (Intel, 1.4 GHz) can miss that, and
// the installer left "pending" behind a service that came up a few seconds later - the app then kept offering
// «Починить службу», which ran the same installer with the same window. Now: the installer waits up to
// kMacServiceStartWindowMs and ends at once only on a real failure (tribe-svc-install.sh wait_ready); the service heals
// "pending" itself at its own first ready (healMacServiceMarker); the app waits while the service is still within its
// start window instead of offering the repair (macServiceStartPhase, macServiceWaitStep).
inline constexpr char kMacServiceInstallDir[] = "/Library/PrivilegedHelperTools/TribeVPN";
inline constexpr char kMacServiceMarkerName[] = "VERSION";
// The installer's staged marker: "the files in kMacServiceInstallDir are this payload of this install" - written after
// every file is replaced and before the bootstrap, removed before "pending:<token>" is written and after the bundled
// marker. Its format (review F3): `marker=<the payload's marker>` and `token=<the install's token>` lines
// (parseMacServiceStaged); the token is the one in VERSION's "pending:<token>".
inline constexpr char kMacServiceStagedName[] = "VERSION.staged";
inline constexpr char kMacServiceBinaryName[] = "Tribe-service";
// The bound of a first start, shared by the installer (WAIT_READY_S) and the app's wait.
inline constexpr qint64 kMacServiceStartWindowMs = 60000;
// Installed and settled but not running: launchd is given this long to bring it up (the wait before release 148).
inline constexpr qint64 kMacServiceLaunchdGraceMs = 5000;

// A marker the installer can write: the payload's hash or "legacy"; never "pending", never anything that is not one
// short token.
inline bool macServiceMarkerValid(const QString &m)
{
    if (m.isEmpty() || m.size() > 64 || m == QLatin1String(kMacServicePendingMarker))
        return false;
    for (const QChar c : m)
        if (!(c.isLetterOrNumber() && c.unicode() < 128) && c != QLatin1Char('.') && c != QLatin1Char('_')
            && c != QLatin1Char('-'))
            return false;
    return true;
}

// An install's generation token (tribe-svc-install.sh: 24 hex digits from /dev/urandom): 8-64 ASCII letters or digits.
inline bool macServiceTokenValid(const QString &t)
{
    if (t.size() < 8 || t.size() > 64)
        return false;
    for (const QChar c : t)
        if (!(c.isLetterOrNumber() && c.unicode() < 128))
            return false;
    return true;
}

// VERSION.staged: the payload's marker and the install's token, both valid, or nothing (an installer from before the
// token, a damaged or hostile file).
struct MacServiceStaged {
    QString marker;
    QString token;
};
inline MacServiceStaged parseMacServiceStaged(const QByteArray &bytes)
{
    const QMap<QString, QString> m = parseMacServiceState(bytes.left(512));
    MacServiceStaged s{m.value(QStringLiteral("marker")), m.value(QStringLiteral("token"))};
    if (!macServiceMarkerValid(s.marker) || !macServiceTokenValid(s.token))
        return MacServiceStaged{};
    return s;
}
// The token of the install whose payload is staged in `dir` (an `owner`'s own file only), empty when none: the service
// reads it once at its start (service/server/localserver.cpp) - the install that started this instance.
inline QString macServiceStagedToken(const QString &dir, uint owner)
{
    return parseMacServiceStaged(
               readMacServiceOwnFile(dir + QLatin1Char('/') + QLatin1String(kMacServiceStagedName), 512, owner))
        .token;
}

// The heal's decision (pure): the marker to write, or empty. Only this instance's own install is healed - VERSION reads
// exactly "pending:<token>" with the token this instance saw staged at its start, and the staged marker still carries
// that token (review F3: a newer install has another token, so a stale instance never commits over it). Only by the
// instance launchd started from the installed binary that is still in place (the installer replaces it with a new inode
// before it stages a new payload), and only to the staged marker of that payload.
inline QString macServiceHealTarget(const QString &installed, const MacServiceStaged &staged, const QString &token,
                                    bool launchedByLaunchd, bool sameBinary)
{
    if (!launchedByLaunchd || !sameBinary || !macServiceTokenValid(token))
        return QString();
    if (installed.trimmed() != QLatin1String(kMacServicePendingPrefix) + token || staged.token != token)
        return QString();
    return macServiceMarkerValid(staged.marker) ? staged.marker : QString();
}

// The inode of a regular file (lstat: a symlink is not the file), 0 when there is none.
inline quint64 macServiceFileInode(const QString &path)
{
    struct stat st {};
    if (::lstat(QFile::encodeName(path).constData(), &st) != 0 || !S_ISREG(st.st_mode))
        return 0;
    return quint64(st.st_ino);
}

// rename(2) that never replaces anything: false when `to` exists (macOS renamex_np, RENAME_EXCL).
inline bool macServiceRenameExcl(const QString &from, const QString &to)
{
    return ::renamex_np(QFile::encodeName(from).constData(), QFile::encodeName(to).constData(), RENAME_EXCL) == 0;
}

// The service's own heal (service/server/localserver.cpp: only after its own ready round trip - its event loop served
// its ready probe, review F1). dir = kMacServiceInstallDir (a test: a temporary one); owner = root (a test: its user) -
// every file is read only when it is that owner's own regular file (readMacServiceOwnFile); token = the one this
// instance saw staged at its start (macServiceStagedToken).
// The commit is a compare-and-swap on the install's token (review F3), never a check and then a write: the new marker is
// written complete under this process's own name; VERSION is taken away by an atomic rename; it is checked to be
// exactly this install's "pending:<token>" (and the staged marker still this install's); the new marker is put in place
// with RENAME_EXCL, which fails if anyone (a newer installer's "pending:<its token>") wrote VERSION meanwhile - then the
// taken file is dropped and the newer one stays. A taken file that is not ours is put back the same way (never over a
// newer one). The installer's own writes (mv -f) always win. For the microseconds between the take and the commit
// VERSION is absent (a reader sees "missing" once); a crash right there leaves it absent - the app then offers the
// install, which writes it again.
// The staged marker is removed only while it is still this install's. `why` names the outcome for the service's log:
// healed, not_pending, other_install, not_launchd, binary_replaced, no_staged, superseded, write_failed.
struct MacServiceHeal {
    bool healed = false;
    QString marker;
    QString why;
};
inline MacServiceHeal healMacServiceMarker(const QString &dir, uint owner, quint64 binaryInodeAtStart, const QString &token,
                                           bool launchedByLaunchd)
{
    MacServiceHeal h;
    const QString markerPath = dir + QLatin1Char('/') + QLatin1String(kMacServiceMarkerName);
    const QString stagedPath = dir + QLatin1Char('/') + QLatin1String(kMacServiceStagedName);
    const QString self = QString::number(qint64(::getpid()));
    const QString takenPath = markerPath + QStringLiteral(".taken.") + self;
    const QString newPath = markerPath + QStringLiteral(".heal.") + self;
    const QString stagedTakenPath = stagedPath + QStringLiteral(".taken.") + self;
    auto readMarker = [owner](const QString &p) { return QString::fromUtf8(readMacServiceOwnFile(p, 256, owner)).trimmed(); };
    auto readStaged = [owner](const QString &p) { return parseMacServiceStaged(readMacServiceOwnFile(p, 512, owner)); };
    auto unlinkPath = [](const QString &p) { ::unlink(QFile::encodeName(p).constData()); };
    auto putBack = [&](const QString &taken, const QString &to) { // never over what was written there meanwhile
        if (!macServiceRenameExcl(taken, to))
            unlinkPath(taken);
    };
    const QString mine = QLatin1String(kMacServicePendingPrefix) + token;

    const QString installed = readMarker(markerPath);
    if (!macServiceMarkerIsPending(installed)) {
        h.why = QStringLiteral("not_pending");
        return h;
    }
    if (!macServiceTokenValid(token) || installed != mine) {
        h.why = QStringLiteral("other_install");
        return h;
    }
    const bool sameBinary = binaryInodeAtStart != 0
        && macServiceFileInode(dir + QLatin1Char('/') + QLatin1String(kMacServiceBinaryName)) == binaryInodeAtStart;
    const QString target = macServiceHealTarget(installed, readStaged(stagedPath), token, launchedByLaunchd, sameBinary);
    if (target.isEmpty()) {
        h.why = !launchedByLaunchd ? QStringLiteral("not_launchd")
              : !sameBinary        ? QStringLiteral("binary_replaced")
                                   : QStringLiteral("no_staged");
        return h;
    }
    // the new marker, complete, 0644, under this process's own name
    unlinkPath(newPath);
    const int fd = ::open(QFile::encodeName(newPath).constData(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    const QByteArray bytes = target.toUtf8() + '\n';
    const bool written = fd >= 0 && ::write(fd, bytes.constData(), size_t(bytes.size())) == ssize_t(bytes.size())
        && ::fchmod(fd, 0644) == 0 && ::fsync(fd) == 0;
    if (fd >= 0)
        ::close(fd);
    if (!written) {
        unlinkPath(newPath);
        h.why = QStringLiteral("write_failed");
        return h;
    }
    // compare-and-swap: take, check, commit only where nothing was written meanwhile
    if (::rename(QFile::encodeName(markerPath).constData(), QFile::encodeName(takenPath).constData()) != 0) {
        unlinkPath(newPath);
        h.why = QStringLiteral("superseded");
        return h;
    }
    if (readMarker(takenPath) != mine || readStaged(stagedPath).token != token) {
        putBack(takenPath, markerPath);
        unlinkPath(newPath);
        h.why = QStringLiteral("superseded");
        return h;
    }
    if (!macServiceRenameExcl(newPath, markerPath)) { // a newer install wrote VERSION after the take: it stays
        unlinkPath(newPath);
        unlinkPath(takenPath);
        h.why = QStringLiteral("superseded");
        return h;
    }
    unlinkPath(takenPath);
    // the staged marker goes only while it is still this install's
    if (::rename(QFile::encodeName(stagedPath).constData(), QFile::encodeName(stagedTakenPath).constData()) == 0) {
        if (readStaged(stagedTakenPath).token == token)
            unlinkPath(stagedTakenPath);
        else
            putBack(stagedTakenPath, stagedPath);
    }
    h.healed = true;
    h.marker = target;
    h.why = QStringLiteral("healed");
    return h;
}

// `ps -o etime= -p <pid>` ("[[dd-]hh:]mm:ss") as milliseconds; -1 when it is not that.
inline qint64 parsePsElapsedMs(const QString &etime)
{
    QString t = etime.trimmed();
    if (t.isEmpty())
        return -1;
    qint64 days = 0;
    const int dash = t.indexOf(QLatin1Char('-'));
    if (dash >= 0) {
        bool ok = false;
        days = t.left(dash).toLongLong(&ok);
        if (!ok || days < 0)
            return -1;
        t = t.mid(dash + 1);
    }
    const QStringList parts = t.split(QLatin1Char(':'));
    if (parts.size() < 2 || parts.size() > 3)
        return -1;
    qint64 secs = 0;
    for (const QString &p : parts) {
        bool ok = false;
        const qint64 v = p.toLongLong(&ok);
        if (!ok || v < 0 || p.isEmpty())
            return -1;
        secs = secs * 60 + v;
    }
    return (days * 86400 + secs) * 1000;
}

// The age of the install in progress, from the installer's own record (install-state): its stage says it is replacing
// the files or waiting for the new instance ("replacing", "starting") and its time is known - else -1. A clock that went
// back by more than 5 s reads as unknown.
inline qint64 macServiceInstallAgeMs(const QMap<QString, QString> &install, qint64 nowMs)
{
    const QString stage = install.value(QStringLiteral("stage"));
    if (stage != QLatin1String("replacing") && stage != QLatin1String("starting"))
        return -1;
    bool ok = false;
    const qint64 t = install.value(QStringLiteral("time")).toLongLong(&ok);
    if (!ok || t <= 0)
        return -1;
    const qint64 age = nowMs - t * 1000;
    return age < -5000 ? -1 : qMax<qint64>(0, age);
}

// Where the service launchd runs is in its start, from facts an unprivileged app can read:
//   NotRunning - launchd does not run it and never saw it exit (not loaded, or not started yet), and no install is
//                within its start window;
//   Starting   - it runs, its own record has not said ready or given up, and it is younger than the window
//                (an unknown age counts as young: the caller's own wait is bounded by the same window); or (review F2)
//                launchd holds the job loaded with no pid yet and never saw it exit while the installer's own record
//                (installAgeMs, macServiceInstallAgeMs) is younger than the window - launchd is scheduling its first
//                start, the very beginning of the window, not a broken install;
//   Ready      - its own record (the record's pid = launchd's) says ready;
//   Failed     - launchd saw the job exit or die (a KeepAlive service never exits by itself; after an install the job
//                is fresh), its record says listen_failed / daemon_init_failed, or it ran past the window silent.
enum class MacServiceStartPhase { NotRunning, Starting, Ready, Failed };
inline MacServiceStartPhase macServiceStartPhase(const LaunchdJobFacts &l, qint64 pidAgeMs, const QMap<QString, QString> &start,
                                                 qint64 installAgeMs = -1, qint64 windowMs = kMacServiceStartWindowMs)
{
    if (!l.known)
        return MacServiceStartPhase::NotRunning;
    const bool exited = !l.lastSignal.isEmpty()
        || (!l.lastExit.isEmpty() && !l.lastExit.startsWith(QLatin1String("(never")));
    const bool running = l.loaded && l.state == QLatin1String("running") && l.pid > 0;
    if (!running) {
        if (exited)
            return MacServiceStartPhase::Failed;
        return l.loaded && installAgeMs >= 0 && installAgeMs < windowMs ? MacServiceStartPhase::Starting
                                                                       : MacServiceStartPhase::NotRunning;
    }
    if (exited)
        return MacServiceStartPhase::Failed;
    const QString stage = start.value(QStringLiteral("pid")) == QString::number(l.pid) ? start.value(QStringLiteral("stage"))
                                                                                       : QString();
    if (stage == QLatin1String("ready"))
        return MacServiceStartPhase::Ready;
    if (stage == QLatin1String("listen_failed") || stage == QLatin1String("daemon_init_failed"))
        return MacServiceStartPhase::Failed;
    return pidAgeMs < windowMs ? MacServiceStartPhase::Starting : MacServiceStartPhase::Failed;
}
inline const char *macServiceStartPhaseName(MacServiceStartPhase p)
{
    switch (p) {
    case MacServiceStartPhase::NotRunning: return "not_running";
    case MacServiceStartPhase::Starting: return "starting";
    case MacServiceStartPhase::Ready: return "ready";
    case MacServiceStartPhase::Failed: return "failed";
    }
    return "?";
}

// One poll of the app's wait for the service (AvpnEngineQml startSvcWorker, the path without the installer):
//   Done   - it runs and its install is settled (the marker is not "pending");
//   Wait   - "pending" while the service is Starting and the wait is within the window (the service heals its marker at
//            its ready), or not running with a settled marker for launchd's grace;
//   GiveUp - anything else: the caller's step after the worker offers the repair (once per tap).
// The caller reads "pending", then the phase, then "pending" again (the service heals before its ready record).
enum class MacServiceWaitStep { Done, Wait, GiveUp };
inline MacServiceWaitStep macServiceWaitStep(bool running, bool repairDue, MacServiceStartPhase phase, qint64 waitedMs)
{
    if (running && !repairDue)
        return MacServiceWaitStep::Done;
    if (repairDue)
        return phase == MacServiceStartPhase::Starting && waitedMs < kMacServiceStartWindowMs ? MacServiceWaitStep::Wait
                                                                                               : MacServiceWaitStep::GiveUp;
    return waitedMs < kMacServiceLaunchdGraceMs ? MacServiceWaitStep::Wait : MacServiceWaitStep::GiveUp;
}

// The same as one log line (the crash report's log tail and diag.log carry it).
inline QString macServiceDiagLine(const QJsonObject &d)
{
    const QJsonObject l = d.value(QStringLiteral("launchd")).toObject();
    const QJsonObject i = d.value(QStringLiteral("install")).toObject();
    const QJsonObject s = d.value(QStringLiteral("start")).toObject();
    return QStringLiteral("reason=%1 marker=%2 running=%3 launchd=%4 state=%5 runs=%6 last_exit=%7 last_signal=%8 "
                          "install_stage=%9 install_detail=%10 start_stage=%11 start_detail=%12")
        .arg(d.value(QStringLiteral("reason")).toString(), d.value(QStringLiteral("marker")).toString(),
             d.value(QStringLiteral("running")).toBool() ? QStringLiteral("1") : QStringLiteral("0"),
             !l.value(QStringLiteral("known")).toBool() ? QStringLiteral("unknown")
                 : (l.value(QStringLiteral("loaded")).toBool() ? QStringLiteral("loaded") : QStringLiteral("not_loaded")),
             l.value(QStringLiteral("state")).toString(QStringLiteral("-")),
             QString::number(l.value(QStringLiteral("runs")).toInt(-1)),
             l.value(QStringLiteral("last_exit")).toString(QStringLiteral("-")),
             l.value(QStringLiteral("last_signal")).toString(QStringLiteral("-")),
             i.value(QStringLiteral("stage")).toString(QStringLiteral("-")))
        .arg(i.value(QStringLiteral("detail")).toString(QStringLiteral("-")),
             s.value(QStringLiteral("stage")).toString(QStringLiteral("-")),
             s.value(QStringLiteral("detail")).toString(QStringLiteral("-")));
}

} // namespace avpn
