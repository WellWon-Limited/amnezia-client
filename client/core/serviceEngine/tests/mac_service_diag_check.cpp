// AVPN (release 148, device 205 09.12.2026): why the macOS root service is not running, as the app reads it without
// root (MacServiceDiag.h): the installer's marker protocol ("pending" until the new service said ready), the records'
// format shared by the installer (bash), the service (C++) and the app, launchd's job facts from an unprivileged
// `launchctl print`, and the one-word reason for the reports. Build and run: tests/build_mac_service_diag.sh (QtCore,
// QtNetwork for the service's own ready round trip, MacServiceSelfProbe.h).
#include "../MacServiceDiag.h"
#include "../MacServiceSelfProbe.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QJsonObject>
#include <QLocalServer>
#include <QTemporaryDir>
#include <atomic>
#include <cstdio>
#include <thread>
#include <unistd.h>

using namespace avpn;

static int g_fail = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                           \
            ++g_fail;                                                                              \
        }                                                                                          \
    } while (0)

static void markers()
{
    CHECK(macServiceMarkerKind(QString(), QStringLiteral("6af4")) == QLatin1String("missing"));
    CHECK(macServiceMarkerKind(QStringLiteral(" pending\n"), QStringLiteral("6af4")) == QLatin1String("pending"));
    CHECK(macServiceMarkerKind(QStringLiteral("6af4\n"), QStringLiteral("6af4")) == QLatin1String("current"));
    CHECK(macServiceMarkerKind(QStringLiteral("e2ba"), QStringLiteral("6af4")) == QLatin1String("other"));
    CHECK(macServiceMarkerKind(QStringLiteral("e2ba"), QString()) == QLatin1String("unknown"));
    // "pending" is never a bundled marker (the installer refuses it as its target and writes "legacy" instead)
    CHECK(macServiceMarkerKind(QStringLiteral("pending"), QStringLiteral("pending")) == QLatin1String("pending"));
    // release 149 review F3: an install's "pending:<token>" is pending too (and never "other")
    CHECK(macServiceMarkerKind(QStringLiteral("pending:0a1b2c3d4e5f60718293a4b5\n"), QStringLiteral("6af4"))
          == QLatin1String("pending"));
    CHECK(macServiceMarkerIsPending(QStringLiteral("pending")) && macServiceMarkerIsPending(QStringLiteral("pending:x")));
    CHECK(!macServiceMarkerIsPending(QStringLiteral("pendingx")) && !macServiceMarkerIsPending(QStringLiteral("6af4")));
}

static void records()
{
    // The installer's record, as tribe-svc-install.sh record_state writes it.
    const QMap<QString, QString> inst = parseMacServiceState(
        "stage=bootstrap_failed\ntime=1765300000\nversion=6af4ba1d2c4edfda\ndetail=Bootstrap failed: 5: Input/output error\n");
    CHECK(inst.value(QStringLiteral("stage")) == QLatin1String("bootstrap_failed"));
    CHECK(inst.value(QStringLiteral("detail")) == QLatin1String("Bootstrap failed: 5: Input/output error"));
    // Hostile content: keys outside [a-z_], control characters, overlong values, more than 16 keys, repeated keys.
    QByteArray junk = "Stage=x\nst-age=y\n=z\nstage=ok\x01\x02\nstage=second\n";
    junk += "detail=" + QByteArray(1000, 'a') + "\n";
    for (int i = 0; i < 40; ++i)
        junk += QByteArray("k") + QByteArray(1, char('a' + i % 26)) + QByteArray(i / 26 + 1, 'x') + "=v\n";
    const QMap<QString, QString> j = parseMacServiceState(junk);
    CHECK(!j.contains(QStringLiteral("Stage")) && !j.contains(QStringLiteral("st-age")));
    CHECK(j.value(QStringLiteral("stage")) == QLatin1String("ok")); // first wins, control characters gone
    CHECK(j.value(QStringLiteral("detail")).size() == 300);
    CHECK(j.size() <= 16);
    // The service's own record round-trips through the same parser.
    const QByteArray rec = macServiceStartRecord(QStringLiteral("listen_failed"), QStringLiteral("Address in use\nsecond line"),
                                                 4242, 1765300000123);
    const QMap<QString, QString> r = parseMacServiceState(rec);
    CHECK(r.value(QStringLiteral("stage")) == QLatin1String("listen_failed"));
    CHECK(r.value(QStringLiteral("pid")) == QLatin1String("4242"));
    CHECK(r.value(QStringLiteral("time_ms")) == QLatin1String("1765300000123"));
    CHECK(r.value(QStringLiteral("detail")) == QLatin1String("Address in use second line")); // one line
    // The installer reads the same file with sed 's/^pid=//': the pid line is exactly "pid=<n>".
    CHECK(rec.contains("\npid=4242\n") && rec.startsWith("stage=listen_failed\n"));
}

static void writer()
{
    QTemporaryDir tmp;
    CHECK(tmp.isValid());
    // A missing directory is created; the file is world-readable.
    const QString path = tmp.path() + QStringLiteral("/Library/Application Support/TribeVPN/service-start");
    CHECK(writeMacServiceStartRecord(path, macServiceStartRecord(QStringLiteral("ready"), QString(), 7, 1)));
    QFile f(path);
    CHECK(f.open(QIODevice::ReadOnly) && parseMacServiceState(f.readAll()).value(QStringLiteral("stage")) == QLatin1String("ready"));
    CHECK(QFileInfo(path).permissions().testFlag(QFileDevice::ReadOther));
    // An unwritable place costs the record only: false, no crash, nothing thrown (the service starts anyway).
    const QString blocker = tmp.path() + QStringLiteral("/file");
    QFile b(blocker);
    CHECK(b.open(QIODevice::WriteOnly));
    b.close();
    CHECK(!writeMacServiceStartRecord(blocker + QStringLiteral("/sub/service-start"), "stage=ready\n"));
}

static void launchd()
{
    // Not loaded: exit 113 and its message.
    LaunchdJobFacts nl = parseLaunchdPrint(QStringLiteral("Could not find service \"Tribe-service\" in domain for system\n"), 113, true);
    CHECK(nl.known && !nl.loaded);
    // Loaded, crashing at start (KeepAlive respawns, throttled).
    const QString crash = QStringLiteral(
        "system/Tribe-service = {\n\tactive count = 0\n\tpath = /Library/LaunchDaemons/Tribe-service.plist\n"
        "\ttype = LaunchDaemon\n\tstate = not running\n\n\tprogram = /Library/PrivilegedHelperTools/TribeVPN/Tribe-service\n"
        "\tendpoints = {\n\t\t\"x\" = {\n\t\t\tstate = active\n\t\t}\n\t}\n\truns = 14\n"
        "\tlast exit code = (never exited)\n\tlast terminating signal = Killed: 9\n}\n");
    LaunchdJobFacts c = parseLaunchdPrint(crash, 0, true);
    CHECK(c.known && c.loaded && c.state == QLatin1String("not running") && c.runs == 14 && c.pid == 0);
    CHECK(c.lastSignal == QLatin1String("Killed: 9") && c.lastExit == QLatin1String("(never exited)"));
    // Running.
    LaunchdJobFacts run = parseLaunchdPrint(QStringLiteral("system/Tribe-service = {\n\tstate = running\n\tpid = 594\n\truns = 1\n}\n"), 0, true);
    CHECK(run.loaded && run.state == QLatin1String("running") && run.pid == 594);
    // The command did not finish / refused for another reason: nothing is claimed.
    CHECK(!parseLaunchdPrint(QString(), -1, false).known);
    CHECK(!parseLaunchdPrint(QStringLiteral("Operation not permitted"), 1, true).known);
}

static void reasons()
{
    const LaunchdJobFacts none;
    LaunchdJobFacts notLoaded; notLoaded.known = true;
    LaunchdJobFacts crashed; crashed.known = crashed.loaded = true; crashed.lastSignal = QStringLiteral("Segmentation fault: 11");
    LaunchdJobFacts exited; exited.known = exited.loaded = true; exited.lastExit = QStringLiteral("78: EX_CONFIG");
    LaunchdJobFacts never; never.known = never.loaded = true; never.lastExit = QStringLiteral("(never exited)");
    const QMap<QString, QString> empty;
    const QMap<QString, QString> boot{{QStringLiteral("stage"), QStringLiteral("bootstrap_failed")}};
    const QMap<QString, QString> replacing{{QStringLiteral("stage"), QStringLiteral("replacing")}};
    const QMap<QString, QString> listen{{QStringLiteral("stage"), QStringLiteral("listen_failed")}};
    // The installer's marker first: an unfinished install names its stage, or "interrupted" when it never wrote one.
    CHECK(macServiceStopReason(QStringLiteral("pending"), false, none, boot, empty) == QLatin1String("install_bootstrap_failed"));
    CHECK(macServiceStopReason(QStringLiteral("pending"), false, none, replacing, empty) == QLatin1String("install_interrupted"));
    CHECK(macServiceStopReason(QStringLiteral("pending"), true, none, empty, empty) == QLatin1String("install_interrupted"));
    // Device 205's state (installed, current, not running): what launchd proves.
    CHECK(macServiceStopReason(QStringLiteral("current"), true, none, empty, empty) == QLatin1String("running"));
    CHECK(macServiceStopReason(QStringLiteral("current"), false, notLoaded, empty, empty) == QLatin1String("launchd_not_loaded"));
    CHECK(macServiceStopReason(QStringLiteral("current"), false, crashed, empty, listen) == QLatin1String("crashed"));
    CHECK(macServiceStopReason(QStringLiteral("current"), false, never, empty, listen) == QLatin1String("listen_failed"));
    CHECK(macServiceStopReason(QStringLiteral("current"), false, exited, empty, empty) == QLatin1String("exited"));
    CHECK(macServiceStopReason(QStringLiteral("current"), false, never, empty, empty) == QLatin1String("not_running"));
    CHECK(macServiceStopReason(QStringLiteral("current"), false, none, empty, empty) == QLatin1String("not_running"));
    // The report object and its log line carry the facts.
    const QJsonObject d = macServiceDiagJson(QStringLiteral("current"), true, false, crashed, boot, listen,
                                             QStringLiteral("bootstrap failed"));
    CHECK(d.value(QStringLiteral("reason")).toString() == QLatin1String("crashed"));
    CHECK(d.value(QStringLiteral("launchd")).toObject().value(QStringLiteral("last_signal")).toString()
          == QLatin1String("Segmentation fault: 11"));
    CHECK(d.value(QStringLiteral("install")).toObject().value(QStringLiteral("stage")).toString() == QLatin1String("bootstrap_failed"));
    CHECK(d.value(QStringLiteral("install_log_tail")).toString() == QLatin1String("bootstrap failed"));
    const QString line = macServiceDiagLine(d);
    CHECK(line.contains(QLatin1String("reason=crashed")) && line.contains(QLatin1String("launchd=loaded"))
          && line.contains(QLatin1String("last_signal=Segmentation fault: 11")) && line.contains(QLatin1String("start_stage=listen_failed")));
    CHECK(macServiceDiagLine(macServiceDiagJson(QStringLiteral("missing"), false, false, none, empty, empty, QString()))
              .contains(QLatin1String("launchd=unknown")));
}

static void tail()
{
    CHECK(macServiceTail("a\nb\nc\nd\n", 2, 100) == QLatin1String("c\nd"));
    CHECK(macServiceTail("a\nb\nc\n", 10, 100) == QLatin1String("a\nb\nc"));
    CHECK(macServiceTail("aaaa\nbbbb\ncccc", 10, 7) == QLatin1String("cccc")); // cut at a line start
    CHECK(macServiceTail(QByteArray(), 5, 100).isEmpty());
}

// Review F1: the installer's readiness is a round trip - "ready?" over the service's ready probe, answered with the
// service's own pid only while its IPC socket listens (the probe itself is served only after the daemon initialised).
static void readyProbe()
{
    CHECK(QByteArray(kMacServiceReadyRequest) == "ready?");
    CHECK(macServiceReadyReply("ready?", 4242, true) == "ready pid=4242\n");
    CHECK(macServiceReadyReply("ready?\r\n", 4242, true) == "ready pid=4242\n");
    CHECK(macServiceReadyReply("ready?", 4242, false) == "not_ready pid=4242\n");
    CHECK(macServiceReadyReply("hello", 4242, true).startsWith("error"));
    CHECK(macServiceReadyReply(QByteArray(), 4242, true).startsWith("error"));
    // The probe lives in the root-owned state directory, never in the shared /tmp; its path fits a Unix socket (104).
    const QByteArray probe(kMacServiceReadyProbe), dir(kMacServiceStateDir);
    CHECK(probe.startsWith(dir + '/') && probe.size() < 104);
}

// Review F4: the installer's log is in the root-owned state directory (no fixed shared /tmp path), and the app reads it
// and the records only as the owner's own regular file with one link - never through a symlink or a hard link.
static void ownFiles()
{
    CHECK(QByteArray(kMacServiceInstallLog).startsWith(QByteArray(kMacServiceStateDir) + '/'));
    CHECK(!QByteArray(kMacServiceInstallLog).startsWith("/tmp"));
    QTemporaryDir tmp;
    CHECK(tmp.isValid());
    const QString file = tmp.path() + QStringLiteral("/install.log");
    {
        QFile f(file);
        CHECK(f.open(QIODevice::WriteOnly));
        f.write("line1\nline2\nline3\n");
    }
    const uint me = uint(::getuid());
    bool trusted = false;
    CHECK(readMacServiceOwnFile(file, 1024, me, &trusted) == "line1\nline2\nline3\n" && trusted);
    CHECK(readMacServiceOwnFile(file, 6, me, &trusted) == "line3\n" && trusted); // the tail, capped
    // another owner (the app expects root): refused
    CHECK(readMacServiceOwnFile(file, 1024, me + 1, &trusted).isEmpty() && !trusted);
    // a symlink to the very same file: refused (never followed)
    const QString link = tmp.path() + QStringLiteral("/link.log");
    CHECK(QFile::link(file, link));
    CHECK(readMacServiceOwnFile(link, 1024, me, &trusted).isEmpty() && !trusted);
    // a second hard link: refused (a planted link to another file)
    const QString hard = tmp.path() + QStringLiteral("/hard.log");
    CHECK(::link(QFile::encodeName(file).constData(), QFile::encodeName(hard).constData()) == 0);
    CHECK(readMacServiceOwnFile(file, 1024, me, &trusted).isEmpty() && !trusted);
    // a directory, a missing file: nothing
    CHECK(readMacServiceOwnFile(tmp.path(), 1024, me, &trusted).isEmpty() && !trusted);
    CHECK(readMacServiceOwnFile(tmp.path() + QStringLiteral("/none"), 1024, me, &trusted).isEmpty() && !trusted);
}

// Release 149: where the service launchd runs is in its start (the app waits for Starting, repairs only Failed).
static void startPhase()
{
    LaunchdJobFacts run;
    run.known = run.loaded = true;
    run.state = QStringLiteral("running");
    run.pid = 4242;
    run.runs = 1;
    run.lastExit = QStringLiteral("(never exited)");
    auto rec = [](const char *stage, qint64 pid) {
        return parseMacServiceState(macServiceStartRecord(QString::fromLatin1(stage), QString(), pid, 1));
    };
    // a slow first start: running, its own record says starting (or nothing yet), 20 s old -> Starting
    CHECK(macServiceStartPhase(run, 20000, rec("starting", 4242)) == MacServiceStartPhase::Starting);
    CHECK(macServiceStartPhase(run, 3000, {}) == MacServiceStartPhase::Starting);
    CHECK(macServiceStartPhase(run, -1, {}) == MacServiceStartPhase::Starting); // age unknown: the caller's wait bounds it
    CHECK(macServiceStartPhase(run, 3000, rec("ready", 1111)) == MacServiceStartPhase::Starting); // another pid's record
    // its own ready
    CHECK(macServiceStartPhase(run, 25000, rec("ready", 4242)) == MacServiceStartPhase::Ready);
    // real failures, told at once
    CHECK(macServiceStartPhase(run, 2000, rec("listen_failed", 4242)) == MacServiceStartPhase::Failed);
    CHECK(macServiceStartPhase(run, 2000, rec("daemon_init_failed", 4242)) == MacServiceStartPhase::Failed);
    LaunchdJobFacts crashed = run;
    crashed.state = QStringLiteral("spawn scheduled");
    crashed.pid = 0;
    crashed.lastSignal = QStringLiteral("Abort trap: 6");
    CHECK(macServiceStartPhase(crashed, -1, {}) == MacServiceStartPhase::Failed);
    LaunchdJobFacts respawned = run; // running again after a crash at start: still a failure
    respawned.runs = 2;
    respawned.lastExit = QStringLiteral("78: EX_CONFIG");
    CHECK(macServiceStartPhase(respawned, 1000, rec("starting", 4242)) == MacServiceStartPhase::Failed);
    // silent past the window
    CHECK(macServiceStartPhase(run, kMacServiceStartWindowMs, rec("starting", 4242)) == MacServiceStartPhase::Failed);
    // not running, never exited (not loaded / not started yet)
    LaunchdJobFacts off;
    off.known = true;
    CHECK(macServiceStartPhase(off, -1, {}) == MacServiceStartPhase::NotRunning);
    CHECK(macServiceStartPhase(LaunchdJobFacts{}, -1, {}) == MacServiceStartPhase::NotRunning);
    // review F2: loaded, no pid yet, never exited (launchd scheduling the first start) within the install's window:
    // Starting from the very first moment - never NotRunning (which offered the repair at the start of the window)
    LaunchdJobFacts scheduled;
    scheduled.known = scheduled.loaded = true;
    scheduled.state = QStringLiteral("spawn scheduled");
    scheduled.lastExit = QStringLiteral("(never exited)");
    CHECK(macServiceStartPhase(scheduled, -1, {}, /*installAgeMs=*/0) == MacServiceStartPhase::Starting);
    CHECK(macServiceStartPhase(scheduled, -1, {}, 30000) == MacServiceStartPhase::Starting);
    // ... past the window, or no install in progress (unknown age): not running (the repair after launchd's grace)
    CHECK(macServiceStartPhase(scheduled, -1, {}, kMacServiceStartWindowMs) == MacServiceStartPhase::NotRunning);
    CHECK(macServiceStartPhase(scheduled, -1, {}, -1) == MacServiceStartPhase::NotRunning);
    // ... a job that already died is still a failure; a job launchd does not hold is not "starting"
    LaunchdJobFacts schedCrashed = scheduled;
    schedCrashed.lastSignal = QStringLiteral("Abort trap: 6");
    CHECK(macServiceStartPhase(schedCrashed, -1, {}, 0) == MacServiceStartPhase::Failed);
    CHECK(macServiceStartPhase(off, -1, {}, 0) == MacServiceStartPhase::NotRunning);
    // the install's age from the installer's own record (install-state, record_state)
    const qint64 now = 1765300030000LL;
    auto inst = [](const char *stage, const char *time) {
        return parseMacServiceState(QByteArray("stage=") + stage + "\ntime=" + time + "\nversion=x\n");
    };
    CHECK(macServiceInstallAgeMs(inst("starting", "1765300000"), now) == 30000);
    CHECK(macServiceInstallAgeMs(inst("replacing", "1765300030"), now) == 0);
    CHECK(macServiceInstallAgeMs(inst("ok", "1765300000"), now) == -1);         // the install is over
    CHECK(macServiceInstallAgeMs(inst("no_answer", "1765300000"), now) == -1);  // it gave up
    CHECK(macServiceInstallAgeMs(inst("starting", "abc"), now) == -1);
    CHECK(macServiceInstallAgeMs(inst("starting", "1765300033"), now) == 0);    // a clock a little behind
    CHECK(macServiceInstallAgeMs(inst("starting", "1765400000"), now) == -1);   // a clock far off
    CHECK(macServiceInstallAgeMs({}, now) == -1);

    // ps -o etime=
    CHECK(parsePsElapsedMs(QStringLiteral("   00:20\n")) == 20000);
    CHECK(parsePsElapsedMs(QStringLiteral("01:02:03")) == (3600 + 120 + 3) * 1000LL);
    CHECK(parsePsElapsedMs(QStringLiteral("2-00:00:01")) == (2 * 86400 + 1) * 1000LL);
    CHECK(parsePsElapsedMs(QString()) == -1);
    CHECK(parsePsElapsedMs(QStringLiteral("abc")) == -1);
    CHECK(parsePsElapsedMs(QStringLiteral("12")) == -1);
    CHECK(parsePsElapsedMs(QStringLiteral("1:-2")) == -1);
}

// Release 149: one poll of the app's wait. The repair is never offered while the service is within its start window.
static void waitStep()
{
    using S = MacServiceStartPhase;
    using W = MacServiceWaitStep;
    // "pending" + a slow start: wait - at 0 s, at 20 s, at 59 s
    for (qint64 t : {0LL, 20000LL, 59000LL})
        CHECK(macServiceWaitStep(/*running=*/true, /*repairDue=*/true, S::Starting, t) == W::Wait);
    // the window is over: give up (the caller's step offers the repair, once)
    CHECK(macServiceWaitStep(true, true, S::Starting, kMacServiceStartWindowMs) == W::GiveUp);
    // a real failure: at once, never waited out
    CHECK(macServiceWaitStep(true, true, S::Failed, 1000) == W::GiveUp);
    CHECK(macServiceWaitStep(false, true, S::Failed, 0) == W::GiveUp);
    // ready but the marker could not be healed: no point in waiting
    CHECK(macServiceWaitStep(true, true, S::Ready, 1000) == W::GiveUp);
    // healed (the marker settled) and running: done, without an install
    CHECK(macServiceWaitStep(true, false, S::NotRunning, 21000) == W::Done);
    // a settled marker, not running: launchd's ~5 s, as before
    CHECK(macServiceWaitStep(false, false, S::NotRunning, 4000) == W::Wait);
    CHECK(macServiceWaitStep(false, false, S::NotRunning, kMacServiceLaunchdGraceMs) == W::GiveUp);
}

// Release 149: the service's own heal of "pending:<token>" after its first ready round trip - "pending + a healthy
// running service" becomes "current" without a new install or a password; nothing else is ever overwritten (review F3:
// a compare-and-swap on the install's token).
static const char kTok[] = "0a1b2c3d4e5f60718293a4b5";
static const char kTok2[] = "ffeeddccbbaa998877665544";
static QByteArray pendingOf(const char *tok) { return QByteArray("pending:") + tok + '\n'; }
static QByteArray stagedOf(const char *marker, const char *tok)
{
    return QByteArray("marker=") + marker + "\ntoken=" + tok + '\n';
}
static void putFile(const QString &path, const QByteArray &v)
{
    QFile f(path);
    CHECK(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
    f.write(v);
}
static QString readMarkerFile(const QString &dir)
{
    QFile f(dir + QLatin1Char('/') + QLatin1String(kMacServiceMarkerName));
    return f.open(QIODevice::ReadOnly) ? QString::fromUtf8(f.readAll()).trimmed() : QString();
}
static void heal()
{
    const uint me = uint(::getuid());
    const QString tok = QString::fromLatin1(kTok);
    auto lay = [](const QString &dir, const QByteArray &marker, const QByteArray &staged) {
        QDir().mkpath(dir);
        auto put = [&dir](const char *name, const QByteArray &v) {
            const QString p = dir + QLatin1Char('/') + QLatin1String(name);
            QFile::remove(p);
            if (!v.isNull())
                putFile(p, v);
        };
        put(kMacServiceMarkerName, marker);
        put(kMacServiceStagedName, staged);
        put(kMacServiceBinaryName, "binary");
    };
    auto marker = [](const QString &dir) { return readMarkerFile(dir); };
    auto stagedExists = [](const QString &dir) {
        return QFile::exists(dir + QLatin1Char('/') + QLatin1String(kMacServiceStagedName));
    };
    auto leftovers = [](const QString &dir) { // the heal's own temporary names never stay behind
        return QDir(dir).entryList({QStringLiteral("*.taken.*"), QStringLiteral("*.heal.*")}, QDir::Files | QDir::Hidden);
    };
    QTemporaryDir tmp;
    CHECK(tmp.isValid());
    const QString d = tmp.path() + QStringLiteral("/TribeVPN");
    const QString bin = d + QLatin1Char('/') + QLatin1String(kMacServiceBinaryName);
    const QString stagedPath = d + QLatin1Char('/') + QLatin1String(kMacServiceStagedName);

    // pending:<tok> + the instance launchd started from the installed binary with that token staged -> healed
    lay(d, pendingOf(kTok), stagedOf("ec503d0542045e5c", kTok));
    CHECK(macServiceStagedToken(d, me) == tok); // what the service reads at its start
    quint64 ino = macServiceFileInode(bin);
    CHECK(ino != 0);
    MacServiceHeal h = healMacServiceMarker(d, me, ino, tok, /*launchedByLaunchd=*/true);
    CHECK(h.healed && h.marker == QLatin1String("ec503d0542045e5c") && h.why == QLatin1String("healed"));
    CHECK(marker(d) == QLatin1String("ec503d0542045e5c"));
    CHECK(!stagedExists(d));
    CHECK(leftovers(d).isEmpty());
    CHECK((QFile::permissions(d + QStringLiteral("/VERSION")) & QFileDevice::ReadOther) != 0); // the app reads it
    // ... and that state is "current" for the app: no repair, no install
    CHECK(macServiceMarkerKind(marker(d), QStringLiteral("ec503d0542045e5c")) == QLatin1String("current"));
    // a second ready (or the installer that wrote it first): nothing to do
    h = healMacServiceMarker(d, me, ino, tok, true);
    CHECK(!h.healed && h.why == QLatin1String("not_pending"));

    // never over a settled marker (the installer's own, or an older service's)
    lay(d, "6af4ba1d2c4edfda\n", stagedOf("ec503d0542045e5c", kTok));
    CHECK(!healMacServiceMarker(d, me, macServiceFileInode(bin), tok, true).healed);
    CHECK(marker(d) == QLatin1String("6af4ba1d2c4edfda"));
    // review F3: a stale instance (started by an older install, token kTok) never commits over a newer install's
    // "pending:<its token>" - nor over a bare "pending" of an installer from before 149
    lay(d, pendingOf(kTok2), stagedOf("ec503d0542045e5c", kTok2));
    h = healMacServiceMarker(d, me, macServiceFileInode(bin), tok, true);
    CHECK(!h.healed && h.why == QLatin1String("other_install") && marker(d) == QLatin1String("pending:") + QLatin1String(kTok2));
    CHECK(stagedExists(d)); // the newer install's staged marker stays
    lay(d, "pending\n", stagedOf("ec503d0542045e5c", kTok));
    h = healMacServiceMarker(d, me, macServiceFileInode(bin), tok, true);
    CHECK(!h.healed && h.why == QLatin1String("other_install") && marker(d) == QLatin1String("pending"));
    CHECK(!healMacServiceMarker(d, me, macServiceFileInode(bin), QString(), true).healed); // no token at start
    // ... nor when the staged marker is already a newer install's (VERSION not rewritten yet)
    lay(d, pendingOf(kTok), stagedOf("ec503d0542045e5c", kTok2));
    h = healMacServiceMarker(d, me, macServiceFileInode(bin), tok, true);
    CHECK(!h.healed && h.why == QLatin1String("no_staged") && marker(d) == QLatin1String("pending:") + tok);
    // not started by launchd (a copy run by hand)
    lay(d, pendingOf(kTok), stagedOf("ec503d0542045e5c", kTok));
    h = healMacServiceMarker(d, me, macServiceFileInode(bin), tok, /*launchedByLaunchd=*/false);
    CHECK(!h.healed && h.why == QLatin1String("not_launchd") && marker(d) == QLatin1String("pending:") + tok);
    // the binary was replaced after this instance started (a newer install is under way): an old instance never heals
    ino = macServiceFileInode(bin);
    {
        const QString nw = bin + QStringLiteral(".new");
        putFile(nw, "newer");
        CHECK(::rename(QFile::encodeName(nw).constData(), QFile::encodeName(bin).constData()) == 0);
    }
    CHECK(macServiceFileInode(bin) != ino);
    h = healMacServiceMarker(d, me, ino, tok, true);
    CHECK(!h.healed && h.why == QLatin1String("binary_replaced") && marker(d) == QLatin1String("pending:") + tok);
    CHECK(!healMacServiceMarker(d, me, /*binaryInodeAtStart=*/0, tok, true).healed); // not the installed service
    // no staged marker (an installer from before 149, or cut before the bootstrap) / a hostile one
    lay(d, pendingOf(kTok), QByteArray());
    h = healMacServiceMarker(d, me, macServiceFileInode(bin), tok, true);
    CHECK(!h.healed && h.why == QLatin1String("no_staged") && marker(d) == QLatin1String("pending:") + tok);
    for (const char *bad : {"marker=pending\ntoken=0a1b2c3d4e5f60718293a4b5\n", "\n", "marker=a b\ntoken=0a1b2c3d4e5f60718293a4b5\n",
                            "marker=../../etc\ntoken=0a1b2c3d4e5f60718293a4b5\n", "ec503d0542045e5c\n",
                            "marker=ec503d0542045e5c\n", "marker=ec503d0542045e5c\ntoken=short\n"}) {
        lay(d, pendingOf(kTok), QByteArray(bad));
        CHECK(!healMacServiceMarker(d, me, macServiceFileInode(bin), tok, true).healed);
        CHECK(marker(d) == QLatin1String("pending:") + tok);
    }
    // review F4: VERSION is this owner's own regular file and passes; the staged marker alone is NOT - a hard link (two
    // links) or a symlink to a file with a valid payload: never read, never healed. (A test cannot create a file of
    // another uid; the owner, the link count and the no-follow open are the one check, readMacServiceOwnFile.)
    {
        lay(d, pendingOf(kTok), QByteArray());
        const QString planted = tmp.path() + QStringLiteral("/planted");
        putFile(planted, stagedOf("ec503d0542045e5c", kTok));
        CHECK(::link(QFile::encodeName(planted).constData(), QFile::encodeName(stagedPath).constData()) == 0);
        h = healMacServiceMarker(d, me, macServiceFileInode(bin), tok, true);
        CHECK(!h.healed && h.why == QLatin1String("no_staged") && marker(d) == QLatin1String("pending:") + tok);
        QFile::remove(stagedPath);
        CHECK(QFile::link(planted, stagedPath));
        h = healMacServiceMarker(d, me, macServiceFileInode(bin), tok, true);
        CHECK(!h.healed && h.why == QLatin1String("no_staged") && marker(d) == QLatin1String("pending:") + tok);
        // the same payload as this owner's own regular file heals (the refusals above are the check, not the content)
        QFile::remove(stagedPath);
        putFile(stagedPath, stagedOf("ec503d0542045e5c", kTok));
        CHECK(healMacServiceMarker(d, me, macServiceFileInode(bin), tok, true).healed);
    }
    // the pure decision
    MacServiceStaged st{QStringLiteral("legacy"), tok};
    CHECK(macServiceHealTarget(QStringLiteral("pending:") + tok, st, tok, true, true) == QLatin1String("legacy"));
    CHECK(macServiceHealTarget(QStringLiteral("pending:") + tok, st, tok, true, false).isEmpty());
    CHECK(macServiceHealTarget(QStringLiteral("pending"), st, tok, true, true).isEmpty());
    CHECK(macServiceHealTarget(QStringLiteral("pending:") + QLatin1String(kTok2), st, tok, true, true).isEmpty());
    CHECK(macServiceMarkerValid(QStringLiteral("ec503d0542045e5c")) && !macServiceMarkerValid(QStringLiteral("pending")));
    CHECK(!macServiceMarkerValid(QStringLiteral("pending:") + tok));
    CHECK(!macServiceMarkerValid(QString(65, QLatin1Char('a'))) && !macServiceMarkerValid(QStringLiteral("ä")));
    CHECK(macServiceTokenValid(tok) && !macServiceTokenValid(QStringLiteral("abc")) && !macServiceTokenValid(QStringLiteral("0a1b2c3d:e5")));
    // RENAME_EXCL never replaces
    {
        const QString x = tmp.path() + QStringLiteral("/x"), y = tmp.path() + QStringLiteral("/y");
        putFile(x, "x");
        putFile(y, "y");
        CHECK(!macServiceRenameExcl(x, y));
        QFile fy(y);
        CHECK(fy.open(QIODevice::ReadOnly) && fy.readAll() == "y");
        QFile::remove(y);
        CHECK(macServiceRenameExcl(x, y) && !QFile::exists(x));
    }
}

// Review F3 under contention: a newer installer writes "pending:<its token>" (tmp + rename, like write_marker) at a
// random moment around a stale-or-current instance's heal of the older install. Whatever the interleaving, the newer
// install's write is never lost: VERSION ends as the newer "pending". (A check-then-write heal loses it whenever the
// write lands between its check and its commit.)
static void healRace()
{
    const uint me = uint(::getuid());
    QTemporaryDir tmp;
    CHECK(tmp.isValid());
    const QString d = tmp.path() + QStringLiteral("/TribeVPN");
    QDir().mkpath(d);
    const QString markerPath = d + QStringLiteral("/VERSION");
    const QString bin = d + QLatin1Char('/') + QLatin1String(kMacServiceBinaryName);
    putFile(bin, "binary");
    const quint64 ino = macServiceFileInode(bin);
    const QString newer = QStringLiteral("pending:") + QLatin1String(kTok2);
    int lost = 0, healed = 0, superseded = 0, other = 0;
    for (int i = 0; i < 400; ++i) {
        putFile(markerPath, pendingOf(kTok));
        putFile(d + QStringLiteral("/VERSION.staged"), stagedOf("ec503d0542045e5c", kTok));
        std::atomic<bool> go{false};
        const int delayUs = (i * 7) % 700;
        std::thread installer([&]() {
            while (!go.load()) {
            }
            if (delayUs)
                ::usleep(useconds_t(delayUs));
            const QString t = markerPath + QStringLiteral(".new.inst");
            putFile(t, pendingOf(kTok2));
            ::rename(QFile::encodeName(t).constData(), QFile::encodeName(markerPath).constData());
        });
        go.store(true);
        const MacServiceHeal h = healMacServiceMarker(d, me, ino, QString::fromLatin1(kTok), true);
        installer.join();
        (h.healed ? healed : h.why == QLatin1String("superseded") ? superseded : other)++;
        if (readMarkerFile(d) != newer)
            ++lost;
    }
    std::printf("healRace: 400 rounds: healed first %d, superseded mid-swap %d, saw the newer install %d, newer write lost %d\n",
                healed, superseded, other, lost);
    CHECK(lost == 0);
}

// Review F1: the service's own ready round trip. The verdict needs the event loop (never decided before it runs), only
// "ready pid=<this pid>" served; silence, another pid, not_ready or no probe never heal.
static void selfProbe()
{
    const qint64 me = qint64(::getpid());
    CHECK(macServiceSelfProbeServed("ready pid=" + QByteArray::number(me) + "\n", me));
    CHECK(!macServiceSelfProbeServed("ready pid=" + QByteArray::number(me + 1) + "\n", me));
    CHECK(!macServiceSelfProbeServed("not_ready pid=" + QByteArray::number(me) + "\n", me));
    CHECK(!macServiceSelfProbeServed(QByteArray(), me));

    QTemporaryDir tmp("/tmp/msp.XXXXXX"); // a short path: a Unix socket path has a 104-byte limit
    CHECK(tmp.isValid());
    struct Result {
        bool fired = false;
        bool served = false;
        QString detail;
    };
    auto run = [&](const QString &path, int timeoutMs, bool *firedBeforeLoop) {
        auto r = std::make_shared<Result>();
        QObject owner;
        macServiceSelfProbe(&owner, path, me, timeoutMs, [r](bool served, const QString &detail) {
            r->fired = true;
            r->served = served;
            r->detail = detail;
        });
        if (firedBeforeLoop)
            *firedBeforeLoop = r->fired;
        QElapsedTimer t;
        t.start();
        while (!r->fired && t.elapsed() < timeoutMs + 3000)
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        return *r;
    };
    // a probe served like the service's (MacServiceDiag.h macServiceReadyReply) on this event loop
    auto serve = [](QLocalServer *srv, std::function<QByteArray(const QByteArray &)> reply) {
        QObject::connect(srv, &QLocalServer::newConnection, srv, [srv, reply]() {
            while (QLocalSocket *c = srv->nextPendingConnection()) {
                QObject::connect(c, &QLocalSocket::readyRead, c, [c, reply]() {
                    if (!c->canReadLine())
                        return;
                    const QByteArray out = reply(c->readLine(64));
                    if (!out.isEmpty()) {
                        c->write(out);
                        c->flush();
                        c->disconnectFromServer();
                    }
                });
            }
        });
    };
    {
        QLocalServer srv;
        const QString path = tmp.path() + QStringLiteral("/ok.sock");
        CHECK(srv.listen(path));
        serve(&srv, [me](const QByteArray &l) { return macServiceReadyReply(l, me, true); });
        bool early = true;
        const Result r = run(path, 3000, &early);
        CHECK(!early);                  // nothing is decided before the event loop has served the request
        CHECK(r.fired && r.served && r.detail.isEmpty());
    }
    {
        QLocalServer srv; // listens, accepts, never answers (a loop that never serves it)
        const QString path = tmp.path() + QStringLiteral("/silent.sock");
        CHECK(srv.listen(path));
        serve(&srv, [](const QByteArray &) { return QByteArray(); });
        const Result r = run(path, 300, nullptr);
        CHECK(r.fired && !r.served && r.detail == QLatin1String("self_probe=timeout"));
    }
    {
        QLocalServer srv; // another instance's answer
        const QString path = tmp.path() + QStringLiteral("/other.sock");
        CHECK(srv.listen(path));
        serve(&srv, [me](const QByteArray &l) { return macServiceReadyReply(l, me + 1, true); });
        const Result r = run(path, 3000, nullptr);
        CHECK(r.fired && !r.served && r.detail.startsWith(QLatin1String("self_probe_reply=ready pid=")));
    }
    {
        QLocalServer srv; // the IPC socket no longer listens
        const QString path = tmp.path() + QStringLiteral("/nr.sock");
        CHECK(srv.listen(path));
        serve(&srv, [me](const QByteArray &l) { return macServiceReadyReply(l, me, false); });
        const Result r = run(path, 3000, nullptr);
        CHECK(r.fired && !r.served);
    }
    {
        const Result r = run(tmp.path() + QStringLiteral("/none.sock"), 500, nullptr); // no probe at all
        CHECK(r.fired && !r.served);
    }
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    markers();
    records();
    writer();
    launchd();
    reasons();
    tail();
    readyProbe();
    ownFiles();
    startPhase();
    waitStep();
    heal();
    healRace();
    selfProbe();
    if (g_fail) {
        std::printf("mac_service_diag_check: %d FAILED\n", g_fail);
        return 1;
    }
    std::printf("mac_service_diag_check: OK\n");
    return 0;
}
