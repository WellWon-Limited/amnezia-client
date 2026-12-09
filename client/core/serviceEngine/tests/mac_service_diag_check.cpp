// AVPN (release 148, device 205 09.12.2026): why the macOS root service is not running, as the app reads it without
// root (MacServiceDiag.h): the installer's marker protocol ("pending" until the new service said ready), the records'
// format shared by the installer (bash), the service (C++) and the app, launchd's job facts from an unprivileged
// `launchctl print`, and the one-word reason for the reports. Build and run: tests/build_mac_service_diag.sh (QtCore).
#include "../MacServiceDiag.h"

#include <QJsonObject>
#include <QTemporaryDir>
#include <cstdio>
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

// Release 149: the service's own heal of "pending" at its first ready - "pending + a healthy running service" becomes
// "current" without a new install or a password; nothing else is ever overwritten.
static void heal()
{
    const uint me = uint(::getuid());
    auto lay = [](const QString &dir, const char *marker, const char *staged) {
        QDir().mkpath(dir);
        auto put = [&dir](const char *name, const char *v) {
            QFile f(dir + QLatin1Char('/') + QLatin1String(name));
            if (!v) {
                f.remove();
                return;
            }
            CHECK(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
            f.write(v);
        };
        put(kMacServiceMarkerName, marker);
        put(kMacServiceStagedName, staged);
        put(kMacServiceBinaryName, "binary");
    };
    auto marker = [](const QString &dir) {
        QFile f(dir + QLatin1Char('/') + QLatin1String(kMacServiceMarkerName));
        return f.open(QIODevice::ReadOnly) ? QString::fromUtf8(f.readAll()).trimmed() : QString();
    };
    auto stagedExists = [](const QString &dir) {
        return QFile::exists(dir + QLatin1Char('/') + QLatin1String(kMacServiceStagedName));
    };
    QTemporaryDir tmp;
    CHECK(tmp.isValid());
    const QString d = tmp.path() + QStringLiteral("/TribeVPN");
    const QString bin = d + QLatin1Char('/') + QLatin1String(kMacServiceBinaryName);

    // pending + the instance launchd started from the installed binary + the staged payload marker -> healed
    lay(d, "pending\n", "ec503d0542045e5c\n");
    quint64 ino = macServiceFileInode(bin);
    CHECK(ino != 0);
    MacServiceHeal h = healMacServiceMarker(d, me, ino, /*launchedByLaunchd=*/true);
    CHECK(h.healed && h.marker == QLatin1String("ec503d0542045e5c") && h.why == QLatin1String("healed"));
    CHECK(marker(d) == QLatin1String("ec503d0542045e5c"));
    CHECK(!stagedExists(d));
    CHECK((QFile::permissions(d + QStringLiteral("/VERSION")) & QFileDevice::ReadOther) != 0); // the app reads it
    // ... and that state is "current" for the app: no repair, no install
    CHECK(macServiceMarkerKind(marker(d), QStringLiteral("ec503d0542045e5c")) == QLatin1String("current"));
    // a second ready (or the installer that wrote it first): nothing to do
    h = healMacServiceMarker(d, me, ino, true);
    CHECK(!h.healed && h.why == QLatin1String("not_pending"));

    // never over a settled marker (the installer's own, or an older service's)
    lay(d, "6af4ba1d2c4edfda\n", "ec503d0542045e5c\n");
    CHECK(!healMacServiceMarker(d, me, macServiceFileInode(bin), true).healed);
    CHECK(marker(d) == QLatin1String("6af4ba1d2c4edfda"));
    // not started by launchd (a copy run by hand)
    lay(d, "pending\n", "ec503d0542045e5c\n");
    h = healMacServiceMarker(d, me, macServiceFileInode(bin), /*launchedByLaunchd=*/false);
    CHECK(!h.healed && h.why == QLatin1String("not_launchd") && marker(d) == QLatin1String("pending"));
    // the binary was replaced after this instance started (a newer install is under way): an old instance never heals
    ino = macServiceFileInode(bin);
    {
        const QString nw = bin + QStringLiteral(".new");
        QFile f(nw);
        CHECK(f.open(QIODevice::WriteOnly));
        f.write("newer");
        f.close();
        CHECK(::rename(QFile::encodeName(nw).constData(), QFile::encodeName(bin).constData()) == 0);
    }
    CHECK(macServiceFileInode(bin) != ino);
    h = healMacServiceMarker(d, me, ino, true);
    CHECK(!h.healed && h.why == QLatin1String("binary_replaced") && marker(d) == QLatin1String("pending"));
    CHECK(!healMacServiceMarker(d, me, /*binaryInodeAtStart=*/0, true).healed); // not the installed service
    // no staged marker (an installer from before 149, or cut before the bootstrap) / a hostile one
    lay(d, "pending\n", nullptr);
    h = healMacServiceMarker(d, me, macServiceFileInode(bin), true);
    CHECK(!h.healed && h.why == QLatin1String("no_staged") && marker(d) == QLatin1String("pending"));
    for (const char *bad : {"pending\n", "\n", "a b\n", "../../etc\n", "x\ny\n"}) {
        lay(d, "pending\n", bad);
        CHECK(!healMacServiceMarker(d, me, macServiceFileInode(bin), true).healed);
        CHECK(marker(d) == QLatin1String("pending"));
    }
    // a staged marker of another owner, or a symlink in its place: never read
    lay(d, "pending\n", "ec503d0542045e5c\n");
    CHECK(!healMacServiceMarker(d, me + 1, macServiceFileInode(bin), true).healed);
    lay(d, "pending\n", nullptr);
    {
        const QString other = tmp.path() + QStringLiteral("/planted");
        QFile f(other);
        CHECK(f.open(QIODevice::WriteOnly));
        f.write("ec503d0542045e5c\n");
        f.close();
        CHECK(QFile::link(other, d + QLatin1Char('/') + QLatin1String(kMacServiceStagedName)));
    }
    CHECK(!healMacServiceMarker(d, me, macServiceFileInode(bin), true).healed);
    CHECK(marker(d) == QLatin1String("pending"));
    // the pure decision
    CHECK(macServiceHealTarget(QStringLiteral("pending"), QStringLiteral("legacy"), true, true) == QLatin1String("legacy"));
    CHECK(macServiceHealTarget(QStringLiteral("pending"), QStringLiteral("abc"), true, false).isEmpty());
    CHECK(macServiceMarkerValid(QStringLiteral("ec503d0542045e5c")) && !macServiceMarkerValid(QStringLiteral("pending")));
    CHECK(!macServiceMarkerValid(QString(65, QLatin1Char('a'))) && !macServiceMarkerValid(QStringLiteral("ä")));
}

int main()
{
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
    if (g_fail) {
        std::printf("mac_service_diag_check: %d FAILED\n", g_fail);
        return 1;
    }
    std::printf("mac_service_diag_check: OK\n");
    return 0;
}
