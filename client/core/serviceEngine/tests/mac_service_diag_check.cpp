// AVPN (release 148, device 205 09.12.2026): why the macOS root service is not running, as the app reads it without
// root (MacServiceDiag.h): the installer's marker protocol ("pending" until the new service said ready), the records'
// format shared by the installer (bash), the service (C++) and the app, launchd's job facts from an unprivileged
// `launchctl print`, and the one-word reason for the reports. Build and run: tests/build_mac_service_diag.sh (QtCore).
#include "../MacServiceDiag.h"

#include <QJsonObject>
#include <QTemporaryDir>
#include <cstdio>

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

int main()
{
    markers();
    records();
    writer();
    launchd();
    reasons();
    tail();
    if (g_fail) {
        std::printf("mac_service_diag_check: %d FAILED\n", g_fail);
        return 1;
    }
    std::printf("mac_service_diag_check: OK\n");
    return 0;
}
