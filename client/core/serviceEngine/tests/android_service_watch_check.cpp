// AVPN (reliability audit 12.12.2026 F4, CONNECT-INVARIANTS §20a): the server switch of the Android service watch as the
// file the service reads (AndroidServiceWatch.h; the reader is TribeServiceWatch.kt ServiceWatchConfig.parse):
//   W1 no flag / flag off -> {"on":false}, nothing else (switch-off parity: the service reads off);
//   W2 flag on, no numbers -> the defaults 20 / 20 / 30 / 120;
//   W3 numbers outside the range are clamped (the same clamps as the Kotlin reader), NaN -> the low bound,
//      backoff_max never below backoff;
//   W4 the atomic write lands exactly the text; an unchanged text is not rewritten; a write into a missing directory
//      reports false for "on" (and leaves no file) and true for "off";
//   W5 "off" over a stale "on" that can be neither replaced nor removed reports false (review of PR #38, Neon F4).
// Run: tests/build_android_service_watch.sh (QtCore, no network).
#include "AndroidServiceWatch.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QMap>
#include <QTemporaryDir>
#include <QThread>

#include <cmath>
#include <cstdio>

static int g_checks = 0;
static int g_failed = 0;
#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        ++g_checks;                                                                                                    \
        if (!(cond)) {                                                                                                 \
            ++g_failed;                                                                                                \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                                \
        }                                                                                                              \
    } while (0)

using namespace avpn;

static AndroidServiceWatchTunables from(QMap<QString, bool> flags, QMap<QString, double> numbers)
{
    return androidServiceWatchTunables([&](const QString &k) { return flags.value(k, false); },
                                       [&](const QString &k, double def) { return numbers.value(k, def); });
}

static QJsonObject parse(const QByteArray &text)
{
    return QJsonDocument::fromJson(text).object();
}

int main()
{
    // W1
    {
        const auto t = from({}, {{"android_sw_stall_s", 40}});
        CHECK(!t.on);
        CHECK(androidServiceWatchJson(t) == QByteArray("{\"on\":false}"));
        CHECK(androidServiceWatchJson(from({{"android_service_watch", false}}, {})) == QByteArray("{\"on\":false}"));
        CHECK(kAndroidServiceWatchFlag == QLatin1String("android_service_watch"));
        CHECK(QString::fromLatin1(kAndroidServiceWatchFile) == QLatin1String("tribe-service-watch.json"));
    }
    // W2
    {
        const QJsonObject o = parse(androidServiceWatchJson(from({{"android_service_watch", true}}, {})));
        CHECK(o.value("on").toBool());
        CHECK(o.value("start_deadline_s").toInt() == 20);
        CHECK(o.value("stall_s").toInt() == 20);
        CHECK(o.value("backoff_s").toInt() == 30);
        CHECK(o.value("backoff_max_s").toInt() == 120);
    }
    // W3
    {
        const auto t = from({{"android_service_watch", true}},
                            {{"android_sw_start_deadline_s", 1}, {"android_sw_stall_s", 5000},
                             {"android_sw_backoff_s", 45}, {"android_sw_backoff_max_s", 10}});
        CHECK(t.startDeadlineS == 10);
        CHECK(t.stallS == 120);
        CHECK(t.backoffS == 45);
        CHECK(t.backoffMaxS == 45);
        const auto n = from({{"android_service_watch", true}}, {{"android_sw_stall_s", std::nan("")}});
        CHECK(n.stallS == 8);
        const auto big = from({{"android_service_watch", true}}, {{"android_sw_backoff_s", 10000}, {"android_sw_backoff_max_s", 10000}});
        CHECK(big.backoffS == 600);
        CHECK(big.backoffMaxS == 1800);
    }
    // W4
    {
        QTemporaryDir dir;
        CHECK(dir.isValid());
        const QString path = dir.filePath(QString::fromLatin1(kAndroidServiceWatchFile));
        const auto on = from({{"android_service_watch", true}}, {});
        CHECK(writeAndroidServiceWatchFile(path, on));
        QFile f(path);
        CHECK(f.open(QIODevice::ReadOnly));
        CHECK(f.readAll() == androidServiceWatchJson(on));
        f.close();
        const QDateTime before = QFileInfo(path).lastModified();
        QThread::msleep(1100);
        CHECK(writeAndroidServiceWatchFile(path, on));
        CHECK(QFileInfo(path).lastModified() == before); // unchanged: not rewritten
        const auto off = from({}, {});
        CHECK(writeAndroidServiceWatchFile(path, off));
        QFile g(path);
        CHECK(g.open(QIODevice::ReadOnly));
        CHECK(g.readAll() == QByteArray("{\"on\":false}"));
        const QString missing = dir.filePath("no/such/dir/x.json");
        CHECK(!writeAndroidServiceWatchFile(missing, on));
        CHECK(!QFile::exists(missing));
        CHECK(writeAndroidServiceWatchFile(missing, off));
    }
    // W5 (review of PR #38, Neon F4): "off" over a stale "on" that can be neither replaced nor removed (a read-only
    // directory) is reported as a failure
    {
        QTemporaryDir dir;
        CHECK(dir.isValid());
        const QString path = dir.filePath(QString::fromLatin1(kAndroidServiceWatchFile));
        CHECK(writeAndroidServiceWatchFile(path, from({{"android_service_watch", true}}, {})));
        QFile::setPermissions(dir.path(), QFileDevice::ReadOwner | QFileDevice::ExeOwner);
        CHECK(!writeAndroidServiceWatchFile(path, from({}, {})));
        CHECK(QFile::exists(path));
        QFile::setPermissions(dir.path(), QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
        CHECK(writeAndroidServiceWatchFile(path, from({}, {})));
    }
    std::printf("android_service_watch_check: %d checks, %d failed\n", g_checks, g_failed);
    if (g_failed == 0)
        std::printf("ALL OK\n");
    return g_failed == 0 ? 0 : 1;
}
