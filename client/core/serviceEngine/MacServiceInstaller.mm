// AVPN (macOS desktop): авто-установка root-демона Tribe-service из вшитого payload.
// Компилируется только под macOS-desktop (avpn.cmake: APPLE AND NOT IOS AND NOT MACOS_NE).
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#include "MacServiceInstaller.h"
#include "MacServiceDiag.h"
#include "MacUpstreamGeo.h"
#include <QDateTime>
#include <QDebug>
#include <QFile>
#include <QProcess>
#include <QThread>

namespace avpn {

bool macServiceInstalled()
{
    return [[NSFileManager defaultManager]
            fileExistsAtPath:@"/Library/LaunchDaemons/Tribe-service.plist"];
}

bool macServiceRunning()
{
    // pgrep -x Tribe-service (точное имя процесса демона). exitCode 0 = найден.
    QProcess p;
    p.start(QStringLiteral("/usr/bin/pgrep"), {QStringLiteral("-x"), QStringLiteral("Tribe-service")});
    if (!p.waitForFinished(3000))
        return false;
    return p.exitCode() == 0;
}

bool macServiceOutdated()
{
    @autoreleasepool {
        // Версия, вшитая в ЭТУ сборку app (ресурс tribe-svc.version). Нет ресурса (старая сборка
        // без версионирования) → не можем судить → считаем НЕ устаревшим (не дёргаем зря промпт).
        NSString *res = [[NSBundle mainBundle] pathForResource:@"tribe-svc" ofType:@"version"];
        if (res == nil)
            return false;
        NSString *bundled = [[NSString stringWithContentsOfFile:res encoding:NSUTF8StringEncoding error:nil]
                             stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (bundled.length == 0)
            return false;
        // Версия УСТАНОВЛЕННОГО демона. Нет файла = демон старой сборки (без маркера) → устарел.
        NSString *inst = [[NSString stringWithContentsOfFile:@"/Library/PrivilegedHelperTools/TribeVPN/VERSION"
                                                    encoding:NSUTF8StringEncoding error:nil]
                          stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (inst == nil || inst.length == 0)
            return true;
        return ![bundled isEqualToString:inst];
    }
}

static QString readTrimmed(NSString *path)
{
    NSString *v = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (v == nil)
        return QString();
    return QString::fromNSString([v stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]);
}

bool macServiceRepairDue()
{
    @autoreleasepool {
        return macServiceMarkerIsPending(readTrimmed(@"/Library/PrivilegedHelperTools/TribeVPN/VERSION")); // "pending[:token]"
    }
}

// launchd's facts about the job: `launchctl print` of the system domain answers an unprivileged reader (read only).
static LaunchdJobFacts launchdFactsNow()
{
    QProcess p;
    p.start(QStringLiteral("/bin/launchctl"), {QStringLiteral("print"), QStringLiteral("system/Tribe-service")});
    const bool finished = p.waitForFinished(3000);
    if (!finished)
        p.kill();
    return parseLaunchdPrint(QString::fromUtf8(p.readAllStandardOutput() + p.readAllStandardError()),
                             finished ? p.exitCode() : -1, finished && p.exitStatus() == QProcess::NormalExit);
}

static MacServiceStartPhase startPhaseNow(bool *ageUnknown)
{
    const LaunchdJobFacts launchd = launchdFactsNow();
    qint64 ageMs = -1;
    if (launchd.pid > 0) {
        QProcess ps;
        ps.start(QStringLiteral("/bin/ps"), {QStringLiteral("-o"), QStringLiteral("etime="), QStringLiteral("-p"),
                                             QString::number(launchd.pid)});
        if (ps.waitForFinished(3000) && ps.exitCode() == 0)
            ageMs = parsePsElapsedMs(QString::fromUtf8(ps.readAllStandardOutput()));
        else
            ps.kill();
    }
    *ageUnknown = launchd.pid > 0 && ageMs < 0;
    const QMap<QString, QString> start =
        parseMacServiceState(readMacServiceOwnFile(QString::fromLatin1(kMacServiceStartFile), 8192, /*owner=*/0));
    // review F2: a job loaded with no pid yet is Starting while the installer's own record is within the window
    const QMap<QString, QString> install =
        parseMacServiceState(readMacServiceOwnFile(QString::fromLatin1(kMacServiceInstallFile), 8192, /*owner=*/0));
    return macServiceStartPhase(launchd, ageMs, start, macServiceInstallAgeMs(install, QDateTime::currentMSecsSinceEpoch()));
}

MacServicePendingState macServicePendingNow()
{
    MacServicePendingState s;
    s.repairDue = macServiceRepairDue();
    if (!s.repairDue)
        return s;
    s.phase = startPhaseNow(&s.ageUnknown);
    s.repairDue = macServiceRepairDue(); // healed while the phase was read (the service heals before its ready record)
    s.starting = s.repairDue && s.phase == MacServiceStartPhase::Starting;
    return s;
}

bool macServiceSettled()
{
    return macServiceRunning() && !macServiceRepairDue();
}

QJsonObject macServiceDiag()
{
    @autoreleasepool {
        NSString *res = [[NSBundle mainBundle] pathForResource:@"tribe-svc" ofType:@"version"];
        const QString bundled = res ? readTrimmed(res) : QString();
        const QString installedMarker = readTrimmed(@"/Library/PrivilegedHelperTools/TribeVPN/VERSION");
        const bool installed = macServiceInstalled();
        const bool running = macServiceRunning();
        const LaunchdJobFacts launchd = launchdFactsNow();
        // Review F4: read only, and only root's own regular files (never through a symlink or a hard link) - a file
        // planted by someone else never reaches the support reports (MacServiceDiag.h readMacServiceOwnFile).
        auto readFile = [](const char *path, qint64 cap) {
            return readMacServiceOwnFile(QString::fromLatin1(path), cap, /*owner=*/0);
        };
        return macServiceDiagJson(macServiceMarkerKind(installedMarker, bundled), installed, running, launchd,
                                  parseMacServiceState(readFile(kMacServiceInstallFile, 8192)),
                                  parseMacServiceState(readFile(kMacServiceStartFile, 8192)),
                                  macServiceTail(readFile(kMacServiceInstallLog, 16384), 20, 2000));
    }
}

static bool pgrepFull(const QString &pattern)
{
    QProcess p;
    p.start(QStringLiteral("/usr/bin/pgrep"), {QStringLiteral("-f"), pattern});
    if (!p.waitForFinished(3000))
        return false;
    return p.exitCode() == 0;
}

bool macXrayRuntimePresent()
{
    return [[NSFileManager defaultManager]
            isExecutableFileAtPath:@"/Library/PrivilegedHelperTools/TribeVPN/tun2socks"];
}

bool macUpstreamGeoPresent()
{
    @autoreleasepool {
        NSString *res = [[NSBundle mainBundle] pathForResource:@"tribe-svc-geo" ofType:@"sha256"];
        if (res == nil)
            return false;
        return upstreamGeoPresentAt(QStringLiteral("/Library/PrivilegedHelperTools/TribeVPN"),
                                    QString::fromNSString(res));
    }
}

QString macForeignVpnName()
{
    // Наш туннель уже поднят (наш amneziawg-go жив)? Тогда utun-egress = НАШ → не конфликт (reconnect).
    // AVPN Scanner: only the tunnel's own process line counts - the Scanner's `amneziawg-go probe ...` child
    // runs the same binary and must not hide another VPN (macOwnTunnelProcessLine, MacServiceInstaller.h).
    {
        const QString wg = QStringLiteral("/Library/PrivilegedHelperTools/TribeVPN/amneziawg-go");
        QProcess p;
        p.start(QStringLiteral("/usr/bin/pgrep"), {QStringLiteral("-fl"), wg});
        if (p.waitForFinished(3000) && p.exitCode() == 0
            && macOwnTunnelRunning(QString::fromUtf8(p.readAllStandardOutput()), wg))
            return QString();
    }

    // Официальная Amnezia активно туннелирует (её wireguard-go) — гарантированный конфликт.
    if (pgrepFull(QStringLiteral("AmneziaVPN.app/Contents/MacOS/wireguard-go")))
        return QStringLiteral("Amnezia VPN");

    // Общий случай: публичный трафик уже идёт через какой-то utun (наш туннель ещё не поднят) →
    // активен чужой full-tunnel VPN. `route -n get 1.1.1.1` → "interface: utunN".
    QProcess r;
    r.start(QStringLiteral("/sbin/route"), {QStringLiteral("-n"), QStringLiteral("get"), QStringLiteral("1.1.1.1")});
    if (r.waitForFinished(3000)) {
        const QString out = QString::fromUtf8(r.readAllStandardOutput());
        for (const QString &line : out.split('\n')) {
            const QString t = line.trimmed();
            if (t.startsWith(QStringLiteral("interface:")) && t.contains(QStringLiteral("utun")))
                return QStringLiteral("другой VPN");
        }
    }
    return QString();
}

bool macInstallServiceConfirm(QString *errOut, bool required, bool repair)
{
    @autoreleasepool {
        // ГЛАВНЫЙ поток. NSAppleScript IN-PROCESS → диалог идёт от «Tribe VPN» (а не «osascript»);
        // display dialog крутит СВОЙ модальный цикл и качает события — окно приложения живое.
        // Пароль здесь НЕ спрашиваем — привилегированная часть ушла в macInstallServiceRun (фон).
        // Round mac-E2: an incompatible running service - the same dialog, worded as required (no "connect anyway").
        // Release 148: the repair of a service that is installed but does not start (or whose install did not finish) -
        // the same bundled installer and password; its own button names the action.
        NSString *src = repair
            ? @"button returned of (display dialog \"Служба VPN приложения «Tribe VPN» установлена, но не запускается. "
               "Приложение переустановит её — сейчас потребуется пароль администратора Mac.\" "
               "with title \"Починить службу Tribe VPN\" buttons {\"Отмена\", \"Починить службу\"} "
               "default button \"Починить службу\" with icon note)"
            : required
            ? @"button returned of (display dialog \"Эта версия «Tribe VPN» работает только с обновлённой системной "
               "службой VPN — без обновления подключиться нельзя. Сейчас потребуется пароль администратора Mac.\" "
               "with title \"Обновление службы Tribe VPN\" buttons {\"Отмена\", \"Продолжить\"} "
               "default button \"Продолжить\" with icon note)"
            : @"button returned of (display dialog \"«Tribe VPN» установит системную службу VPN, "
               "необходимую для подключения. Сейчас потребуется пароль администратора Mac.\" "
               "with title \"Установка службы Tribe VPN\" buttons {\"Отмена\", \"Продолжить\"} "
               "default button \"Продолжить\" with icon note)";
        NSDictionary *asErr = nil;
        NSAppleScript *as = [[NSAppleScript alloc] initWithSource:src];
        NSAppleEventDescriptor *res = [as executeAndReturnError:&asErr];
        // -128 = отмена; любой другой исход без «Продолжить» трактуем так же.
        NSString *go = repair ? @"Починить службу" : @"Продолжить";
        if (asErr != nil || res == nil || ![[res stringValue] isEqualToString:go]) {
            if (errOut)
                *errOut = repair     ? QStringLiteral("Без службы VPN подключиться нельзя")
                        : required ? QStringLiteral("Без обновления службы VPN подключиться нельзя")
                                   : QStringLiteral("Установка службы VPN отменена");
            return false;
        }
        return true;
    }
}

bool macInstallServiceRun(QString *errOut)
{
    @autoreleasepool {
        // ФОНОВЫЙ поток (можно и главный, но тогда beachball). Установщик + payload-tarball —
        // РЕСУРСЫ app. Скрипт распаковывает tarball в /Library и поднимает демон.
        NSString *script = [[NSBundle mainBundle] pathForResource:@"tribe-svc-install" ofType:@"sh"];
        NSString *tar    = [[[NSBundle mainBundle] resourcePath]
            stringByAppendingPathComponent:@"tribe-svc.tar.gz"];
        if (script == nil || tar == nil
            || ![[NSFileManager defaultManager] fileExistsAtPath:script]
            || ![[NSFileManager defaultManager] fileExistsAtPath:tar]) {
            if (errOut) *errOut = QStringLiteral("Установщик службы VPN не найден в приложении");
            return false;
        }

        // Экранируем пути для shell (одинарные кавычки) и затем для строкового литерала AppleScript.
        auto shEsc = [](NSString *p) {  // ' → '\''  (безопасно внутри одинарных кавычек shell)
            return [p stringByReplacingOccurrencesOfString:@"'" withString:@"'\\''"];
        };
        NSString *shellCmd = [NSString stringWithFormat:@"/bin/bash '%@' '%@'",
                              shEsc(script), shEsc(tar)];
        NSString *shForAS = [shellCmd stringByReplacingOccurrencesOfString:@"\\" withString:@"\\\\"];
        shForAS = [shForAS stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""];

        // NSAppleScript IN-PROCESS → системный промпт пароля атрибутирован «Tribe VPN» (а НЕ
        // «osascript»); промпт рисует SecurityAgent (отдельный процесс) — поток вызова ему не важен.
        // `do shell script ... with administrator privileges` НАДЁЖНО поднимает root (в отличие от
        // AuthorizationExecuteWithPrivileges, который на macOS 26 не элевейтит). UI-элементов
        // (display dialog и т.п.) в этом скрипте быть НЕ должно — вне главного потока это -1713.
        NSString *src = [NSString stringWithFormat:
            @"do shell script \"%@\" with administrator privileges", shForAS];

        NSDictionary *asErr = nil;
        NSAppleScript *as = [[NSAppleScript alloc] initWithSource:src];
        [as executeAndReturnError:&asErr];
        if (asErr != nil) {
            // -128 = пользователь отменил промпт пароля. Release 148: a positive number is the installer's own exit
            // status (`do shell script` reports it as the error number): 3 bootstrap refused, 4 not started, 5 started
            // but never said ready, 6 marker not written - the service is installed and does not run (the marker
            // stays "pending": the next tap repairs); 7 / 1 - the files were not replaced. Never «нет прав
            // администратора» for those: the password was accepted.
            NSNumber *code = asErr[@"NSAppleScriptErrorNumber"];
            const int c = code.intValue;
            if (errOut) {
                if (c == -128)
                    *errOut = QStringLiteral("Установка службы VPN отменена");
                else if (c >= 3 && c <= 6)
                    *errOut = QStringLiteral("Служба VPN установлена, но не запустилась");
                else if (c == 1 || c == 7)
                    *errOut = QStringLiteral("Не удалось установить службу VPN");
                else
                    *errOut = QStringLiteral("Не удалось установить службу VPN (нет прав администратора)");
            }
            qWarning() << "[svc] installer failed code=" << c;
            return false;
        }

        // Подтверждаем, что демон реально поднялся (postinstall bootstrap синхронен; ждём до ~5с —
        // мы на фоновом потоке, GUI это не трогает).
        for (int i = 0; i < 16 && !macServiceRunning(); ++i)
            QThread::msleep(300);
        if (!macServiceRunning()) {
            if (errOut) *errOut = QStringLiteral("Служба VPN установлена, но не запустилась");
            return false;
        }
        return true;
    }
}

}
