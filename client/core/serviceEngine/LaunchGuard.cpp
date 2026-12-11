// client/core/serviceEngine/LaunchGuard.cpp
// AVPN (macOS self-update v2): IO/процессы фасада LaunchGuard. Чистая логика — в LaunchGuard.h.
// Реализация только для десктопного macOS (как SelfUpdate.cpp); на остальных платформах —
// no-op, чтобы общий serviceEngine собирался везде (PLATFORM-SCOPING.md).
#include "LaunchGuard.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QSettings>
#include <QStandardPaths>
#include <QTimer>

#if defined(Q_OS_MACOS) && !defined(MACOS_NE)
#define AVPN_LAUNCHGUARD_IMPL 1
#include <QProcess>
#include "platforms/macos/AvpnLaunchRefs.h"
#endif

namespace avpn {

namespace {

constexpr const char *kTeamId = "Q7DVH5MCWF";
constexpr const char *kBundleId = "hk.wellwon.vpn";

// $1 установленный app, $2 каталог состояния, $3 причина, $4 PID приложения (0 = не ждать),
// $5 Team ID, $6 bundle id, $7 каталог журнала, $8 the kept copy the app selected (LaunchGuard is the one decider,
// review F1; empty - e.g. the finisher's watchdog - = the script's own select_previous, the same rule).
// Откат — ЕДИНСТВЕННЫЙ путь, где версия назначения ниже текущей; он не использует сеть:
// только локальная копия, прошедшая ту же проверку подписи/нотаризации, что и обновление.
constexpr const char *kRollbackScript = R"SH(#!/bin/bash
set -u
umask 077
dst="$1"; state="$2"; reason="$3"; parent="$4"; team="$5"; bid="$6"; log_dir="$7"
mkdir -p "$log_dir" 2>/dev/null
log="$log_dir/self-update.log"
exec >>"$log" 2>&1
date
echo "rollback: reason=$reason dst=$dst"

alert() {
  /usr/bin/osascript - "$1" <<'APPLESCRIPT'
on run argv
  display alert "Tribe VPN: не удалось вернуть предыдущую версию" message (item 1 of argv) as warning
end run
APPLESCRIPT
}
# Провал отката снимает pending: иначе следующий старт снова получит вердикт crash-loop, снова
# упадёт здесь же, и приложение перестанет запускаться вовсе (ревью 2026-09-22).
fail() {
  echo "rollback failed: $1"
  [ -f "$state/pending.json" ] && mv -f -- "$state/pending.json" "$state/pending.failed"
  alert "$1"
  exit 1
}

# The kept copy: previous.kept (151+, a folder macOS cannot start) or previous.app (left by an older finisher).
# THE selection rule (LaunchGuard.h selectPreviousCopy; the UI, the crash-loop check, rollback.sh and disarm.sh):
# the copy previous.json names (its folder resolved to the state dir, name previous.kept|previous.app) when it exists,
# else with both present the higher CFBundleVersion (tie: previous.kept), else whichever exists.
has_path() { [ -e "$1" ] || [ -L "$1" ]; }
build_of() {
  local v
  v="$(/usr/libexec/PlistBuddy -c 'Print CFBundleVersion' "$1/Contents/Info.plist" 2>/dev/null)"; v="${v%%.*}"
  case "$v" in ''|*[!0-9]*) v=0 ;; esac
  echo "$v"
}
select_previous() {
  local kept="$state/previous.kept" legacy="$state/previous.app" rec rdir sdir
  rec="$(grep -oE '"path":"[^"]*"' "$state/previous.json" 2>/dev/null | head -1 | sed -E 's/^"path":"(.*)"$/\1/')"
  if [ -n "$rec" ]; then
    rdir="$(cd "${rec%/*}" 2>/dev/null && pwd -P)"; sdir="$(cd "$state" 2>/dev/null && pwd -P)"
    if [ -n "$rdir" ] && [ "$rdir" = "$sdir" ]; then
      [ "${rec##*/}" = previous.kept ] && has_path "$kept" && { echo "$kept"; return; }
      [ "${rec##*/}" = previous.app ] && has_path "$legacy" && { echo "$legacy"; return; }
    fi
  fi
  if has_path "$kept" && has_path "$legacy"; then
    [ "$(build_of "$legacy")" -gt "$(build_of "$kept")" ] && { echo "$legacy"; return; }
    echo "$kept"; return
  fi
  has_path "$kept" && { echo "$kept"; return; }
  has_path "$legacy" && echo "$legacy"
}
prev="${8:-}"
case "$prev" in
  "$state/previous.kept"|"$state/previous.app") ;;
  *) prev="$(select_previous)" ;;
esac
[ -n "$prev" ] || prev="$state/previous.app"   # nothing kept: the checks below fail with the usual message
# Ссылка проходит codesign цели, но mv перенёс бы саму ссылку: содержимое можно подменить
# после проверки, а финишер обновлений отказывает ссылке навсегда.
[ -L "$prev" ] && fail "Сохранённая версия — ссылка, а не приложение. Скачайте Tribe VPN заново с tribevpn.com."
[ -d "$prev/Contents" ] || fail "Сохранённой предыдущей версии нет. Скачайте Tribe VPN заново с tribevpn.com."
case "$dst" in
  /Volumes/*|*/AppTranslocation/*) fail "Приложение запущено не из папки «Программы»" ;;
esac
[ -d "$dst/Contents" ] || fail "Установленное приложение не найдено"

# Та же проверка доверия, что у обновления: наша команда, наш bundle id, нотаризация Apple.
if ! codesign --verify --deep --strict \
    -R="anchor apple generic and certificate leaf[subject.OU] = \"$team\" and identifier \"$bid\"" \
    "$prev" >/dev/null; then
  fail "Сохранённая версия не прошла проверку подписи"
fi
got_bid="$(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$prev/Contents/Info.plist" 2>/dev/null)"
[ "$got_bid" = "$bid" ] || fail "Сохранённая версия — другое приложение"
if ! codesign --verify --check-notarization -R=notarized "$prev" >/dev/null; then
  fail "Сохранённая версия не заверена Apple"
fi
prev_ver="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$prev/Contents/Info.plist" 2>/dev/null)"
cur_ver="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$dst/Contents/Info.plist" 2>/dev/null)"
[ -n "$prev_ver" ] || fail "У сохранённой версии нет номера"
[ -n "$cur_ver" ] || cur_ver="unknown"

# Ждём выхода приложения (до 30 с) — под живым процессом бандл не меняем.
if [ "$parent" != "0" ]; then
  for _ in $(seq 1 60); do
    kill -0 "$parent" 2>/dev/null || break
    sleep 0.5
  done
  kill -0 "$parent" 2>/dev/null && fail "Приложение не завершилось. Закройте Tribe VPN и повторите."
fi

attempts="$(grep -oE '"attempts"[[:space:]]*:[[:space:]]*[0-9]+' "$state/pending.json" 2>/dev/null | grep -oE '[0-9]+$' | head -1)"
mode="$(grep -oE '"mode"[[:space:]]*:[[:space:]]*"[a-z]+"' "$state/pending.json" 2>/dev/null | grep -oE '[a-z]+"$' | tr -d '"' | head -1)"
[ -n "$attempts" ] || attempts=0
[ -n "$mode" ] || mode="unknown"

failed="${state:?}/failed.kept"
rm -rf -- "$failed" "${state:?}/failed.app"
mv -- "$dst" "$failed" || fail "Не удалось убрать текущую версию"
if ! mv -- "$prev" "$dst"; then
  mv -- "$failed" "$dst"
  fail "Не удалось вернуть предыдущую версию"
fi
printf '{"from":"%s","to":"%s","reason":"%s","attempts":%s,"mode":"%s","at":%s}\n' \
  "$cur_ver" "$prev_ver" "$reason" "$attempts" "$mode" "$(date +%s)" > "$state/rollback.json"
rm -f -- "$state/pending.json" "$state/previous.json" "$state/confirmed"
if ! open -n "$dst"; then
  fail "Прежняя версия $prev_ver возвращена, но не запустилась. Откройте Tribe VPN из папки «Программы»."
fi
echo "rollback ok: $cur_ver -> $prev_ver"
exit 0
)SH";

// Kept copies left as .app by an older finisher become *.kept (151+, 11.12.2026): an .app in the state dir is
// indexed by Spotlight as an application, gets a LaunchServices record once started, and a started kept copy runs
// its own old updater in a loop. $1 state dir, $2 installed app (the running copy), $3 log dir, $4 the rollback copy
// LaunchGuard selected (the one decider, review F1; empty = the script's own select_previous), $5 "refs-clear" when
// heal() saw no login item into the state dir and no pending login-item repair - only then is a copy that is not the
// rollback source deleted; otherwise it is parked as stale.kept (review R2: a login item restored to it this launch
// must still resolve into the state dir next launch, so the repair is retried there).
// The LaunchServices record is dropped BEFORE the rename (a renamed bundle keeps a stale record otherwise);
// the installed app is registered again so URL schemes and "open by bundle id" resolve to it.
constexpr const char *kDisarmScript = R"DISARM(#!/bin/bash
set -u
umask 077
state="$1"; app="$2"; log_dir="$3"
lsr="${AVPN_LSREGISTER:-/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister}"
mkdir -p "$log_dir" 2>/dev/null
exec >>"$log_dir/self-update.log" 2>&1
[ -n "$state" ] && [ -d "$state" ] || exit 0
date
# THE selection rule (LaunchGuard.h selectPreviousCopy; the UI, the crash-loop check, rollback.sh and disarm.sh):
# the copy previous.json names (its folder resolved to the state dir, name previous.kept|previous.app) when it exists,
# else with both present the higher CFBundleVersion (tie: previous.kept), else whichever exists.
has_path() { [ -e "$1" ] || [ -L "$1" ]; }
build_of() {
  local v
  v="$(/usr/libexec/PlistBuddy -c 'Print CFBundleVersion' "$1/Contents/Info.plist" 2>/dev/null)"; v="${v%%.*}"
  case "$v" in ''|*[!0-9]*) v=0 ;; esac
  echo "$v"
}
select_previous() {
  local kept="$state/previous.kept" legacy="$state/previous.app" rec rdir sdir
  rec="$(grep -oE '"path":"[^"]*"' "$state/previous.json" 2>/dev/null | head -1 | sed -E 's/^"path":"(.*)"$/\1/')"
  if [ -n "$rec" ]; then
    rdir="$(cd "${rec%/*}" 2>/dev/null && pwd -P)"; sdir="$(cd "$state" 2>/dev/null && pwd -P)"
    if [ -n "$rdir" ] && [ "$rdir" = "$sdir" ]; then
      [ "${rec##*/}" = previous.kept ] && has_path "$kept" && { echo "$kept"; return; }
      [ "${rec##*/}" = previous.app ] && has_path "$legacy" && { echo "$legacy"; return; }
    fi
  fi
  if has_path "$kept" && has_path "$legacy"; then
    [ "$(build_of "$legacy")" -gt "$(build_of "$kept")" ] && { echo "$legacy"; return; }
    echo "$kept"; return
  fi
  has_path "$kept" && { echo "$kept"; return; }
  has_path "$legacy" && echo "$legacy"
}
changed=0
selected="${4:-}"
case "$selected" in
  "$state/previous.kept"|"$state/previous.app") ;;
  *) selected="$(select_previous)" ;;
esac
refs="${5:-}"
# Drop a copy that is not the rollback source: deleted when no login item can point at it, else parked as stale.kept
# (a folder, unlaunchable; a login item's bookmark follows it there and stays "into the state dir").
drop() {
  if [ "$refs" = refs-clear ]; then
    rm -rf -- "$1"; echo "disarm: removed $1 (the rollback source is $selected)"
  else
    rm -rf -- "${state:?}/stale.kept"
    mv -- "$1" "$state/stale.kept" && echo "disarm: parked $1 as stale.kept (a login item may still point at it)"
  fi
}
for name in previous failed; do
  src="${state:?}/$name.app"; dst="${state:?}/$name.kept"
  if [ -L "$src" ]; then
    # Never ours (the finisher moves real bundles), and rollback refuses links: just drop it.
    rm -f -- "$src"; echo "disarm: removed link $src"; continue
  fi
  [ -d "$src" ] || continue
  "$lsr" -u "$src" >/dev/null 2>&1   # exit 1 also when it was never registered: not a failure signal
  if [ "$name" = previous ] && [ "$selected" != "$src" ]; then
    # The rule picks previous.kept, so this .app is never a rollback source: drop it, keep the selected copy.
    drop "$src"; changed=1; continue
  fi
  if [ "$name" = previous ] && [ -e "$dst" ]; then drop "$dst"; else rm -rf -- "$dst"; fi
  if ! mv -- "$src" "$dst"; then
    echo "disarm: could not move $src"; continue
  fi
  changed=1
  echo "disarm: $src -> $dst"
  if [ "$name" = previous ] && [ -f "$state/previous.json" ]; then
    # Record the copy under its canonical path (the old record may have been written another way).
    json="$(cat "$state/previous.json")"
    case "$json" in
      *'"path":"'*)
        pre="${json%%\"path\":\"*}"; rest="${json#*\"path\":\"}"; post="${rest#*\"}"
        printf '%s"path":"%s"%s\n' "$pre" "$(cd "$state" && pwd -P)/previous.kept" "$post" > "$state/previous.json.tmp" \
          && mv -f -- "$state/previous.json.tmp" "$state/previous.json" ;;
    esac
  fi
done
if [ "$refs" = refs-clear ] && [ -e "$state/stale.kept" ]; then
  rm -rf -- "${state:?}/stale.kept"; echo "disarm: removed stale.kept (no login item points into the state dir)"
fi
# Re-register the installed app. A failure keeps disarm.retry, so the next confirmed start runs this again even
# though no .app is left to trigger it (review F5).
if { [ "$changed" = 1 ] || [ -f "$state/disarm.retry" ]; } && [ -d "$app/Contents" ]; then
  if "$lsr" -f "$app" >/dev/null 2>&1; then
    rm -f -- "$state/disarm.retry"; echo "disarm: registered $app"
  else
    : > "$state/disarm.retry"; echo "disarm: lsregister -f failed for $app, retry on the next start"
  fi
fi
exit 0
)DISARM";

QString logDir()
{
    return QDir::homePath() + QStringLiteral("/Library/Logs/Tribe VPN");
}

} // namespace

LaunchGuard &LaunchGuard::instance()
{
    static LaunchGuard g;
    return g;
}

LaunchGuard::LaunchGuard(QObject *parent) : QObject(parent) {}

bool LaunchGuard::isSupported()
{
#ifdef AVPN_LAUNCHGUARD_IMPL
    return true;
#else
    return false;
#endif
}

QString LaunchGuard::defaultStateDir()
{
    return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)
           + QStringLiteral("/update");
}

QString LaunchGuard::installedAppPath()
{
#ifdef AVPN_LAUNCHGUARD_IMPL
    const QDir executableDir(QCoreApplication::applicationDirPath());
    const QString appPath = QDir::cleanPath(executableDir.absoluteFilePath(QStringLiteral("../..")));
    if (appPath.endsWith(QLatin1String(".app"))
        && QFileInfo::exists(appPath + QStringLiteral("/Contents/Info.plist")))
        return appPath;
#endif
    return {};
}

QString LaunchGuard::rollbackScriptPath() const
{
    return m_stateDir + QStringLiteral("/rollback.sh");
}

bool LaunchGuard::writeRollbackScript(const QString &stateDir)
{
    if (stateDir.isEmpty() || !QDir().mkpath(stateDir))
        return false;
    QSaveFile f(stateDir + QStringLiteral("/rollback.sh"));
    if (!f.open(QIODevice::WriteOnly))
        return false;
    f.write(kRollbackScript);
    f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    return f.commit();
}

bool LaunchGuard::writeDisarmScript(const QString &stateDir)
{
    if (stateDir.isEmpty() || !QDir().mkpath(stateDir))
        return false;
    QSaveFile f(stateDir + QStringLiteral("/disarm.sh"));
    if (!f.open(QIODevice::WriteOnly))
        return false;
    f.write(kDisarmScript);
    f.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    return f.commit();
}

void LaunchGuard::disarmKeptCopies()
{
#ifdef AVPN_LAUNCHGUARD_IMPL
    const bool parentWritable = QFileInfo(QFileInfo(m_appPath).absolutePath()).isWritable();
    if (!launchguard::shouldDisarmKeptCopies(m_appPath, m_stateDir, m_installedPath, launchrefs::selfIsReleaseSigned(),
                                             parentWritable))
        return;
    // Dock tiles and login items first: they match the kept copy under either name.
    const launchrefs::HealResult refs = launchrefs::heal(m_stateDir.toStdString(), m_appPath.toStdString());
    if (refs.dockRepointed || refs.dockRemoved || refs.loginItemsRepointed)
        qWarning() << "[launchguard] references to the kept copy healed: dock tiles repointed" << refs.dockRepointed
                   << "removed" << refs.dockRemoved << "login items" << refs.loginItemsRepointed
                   << "dock restarted" << refs.dockRestarted;
    bool legacy = false;
    for (const QString &name : { QStringLiteral("previous"), QStringLiteral("failed") }) {
        const QFileInfo fi(launchguard::legacyKeptPath(m_stateDir, name));
        legacy = legacy || fi.exists() || fi.isSymLink();
    }
    const bool retry = QFileInfo::exists(m_stateDir + QStringLiteral("/disarm.retry"));
    const bool refsClear = !refs.loginItemsIntoState;
    const bool staleParked = QFileInfo::exists(m_stateDir + QStringLiteral("/stale.kept"));
    if ((!legacy && !retry && !(staleParked && refsClear)) || !writeDisarmScript(m_stateDir))
        return;
    QProcess proc;
    proc.setProgram(QStringLiteral("/bin/bash"));
    // LaunchGuard is the one decider of the rollback copy (review F1): disarm keeps exactly this one.
    proc.setArguments({ m_stateDir + QStringLiteral("/disarm.sh"), m_stateDir, m_appPath, logDir(),
                        launchguard::selectPreviousCopyOnDisk(m_stateDir),
                        refsClear ? QStringLiteral("refs-clear") : QStringLiteral("refs-open") });
    proc.setStandardInputFile(QProcess::nullDevice());
    proc.setStandardOutputFile(QProcess::nullDevice());
    proc.setStandardErrorFile(QProcess::nullDevice());
    qint64 pid = 0;
    const bool ok = proc.startDetached(&pid);
    qWarning() << "[launchguard] kept copies left as .app - disarm spawned:" << ok << "pid" << pid;
#endif
}

bool LaunchGuard::startNeedsRollback(const QString &stateDir, const QString &appVersion,
                                     const QString &appPath)
{
#ifdef AVPN_LAUNCHGUARD_IMPL
    const QString pendingPath = stateDir + QStringLiteral("/pending.json");
    QFile pf(pendingPath);
    if (!pf.exists() || !pf.open(QIODevice::ReadOnly))
        return false;
    const launchguard::Pending p = launchguard::parsePending(pf.readAll());
    pf.close();
    const launchguard::StartDecision d = launchguard::decideOnStart(p, appVersion, appPath);
    if (d.clearPending) {
        QFile::remove(pendingPath);
        return false;
    }
    if (d.verdict == launchguard::StartVerdict::NotPending)
        return false;
    QSaveFile out(pendingPath);
    if (out.open(QIODevice::WriteOnly)) {
        out.write(launchguard::serializePending(d.pending));
        out.commit();
    }
    if (d.verdict == launchguard::StartVerdict::Rollback) {
        qWarning() << "[launchguard] version" << appVersion << "started" << d.pending.attempts
                   << "times without confirming — rolling back";
        const QString prev = launchguard::selectPreviousCopyOnDisk(stateDir);
        return !prev.isEmpty() && QFileInfo::exists(prev + QStringLiteral("/Contents"));
    }
    return false;
#else
    Q_UNUSED(stateDir)
    Q_UNUSED(appVersion)
    Q_UNUSED(appPath)
    return false;
#endif
}

bool LaunchGuard::spawnRollback(const QString &stateDir, const QString &appPath, const QString &reason,
                                qint64 parentPid)
{
#ifdef AVPN_LAUNCHGUARD_IMPL
    if (appPath.isEmpty() || !writeRollbackScript(stateDir))
        return false;
    const QString script = stateDir + QStringLiteral("/rollback.sh");
    QProcess proc;
    proc.setProgram(QStringLiteral("/bin/bash"));
    proc.setArguments({ script, appPath, stateDir, reason, QString::number(parentPid),
                        QString::fromLatin1(kTeamId), QString::fromLatin1(kBundleId), logDir(),
                        launchguard::selectPreviousCopyOnDisk(stateDir) }); // the one decider (review F1)
    proc.setStandardInputFile(QProcess::nullDevice());
    proc.setStandardOutputFile(QProcess::nullDevice());
    proc.setStandardErrorFile(QProcess::nullDevice());
    qint64 pid = 0;
    const bool ok = proc.startDetached(&pid);
    qInfo() << "[launchguard] rollback spawned:" << ok << "pid" << pid << "reason" << reason;
    return ok;
#else
    Q_UNUSED(stateDir)
    Q_UNUSED(appPath)
    Q_UNUSED(reason)
    Q_UNUSED(parentPid)
    return false;
#endif
}

void LaunchGuard::install(const QString &stateDir, const QString &appVersion, const QString &appPath)
{
    m_stateDir = stateDir;
    m_appVersion = appVersion;
    m_appPath = appPath;
    if (!isSupported() || stateDir.isEmpty())
        return;
    if (!writeRollbackScript(stateDir))
        qWarning() << "[launchguard] cannot write rollback script into" << stateDir;
    readPrevious();
    // Старая failed.app (диагностика прошлого отката) живёт до следующего обновления — её
    // чистит финишер SelfUpdate; здесь ничего не удаляем.
}

QString LaunchGuard::bundleVersion(const QString &appPath)
{
#ifdef AVPN_LAUNCHGUARD_IMPL
    const QString plist = appPath + QStringLiteral("/Contents/Info.plist");
    if (appPath.isEmpty() || !QFileInfo::exists(plist))
        return {};
    const QSettings info(plist, QSettings::NativeFormat);
    if (info.value(QStringLiteral("CFBundleIdentifier")).toString() != QLatin1String(kBundleId))
        return {};
    return info.value(QStringLiteral("CFBundleShortVersionString")).toString();
#else
    Q_UNUSED(appPath)
    return {};
#endif
}

void LaunchGuard::readPrevious()
{
    m_previousVersion.clear();
    m_previousPath.clear();
    m_installedPath.clear();
    QFile f(m_stateDir + QStringLiteral("/previous.json"));
    if (!f.open(QIODevice::ReadOnly))
        return;
    const QJsonObject o = QJsonDocument::fromJson(f.readAll()).object();
    const QString recorded = o.value(QStringLiteral("path")).toString();
    const QString ver = o.value(QStringLiteral("version")).toString();
    m_installedPath = o.value(QStringLiteral("installed")).toString(); // absent before the 11.12.2026 fix
    if (recorded.isEmpty() || ver.isEmpty())
        return;
    // previous.kept (151+) or previous.app (older finisher), by the one rule rollback.sh uses too.
    const QString path = launchguard::selectPreviousCopyOnDisk(m_stateDir);
    if (!path.isEmpty() && QFileInfo::exists(path + QStringLiteral("/Contents/Info.plist"))) {
        m_previousPath = path;
        m_previousVersion = ver;
    }
}

void LaunchGuard::onMainWindowCreated()
{
    if (m_windowCreated)
        return;
    m_windowCreated = true;
    m_windowClock.start();
    QTimer::singleShot(m_configApplied ? launchguard::kConfirmMinAfterWindowMs : launchguard::kConfirmAfterMs,
                       this, [this] { confirm(); });
}

// Вызывается только на СВЕЖИЙ (сетевой) конфиг: LKG-кеш применяется синхронно ещё в
// конструкторе и подтверждал версию в момент создания окна (ревью 2026-09-22).
void LaunchGuard::onConfigApplied()
{
    if (m_configApplied)
        return;
    m_configApplied = true;
    if (!m_windowCreated)
        return; // окно ещё не создано — onMainWindowCreated выберет короткий срок
    const qint64 left = launchguard::kConfirmMinAfterWindowMs - m_windowClock.elapsed();
    QTimer::singleShot(int(qMax<qint64>(0, left)), this, [this] { confirm(); });
}

void LaunchGuard::confirm()
{
    if (m_confirmed)
        return;
    m_confirmed = true;
    if (!isSupported() || m_stateDir.isEmpty())
        return;
    const QString pendingPath = m_stateDir + QStringLiteral("/pending.json");
    if (QFile::exists(pendingPath)) {
        QFile marker(m_stateDir + QStringLiteral("/confirmed"));
        if (marker.open(QIODevice::WriteOnly))
            marker.write(m_appVersion.toUtf8() + '\n');
        QFile::remove(pendingPath);
        qInfo() << "[launchguard] version" << m_appVersion << "confirmed alive";
    }
    // Only now: before "alive" the kept copy is the rollback source and must stay exactly where rollback.sh of
    // the finisher that installed us looks for it.
    disarmKeptCopies();
    emit confirmed();
}

launchguard::RollbackReport LaunchGuard::takeRollbackReport()
{
    launchguard::RollbackReport r;
    if (m_stateDir.isEmpty())
        return r;
    const QString path = m_stateDir + QStringLiteral("/rollback.json");
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return r;
    r = launchguard::parseRollbackReport(f.readAll());
    f.close();
    QFile::remove(path);
    return r;
}

bool LaunchGuard::rollbackToPrevious(const QString &reason)
{
    if (!isSupported() || !hasPrevious() || m_appPath.isEmpty())
        return false;
    return spawnRollback(m_stateDir, m_appPath, reason, QCoreApplication::applicationPid());
}

} // namespace avpn
