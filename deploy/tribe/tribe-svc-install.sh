#!/bin/bash
# tribe-svc-install.sh — ВШИВАЕТСЯ в TribeVPN.app/Contents/Resources/. Запускается приложением
# через osascript «with administrator privileges» (один системный промпт пароля, без терминала).
# Распаковывает payload-tarball (аргумент $1: tribe-svc.tar.gz с Tribe-service + amneziawg-go +
# tun2socks (с 5.1.108, рантайм Xray) + geoip.dat/geosite.dat/geo.sha256 (upstream nodes, cut geo pair) +
# Frameworks(вшитый Qt) + pf, бинари подписаны Developer ID+runtime) в
# /Library/PrivilegedHelperTools/TribeVPN, пишет LaunchDaemon + bootstrap.
# Payload — tarball-РЕСУРС (а не loose-файлы в бандле): не ломает подпись app, нотаризация внутрь
# tar не лезет. НЕ трогает официальную Amnezia (имена: Tribe-service / tribevpn / анкор tribe).
set -uo pipefail
# AuthorizationExecuteWithPrivileges запускает нас с ПУСТЫМ PATH → bare-команды (tar/mktemp/cp/
# chown/launchctl/dscl в /usr/bin,/usr/sbin,/bin) не находятся. Задаём PATH явно. Лог — для диагностики.
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"
# AVPN (release 148): a run as a normal user is the test mode only (deploy/tribe/tests/tribe_svc_install_check.sh):
# every system path lives under TRIBE_SVC_TEST_ROOT and the fakes of TRIBE_SVC_TEST_BIN (launchctl, chown, dscl,
# pkill) come first, and the waits may be shortened. As root (the app's `do shell script ... with administrator
# privileges`) none of these is read.
R=""
WAIT_DAEMON_S=15 # launchd holds the job running with a stable pid
WAIT_ANSWER_S=10 # then the new instance says ready
if [ "$(id -u)" != 0 ]; then
  R="${TRIBE_SVC_TEST_ROOT:?not root: the installer needs administrator rights (test mode: TRIBE_SVC_TEST_ROOT)}"
  export PATH="${TRIBE_SVC_TEST_BIN:?test mode: TRIBE_SVC_TEST_BIN}:$PATH"
  WAIT_DAEMON_S="${TRIBE_SVC_TEST_WAIT_S:-$WAIT_DAEMON_S}"
  WAIT_ANSWER_S="${TRIBE_SVC_TEST_WAIT_S:-$WAIT_ANSWER_S}"
fi
OWNER_UID="$(id -u)" # root (the test mode: its own user) - the only owner trusted in the state directory

# AVPN (release 148): the service's state directory (client/core/serviceEngine/MacServiceDiag.h). The installer's own
# record (install-state) and log (install.log), the service's start record (service-start) and its ready probe
# (ready.sock) live here, readable by the app without root; the service's journals (scan/: the Scanner's and an Xray
# session's route records) too. Made root:wheel 755 here, so a service never meets a missing or foreign-owned
# directory; the service never needs it to start.
# Review F4 (release 148): root writes here, so nothing in the way is ever followed. A symlink, a non-directory or a
# directory owned by anyone else where a directory of ours belongs is set aside (renamed, never followed, never
# deleted) and a fresh root:wheel 755 directory made; the log must be our own regular file with one link (a symlink or a
# hard link planted there is set aside the same way). The parent (/Library/Application Support) is root's alone, so
# nothing can be swapped in between the check and the write. The app reads these files read-only and only when they
# pass the same checks (MacServiceDiag.h readMacServiceOwnFile).
STATE_DIR="$R/Library/Application Support/TribeVPN"
INSTALL_STATE="$STATE_DIR/install-state"
START_RECORD="$STATE_DIR/service-start"
LOG="$STATE_DIR/install.log"
PROBE="$STATE_DIR/ready.sock" # MacServiceDiag.h kMacServiceReadyProbe: the new instance's ready probe (root only)
set_aside() { mv -f "$1" "$1.refused.$(date +%s).$$" 2>/dev/null; }
own_dir() { # path - our own directory or a failure; never follows what was there
  if [ -L "$1" ] || { [ -e "$1" ] && { [ ! -d "$1" ] || [ "$(stat -f %u "$1")" != "$OWNER_UID" ]; }; }; then
    set_aside "$1" || return 1
  fi
  mkdir -p "$1" 2>/dev/null || return 1
  chown root:wheel "$1" 2>/dev/null
  chmod 755 "$1" || return 1
  [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -f %u "$1")" = "$OWNER_UID" ]
}
own_log() { # the log: our own regular file with one link, 0644, kept under 512 KiB
  if [ -L "$LOG" ] || { [ -e "$LOG" ] && { [ ! -f "$LOG" ] || [ "$(stat -f '%u %l' "$LOG")" != "$OWNER_UID 1" ]; }; }; then
    set_aside "$LOG" || return 1
  fi
  if [ -f "$LOG" ] && [ "$(stat -f %z "$LOG")" -gt 524288 ]; then mv -f "$LOG" "$LOG.1" || return 1; fi
  ( umask 022 && : >> "$LOG" ) && chmod 644 "$LOG" && [ -f "$LOG" ] && [ ! -L "$LOG" ]
}
if ! own_dir "$STATE_DIR" || ! own_dir "$STATE_DIR/scan" || ! own_log; then
  echo "ОШИБКА: каталог состояния службы не наш и не может быть создан: $STATE_DIR"
  exit 1
fi
exec > >(tee -a "$LOG") 2>&1
echo "=== tribe-svc-install $(date) PATH=$PATH ==="

TARBALL="${1:?укажи путь к tribe-svc.tar.gz}"
[ -f "$TARBALL" ] || { echo "нет tarball: $TARBALL"; exit 1; }
SRC="$(mktemp -d)"; trap 'rm -rf "${SRC:?}"' EXIT
tar xzf "$TARBALL" -C "$SRC" || { echo "распаковка не удалась"; exit 1; }

LABEL="Tribe-service"; GROUP="tribevpn"
DEST="$R/Library/PrivilegedHelperTools/TribeVPN"
PLIST="$R/Library/LaunchDaemons/${LABEL}.plist"

[ -x "$SRC/Tribe-service" ] || { echo "нет Tribe-service в tarball"; exit 1; }
[ -x "$SRC/amneziawg-go" ]  || { echo "нет amneziawg-go в tarball"; exit 1; }
[ -x "$SRC/tun2socks" ]     || { echo "нет tun2socks в tarball"; exit 1; }
[ -d "$SRC/Frameworks" ]    || { echo "нет Frameworks в tarball"; exit 1; }
# AVPN (upstream nodes): the cut geo pair, verified BEFORE the running service is touched (the core
# reads it next to Tribe-service; a bad pair must not replace a working service).
[ -f "$SRC/geoip.dat" ] && [ -f "$SRC/geosite.dat" ] && [ -f "$SRC/geo.sha256" ] \
  || { echo "нет geoip.dat/geosite.dat/geo.sha256 в tarball"; exit 1; }
( cd "$SRC" && shasum -a 256 -c geo.sha256 ) || { echo "geo-файлы в tarball не совпадают с geo.sha256"; exit 1; }

# AVPN (release 148, device 205 09.12.2026): the install is a transaction with its proof at the end. From the moment
# the old service is stopped until the new one has answered "ready" (its ready probe, the same pid as launchd's) the
# installed marker VERSION reads "pending": an install cut short at any point (the app killed, the Mac asleep, a
# refused bootstrap, a service that does not start or does not listen) leaves a state the app reads as «нужно
# починить» (MacServiceDiag.h macServiceMarkerKind -> DebugSnapshot.h macServicePlan repairDue), never "installed,
# current, stopped" - from which the app had no way out but a restart of the Mac. The bundled marker is written LAST.
record_state() { # stage [detail] - the installer's record for the app (key=value, MacServiceDiag.h parseMacServiceState)
  local tmp="$INSTALL_STATE.new.$$"
  mkdir -p "$STATE_DIR" 2>/dev/null || return 0
  { echo "stage=$1"; echo "time=$(date +%s)"; echo "version=$NEW_VERSION"
    if [ -n "${2:-}" ]; then echo "detail=$(printf '%s' "$2" | tr '\n\r\t' '   ' | cut -c1-300)"; fi; } > "$tmp" 2>/dev/null \
    && chmod 644 "$tmp" && mv -f "$tmp" "$INSTALL_STATE" || rm -f "$tmp"
  return 0
}
write_marker() { # the installed marker, tmp + mv (never a half-written VERSION)
  local tmp="$DEST/VERSION.new.$$"
  printf '%s\n' "$1" > "$tmp" && chmod 644 "$tmp" && mv -f "$tmp" "$DEST/VERSION" || { rm -f "$tmp"; return 1; }
}
# AVPN: маркер версии демона (хэш бинарей) — приложение сверяет и переустанавливает при отличии
# (иначе апдейт логики демона не доезжал бы до юзеров с уже установленным демоном). Нет файла в
# tarball (старая сборка) → метка "legacy", чтобы след. апдейт всё равно триггернул замену.
NEW_VERSION=""
[ -f "$SRC/VERSION" ] && NEW_VERSION="$(tr -d '[:space:]' < "$SRC/VERSION")"
[ -n "$NEW_VERSION" ] && [ "$NEW_VERSION" != pending ] || NEW_VERSION="legacy"

mkdir -p "$DEST" || { echo "не удалось создать каталоги службы"; exit 1; }
write_marker pending || { echo "не удалось записать маркер pending"; exit 1; }
record_state replacing

# AVPN (инцидент 5.1.92, 2026-09-25): замена бинарей поверх РАБОТАЮЩЕГО демона через `cp -f` пишет
# в тот же файл (тот же inode) — ядро держит закэшированную подпись старой версии, и каждый новый
# запуск убивается «SIGKILL (Code Signature Invalid)» до перезагрузки (демон в крэш-лупе, VPN не
# поднимается). Поэтому: 1) сначала останавливаем демон и его amneziawg-go, 2) кладём файлы через
# временное имя + mv (новый inode — ядро читает подпись заново).
launchctl bootout "system/${LABEL}" 2>/dev/null || launchctl bootout system "$PLIST" 2>/dev/null || true
pkill -f "$DEST/amneziawg-go" 2>/dev/null || true
pkill -f "$DEST/tun2socks" 2>/dev/null || true
replace_file() {
  local src="$1" dst="$2" tmp="$2.new.$$"
  cp -p "$src" "$tmp" && mv -f "$tmp" "$dst" || { rm -f "$tmp"; echo "замена $dst не удалась"; record_state replace_failed "$dst"; exit 7; }
}
replace_file "$SRC/Tribe-service" "$DEST/Tribe-service"
replace_file "$SRC/amneziawg-go"  "$DEST/amneziawg-go"
replace_file "$SRC/tun2socks"     "$DEST/tun2socks"
# Geo data: same tmp + mv discipline (new inode; a reader never sees a half-written file).
replace_file "$SRC/geoip.dat"     "$DEST/geoip.dat"
replace_file "$SRC/geosite.dat"   "$DEST/geosite.dat"
rm -rf "${DEST:?}/Frameworks.new"; cp -aR "$SRC/Frameworks" "$DEST/Frameworks.new" \
  && rm -rf "${DEST:?}/Frameworks" && mv "$DEST/Frameworks.new" "$DEST/Frameworks" \
  || { echo "замена Frameworks не удалась"; record_state replace_failed Frameworks; exit 7; }
mkdir -p "$DEST/pf"; cp -f "$SRC/pf/"*.conf "$DEST/pf/" 2>/dev/null || true
chown -R root:wheel "$DEST"
chmod 755 "$DEST" "$DEST/Tribe-service" "$DEST/amneziawg-go" "$DEST/tun2socks"
chmod 644 "$DEST/geoip.dat" "$DEST/geosite.dat" "$DEST/VERSION"
xattr -cr "$DEST" 2>/dev/null || true

# Группа для xray-фильтрации (своя, не amnvpn).
if ! dscl . -read "/Groups/$GROUP" >/dev/null 2>&1; then
  gid=$(dscl . -list /Groups PrimaryGroupID 2>/dev/null | awk '{print $2}' | sort -n | awk '$1>=500{g=$1} END{print (g?g+1:501)}')
  dscl . -create "/Groups/$GROUP"
  dscl . -create "/Groups/$GROUP" PrimaryGroupID "$gid"
  dscl . -create "/Groups/$GROUP" RealName "Tribe VPN Service Group"
fi

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>${LABEL}</string>
    <key>ProgramArguments</key>
    <array><string>${DEST}/${LABEL}</string></array>
    <key>KeepAlive</key><true/>
    <key>RunAtLoad</key><true/>
    <key>GroupName</key><string>${GROUP}</string>
</dict>
</plist>
EOF
chown root:wheel "$PLIST"; chmod 644 "$PLIST"

# AVPN (release 148): enable BEFORE bootstrap (a job disabled in launchd's overrides refuses the bootstrap; the old
# order enabled it only after a bootstrap that had already failed). The bootstrap is retried: right after a bootout
# launchd may still be tearing the old job down and refuse once ("Bootstrap failed: 5: Input/output error").
# Every failure from here on has its own exit status (3 bootstrap, 4 not started, 5 no answer, 6 marker) - the app
# names it «служба установлена, но не запустилась», never «нет прав администратора» (MacServiceInstaller.mm) - and
# its reason in the installer's record; the marker stays "pending", so the app offers the repair.
launchctl enable "system/${LABEL}" 2>/dev/null || true
rm -f "$START_RECORD" "$PROBE" # a record or probe of the previous instance never proves the new one
boot_err=""
for attempt in 1 2 3; do
  launchctl bootout system "$PLIST" 2>/dev/null || true
  if boot_err="$(launchctl bootstrap system "$PLIST" 2>&1)"; then
    boot_err=""
    break
  fi
  [ -n "$boot_err" ] || boot_err="bootstrap failed"
  echo "bootstrap (попытка $attempt) не прошёл: $boot_err"
  sleep 1
done
if [ -n "$boot_err" ]; then
  echo "ОШИБКА: bootstrap не прошёл — служба не загружена в launchd"
  record_state bootstrap_failed "$boot_err"
  exit 3
fi
# AVPN 5.1.109: bootstrap уже запускает демон (RunAtLoad). Прежний `kickstart -k` УБИВАЛ этот свежий
# экземпляр (SIGTERM через ~16 мс), launchd откладывал повторный запуск на 10 с (throttle), а
# приложение после установщика ждёт демона ~5 с → «Служба VPN установлена, но не запустилась» на
# обновлении службы (системный журнал 2026-11-10 17:21:52 UTC). kickstart без -k запускает службу,
# только если она не запущена. Затем ждём (с потолком 15 с), пока launchd держит службу в state =
# running с тем же pid секундой позже; приложение следом проверяет процесс (macServiceRunning).
launchctl kickstart "system/${LABEL}" 2>/dev/null || true
# pid и state берём у launchd (а не pgrep -x): если bootout вернулся раньше, чем старый процесс
# вышел, pgrep посчитал бы старый экземпляр новым. Секундой позже pid обязан быть тем же.
daemon_pid() {
  launchctl print "system/${LABEL}" 2>/dev/null \
    | awk '$1=="state" && s=="" {s=$3} $1=="pid" && p=="" {p=$3} END {if (s=="running" && p!="") print p}' || true
}
DAEMON_PID=""
wait_daemon() {
  local deadline=$((SECONDS + WAIT_DAEMON_S)) pid
  while [ "$SECONDS" -lt "$deadline" ]; do
    pid="$(daemon_pid)"
    if [ -n "$pid" ]; then
      sleep 1
      [ "$(daemon_pid)" = "$pid" ] && { DAEMON_PID="$pid"; echo "Tribe-service запущен (pid $pid)."; return 0; }
    else
      sleep 0.5
    fi
  done
  return 1
}
# AVPN (release 148, review F1): "answered" = a round trip to the new instance - the request "ready?" over its ready
# probe (a root-only socket in the state directory) and the answer "ready pid=<launchd's pid>". The service serves the
# probe only after its IPC socket listens AND its daemon initialised (service/server/localserver.cpp); a file is never
# the proof: neither a socket path (the real service listens before its daemon init can fail) nor a "ready" record.
# The start record still ends the wait at once when that pid says why it gave up (listen_failed, daemon_init_failed).
START_STAGE=""; START_DETAIL=""
read_start() {
  START_STAGE=""; START_DETAIL=""
  [ -f "$START_RECORD" ] || return 1
  [ "$(sed -n 's/^pid=//p' "$START_RECORD" | head -1)" = "$DAEMON_PID" ] || return 1
  START_STAGE="$(sed -n 's/^stage=//p' "$START_RECORD" | head -1)"
  START_DETAIL="$(sed -n 's/^detail=//p' "$START_RECORD" | head -1)"
  return 0
}
PROBE_REPLY=""
probe_ready() { # one round trip; 0 = the instance launchd runs answered ready
  PROBE_REPLY=""
  [ -S "$PROBE" ] || return 1
  PROBE_REPLY="$(printf 'ready?\n' | nc -w 2 -U "$PROBE" 2>/dev/null | head -1 | tr -d '\r')"
  [ "$PROBE_REPLY" = "ready pid=$DAEMON_PID" ]
}
wait_answer() {
  local deadline=$((SECONDS + WAIT_ANSWER_S))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if read_start; then
      case "$START_STAGE" in
        listen_failed|daemon_init_failed) return 1 ;;
      esac
    fi
    probe_ready && return 0
    sleep 0.5
  done
  return 1
}
if ! wait_daemon; then
  echo "ОШИБКА: Tribe-service не запустился за 15 с после bootstrap — состояние launchd ниже"
  st="$(launchctl print "system/${LABEL}" 2>&1 | head -40)"
  printf '%s\n' "$st"
  record_state not_started "$(printf '%s\n' "$st" | grep -E 'state = |runs = |last exit code = |last terminating signal = ' | head -4)"
  exit 4
fi
if ! wait_answer; then
  echo "ОШИБКА: Tribe-service (pid $DAEMON_PID) запущен, но не ответил на проверку готовности: ${START_STAGE:-нет записи} ${START_DETAIL} ${PROBE_REPLY:+ответ: $PROBE_REPLY}"
  record_state no_answer "${START_STAGE:-no_start_record} ${START_DETAIL} probe=${PROBE_REPLY:-none}"
  exit 5
fi
write_marker "$NEW_VERSION" || { echo "ОШИБКА: не удалось записать VERSION"; record_state marker_failed; exit 6; }
record_state ok
echo "Tribe-service установлен (pid $DAEMON_PID, $NEW_VERSION)."
exit 0
