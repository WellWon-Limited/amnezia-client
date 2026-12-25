#!/bin/bash
# AVPN (round mac-E2): the service is a part of the app - an INCOMPATIBLE service (its IPC contract differs from this
# app's: the replica's SignatureMismatch) must be replaced before any connect. Guards the production wiring of the
# decision that facade_policy_check tests (DebugSnapshot.h macServicePlan / macServiceStepAfterAnswer):
#   C1 the fact comes from the replica (IpcClient::interfaceIncompatible reads QRemoteObjectReplica::SignatureMismatch),
#      never from a version string;
#   C2 Connect (guardedStart) and the Scanner's tap pass that fact into macServicePlan; the step after the dialog is
#      macServiceStepAfterAnswer and the dialog gets the required wording;
#   C3 a replica that met a mismatched service never recovers in place: an install that cured an incompatible service
#      restarts the app (the self-update restart path) and the person's request crosses it as one one-shot record;
#   C4 the kill switch lease is not sent while incompatible (it can only fail) and is logged once.
#   C5 (release 148, device 205) installed + current + not running is repaired, never waited on in a loop: the worker's
#      wait reports whether the service runs, Connect and the Scanner pass the installer's "pending" marker into
#      macServicePlan and take the step after the worker from macServiceAfterWorker (a wait that found nothing ->
#      the repair dialog -> the bundled installer); the installer's exit statuses are honest lines; the reason is
#      logged and in the reports; the service writes its start record after it listens.
#   C6 (release 148 review): F1 the service serves its ready probe (root-only, the installer's round trip) only after
#      its daemon initialised, and the installer, the service and the app name the same probe and log; F2 a declined
#      repair or a failed installer of the Scanner's step ends a Connect that waited for it (the tested decision),
#      never resumes it into another wait and prompt; F3 both finishes decide on the service checked at decision time;
#      F4 the app reads the installer's log and records only through the owner check, never a plain QFile.
#   C7 (release 149, a slow first start) "pending" while the service is still starting is waited for, never repaired:
#      Connect, the Scanner's tap and its button read the marker and the start phase together (macServicePendingNow)
#      into macServicePlan / macServiceActionName; the worker's wait is the tested step (macServiceWaitStep); both
#      finishes proceed on macServiceSettled (runs, marker not "pending"); the repair is offered at most once per tap
#      (MacServiceRepairLatch through takeServiceRepairOffer, the tap counted in noteUserStart and the Scanner's tap);
#      the service heals "pending" at its first ready - after its ready probe listens, before its "ready" record.
#   C8 (release 149 review) F1 the heal and the "ready" record wait for the service's own ready round trip through its
#      event loop (MacServiceSelfProbe.h), never right after the probe listens; F2 a job loaded with no pid yet is
#      Starting while the installer's record is within the window (the app reads that record into the phase); F3 the
#      install's token: the installer writes "pending:<token>" and the same token into VERSION.staged, the service
#      reads the staged token at its start and heals only over it (compare-and-swap), the app reads "pending:<token>"
#      as pending.
#   C9 (25.12.2026, the night of three dialogs; behaviour: service_facade_sim.h, service_logs_watch_check.cpp): the step
#      is taken before a dialog opens; the answer of every one of the four dialogs goes through one function
#      (judgeServiceAnswer: the facts after it into macServiceStepAfterAnswer) before an installer runs, and Connect
#      never goes on into the attempt from under a dialog; one
#      worker; only noteUserStart says "a person's Connect", every end of it is in place, and only a declined dialog
#      records a decline; the service's logging state is sent by the one watch of the connection.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
ENG="$ROOT/client/core/serviceEngine/AvpnEngineQml.cpp"
IPC="$ROOT/client/core/utils/ipcClient.cpp"
MSI="$ROOT/client/core/serviceEngine/MacServiceInstaller.mm"
fail=0
bad() { echo "FAIL: $*"; fail=1; }
body() { awk -v sig="$2" 'index($0, sig) == 1 { on = 1 } on { print } on && /^}$/ { exit }' "$1"; }
has() { printf '%s\n' "$1" | grep -qF -- "$2"; }
# C1
inc="$(body "$IPC" 'bool IpcClient::interfaceIncompatible()')"
has "$inc" 'rep->state() == QRemoteObjectReplica::SignatureMismatch' || bad "C1: the incompatibility is not the replica's own state"
if printf '%s\n' "$inc" | grep -qiE 'version|marker'; then bad "C1: the incompatibility compares versions"; fi
# C2
gs="$(body "$ENG" 'void AvpnEngineQml::guardedStart()')"
pnow="$(body "$ENG" 'static avpn::MacServicePlan macServicePlanNow(bool upgradeDeclined, const avpn::MacServicePendingState &pend, int waits)')"
has "$pnow" 'avpn::macServiceInstalled(), avpn::macServiceRunning(), avpn::macServiceOutdated(), upgradeDeclined,' \
  && has "$pnow" 'IpcClient::interfaceIncompatible(), pend.repairDue, pend.starting, waits);' \
  && has "$gs" 'const avpn::MacServicePlan plan = macServicePlanNow(m_svcUpgradeDeclined || !personStart, pend, /*waits=*/0);' || bad "C2: Connect does not pass the replica's fact into macServicePlan"
has "$gs" 'avpn::macInstallServiceConfirm(&cerr, plan.required, plan.repair);' || bad "C2: the dialog is not worded as required for an incompatible service"
has "$gs" 'judgeServiceAnswer(ServiceAsker::Connect, plan, accepted, /*waits=*/0).step;' || bad "C2: the step after the dialog is not the tested decision"
grep -qF 'IpcClient::interfaceIncompatible(), repairDue, pend.starting); // round mac-E2' "$ENG" || bad "C2: the Scanner's tap does not pass the fact"
grep -qF 'Без обновления службы VPN подключиться нельзя' "$MSI" || bad "C2: no honest line for a declined required update"
# C3 (round mac-E3): no re-acquire in place (it never recovers); an install that cured an incompatible service restarts
# the app through the self-update restart path, and the person's request crosses it as the one-shot record
if grep -qF 'refreshIfMismatched' "$IPC" "$ENG" "$ROOT/client/core/utils/ipcClient.h"; then bad "C3: the replica is still re-acquired in place"; fi
gs2="$(body "$ENG" 'void AvpnEngineQml::guardedStart()')"
has "$gs2" 'm_svcInstallCuredIncompatible = needInstall && plan.required;' || bad "C3: the start does not remember that the install cures an incompatible service"
fs="$(body "$ENG" 'void AvpnEngineQml::finishSvcInstall(bool ok, const QString &err, bool ranInstaller, int waits)')"
has "$fs" 'if (avpn::restartAfterServiceInstall(ok, curedIncompatible)) {' && has "$fs" 'restartForServiceUpdate();' || bad "C3: the cured install does not restart through the tested trigger"
rs="$(body "$ENG" 'void AvpnEngineQml::restartForServiceUpdate()')"
for need in 'avpn::writeRestartConnect(st, r);' 'avpn::SelfUpdate::relaunchAfterExit(QCoreApplication::applicationPid(), app);' \
            'm_appExitKind = avpn::AppExitKind::Restart;' 'tr("Готово, перезапускаем приложение…")'; do
  has "$rs" "$need" || bad "C3: restartForServiceUpdate lacks: $need"
done
tl="$(body "$ENG" 'void AvpnEngineQml::takeRestartConnectAtLaunch()')"
has "$tl" 'avpn::takeRestartConnect(st);' && has "$tl" 'avpn::restartConnectStep(r, QDateTime::currentMSecsSinceEpoch(),' || bad "C3: the launch does not take and judge the record"
[ "$(grep -c 'takeRestartConnectAtLaunch(); }); // round mac-E3: once per launch' "$ENG")" = 1 ] || bad "C3: the record is not taken exactly once per launch"
# C4
kh="$(body "$ENG" 'void AvpnEngineQml::syncKillSwitchHold()')"
a=$(printf '%s\n' "$kh" | grep -nF 'if (IpcClient::interfaceIncompatible()) {' | head -1 | cut -d: -f1)
b=$(printf '%s\n' "$kh" | grep -nF '"syncKillSwitchHold", Qt::QueuedConnection' | head -1 | cut -d: -f1)
[ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] || bad "C4: the lease is sent over an incompatible service"
has "$kh" 'if (!m_svcIncompatibleLogged) {' || bad "C4: the paused lease is not logged once"
if printf '%s\n' "$kh" | grep -qF 'IpcClient::refresh'; then bad "C4: the paused lease still re-acquires (not quiet)"; fi
# C5 (release 148)
SVC="$ROOT/service/server/localserver.cpp"
sw="$(body "$ENG" 'void AvpnEngineQml::startSvcWorker(bool needInstall, std::function<void(bool, const QString &)> done)')"
has "$sw" 'ok = step == avpn::MacServiceWaitStep::Done;' || bad "C5: the wait for launchd does not report whether the service runs"
has "$gs" 'startSvcWorker(needInstall, [this, needInstall](bool ok, const QString &ierr) { finishSvcInstall(ok, ierr, needInstall, /*waits=*/int(!needInstall)); });' \
  || bad "C5: Connect does not tell the finish whether the installer ran"
has "$fs" 'avpn::macServiceAfterWorker(ranInstaller, ok, avpn::macServiceSettled());' || bad "C5: Connect's finish is not the tested step"
has "$fs" 'if (after == avpn::MacServiceAfterStep::OfferRepair && m_wantConnected && takeServiceRepairOffer("connect")) {' && has "$fs" 'const bool accepted = offerServiceRepair(&cerr);' \
  && has "$fs" 'finishSvcInstall(ok2, e2, /*ranInstaller=*/true, waits); });' || bad "C5: Connect does not offer the repair after a failed wait"
[ "$(printf '%s\n' "$fs" | grep -c '/\*ranInstaller=\*/false')" = 1 ] || bad "C5: a repair that loops into another wait"
fsc="$(body "$ENG" 'void AvpnEngineQml::finishScannerSvc(bool ok, const QString &err, bool ranInstaller, int waits)')"
has "$fsc" 'avpn::macServiceAfterWorker(ranInstaller, ok, avpn::macServiceSettled());' && has "$fsc" 'const bool accepted = offerServiceRepair(&cerr);' \
  && has "$fsc" 'finishScannerSvc(ok2, e2, /*ranInstaller=*/true, waits); });' || bad "C5: the Scanner's tap does not repair after a failed wait"
grep -qF 'pend.repairDue, pend.starting));' "$ENG" || bad "C5: the Scanner's button does not know the pending marker"
osr="$(body "$ENG" 'bool AvpnEngineQml::offerServiceRepair(QString *errOut)')"
has "$osr" 'avpn::macInstallServiceConfirm(errOut, /*required=*/false, /*repair=*/true);' || bad "C5: the repair dialog is not the repair wording"
amd="$(body "$ENG" 'static void attachMacServiceDiag(QJsonObject &extra)')"
has "$amd" 'extra.insert(QStringLiteral("mac_service"), avpn::macServiceDiag());' || bad "C5: the reports do not carry the service's reason"
[ "$(grep -c 'attachMacServiceDiag(extra); // release 148' "$ENG")" = 2 ] || bad "C5: the Doctor's and the check's reports do not both carry it"
be="$(body "$ENG" 'QJsonObject AvpnEngineQml::benchExtra() const')"
if printf '%s\n' "$be" | grep -qF 'macServiceDiag'; then bad "C5: benchExtra (read per probe) runs the service diagnostics"; fi
grep -qF 'else if (c >= 3 && c <= 6)' "$MSI" && grep -qF 'QStringLiteral("Служба VPN установлена, но не запустилась")' "$MSI" \
  || bad "C5: the installer's exit statuses are not mapped to an honest line"
grep -qF 'return macServiceMarkerIsPending(readTrimmed(@"/Library/PrivilegedHelperTools/TribeVPN/VERSION"));' "$MSI" \
  || bad "C5: the pending marker is not read"
grep -qF 'button returned of (display dialog \"Служба VPN приложения «Tribe VPN» установлена, но не запускается. ' "$MSI" \
  || bad "C5: no repair dialog"
ls_="$(body "$SVC" 'LocalServer::LocalServer(QObject *parent) : QObject(parent),')"
a=$(printf '%s\n' "$ls_" | grep -nF 'm_server->listen(amnezia::getIpcServiceUrl())' | head -1 | cut -d: -f1)
b=$(printf '%s\n' "$ls_" | grep -nF 'avpnSelfProbeThenReady(this);' | head -1 | cut -d: -f1)
[ -n "$a" ] && [ -n "$b" ] && [ "$b" -gt "$a" ] || bad "C5: the service's ready record is not written after it listens"
has "$ls_" 'avpnStartRecord("listen_failed", m_server->errorString());' || bad "C5: a failed listen leaves no reason"
# C6 (release 148 review)
# F2: the Scanner's finish ends a waiting Connect through the tested decision, and never resumes it unconditionally.
has "$fsc" 'const avpn::MacServicePendingConnect pending = avpn::macServicePendingConnectAfter(m_wantConnected, after);' \
  && has "$fsc" 'if (pending == avpn::MacServicePendingConnect::Cancel) {' && has "$fsc" 'm_wantConnected = false;' \
  || bad "C6/F2: a declined repair or a failed installer does not end the Connect that waited for the Scanner's step"
if printf '%s\n' "$fsc" | grep -qF 'if (m_wantConnected)'; then bad "C6/F2: the Scanner's finish still resumes a waiting Connect unconditionally"; fi
# F3: the decision takes the service's state now, on the main thread, in both finishes (the worker's poll is not it).
for b in "$fs" "$fsc"; do
  has "$b" 'avpn::macServiceAfterWorker(ranInstaller, ok, avpn::macServiceSettled());' || bad "C6/F3: a finish decides without a fresh check"
done
# F1: the ready probe - served after the daemon initialised, root-only, answering with the pid while the IPC listens.
a=$(printf '%s\n' "$ls_" | grep -nF 'if (!server.initialize()) {' | head -1 | cut -d: -f1)
b=$(printf '%s\n' "$ls_" | grep -nF 'if (avpnServeReadyProbe(this, m_server.data()))' | head -1 | cut -d: -f1)
[ -n "$a" ] && [ -n "$b" ] && [ "$b" -gt "$a" ] || bad "C6/F1: the ready probe is not served after the daemon initialised"
pr="$(body "$SVC" 'bool avpnServeReadyProbe(QObject *owner, QLocalServer *ipc)')"
has "$pr" 'probe->setSocketOptions(QLocalServer::UserAccessOption);' || bad "C6/F1: the ready probe is not root-only"
has "$pr" 'avpn::macServiceReadyReply(line, ::getpid(), ipc && ipc->isListening())' || bad "C6/F1: the probe's answer is not the tested reply"
DIAG="$ROOT/client/core/serviceEngine/MacServiceDiag.h"
INST="$ROOT/deploy/tribe/tribe-svc-install.sh"
grep -qF 'kMacServiceReadyProbe[] = "/Library/Application Support/TribeVPN/ready.sock";' "$DIAG" \
  && grep -qF 'STATE_DIR="$R/Library/Application Support/TribeVPN"' "$INST" && grep -qF 'PROBE="$STATE_DIR/ready.sock"' "$INST" \
  || bad "C6/F1: the installer and the service do not name the same ready probe"
grep -qF 'kMacServiceInstallLog[] = "/Library/Application Support/TribeVPN/install.log";' "$DIAG" && grep -qF 'LOG="$STATE_DIR/install.log"' "$INST" \
  || bad "C6/F4: the installer and the app do not name the same log in the state directory"
# F4: read only through the owner check.
md="$(body "$MSI" 'QJsonObject macServiceDiag()')"
has "$md" 'return readMacServiceOwnFile(QString::fromLatin1(path), cap, /*owner=*/0);' || bad "C6/F4: the app reads the service's files without the owner check"
if printf '%s\n' "$md" | grep -qF 'QFile f('; then bad "C6/F4: the app still opens the service's files with a plain QFile"; fi
# C7 (release 149)
has "$gs" 'const avpn::MacServicePendingState pend = avpn::macServicePendingNow();' || bad "C7: Connect does not read the start phase with the marker"
has "$gs" 'if (needInstall && plan.repair && !takeServiceRepairOffer("connect")) {' || bad "C7: Connect's repair dialog is not once per tap"
has "$sw" 'avpn::macServiceWaitStep(avpn::macServiceRunning(), pend.repairDue, pend.phase, waited.elapsed());' \
  && has "$sw" 'const avpn::MacServicePendingState pend = avpn::macServicePendingNow();' || bad "C7: the worker's wait is not the tested step"
if printf '%s\n' "$sw" | grep -qF 'i < 16 && !avpn::macServiceRunning()'; then bad "C7: the worker still waits a fixed ~5 s whatever the start phase"; fi
has "$fsc" 'if (after == avpn::MacServiceAfterStep::OfferRepair && !takeServiceRepairOffer("scanner"))' || bad "C7: the Scanner's repair offer is not once per tap"
sea="$(body "$ENG" 'void AvpnEngineQml::scannerEnsureService()')"
has "$sea" '++m_svcTapGen;' && has "$sea" 'const avpn::MacServicePendingState pend = avpn::macServicePendingNow();' || bad "C7: the Scanner's tap is not counted or does not read the start phase"
nus="$(body "$ENG" 'void AvpnEngineQml::noteUserStart()')"
has "$nus" '++m_svcTapGen;' || bad "C7: a Connect tap is not counted"
tso="$(body "$ENG" 'bool AvpnEngineQml::takeServiceRepairOffer(const char *origin)')"
has "$tso" 'if (!m_svcRepairLatch.allowed(m_svcTapGen)) {' && has "$tso" 'm_svcRepairLatch.note(m_svcTapGen);' || bad "C7: the offer is not the tested latch"
pn="$(body "$MSI" 'MacServicePendingState macServicePendingNow()')"
a=$(printf '%s\n' "$pn" | grep -nF 's.phase = startPhaseNow();' | cut -d: -f1)
b=$(printf '%s\n' "$pn" | grep -nF 's.repairDue = macServiceRepairDue(); // healed' | cut -d: -f1)
[ -n "$a" ] && [ -n "$b" ] && [ "$b" -gt "$a" ] || bad "C7: \"pending\" is not read again after the phase (a heal in between)"
ms="$(body "$MSI" 'bool macServiceSettled()')"
has "$ms" 'return macServiceRunning() && !macServiceRepairDue();' || bad "C7: settled is not \"runs and not pending\""
a=$(printf '%s\n' "$ls_" | grep -nF 'avpnNoteBinaryAtStart();' | head -1 | cut -d: -f1)
b=$(printf '%s\n' "$ls_" | grep -nF 'avpnStartRecord("starting");' | head -1 | cut -d: -f1)
[ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] || bad "C7: the service does not note its binary before anything else"
hm="$(body "$SVC" 'QString avpnHealMarker()')"
has "$hm" 'avpn::healMacServiceMarker(QString::fromLatin1(avpn::kMacServiceInstallDir), /*owner=*/0,' && has "$hm" '::getppid() == 1);' \
  || bad "C7: the service's heal is not the tested one (root's own files, launchd's child)"
grep -qF 'STAGED="$DEST/VERSION.staged"' "$INST" && grep -qF 'kMacServiceStagedName[] = "VERSION.staged";' "$DIAG" \
  && grep -qF 'kMacServiceInstallDir[] = "/Library/PrivilegedHelperTools/TribeVPN";' "$DIAG" && grep -qF 'DEST="$R/Library/PrivilegedHelperTools/TribeVPN"' "$INST" \
  || bad "C7: the installer and the service do not name the same staged marker"
grep -qF 'WAIT_READY_S=60' "$INST" && grep -qF 'kMacServiceStartWindowMs = 60000;' "$DIAG" || bad "C7: the installer's bound and the app's start window differ"
# C8 (release 149 review)
# F1: the heal only from the own round trip's verdict; the constructor never heals or records ready itself on macOS.
spr="$(body "$SVC" 'void avpnSelfProbeThenReady(QObject *owner)')"
has "$spr" 'avpn::macServiceSelfProbe(owner, QString::fromLatin1(avpn::kMacServiceReadyProbe), ::getpid(), 10000,' \
  && has "$spr" 'avpnStartRecord("ready", served ? avpnHealMarker() : detail);' || bad "C8/F1: the heal does not wait for the service's own ready round trip"
[ "$(grep -c 'avpnHealMarker()' "$SVC")" = 2 ] || bad "C8/F1: avpnHealMarker is called outside the round trip's verdict"
if printf '%s\n' "$ls_" | grep -qF 'avpnHealMarker'; then bad "C8/F1: the constructor heals before its event loop served a request"; fi
a=$(printf '%s\n' "$ls_" | grep -nF 'if (avpnServeReadyProbe(this, m_server.data()))' | head -1 | cut -d: -f1)
b=$(printf '%s\n' "$ls_" | grep -nF 'avpnSelfProbeThenReady(this);' | head -1 | cut -d: -f1)
[ -n "$a" ] && [ -n "$b" ] && [ "$b" = $((a + 1)) ] || bad "C8/F1: the round trip does not follow the probe's listen"
SP="$ROOT/client/core/serviceEngine/MacServiceSelfProbe.h"
grep -qF 'const bool served = macServiceSelfProbeServed(line, pid);' "$SP" || bad "C8/F1: the round trip's verdict is not the tested one"
# F2: the phase knows the installer's record
spn="$(body "$MSI" 'static MacServiceStartPhase startPhaseNow()')"
has "$spn" 'return macServiceStartPhase(launchd, ageMs, start, macServiceInstallAgeMs(install, QDateTime::currentMSecsSinceEpoch()));' \
  && has "$spn" 'readMacServiceOwnFile(QString::fromLatin1(kMacServiceInstallFile), 8192, /*owner=*/0)' || bad "C8/F2: the start phase does not read the installer's record"
# F3: one token from the installer to the service's compare-and-swap
grep -qF 'write_marker "pending:$INSTALL_TOKEN"' "$INST" && grep -qF '"marker=$NEW_VERSION"$'"'"'\n'"'"'"token=$INSTALL_TOKEN"' "$INST" \
  || bad "C8/F3: the installer does not write the same token into VERSION and VERSION.staged"
grep -qF 'kMacServicePendingPrefix[] = "pending:";' "$DIAG" || bad "C8/F3: the app and the service do not name the token's prefix"
nb="$(body "$SVC" 'void avpnNoteBinaryAtStart()')"
has "$nb" 'g_avpnInstallTokenAtStart = avpn::macServiceStagedToken(QString::fromLatin1(avpn::kMacServiceInstallDir), /*owner=*/0);' \
  || bad "C8/F3: the service does not take its install's token at its start"
has "$hm" 'g_avpnBinaryInodeAtStart, g_avpnInstallTokenAtStart,' || bad "C8/F3: the heal is not tied to the install's token"
grep -qF 'macServiceRenameExcl(newPath, markerPath)' "$DIAG" || bad "C8/F3: the heal's commit is not a compare-and-swap"
# C9
code="$(grep -v '^[[:space:]]*//' "$ENG")"
# The first line of the text $1 that contains $2, after line number $3.
at() { printf '%s\n' "$1" | awk -v want="$2" -v after="$3" 'NR > after && index($0, want) { print NR; exit }'; }
ordered() { # <what> <text> <line 1> <line 2> ...: each is there, in this order
  local what="$1" text="$2" last=0 n; shift 2
  for l in "$@"; do
    n="$(at "$text" "$l" "$last")"
    [ -n "$n" ] || { bad "C9: $what: missing or out of order: $l"; return; }
    last="$n"
  done
}
ordered "Connect's dialog" "$gs" 'if (m_svcInstallInFlight)' 'm_svcInstallInFlight = true;' 'avpn::macInstallServiceConfirm(' \
  'judgeServiceAnswer(ServiceAsker::Connect, plan, accepted, /*waits=*/0).step;' 'if (step == avpn::MacServiceStep::Reconcile) {' \
  'reconcileAfterServiceAnswer(accepted);' 'return;' 'startSvcWorker(needInstall,' 'm_attemptOrigin = std::exchange(m_startOrigin, StartOrigin::Automatic);'
ordered "the Scanner's dialog" "$sea" 'if (m_svcInstallInFlight) {' 'm_svcInstallInFlight = true;' 'avpn::macInstallServiceConfirm(' \
  'judgeServiceAnswer(ServiceAsker::Scanner, plan, accepted, /*waits=*/0);' 'if (v.step != avpn::MacServiceStep::Install) {' \
  'scannerServiceNotInstalled(accepted, v.now, cerr, /*waits=*/0);' 'return;' 'startSvcWorker(ranInstaller,'
# a declined update never goes on from the stack of its dialog: what follows the hand-over to reconcile() is the return
[ "$(printf '%s\n' "$gs" | grep -A1 -F 'reconcileAfterServiceAnswer(accepted);' | grep -c '^ *return;$')" = 1 ] \
  || bad "C9: Connect goes on after it handed the answer to reconcile()"
ordered "Connect's repair dialog" "$fs" 'avpn::macServicePendingNow(), waits)' 'finishSvcInstall(ok2, e2, /*ranInstaller=*/false, waits + 1); });' 'if (waitsAgain(ask))' 'm_wantConnected && (!serviceAnswerStands() || !ask.repair)) {' \
  'reconcileAfterServiceAnswer(/*accepted=*/false);' 'return;' 'takeServiceRepairOffer("connect")' 'offerServiceRepair(&cerr);' \
  'judgeServiceAnswer(ServiceAsker::Connect, ask, accepted, waits);' 'if (v.step == avpn::MacServiceStep::Reconcile) {' 'if (waitsAgain(v.now))' \
  'reconcileAfterServiceAnswer(accepted);' 'return;' 'if (v.step == avpn::MacServiceStep::Install) {' 'startSvcWorker(true,'
ordered "the Scanner's repair dialog" "$fsc" 'avpn::macServicePendingNow(), waits)' 'OfferRepair && (!serviceAnswerStands() || !ask.repair)) {' \
  'scannerServiceNotInstalled(/*accepted=*/true, ask, QString(), waits);' 'return;' 'takeServiceRepairOffer("scanner")' 'offerServiceRepair(&cerr);' \
  'judgeServiceAnswer(ServiceAsker::Scanner, ask, accepted, waits);' 'if (v.step == avpn::MacServiceStep::Reconcile) {' \
  'scannerServiceNotInstalled(accepted, v.now, cerr, waits);' 'return;' 'if (v.step == avpn::MacServiceStep::Install) {' 'startSvcWorker(true,'
sni="$(body "$ENG" 'void AvpnEngineQml::scannerServiceNotInstalled(bool accepted, const avpn::MacServicePlan &now, const QString &err, int waits)')"
ordered "the Scanner's next wait" "$sni" 'if (accepted && now.waitStart && serviceAnswerStands()) {' 'finishScannerSvc(ok, e, /*ranInstaller=*/false, waits + 1); });' 'return;'
jsa="$(body "$ENG" 'avpn::MacServiceVerdict AvpnEngineQml::judgeServiceAnswer(ServiceAsker who, const avpn::MacServicePlan &asked, bool accepted, int waits)')"
ordered "the one judgement" "$jsa" '(m_startOrigin == StartOrigin::User && !m_waitUplink);' 'macServicePlanNow(!scanner && m_svcUpgradeDeclined, avpn::macServicePendingNow(), waits);' \
  'avpn::macServiceStepAfterAnswer(asked, accepted, now, serviceAnswerStands() && (scanner || m_wantConnected), personStart);' \
  'if (v.updateDeclined) {' 'm_svcUpgradeDeclined = true;'
[ "$(printf '%s\n' "$code" | grep -c 'judgeServiceAnswer(ServiceAsker::')" = 4 ] && [ "$(printf '%s\n' "$code" | grep -c 'macServiceStepAfterAnswer(')" = 1 ] \
  || bad "C9: a dialog's answer is judged outside the one judgement"
# (a dialog added later without the look after it changes these counts)
[ "$(printf '%s\n' "$code" | grep -c 'macInstallServiceConfirm(')" = 3 ] && [ "$(printf '%s\n' "$code" | grep -c 'offerServiceRepair(&cerr)')" = 2 ] \
  || bad "C9: another number of service dialogs than the four this check knows"
rar="$(body "$ENG" 'void AvpnEngineQml::reconcileAfterServiceAnswer(bool accepted)')"
ordered "after an answer that does not stand" "$rar" 'm_svcInstallInFlight = false;' 'QTimer::singleShot(0, this, [this]() { reconcile(); });'
ordered "the worker" "$sw" 'if (m_svcInstalling) {' 'm_svcInstalling = true;' 'm_svcInstalling = false;' 'done(ok, ierr);'
[ "$(printf '%s\n' "$code" | grep -c 'm_svcInstalling = ')" = 2 ] || bad "C9: the worker's flag is set or reset outside the worker"
[ "$(printf '%s\n' "$code" | grep -cE 'm_startOrigin = .*StartOrigin::User')" = 1 ] \
  && has "$nus" 'm_startOrigin = m_lastTunnelState == Vpn::Connected ? StartOrigin::Automatic : StartOrigin::User;' \
  || bad "C9: a person's Connect is claimed outside noteUserStart"
[ "$(printf '%s\n' "$code" | grep -c 'endPersonStart();')" = 7 ] || bad "C9: a person's Connect ends at another number of places than up, Stop, parked, network back, service lost, sleep, wake retry"
[ "$(printf '%s\n' "$code" | grep -c 'm_svcUpgradeDeclined = true;')" = 1 ] || bad "C9: a declined update is recorded outside the one judgement"
[ "$(printf '%s\n' "$code" | grep -c 'IpcClient::whenInterfaceValid(')" = 1 ] || bad "C9: the service's logging state is not sent by one watch"
[ "$fail" = 0 ] && echo "check_mac_service_contract_wiring: ok"
exit "$fail"
