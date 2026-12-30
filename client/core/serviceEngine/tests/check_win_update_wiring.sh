#!/bin/bash
# AVPN (release 148, review of the Windows silent self-update): the places where the rules of
# WinUpdatePolicy.h (tested by behaviour in win_update_policy_check.cpp) are applied in code that has no unit
# harness - the Windows service (Win32 API), the app half and the facade. Each line fails if the code goes back
# to what the review found:
#   W1  switch off = no update code at start: the facade schedules the launch recovery only behind its durable
#       hand-off record, and the recovery itself asks the service only with that record;
#   W2  the caller is the connected pipe client: the service takes the person from the client's token, the
#       request and the app's code carry no pid / SID, and there is no QtRO update interface left;
#   W3  the installer is opened as the caller, without following a reparse point, checked on the handle and read
#       by that handle (no open of the caller's path as LocalSystem);
#   W4  authorization is the server's word at commit time: a stage request commits nothing and ends with a
#       one-time challenge; only the commit request writes the stage record and starts the task, after
#       judgeCommit (the server's signed answer to that challenge, monotonic time, the same caller); no wall
#       clock takes part in the acceptance;
#   W5  the status is read from the files when asked (nothing kept from service start); there is ONE pending
#       challenge and no list of given-up ids: a status question about its id ends it, a commit with another id
#       does not touch it; the stage record is written beside and renamed in; a record that cannot be read is
#       told apart from no record; a new stage never deletes the copies of the previous installation;
#   W6  the app: nothing is committed before its own commit request, an unanswered commit is asked by id and
#       every state has its own outcome - the app quits only behind quitForRunner, a finished run is settled in
#       place; the download link is opened only behind fallbackLinkAfter, an unconfirmed hand-off keeps its
#       record, a second hand-off is not started over an unsettled one, and an update that did not install opens
#       the download page;
#   W7  the app asks /v1/config with the service's challenge and hands over THAT body, checked to repeat the
#       challenge and to name the downloaded file;
#   W8  a new stage starts only over an installation proven healthy (the service's gate, before anything in the
#       stage directory is touched);
#   W9  the pipe is the service's own (first instance, DACL without the create-instance right, no QLocalServer),
#       and the app proves who serves it before it writes, and takes only answers about its own request.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$(cd "$HERE/../../.." && pwd)"
REPO="$(cd "$CLIENT/.." && pwd)"
fail=0
bad() { echo "FAIL: $1"; fail=1; }
code() { grep -v '^[[:space:]]*//' "$1" || true; }
has() { printf '%s\n' "$1" | grep -F -- "$2" > /dev/null; }
flat() { printf '%s\n' "$1" | tr -s ' \n' ' '; }
# line number of the first match in a text (0 = none)
at() { printf '%s\n' "$1" | grep -nF -- "$2" | head -1 | cut -d: -f1 | grep . || echo 0; }

ENGINE="$(code "$CLIENT/core/serviceEngine/AvpnEngineQml.cpp")"
APP="$(code "$CLIENT/platforms/windows/avpn_selfupdate_win.cpp")"
APPH="$(code "$CLIENT/platforms/windows/avpn_selfupdate_win.h")"
SVC="$(code "$REPO/service/server/tribe_update_win.cpp")"
POLICY="$(code "$CLIENT/core/serviceEngine/WinUpdatePolicy.h")"

# ---- W1 ----
flat "$ENGINE" | grep -F 'if (avpn::WinUpdate::requestIdValid(QSettings().value(QStringLiteral("AvpnWinUpdate/pendingId")).toString())) QTimer::singleShot(3000, this, [this]() { winUpdateAfterLaunch(); });' \
    > /dev/null || bad "W1: the launch recovery must be scheduled only behind the durable hand-off record"
[ "$(printf '%s\n' "$ENGINE" | grep -cF 'winUpdateAfterLaunch();')" = "1" ] || bad "W1: winUpdateAfterLaunch must have exactly one caller"
flat "$ENGINE" | grep -F 'void AvpnEngineQml::winUpdateAfterLaunch() { QSettings st; if (!avpn::WinUpdate::requestIdValid(winPendingRecord(st).id)) return;' \
    > /dev/null || bad "W1: winUpdateAfterLaunch must return at once without a record"
has "$ENGINE" 'fetchLastResult' && bad "W1: the unconditional result fetch is back"

# ---- W2 ----
has "$SVC" 'ImpersonateNamedPipeClient(pipe)' || bad "W2: the service must impersonate the pipe client"
has "$SVC" 'OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)' || bad "W2: the caller's SID must come from the impersonation token"
has "$SVC" 'GetNamedPipeClientProcessId(pipe, &pid)' || bad "W2: the caller's process must come from the pipe"
has "$SVC" 'procSid != out->sid || procSession != out->session' || bad "W2: the pipe's process id must be checked against the client token"
has "$SVC" 'RevertToSelf()' || bad "W2: impersonation must be reverted"
has "$SVC" '{QStringLiteral("userSid"), peer.sid}' || bad "W2: the relaunch user must be the pipe client"
has "$SVC" '{QStringLiteral("guiPid"), qint64(peer.pid)}' || bad "W2: the process the runner waits for must be the pipe client's"
for f in "$APP" "$APPH"; do
    has "$f" 'applicationPid' && bad "W2: the app must not send its pid"
    has "$f" 'QRemoteObject' && bad "W2: the app half must not use QtRO for the update"
done
has "$POLICY" 'QLatin1String("guiPid")' && bad "W2: the request parser must not read a pid"
[ ! -e "$REPO/ipc/ipc_update_interface.rep" ] || bad "W2: the QtRO update interface is back"
if grep -rn 'ipc_update_interface' "$REPO/service/server/CMakeLists.txt" "$CLIENT/cmake/avpn.cmake" > /dev/null; then bad "W2: CMake still builds the QtRO update interface"; fi
has "$(code "$REPO/service/server/localserver.cpp")" 'm_updateHost.listen();' || bad "W2: the service must start the update pipe"
has "$(code "$REPO/service/server/localserver.cpp")" 'enableRemoting(&m_updateHost)' && bad "W2: the update host must not be a QtRO source"

# ---- W3 ----
has "$SVC" 'FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN' || bad "W3: the installer must be opened without following a reparse point"
has "$SVC" 'GetFinalPathNameByHandleW(file,' || bad "W3: the opened handle's final path must be read"
has "$SVC" 'WinUpdate::finalPathLocal(' || bad "W3: the final path must be judged"
has "$SVC" 'FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE' || bad "W3: the handle must be a plain file"
has "$SVC" 'ReadFile(src, chunk.data()' || bad "W3: the installer must be copied by the handle"
has "$SVC" 'QFile src(' && bad "W3: the caller's path is opened as LocalSystem again"
opener="$(printf '%s\n' "$SVC" | sed -n '/^HANDLE openCallerInstaller(/,/^}/p')"
imp="$(at "$opener" 'AsPipeClient as(pipe);')"; open="$(at "$opener" 'CreateFileW(')"
{ [ "$imp" -gt 0 ] && [ "$open" -gt "$imp" ]; } || bad "W3: CreateFileW must run while impersonating the caller"

# ---- W4 ----
stage="$(printf '%s\n' "$SVC" | sed -n '/^WinUpdate::Code TribeUpdateHost::stage(/,/^}/p')"
commit="$(printf '%s\n' "$SVC" | sed -n '/^WinUpdate::Code TribeUpdateHost::commit(/,/^}/p')"
[ -n "$stage" ] && [ -n "$commit" ] || bad "W4: the service must have a stage and a commit step"
for clock in 'currentSecsSinceEpoch(), &offer' 'offerFresh' 'judgeOfferNow' 'kOfferMaxAgeSecs'; do
    has "$SVC$POLICY$APP" "$clock" && bad "W4: a wall-clock acceptance is back ($clock)"
done
has "$stage" 'writeFileDurable' && bad "W4: the stage step must not write the stage record"
[ "$(printf '%s\n' "$stage" | grep -c 'QStringLiteral("/Run")')" -le 1 ] && flat "$stage" | grep -F 'case WinUpdate::StageGate::Installing: if (!runnerActive(root) && !vpnUp() && writeRunnerFiles(root) && createRunnerTask(root) == 0) runnerTask({QStringLiteral("/Run")}); return answer(Code::Busy,' > /dev/null \
    || bad "W4: the stage step starts the task only to finish an installation whose runner died"
has "$stage" 'schtasks' && bad "W4: the stage step must not touch Task Scheduler"
hash="$(at "$stage" 'WinUpdate::sha256Equal(got, offer.sha256)')"
made="$(at "$stage" 'm_challenge.nonce = newNonce();')"
{ [ "$hash" -gt 0 ] && [ "$made" -gt "$hash" ]; } || bad "W4: the challenge is made after the copy was verified (got $hash $made)"
has "$stage" 'm_challenge.madeAtMs = qint64(GetTickCount64());' || bad "W4: the challenge is timed by the monotonic clock"
has "$stage" 'return answer(Code::Challenged,' || bad "W4: the stage step ends with the challenge"
has "$SVC" 'QRandomGenerator::system()->fillRange(words);' || bad "W4: the challenge comes from the system's cryptographic generator"
peer="$(at "$stage" 'callerOf(socket, appExe, &peer, &why)')"; verify="$(at "$stage" 'WinUpdate::verifySignedOffer(')"
{ [ "$peer" -gt 0 ] && [ "$verify" -gt "$peer" ]; } || bad "W4: the caller is established before anything else"
takes="$(at "$commit" 'WinUpdate::commitTakes(m_challenge, rq.id)')"
taken="$(at "$commit" 'WinUpdate::takeChallenge(m_challenge)')"
who="$(at "$commit" 'callerOf(socket,')"
judge="$(at "$commit" 'WinUpdate::judgeCommit(taken, rq.id, peer, QString::fromLatin1(kConfigProdPubKeyHex), rq.body, rq.sig,')"
record="$(at "$commit" 'writeFileDurable(stageFile,')"
run="$(at "$commit" 'QStringLiteral("/Run")')"
{ [ "$takes" -gt 0 ] && [ "$taken" -gt "$takes" ] && [ "$who" -gt "$taken" ] && [ "$judge" -gt "$who" ] && [ "$record" -gt "$judge" ] && [ "$run" -gt "$record" ]; } \
    || bad "W4: commit order must be: its challenge -> taken -> caller -> judgeCommit -> stage record -> task start (got $takes $taken $who $judge $record $run)"
has "$commit" 'QStringLiteral(APP_VERSION), qint64(GetTickCount64()));' || bad "W4: the commit is timed by the same monotonic clock"
flat "$commit" | grep -F 'if (verdict != Code::Staged) { QFile::remove(copy); return answer(verdict,' > /dev/null \
    || bad "W4: a refused commit must start nothing and drop the copy"

# ---- W5 ----
has "$SVC" 'setLastUpdateResult' && bad "W5: a status kept from service start is back"
ctor="$(printf '%s\n' "$SVC" | grep -F 'TribeUpdateHost::TribeUpdateHost(QObject *parent)')"
has "$ctor" 'TribeUpdateHost::TribeUpdateHost(QObject *parent) : QObject(parent) {}' || bad "W5: the host's constructor must read nothing"
status="$(printf '%s\n' "$SVC" | sed -n '/^WinUpdate::Status TribeUpdateHost::statusOf(/,/^}/p')"
has "$status" 'readStageRecord(root)' || bad "W5: the status must read stage.json when asked"
has "$status" 'result.txt' || bad "W5: the status must read result.txt when asked"
for gone in 'm_burned' 'kMaxBurnedIds' 'burn('; do
    has "$SVC$(code "$REPO/service/server/tribe_update_win.h")" "$gone" && bad "W5: the in-memory list of given-up ids is back ($gone)"
done
flat "$SVC" | grep -F 'if (WinUpdate::statusQuestionEnds(m_challenge, rq.id)) endChallenge(' > /dev/null \
    || bad "W5: a status question about the pending id must end its challenge"
has "$(code "$REPO/service/server/tribe_update_win.h")" 'WinUpdate::Challenge m_challenge;' || bad "W5: the service holds one pending challenge"
flat "$commit" | grep -F 'if (!WinUpdate::commitTakes(m_challenge, rq.id)) return answer(Code::BadRequest,' > /dev/null \
    || bad "W5: a commit with another id must not touch the pending challenge"
reader="$(printf '%s\n' "$SVC" | sed -n '/^WinUpdate::StageRecord readStageRecord(/,/^}/p')"
has "$reader" 'return WinUpdate::unreadableStageRecord();' || bad "W5: a stage record that cannot be opened must be told apart from none"
durable="$(printf '%s\n' "$SVC" | sed -n '/^bool writeFileDurable(/,/^}/p')"
has "$durable" 'FlushFileBuffers(f)' || bad "W5: the stage record must be flushed to disk"
has "$durable" 'MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH' || bad "W5: the stage record must be renamed into place"
flat "$stage" | grep -F 'if (WinUpdate::stageEntryKept(name) || WinUpdate::stageEntryKeptUntilCommit(name)) continue;' > /dev/null \
    || bad "W5: a stage request must delete neither the copies of the previous installation nor the last request's record"
gone="$(at "$commit" 'QFile::remove(resultFile)')"
{ [ "$gone" -gt "$judge" ] && [ "$record" -gt "$gone" ]; } || bad "W5: the last result is replaced only by an accepted commit, before its stage record (got $judge $gone $record)"

# ---- W6 ----
has "$APP" 'reconcile(requestId, 0);' || bad "W6: an unanswered commit request must be asked by its id"
has "$APP" 'fail(WinUpdate::Code::Unconfirmed);' || bad "W6: no answer at all must end as unconfirmed"
has "$APP" 'fail(WinUpdate::Code::TaskError);' && [ "$(printf '%s\n' "$APP" | grep -cF 'fail(WinUpdate::Code::TaskError);')" = "1" ] \
    || bad "W6: 'not staged' may be said only after the service answered 'not committed'"
rec="$(printf '%s\n' "$APP" | sed -n '/^void WinSelfUpdate::reconcile(/,/^}/p')"
flat "$rec" | grep -F 'if (WinUpdate::quitForRunner(outcome)) {' > /dev/null || bad "W6: the app may quit for the runner only behind quitForRunner"
[ "$(printf '%s\n' "$APP" | grep -cF 'emit committed();')" = "2" ] || bad "W6: 'committed' (the app quits) has exactly two sources: the commit answer and quitForRunner"
flat "$rec" | grep -F 'if (WinUpdate::settledInProcess(outcome)) {' > /dev/null || bad "W6: a finished run must be settled in place"
has "$rec" 'emit settled(WinUpdate::stateName(status.state), status.version, status.detail);' || bad "W6: a finished run must reach the engine with its own state"
has "$rec" 'WinUpdate::Reconcile::Committed' && bad "W6: 'every non-unknown state = committed' is back"
has "$APPH" 'void installed();' && bad "W6: the signal that made the app quit for every state is back"
stageApp="$(printf '%s\n' "$APP" | sed -n '/^void WinSelfUpdate::stage(/,/^}/p')"
has "$stageApp" 'aboutToCommit' && bad "W6: the durable record belongs to the commit, not to the stage request"
has "$stageApp" 'fail(WinUpdate::Code::NoAnswer);' || bad "W6: an unanswered stage request ends as 'no answer' (nothing was committed)"
commitApp="$(printf '%s\n' "$APP" | sed -n '/^void WinSelfUpdate::commit(/,/^}/p')"
rec1="$(at "$commitApp" 'm_rq.aboutToCommit(requestId);')"; sent="$(at "$commitApp" 'call(WinUpdate::commitRequest(requestId, body, signature, m_rq.asked ?')"
{ [ "$rec1" -gt 0 ] && [ "$sent" -gt "$rec1" ]; } || bad "W6: the durable record must be written before the commit request leaves"
flat "$ENGINE" | grep -F 'if (avpn::WinUpdate::fallbackLinkAfter(c)) openDownloadLink();' > /dev/null \
    || bad "W6: the download link after a failure must be behind fallbackLinkAfter"
flat "$ENGINE" | grep -F 'if (c != avpn::WinUpdate::Code::Unconfirmed) {' > /dev/null || bad "W6: an unconfirmed hand-off must keep its record"
flat "$ENGINE" | grep -F 'if (winHandOffUnsettled()) {' > /dev/null || bad "W6: a second hand-off must not start over an unsettled one"
flat "$ENGINE" | grep -F 'bool AvpnEngineQml::winHandOffUnsettled() const { return avpn::WinUpdate::requestIdValid(winPendingRecord(QSettings()).id); }' \
    > /dev/null || bad "W6: 'unsettled' must mean the durable record is there"
flat "$ENGINE" | grep -F 'if (winHandOffUnsettled()) { if (!selfUpdateBusy()) winUpdateSettle(0); return; } if (!canSelfUpdate() || !autoUpdate() || selfUpdateBusy()) return;' > /dev/null \
    || bad "W6: no background attempt over an unsettled hand-off, and every config refresh asks about it"
flat "$ENGINE" | grep -F 'if (!rec.background) openDownloadLink();' > /dev/null \
    || bad "W6: an update that did not install must open the download page"
has "$ENGINE" 'rq.aboutToCommit = [this, target = offer.version](const QString &requestId) {' \
    || bad "W6: the durable record must be written by the engine before the commit"
quit="$(printf '%s\n' "$ENGINE" | sed -n '/connect(up, &avpn::WinSelfUpdate::committed, this/,/^        });/p')"
has "$quit" 'QCoreApplication::quit' || bad "W6: 'committed' is what makes the app quit"
settled="$(printf '%s\n' "$ENGINE" | sed -n '/connect(up, &avpn::WinSelfUpdate::settled, this/,/^        });/p')"
has "$settled" 'winUpdateApply(winPendingRecord(QSettings()), /*answered=*/true, status);' || bad "W6: a finished run must get the outcome of its own state"
has "$settled" 'quit' && bad "W6: a finished run must not make the app quit"

# ---- W7 ----
has "$ENGINE" 'm_configSvc->fetchUpdateAuthorization(nonce, answer);' || bad "W7: the config must be asked with the service's challenge"
has "$(code "$CLIENT/core/serviceEngine/ConfigService.cpp")" 'query.addQueryItem(QStringLiteral("windows_update_nonce"), nonce);' \
    || bad "W7: the challenge travels as ?windows_update_nonce="
auth="$(printf '%s\n' "$APP" | sed -n '/^void WinSelfUpdate::authorize(/,/^}/p')"
has "$auth" 'm_rq.authorize(nonce, withConfig);' || bad "W7: the commit must wait for the server's answer to the challenge"
has "$auth" 'now.nonce != nonce || !WinUpdate::sameInstaller(now, m_rq.offer)' || bad "W7: the answer must repeat the challenge and still name the downloaded file"
has "$auth" 'commit(requestId, body, signature);' || bad "W7: the body handed over must be the server's answer to the challenge"
has "$stageApp" 'authorize(id, answer.nonce);' || bad "W7: the challenge comes from the service's answer to the stage request"
has "$APPH" 'signedBody' && bad "W7: the body from the start of the download must not be kept for the hand-off"

# ---- W8 ----
gate="$(at "$stage" 'WinUpdate::stageGate(last.status, retainedBackup, WinUpdate::installationHealthy(installFacts(installDir)))')"
wipe="$(at "$stage" 'WinUpdate::stageEntryKept(name)')"
{ [ "$gate" -gt 0 ] && [ "$wipe" -gt "$gate" ]; } || bad "W8: the health gate must stand before anything in the stage directory is touched (got $gate $wipe)"
has "$stage" 'return answer(Code::Unhealthy,' || bad "W8: an installation not proven healthy must be refused"
has "$stage" 'stageReplaceable' && bad "W8: 'a new stage after any finished one' is back"
facts="$(printf '%s\n' "$SVC" | sed -n '/^WinUpdate::InstallFacts installFacts(/,/^}/p')"
has "$facts" 'f.appVersion = fileVersionOf(app);' || bad "W8: the app's version is read from the file on disk"
has "$facts" 'f.serviceVersion = QStringLiteral(APP_VERSION);' || bad "W8: ... and compared with the running service's own"
grep -qF 'version' "$REPO/service/server/CMakeLists.txt" && grep -qE 'target_link_libraries\(\$\{PROJECT\} PRIVATE version wintrust crypt32 shell32 ole32\)' "$REPO/service/server/CMakeLists.txt" \
    || bad "W8: the service must link version.lib (GetFileVersionInfoW)"

# ---- W9 ----
has "$SVC" 'QLocalServer' && bad "W9: the update pipe must not be a QLocalServer (no first-instance flag, world DACL)"
has "$SVC" 'WorldAccessOption' && bad "W9: the world-access pipe is back"
listener="$(printf '%s\n' "$SVC" | sed -n '/^bool TribeUpdateHost::openListener(/,/^}/p')"
has "$listener" '(holdingInstance ? 0 : FILE_FLAG_FIRST_PIPE_INSTANCE)' || bad "W9: the pipe must be created as the first instance of its name"
has "$listener" 'QString::fromLatin1(WinUpdate::kPipeSddl)' || bad "W9: the pipe must be created with the policy's DACL"
has "$listener" 'PIPE_REJECT_REMOTE_CLIENTS' || bad "W9: remote clients must be rejected"
flat "$SVC" | grep -F 'if (openListener(/*holdingInstance=*/false)) return true; m_pipe->reopen->start(); return false; }' > /dev/null \
    || bad "W9: listen() must create the FIRST instance (and only ask again as the first)"
event="$(printf '%s\n' "$SVC" | sed -n '/^void TribeUpdateHost::onPipeEvent(/,/^}/p')"
next="$(at "$event" 'openListener(/*holdingInstance=*/true)')"; adopt="$(at "$event" 'adopt(connected);')"
{ [ "$next" -gt 0 ] && [ "$adopt" -gt "$next" ]; } || bad "W9: the next instance is created while the connected one is still open"
[ "$(printf '%s\n' "$SVC" | grep -cF 'openListener(/*holdingInstance=*/true)')" = "1" ] || bad "W9: only the connect event may create a non-first instance"
opener="$(printf '%s\n' "$APP" | sed -n '/^HANDLE openServicePipe(/,/^}/p')"
has "$opener" 'GENERIC_READ | FILE_WRITE_DATA, 0, nullptr, OPEN_EXISTING,' || bad "W9: the app opens the pipe without the create-instance right"
has "$opener" 'GENERIC_WRITE' && ! has "$opener" 'never GENERIC_WRITE' && bad "W9: the app must not ask for GENERIC_WRITE"
has "$opener" 'SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION' || bad "W9: the app states the impersonation level it gives"
has "$opener" 'WinUpdate::serverIsTribeService(facts)' || bad "W9: the app must prove who serves the pipe"
sfacts="$(printf '%s\n' "$APP" | sed -n '/^WinUpdate::ServerFacts serverFacts(/,/^}/p')"
has "$sfacts" 'GetNamedPipeServerProcessId(pipe, &serverPid)' || bad "W9: the server process comes from the pipe"
has "$sfacts" 'QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO' || bad "W9: the service's process comes from the service manager"
has "$sfacts" 'QueryServiceConfigW(service, config, needed, &needed)' || bad "W9: the service's binary and account come from the service manager"
callApp="$(printf '%s\n' "$APP" | sed -n '/^void WinSelfUpdate::call(/,/^}/p')"
open="$(at "$callApp" 'openServicePipe(&why)')"; write="$(at "$callApp" 'socket->write(WinUpdate::frameOf(request));')"
{ [ "$open" -gt 0 ] && [ "$write" -gt "$open" ]; } || bad "W9: nothing is written before the server is proven"
has "$callApp" 'connectToServer' && bad "W9: the app must not connect by name without the proof"
has "$APP" 'connectToServer' && bad "W9: the app must not connect by name without the proof"
has "$callApp" 'finish(WinUpdate::answerFor(answer, askedId), answer);' || bad "W9: an answer counts only for the request that was asked about"

# ---- W10: the second anchor ----
trust="$(at "$stage" 'WinUpdate::publisherTrusted(publisher)')"
{ [ "$trust" -gt "$hash" ] && [ "$made" -gt "$trust" ]; } || bad "W10: our signature is checked on the hashed copy, before the challenge (got $hash $trust $made)"
has "$stage" 'publisherOf(copy)' || bad "W10: the signature is read from the service's own copy"
flat "$stage" | grep -F 'if (!WinUpdate::publisherTrusted(publisher)) { QFile::remove(copy); return answer(Code::Publisher,' > /dev/null \
    || bad "W10: a file not signed by us must be deleted and refused"
sig="$(printf '%s\n' "$SVC" | sed -n '/^WinUpdate::Publisher publisherOf(/,/^}/p')"
has "$sig" 'if (WinVerifyTrust(noWindow, &action, &data) == ERROR_SUCCESS) {' || bad "W10: the signer is read only from a signature the system verified"

# ---- W11: the VPN gate and the claim ----
gateVpn="$(at "$commit" 'WinUpdate::vpnForbidsCommit(rq.asked, vpnUp())')"
go="$(at "$commit" 'writeFileDurable(goFile,')"; claim="$(at "$commit" 'claimed = rc == 0 ? runnerClaimed(root) : !permissionTakenBack(root);')"
staged="$(at "$commit" 'return answer(Code::Staged,')"
{ [ "$gateVpn" -gt "$judge" ] && [ "$go" -gt "$gateVpn" ] && [ "$claim" -gt "$run" ] && [ "$staged" -gt "$claim" ]; } \
    || bad "W11: judgeCommit -> VPN gate -> permission -> task -> the runner's claim -> 'committed' (got $judge $gateVpn $go $run $claim $staged)"
flat "$SVC" | grep -F 'return MoveFileExW(stagePath(root, WinUpdate::kGoFile).c_str(), stagePath(root, WinUpdate::kRevokedFile).c_str(), MOVEFILE_REPLACE_EXISTING) != 0;' > /dev/null \
    || bad "W11: the permission is taken back by the rename the runner would make"
drop="$(at "$SVC" 'dropUnclaimedCommit(stageRoot());')"; pipe="$(at "$SVC" 'm_pipe = new Pipe;')"
{ [ "$drop" -gt 0 ] && [ "$pipe" -gt "$drop" ]; } || bad "W11: a commit that died with the last service is dropped before anyone can ask about it"
has "$stage" 'runnerActive(root)' || bad "W11: a new stage must wait for the last runner to end"
name='L"AmneziaWGTunnel$TribeVPN"'
{ has "$SVC" "$name" && has "$(code "$CLIENT/platforms/windows/daemon/windowsdaemon.h")" "#define TUNNEL_SERVICE_NAME $name"; } \
    || bad "W11: the service must look at the tunnel service the daemon runs"
flat "$ENGINE" | grep -F 'rq.asked = [this] { return !m_selfUpdateBackground; };' > /dev/null || bad "W11: 'asked' is the person's tap"

# ---- W13: an update never ends a session or somebody else's app ----
other="$(at "$commit" 'WinUpdate::openForAnotherPerson(runningApps(),')"
{ [ "$other" -gt "$gateVpn" ] && [ "$go" -gt "$other" ]; } || bad "W13: the commit is refused while another person has the app open"
TUN="$(code "$CLIENT/platforms/windows/daemon/windowstunnelservice.cpp")"
ask="$(at "$TUN" 'avpn::updateLetsTunnelStart()')"; create="$(at "$TUN" 'CreateService(scm, TUNNEL_SERVICE_NAME')"; stop="$(at "$TUN" 'if (!stopAndDeleteTunnelService(service))')"
{ [ "$ask" -gt 0 ] && [ "$create" -gt "$ask" ] && [ "$stop" -gt "$ask" ]; } || bad "W13: the AmneziaWG tunnel asks the update before it touches anything"
flat "$(code "$REPO/ipc/ipcserver.cpp")" | grep -F 'if (!avpn::updateLetsTunnelStart()) return false; #endif m_scanHost.stopAllBeforeTunnelChange("xray_start");' > /dev/null \
    || bad "W13: the Xray session asks the update before it touches anything"
flat "$SVC" | grep -F 'if (st.state == WinUpdate::State::Ok && !rq.id.isEmpty()) { Peer peer;' > /dev/null || bad "W13: the kept copy goes at the new app's question only"
[ "$(printf '%s\n' "$SVC" | grep -cF 'dropKeptCopy(stageRoot());')" = "1" ] || bad "W13: one place drops the kept copy after an update"

# ---- W14: a silent server = the Windows app of release 156 ----
# Nothing of the updater runs without a hand-off record or an eligible offer, and an offer needs the server's switch
# (win_update_policy_check.cpp "server silent", on the body the server really served).
gate="$(at "$ENGINE" 'if (!avpn::WinUpdate::appEligible(!body.isEmpty(), offer, QStringLiteral(APP_VERSION), m_winUpdateRefused)) {')"
start="$(at "$ENGINE" 'up->start(rq);')"
{ [ "$gate" -gt 0 ] && [ "$start" -gt "$gate" ] && [ "$(printf '%s\n' "$ENGINE" | grep -cF 'up->start(rq);')" = "1" ]; } || bad "W14: the one start of the updater is behind the offer"
[ "$(printf '%s\n' "$ENGINE" | grep -cF 'fetchUpdateAuthorization(')" = "1" ] || bad "W14: the challenge question belongs to a started update only"
[ "$(printf '%s\n' "$ENGINE" | grep -cF 'queryStatus(')" = "1" ] || bad "W14: one place asks the service for a status"
flat "$ENGINE" | grep -F 'if (!avpn::WinUpdate::requestIdValid(rec.id)) { m_winSettling = false; return; } avpn::WinSelfUpdate::instance()->queryStatus(' > /dev/null \
    || bad "W14: ... and only about a recorded hand-off"
flat "$ENGINE" | grep -F 'bool AvpnEngineQml::silentUpdateAvailable() const { return featureEnabled(QString::fromLatin1(avpn::WinUpdate::kFeatureKey), false); }' > /dev/null \
    || bad "W14: no switch in the settings while the server is silent"

# ---- W12: the Windows 7 line has no silent update ----
grep -qF 'if(WIN32 AND NOT AVPN_WIN7)' "$CLIENT/cmake/avpn.cmake" || bad "W12: the app half must not be built into the Windows 7 line"
grep -B1 -A2 'if(WIN32 AND NOT AVPN_WIN7)' "$REPO/service/server/CMakeLists.txt" | grep -F 'target_sources' > /dev/null \
    || bad "W12: the service half must not be built into the Windows 7 line"
ENGH="$(code "$CLIENT/core/serviceEngine/AvpnEngineQml.h")"
flat "$ENGH" | grep -F '#if defined(Q_OS_WIN) && !defined(AVPN_WIN7) #define AVPN_WIN_SELF_UPDATE 1' > /dev/null || bad "W12: AVPN_WIN_SELF_UPDATE is Windows 10/11 only"
printf '%s\n' "$ENGINE" | awk '/^#if/{d++; s[d]=$0; on=on+($0 ~ /AVPN_WIN_SELF_UPDATE/)} /WinSelfUpdate|WinUpdate::/{ if(!on) {print; bad=1} } /^#endif/{on=on-(s[d] ~ /AVPN_WIN_SELF_UPDATE/); d--} END{exit bad}' \
    || bad "W12: the engine uses the updater outside AVPN_WIN_SELF_UPDATE"

[ "$fail" -eq 0 ] && echo "win update wiring: OK"
exit "$fail"
