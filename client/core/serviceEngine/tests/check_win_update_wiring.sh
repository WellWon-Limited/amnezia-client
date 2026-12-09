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
#   W4  authorization is current at commit: the signed body is judged with the clock on arrival and its age is
#       checked again after the copy, before the task starts;
#   W5  the status is read from the files when asked (nothing kept from service start), an uncommitted id that
#       was asked about is burned, and a new stage never deletes the copy of the previous installation;
#   W6  the app: an unanswered stage request is asked by id, the download link is opened only behind
#       fallbackLinkAfter, an unconfirmed hand-off keeps its record, a second hand-off is not started over an
#       unsettled one, and an update that did not install opens the download page after the relaunch;
#   W7  the app asks the config again before the hand-off and hands over THAT body.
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
has "$stage" 'QStringLiteral(APP_VERSION), QDateTime::currentSecsSinceEpoch(), &offer);' || bad "W4: the offer must be judged with the service's clock"
hash="$(at "$stage" 'WinUpdate::sha256Equal(got, offer.sha256)')"
fresh="$(at "$stage" '!WinUpdate::offerFresh(offer.issuedAt, QDateTime::currentSecsSinceEpoch())')"
record="$(at "$stage" 'writeFile(stageFile,')"
run="$(at "$stage" 'QStringLiteral("/Run")')"
{ [ "$hash" -gt 0 ] && [ "$fresh" -gt "$hash" ] && [ "$record" -gt "$fresh" ] && [ "$run" -gt "$record" ]; } \
    || bad "W4: order must be hash -> freshness again -> stage record -> task start (got $hash $fresh $record $run)"
peer="$(at "$stage" 'peerOf(pipe, &peer, &why)')"; verify="$(at "$stage" 'WinUpdate::verifySignedOffer(')"
{ [ "$peer" -gt 0 ] && [ "$verify" -gt "$peer" ]; } || bad "W4: the caller is established before anything else"

# ---- W5 ----
has "$SVC" 'setLastUpdateResult' && bad "W5: a status kept from service start is back"
ctor="$(printf '%s\n' "$SVC" | grep -F 'TribeUpdateHost::TribeUpdateHost(QObject *parent)')"
has "$ctor" 'TribeUpdateHost::TribeUpdateHost(QObject *parent) : QObject(parent) {}' || bad "W5: the host's constructor must read nothing"
status="$(printf '%s\n' "$SVC" | sed -n '/^WinUpdate::Status TribeUpdateHost::statusOf(/,/^}/p')"
has "$status" 'stage.json' || bad "W5: the status must read stage.json when asked"
has "$status" 'result.txt' || bad "W5: the status must read result.txt when asked"
flat "$SVC" | grep -F 'if (!rq.id.isEmpty() && st.state == WinUpdate::State::Unknown) burn(rq.id);' > /dev/null \
    || bad "W5: an uncommitted id that was asked about must be burned"
has "$stage" 'if (m_burned.contains(rq.id))' || bad "W5: a burned id must be refused"
flat "$stage" | grep -F 'if (WinUpdate::stageEntryKept(name)) continue;' > /dev/null \
    || bad "W5: a new stage must not delete the copy of the previous installation"

# ---- W6 ----
flat "$APP" | grep -F 'if (!answered) {' > /dev/null || bad "W6: an unanswered stage request must be told apart from a refusal"
has "$APP" 'reconcile(id, path, 0);' || bad "W6: an unanswered stage request must be asked by its id"
has "$APP" 'fail(WinUpdate::Code::Unconfirmed);' || bad "W6: no answer at all must end as unconfirmed"
has "$APP" 'fail(WinUpdate::Code::TaskError);' && [ "$(printf '%s\n' "$APP" | grep -cF 'fail(WinUpdate::Code::TaskError);')" = "1" ] \
    || bad "W6: 'not staged' may be said only after the service answered 'not committed'"
flat "$ENGINE" | grep -F 'if (avpn::WinUpdate::fallbackLinkAfter(c)) openDownloadLink();' > /dev/null \
    || bad "W6: the download link after a failure must be behind fallbackLinkAfter"
flat "$ENGINE" | grep -F 'if (c != avpn::WinUpdate::Code::Unconfirmed) {' > /dev/null || bad "W6: an unconfirmed hand-off must keep its record"
flat "$ENGINE" | grep -F 'if (winHandOffUnsettled()) {' > /dev/null || bad "W6: a second hand-off must not start over an unsettled one"
flat "$ENGINE" | grep -F 'bool AvpnEngineQml::winHandOffUnsettled() const { return avpn::WinUpdate::requestIdValid(winPendingRecord(QSettings()).id); }' \
    > /dev/null || bad "W6: 'unsettled' must mean the durable record is there"
has "$ENGINE" '|| selfUpdateBusy() || winHandOffUnsettled())' || bad "W6: no background attempt over an unsettled hand-off"
flat "$ENGINE" | grep -F 'if (!rec.background) openDownloadLink();' > /dev/null \
    || bad "W6: an update that did not install must open the download page after the relaunch"
has "$ENGINE" 'rq.aboutToStage = [this, target = offer.version, background](const QString &requestId) {' \
    || bad "W6: the durable record must be written before the request leaves"

# ---- W7 ----
has "$ENGINE" 'm_configSvc->refreshIfStale(0);' || bad "W7: the config must be asked again before the hand-off"
has "$APP" 'm_rq.freshConfig(withConfig);' || bad "W7: the hand-off must wait for the config asked again"
has "$APP" 'WinUpdate::judgeOfferNow(now, m_rq.ownVersion, QDateTime::currentSecsSinceEpoch())' || bad "W7: the new body must be judged now"
has "$APP" '!WinUpdate::sameInstaller(now, m_rq.offer)' || bad "W7: the new body must still name the downloaded file"
has "$APP" 'stage(path, body, signature);' || bad "W7: the body handed over must be the one asked again"
has "$APPH" 'signedBody' && bad "W7: the body from the start of the download must not be kept for the hand-off"

[ "$fail" -eq 0 ] && echo "win update wiring: OK"
exit "$fail"
