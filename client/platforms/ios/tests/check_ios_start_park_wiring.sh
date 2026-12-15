#!/bin/bash
# AVPN (device round air-B 24.11, iOS): a start the native parks behind the previous session's teardown is the leg's
# local phase, and a stop answers a start that is still running. The rules are pure and tested by behaviour:
# AttemptOwner "Local build" + report() (path_engine_check scenarioTraceAirB2411 / scenarioIosStopDuringStart),
# ServiceEngine::onLocalBuild on iOS (path_integration_check, the last block), TunnelStartSlot
# (XraySocketCallbackLifecycleTests.swift via run_ios_swift_checks.sh). What is checked here is where they are wired -
# each line fails if its call site is reverted:
#   P1  the controller says when a start is parked and when it goes out (iOS only), and the park is the owner's to
#       bound (the long ceiling while parked, the whole start deadline after it);
#   P2  the facade hands both reports to the engine's local-build entry with the leg the native stream is at;
#   P3  the extension: one answer per startTunnel, and the stop answers a running start after its native stop and
#       before its own answer, writing its duration into the stop record; the app logs that record;
#   P4  the owner never records no_handshake for a leg in its local phase; a second local phase of the same leg is
#       taken (begun/ended pairs, review R43 F5) and the local bound counts all phases together;
#   P5  (reviews R43 F1/F2, R46 R1/R2) the Xray stop never calls the blocking hev quit: the generation move reports
#       which hev run entered, only that run gets the non-blocking request, driven again until that run returned; the
#       worker takes the process's run slot before it enters (no run beside an earlier one) and gives it back when its
#       run returned; it re-checks the generation before it answers, attaches or runs; the renewer is taken and closed
#       in one step at the stop and attached only through that slot; the hev package is the one whose patches scope a
#       request to one run and make a session's cancel sticky;
#   P6  (review R47 H1b; build 147, plan ios-ondemand-xray) the network-change restart runs off the main queue through
#       XrayRoamDriver, whose decision is XrayCoreRecovery.next: without the key `reasserting` is cleared only by a
#       restart that carries traffic, a failed one is retried once and then ends the tunnel (build 146); a keep-tunnel
#       session asks the one restart gate first and restarts through its recovery engine, which hands `reasserting`
#       to the driver and never sets it itself;
#   P8  (build 147, CONNECT-INVARIANTS §27) every cancelTunnelWithError of the Xray path sits behind
#       `guard !xrayKeepTunnel`, there are exactly the three of build 146, and the recovery files never name it;
#   P9  (build 147, review F3) a provider profile started by iOS is refused in startXray before the meter, the
#       network settings and the core;
#   P10 (build 147) the device verification fault hook exists only inside `#if TRIBE_XRAY_FAULT_HOOK`, its CMake
#       option is OFF by default and no build script switches it on;
#   P11 (build 147, review round 2 F1 / F2) the tunnel session is one identity (TunnelRuntimeSession.beginTunnel):
#       a keep-tunnel session's in-place restart presents its ticket and takes its generation through beginRestart
#       only; stopTunnel (and a new startTunnel) ends the tunnel session before the stop's generation move; a hev
#       exit and a start's outcome reach the recovery with the ticket of the tunnel session they happened in. The
#       restart of a session without the key presents no ticket (build 146).
#   P12 (build 147, review round 3 F2 / F10) the recovery engine changes what it keeps for a session in two places
#       only: `reset` replaces it whole, `inSession` compares the ticket and changes it in one critical section;
#       every attempt, timer and hold names the tunnel session it was decided for.
# Run by the check sweep (every check_*.sh of this directory).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
IOS="$(cd "$HERE/.." && pwd)"
CLIENT="$(cd "$HERE/../../.." && pwd)"
fail=0
bad() { echo "FAIL: $1"; fail=1; }
code() { grep -v '^[[:space:]]*//' "$1" || true; }
body() { code "$1" | awk -v sig="$2" 'index($0, sig) == 1 { on = 1 } on { print } on && /^}$/ { exit }'; }
sbody() { code "$1" | awk -v sig="$2" 'index($0, sig) > 0 { on = 1 } on { print } on && /^    }$/ { exit }'; }
has() { printf '%s\n' "$1" | grep -F -- "$2" > /dev/null; }
# first line of $2 before first line of $3 inside text $1
before() {
    local a b
    a=$(printf '%s\n' "$1" | grep -nF -- "$2" | head -1 | cut -d: -f1)
    b=$(printf '%s\n' "$1" | grep -nF -- "$3" | head -1 | cut -d: -f1)
    [ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ]
}

CTL="$IOS/ios_controller.mm"
CTLH="$IOS/ios_controller.h"
FACADE="$CLIENT/core/serviceEngine/AvpnEngineQml.cpp"
PTP="$IOS/PacketTunnelProvider.swift"
RTS="$IOS/TunnelRuntimeStatus.swift"
OWNER="$CLIENT/core/serviceEngine/path/AttemptOwner.h"

# ---- P1 ----
has "$(code "$CTLH")" 'void startAwaitsTeardown(bool waiting);' || bad "P1: IosController must declare startAwaitsTeardown"
park="$(body "$CTL" 'void IosController::beginAwaitTeardown(uint64_t operation)')"
has "$park" 'emit startAwaitsTeardown(true);' || bad "P1: a park must be reported"
has "$park" 'armConnectDeadline(operation, avpn_ios::nativeTimings().permissionPromptCapMs);' \
    || bad "P1: while parked the native keeps only the long ceiling (the owner bounds the wait)"
before "$park" '#if defined(Q_OS_IOS)' 'emit startAwaitsTeardown(true);' || bad "P1: the park report is iOS only"
before "$park" 'emit startAwaitsTeardown(true);' 'recheckTeardown(operation);' \
    || bad "P1: parked is reported before the first recheck (which may continue at once)"
cont="$(body "$CTL" 'IosController::TeardownStep IosController::continueConnectAfterTeardown()')"
has "$cont" 'emit startAwaitsTeardown(false);' || bad "P1: the start that goes out after the teardown must be reported"
before "$cont" 'emit startAwaitsTeardown(false);' 'if (!configureSelectedTunnel()) {' \
    || bad "P1: 'goes out' is reported before the start is configured"
before "$cont" 'armConnectDeadline(operation, avpn_ios::nativeTimings().connectDeadlineMs);' 'if (!configureSelectedTunnel()) {' \
    || bad "P1: the start after the park gets its whole connect deadline"

# ---- P2 ----
fac="$(code "$FACADE")"
has "$fac" 'connect(IosController::Instance(), &IosController::startAwaitsTeardown, this, [this](bool waiting) {' \
    || bad "P2: the facade must take the park reports"
blk="$(printf '%s\n' "$fac" | awk 'index($0, "&IosController::startAwaitsTeardown") > 0 { on = 1 } on { print } on && /Qt::QueuedConnection\);/ { exit }')"
has "$blk" 'const quint64 leg = m_tunnel.nativeLegSeen();' || bad "P2: the report belongs to the leg the native stream is at"
has "$blk" 'm_engine.onLocalBuild(waiting ? avpn::ServiceEngine::LocalBuildReport::Building' \
    || bad "P2: parked = the leg's local phase begins (Building)"
has "$blk" ': avpn::ServiceEngine::LocalBuildReport::Built,' || bad "P2: goes out = the local phase ends (Built)"
has "$blk" '}, Qt::QueuedConnection);' || bad "P2: queued, never re-entering the controller"
pre="$(printf '%s\n' "$fac" | grep -n -B3 '&IosController::startAwaitsTeardown' | head -4)"
has "$pre" '#ifdef Q_OS_IOS' || bad "P2: the wiring is iOS only (macOS NE unchanged)"

# ---- P3 ----
start="$(sbody "$PTP" 'override func startTunnel(')"
before "$start" 'let completionHandler = tribeStartSlot.begin(tribeScanReopenOnSuccess(completionHandler))' 'switch protoType' \
    || bad "P3: startTunnel must route every start path through the one-answer slot"
stop="$(sbody "$PTP" 'override func stopTunnel(')"
before "$stop" 'let startPendingAtStop = tribeStartSlot.stopBegan()' 'switch protoType' \
    || bad "P3: stopTunnel must mark the stop at entry (a later start answer is an error)"
wrap="$(printf '%s\n' "$stop" | awk 'index($0, "let completionHandler: () -> Void = {") > 0 { on = 1 } on { print } on && /^        }$/ { exit }')"
before "$wrap" '_ = tribeStartSlot.abortForStop()' 'completionHandler()' \
    || bad "P3: a running start is answered after the native stop, before the stop's own answer"
has "$wrap" 'done["stop_ms"] =' && has "$wrap" 'done["start_pending"] =' \
    && has "$wrap" 'try? TribeSharedState.appGroup?.write(done, "TribeLastStop.json")' \
    || bad "P3: the stop record must carry the stop's duration and the pending start"
before "$wrap" 'TribeLastStop.json' 'completionHandler()' || bad "P3: the stop record is written before the system hears the stop"
before "$stop" 'let completionHandler: () -> Void = {' 'switch protoType' || bad "P3: every protocol's stop goes through the wrapper"
rts="$(code "$RTS")"
has "$rts" 'final class TunnelStartSlot {' && has "$rts" 'func abortForStop() -> Bool {' \
    || bad "P3: TunnelStartSlot must exist in the host-tested runtime file"
rep="$(body "$CTL" 'void IosController::reportDisconnected()')"
has "$rep" 'stop.value(QStringLiteral("stop_ms"), -1)' && has "$rep" 'stop.value(QStringLiteral("start_pending"), -1)' \
    || bad "P3: the app must log the extension's stop duration and pending start"

# ---- P4 ----
own="$(code "$OWNER" | awk 'index($0, "void report(PathOutcome o, int connectMs, int ttfbMs") > 0 { on = 1 } on { print } on && /^    }$/ { exit }')"
has "$own" 'if (o == PathOutcome::NoHandshake && m_leg.buildSince >= 0)' && has "$own" 'o = PathOutcome::Inconclusive;' \
    || bad "P4: report() must never record no_handshake for a leg in its local phase"

eng="$(body "$CLIENT/core/serviceEngine/ServiceEngine.cpp" 'bool ServiceEngine::onLocalBuild(LocalBuildReport report, quint64 leg)')"
has "$eng" 'if (again && m_owner.legBuilding())' || bad "P4: a 'building' after the leg's 'built' must open a second local phase"
has "$(code "$OWNER")" 'm_leg.deadline = m_awake + std::max<qint64>(0, m_t.localBuildMs - m_leg.localMs);' \
    || bad "P4: the local bound counts every local phase of a leg together"

# ---- P5 ----
XRAY="$IOS/PacketTunnelProvider+Xray.swift"
UP="$IOS/PacketTunnelProvider+Upstream.swift"
stopx="$(sbody "$XRAY" 'func stopXray(restartOf restartTunnel: UInt64? = nil, completionHandler: () -> Void) {')"
before "$stopx" 'stopping = xrayRuntimeSession.beginStopReportingHev()' 'XrayHevStop.execute(run: stopping.hevRun, runs: XrayHevRuns.shared, hev: LiveHevControl())' \
    || bad "P5: stopXray must stop the hev run the generation move reported"
before "$stopx" 'XrayHevStop.execute(run: stopping.hevRun, runs: XrayHevRuns.shared, hev: LiveHevControl())' 'retireXrayCallback(identity: identity, stopCore: true)' \
    || bad "P5: the core and callback teardown come after hev's return"
prov="$(code "$XRAY"; code "$UP"; code "$PTP")"
if printf '%s\n' "$prov" | grep -F 'Socks5Tunnel.quit()' > /dev/null; then bad "P5: no provider path may call the blocking hev quit"; fi
life="$(code "$IOS/XraySocketCallbackLifecycle.swift")"
has "$life" 'lastRc = hev.tryQuit()' || bad "P5: the hev stop uses the non-blocking quit"
has "$life" 'while runs.inProgress(run) {' && has "$life" 'if runs.waitReturn(run, until: next) { break }' \
    || bad "P5: the request is driven again until the run returned (bounded)"
tun="$(sbody "$XRAY" 'private func setupAndRunTun2socks(')"
has "$tun" 'xrayRuntimeSession.queueHev(generation: sessionGeneration) else {' || bad "P5: the worker is queued under the gate for the current generation"
before "$tun" 'guard let run = XrayHevRuns.shared.enter(waitSeconds: XrayHevStop.exitLimitSeconds) else {' 'self?.xrayRuntimeSession.enterHev(generation: sessionGeneration, run: run) == true else {' \
    || bad "P5: the worker takes the process's run slot before it enters"
before "$tun" 'self?.xrayRuntimeSession.enterHev(generation: sessionGeneration, run: run) == true else {' 'completionHandler(nil)' \
    || bad "P5: the worker re-checks the generation before it answers success"
before "$tun" 'self?.xrayRuntimeSession.enterHev(generation: sessionGeneration, run: run) == true else {' 'Socks5Tunnel.run(withConfig: configurationFilePath)' \
    || bad "P5: the worker re-checks the generation before hev runs"
before "$tun" 'Socks5Tunnel.run(withConfig: configurationFilePath)' 'XrayHevRuns.shared.exit(run) // AVPN (review R46 R1)' \
    || bad "P5: the worker gives the run slot back when its run returned"
up="$(code "$UP")"
has "$(sbody "$UP" 'func stopXrayThenReleaseUpstream(')" 'guard let renewer = tribeUpstream.takeRenewerForStop() else {' \
    || bad "P5: the stop takes the renewer and closes its slot in one step"
has "$(sbody "$UP" 'func attachUpstreamRenewer(')" 'guard tribeUpstream.attachRenewer(renewer) else {' \
    || bad "P5: a renewer attaches only while the session's stop has not taken the slot"
has "$(sbody "$UP" 'func beginUpstreamMeter(')" 'tribeUpstream.openRenewerSlot()' || bad "P5: a fresh tunnel start opens the slot"

REC="$CLIENT/../recipes/hev-socks5-tunnel"
grep -F '"patches/0002-run-scoped-stop.patch"' "$REC/conandata.yml" > /dev/null || bad "P5: the hev recipe applies the run-scoped stop (patch 0002)"
grep -F 'self.requires("hev-socks5-tunnel/2.15.0-tribe.2"' "$CLIENT/../conanfile.py" > /dev/null || bad "P5: the app pins the hev package with patches 0002 + 0003"
grep -F '"patches/0003-sticky-session-cancel.patch"' "$REC/conandata.yml" > /dev/null || bad "P5: the hev recipe applies the sticky session cancel (patch 0003)"
grep -F 'self->timeout = self->cancelled ? 0 : timeout;' "$REC/patches/0003-sticky-session-cancel.patch" > /dev/null || bad "P5: a cancelled session's timeout cannot be re-armed"
grep -F 'if (!run_scope) {' "$REC/patches/0002-run-scoped-stop.patch" > /dev/null || bad "P5: a request is kept only inside a run"

# ---- P6 ----
roam="$(sbody "$PTP" 'private func handle(networkChange changePath: Network.NWPath, completion: @escaping (Error?) -> Void) {')"
has "$roam" 'driver.run(completion: completion)' || bad "P6: the network-change restart goes through XrayRoamDriver"
has "$roam" 'endTunnel: { [weak self] error in self?.cancelTunnelWithError(error) },' || bad "P6: without the key a restart that failed twice ends the tunnel (build 146)"
# build 147: a keep-tunnel session - the lease check stays first, then the one gate, then the recovery engine; the
# driver that can end the tunnel is reached only without the key
before "$roam" 'if upstreamBlocksCoreRestart {' 'guard !xrayKeepTunnel else {' || bad "P6: the lease check comes before the keep-tunnel branch"
before "$roam" 'guard !xrayKeepTunnel else {' 'guard xrayRestartAllowed() else {' || bad "P6: a keep-tunnel session asks the one restart gate"
before "$roam" 'guard xrayRestartAllowed() else {' 'xrayRecovery.uplinkChanged(completion: completion)' || bad "P6: the gate is asked before the keep-tunnel restart"
before "$roam" 'xrayRecovery.uplinkChanged(completion: completion)' 'let driver = XrayRoamDriver(' || bad "P6: the driver that can end the tunnel is built only for a session without the key"
if printf '%s\n' "$roam" | grep -F 'self?.reasserting = false' > /dev/null; then bad "P6: reasserting may not be cleared outside the driver's success"; fi
sched="$(sbody "$PTP" 'private func scheduleNetworkChangeHandling(')"
has "$sched" 'self.networkChangeApplyQueue.async {' || bad "P6: the restart runs on its own serial queue"
if printf '%s\n' "$sched" | grep -F 'DispatchQueue.main.async' > /dev/null; then bad "P6: the restart must not run on the main queue"; fi
drv="$(code "$IOS/XraySocketCallbackLifecycle.swift")"
has "$drv" 'guard failed else { return .connected }' && has "$drv" 'return attempt < 2 ? .retry : .endTunnel' \
    || bad "P6: only a restart that did not fail is connected; one retry, then the end"
has "$drv" 'let next = XrayCoreRecovery.next(keepTunnel: recovery != nil, failed: error != nil, superseded: kind.superseded,' \
    || bad "P6: the driver's decision is XrayCoreRecovery.next (the table of build 146 without recovery hooks)"
REC="$IOS/XrayCoreRecovery.swift"
RECP="$IOS/PacketTunnelProvider+XrayRecovery.swift"
has "$(code "$REC")" 'switch XrayRoamRestart.next(failed: failed, superseded: superseded, leaseEnded: leaseEnded,' \
    || bad "P6: without the key XrayCoreRecovery.next is XrayRoamRestart.next"
[ "$(printf '%s\n' "$drv" | grep -c 'ops.setReasserting')" = "1" ] && has "$drv" 'setReasserting: ops.setReasserting,' \
    || bad "P6: the recovery engine only hands reasserting to the driver, it never sets it"
[ "$(code "$RECP" | grep -c 'reasserting = ')" = "1" ] && has "$(code "$RECP")" 'setReasserting: { [weak self] on in self?.reasserting = on },' \
    || bad "P6: the provider's recovery glue sets reasserting only through the driver's operation"
has "$(sbody "$PTP" 'private func cancelPendingNetworkChangeHandling() {')" 'xrayRecovery.reset(ops: nil)' \
    || bad "P6: a start and a stop cancel the pending recovery attempt"

# ---- P7 (device rounds air-F / air-G, case W4) ----
# The in-place restart of the Xray core keeps the session's network settings: startXray applies them only through
# XrayNetworkSettingsStep, and the step keeps them for a restart of a session that has them.
XR="$IOS/PacketTunnelProvider+Xray.swift"
sx="$(sbody "$XR" 'func startXray(preservingCounters: Bool = false,')"
has "$sx" 'let settingsStep = XrayNetworkSettingsStep.forStart(inSessionRestart: preservingCounters,' || bad "P7: startXray decides the settings step"
[ "$(printf '%s\n' "$sx" | grep -c 'setTunnelNetworkSettings(')" = "1" ] || bad "P7: one place applies the network settings"
has "$sx" 'applyNetworkSettings(settings, settingsReady)' || bad "P7: the settings are applied only in the .apply step"
has "$sx" 'setTunnelNetworkSettings(value) { error in' || bad "P7: applyNetworkSettings is the one place that hands settings to the system"
has "$sx" 'if !preservingCounters { xrayNetworkSettingsApplied = false }' || bad "P7: a fresh start forgets the previous session's settings"
has "$drv" 'inSessionRestart && appliedInSession ? .keep : .apply' || bad "P7: an in-session restart keeps applied settings"

# ---- P8 (build 147, plan ios-ondemand-xray; CONNECT-INVARIANTS §27) ----
# A keep-tunnel Xray extension never ends its tunnel itself: the three cancelTunnelWithError of build 146 stay, each
# behind `guard !xrayKeepTunnel`; nothing of the recovery names the call.
xr="$(code "$XR")"
[ "$(printf '%s\n' "$xr" | grep -c 'cancelTunnelWithError(')" = "2" ] || bad "P8: PacketTunnelProvider+Xray.swift has exactly the two cancelTunnelWithError of build 146"
prot="$(sbody "$XR" 'private func xraySocketProtectionFailed(identity: XraySocketCallbackIdentity) {')"
before "$prot" 'guard !xrayKeepTunnel else { return }' 'cancelTunnelWithError(XrayErrors.socketProtectionFailed)' \
    || bad "P8: the socket-protection cancel sits behind !xrayKeepTunnel"
hevx="$(sbody "$XR" 'private func handleTun2socksExit(_ exitCode: Int32, generation: UInt64) {')"
before "$hevx" 'guard !xrayKeepTunnel else {' 'cancelTunnelWithError(XrayErrors.tun2socksExited)' \
    || bad "P8: the hev-exit cancel sits behind !xrayKeepTunnel"
before "$hevx" 'xrayCoreFault("hev_exit", error: XrayErrors.tun2socksExited, tunnel: tunnel)' 'cancelTunnelWithError(XrayErrors.tun2socksExited)' \
    || bad "P8: with the key a hev that returned goes to the in-place recovery"
has "$(sbody "$XR" 'func protectXraySocket(fd: uintptr_t, identity: XraySocketCallbackIdentity) -> Bool {')" \
    'switch XrayCoreRecovery.protectFailureAction(keepTunnel: xrayKeepTunnel) {' || bad "P8: a failed socket bind is decided by protectFailureAction"
before "$roam" 'guard !xrayKeepTunnel else {' 'cancelTunnelWithError(' || bad "P8: the network-change cancel sits behind !xrayKeepTunnel"
[ "$(code "$PTP" | grep -c 'cancelTunnelWithError(')" = "1" ] || bad "P8: PacketTunnelProvider.swift has exactly the one cancelTunnelWithError of build 146"
for f in "$RECP" "$REC"; do
    if code "$f" | sed 's,//.*$,,' | grep -F 'cancelTunnelWithError' > /dev/null; then bad "P8: $(basename "$f") must never end the tunnel"; fi
done
engine="$(printf '%s\n' "$drv" | awk 'index($0, "final class XrayCoreRecoveryEngine {") == 1 { on = 1 } on { print }' | sed 's,//.*$,,')"
if printf '%s\n' "$engine" | grep -F 'cancelTunnelWithError' > /dev/null; then bad "P8: the recovery engine must never end the tunnel"; fi
has "$engine" 'endTunnel: { _ in },' || bad "P8: the recovery engine hands the driver an endTunnel that does nothing"
start="$(sbody "$PTP" 'override func startTunnel(')"
has "$start" 'xrayKeepTunnel = XrayCoreRecovery.keepTunnel(metadata: metadata)' || bad "P8: the key is read from the profile's metadata at startTunnel"
before "$start" 'let tunnel = xrayBeginRecoverySession()' 'startXray(outcome: { [weak self] outcome in' || bad "P8: the recovery starts over before the Xray start"
has "$start" 'self.xrayAnswerStart(outcome, tunnel: tunnel, expected: expected, completionHandler: completionHandler)' || bad "P8: preserve the start binding"
has "$(sbody "$XR" 'func handleXrayStatusMessage(completionHandler: ((Data?) -> Void)? = nil) {')" 'if let down = xrayEngineDownReply() {' \
    || bad "P8: the Xray status reply says engine_down first"
has "$(sbody "$RECP" 'func xrayEngineDownReply() -> Data? {')" 'guard xrayKeepTunnel, xrayRecovery.engineDown else { return nil }' \
    || bad "P8: engine_down is told only by a keep-tunnel session whose core is down"

before "$start" 'guard survivalMetadata == nil || survivalStartAllowed' 'let tunnel = xrayBeginRecoverySession()' \
    || bad "survival: stale OS start must be refused"
has "$(sbody "$RECP" 'func xrayAnswerStart(')" 'survivalBinding == expected && survivalStartAllowed' || bad "validate the final OS answer"
before "$tun" 'self.survivalMetadata != nil, !self.survivalStartAllowed' 'self?.xrayRuntimeSession.enterHev(' \
    || bad "survival: check intent again before forwarding"
hold="$(sbody "$REC" 'static func holdSettings(')"
has "$hold" 'NEIPv4Route.default()' && has "$hold" 'NEIPv6Route.default()' && has "$hold" 'NEDNSSettings(' \
    && ! has "$hold" 'excludedRoutes' && has "$hold" 'matchDomains = [""]' && has "$sx" 'applyXraySplitTunnel(' \
    && has "$sx" 'settings = XrayCoreRecovery.holdSettings(fullDNS: true, dns: dnsArray)' \
    && ! has "$(code "$RECP")" 'self.setTunnelNetworkSettings(' \
    || bad "survival: hold needs full capture"
has "$xr" 'XrayCoreRecovery.advertise(&m)' && has "$(code "$IOS/PacketTunnelProvider+DataWatch.swift")" 'XrayCoreRecovery.advertise(&metadata)' || bad "both replies must advertise the wire contract"
has "$(body "$FACADE" 'void AvpnEngineQml::guardedStop(')" 'disconnectVpn();' || bad "a down tunnel may still own a rule"
has "$(body "$FACADE" 'void AvpnEngineQml::pauseForShopping(')" 'm_survivalPause' || bad "pause must supersede a restoration"
has "$fac" 'm_configSvc->cachedSurvivalRollback()' || bad "cold rollback must reach controller"
before "$tun" '!self.survivalStartAllowed' 'self.retireXrayCallback(identity: callbackIdentity, stopCore: true)' || bad "survival: retire denied core"
has "$(body "$FACADE" 'QString AvpnEngineQml::orbTap()')" '|| restoringSession()' || bad "restore tap must cancel"
for pick in selectAutoImpl switchToNodeImpl pinAndReconnectImpl; do
    has "$(body "$FACADE" "void AvpnEngineQml::$pick(")" 'return stop();' || bad "$pick must cancel restoration"
done
has "$(body "$FACADE" 'void AvpnEngineQml::resumeFromPause()')" 'if (m_survivalPause)' || bad "pause lost on profile change"
has "$(body "$FACADE" 'void AvpnEngineQml::onTunnelEngineDown()')" 'survivalCapable()' || bad "legacy engine_down must restart"
has "$(body "$CTL" 'void IosController::reconcileSurvival(')" 'SessionPhase::Starting' || bad "clean up a starting tunnel"
if has "$(body "$CTL" 'bool IosController::setupXray()')" 'md.remove("survival_version")'; then bad "split profiles must survive"; fi
up="$(body "$CLIENT/core/serviceEngine/VpnConnectionTunnelControl.cpp" 'TunnelResult VpnConnectionTunnelControl::up(')"
before "$up" 'if (xrayNode)' 'if (survival) meta.insert(QStringLiteral("survival_version"), 1)' &&
    has "$up" 'survival || avpn::TuningStore::flag(QStringLiteral("ios_on_demand_xray"), false)' &&
    ! has "$(body "$CLIENT/core/serviceEngine/VpnConnectionTunnelControl.cpp" 'TunnelResult VpnConnectionTunnelControl::upUpstream(')" 'survival_version' || bad "survival envelope must be own-Xray only"
has "$(body "$CTL" 'avpn_ios::OnDemandSessionFacts IosController::onDemandFacts()')" 'survival_capability' || bad "profile cannot self-authorize"

# ---- P9 (build 147, review F3) ----
before "$sx" 'UpstreamOsStart.decide(startSource: tribeStartSource, plan: upstreamPlan) == .refuse' 'beginUpstreamMeter(upstreamPlan)' \
    || bad "P9: a provider profile started by iOS is refused before the meter (and the renewer slot) opens"
before "$sx" 'UpstreamOsStart.decide(startSource: tribeStartSource, plan: upstreamPlan) == .refuse' 'xrayRuntimeSession.beginSession(' \
    || bad "P9: ... before a runtime session begins"
before "$sx" 'UpstreamOsStart.decide(startSource: tribeStartSource, plan: upstreamPlan) == .refuse' 'setTunnelNetworkSettings(' \
    || bad "P9: ... before any network settings"
before "$sx" 'UpstreamOsStart.decide(startSource: tribeStartSource, plan: upstreamPlan) == .refuse' 'self.setupAndStartXray(' \
    || bad "P9: ... before the core starts"
has "$(code "$IOS/UpstreamLeaseMachine.swift")" 'guard startSource == nil else { return .proceed }' \
    || bad "P9: a start that names its source (the app, our commands) is never refused"

# ---- P10 (build 147: the device verification fault hook is not in release builds) ----
[ "$(grep -c '^#if TRIBE_XRAY_FAULT_HOOK$' "$RECP")" = "1" ] && [ "$(grep -c '^#else$' "$RECP")" = "1" ] && [ "$(grep -c '^#endif$' "$RECP")" = "1" ] \
    || bad "P10: the hook is one #if TRIBE_XRAY_FAULT_HOOK / #else / #endif block"
outside="$(awk '/^#if TRIBE_XRAY_FAULT_HOOK$/ { off = 1 } !off { print } /^#else$/ { off = 0 }' "$RECP" | grep -v '^[[:space:]]*//' || true)"
for word in 'XrayDebugFaults' 'tryQuit' 'XrayErrors.injected' 'return .injected' 'TribeDebugXrayFault'; do
    if printf '%s\n' "$outside" | grep -F -- "$word" > /dev/null; then bad "P10: $word outside the #if TRIBE_XRAY_FAULT_HOOK block"; fi
done
has "$outside" 'func xrayDebugFaultOnStart(inSessionRestart: Bool, osStart: Bool) -> Error? { nil }' \
    && has "$outside" 'func xrayDebugFaultOnOsStartSettings() -> Error? { nil }' && has "$outside" 'func xrayDebugFaultSessionBegan() {}' \
    || bad "P10: without the condition the hook's entry points do nothing"
for f in "$XR" "$PTP" "$REC" "$IOS/XraySocketCallbackLifecycle.swift"; do
    if code "$f" | grep -F -e 'XrayDebugFaults' -e 'XrayErrors.injected' -e 'TRIBE_XRAY_FAULT_HOOK' > /dev/null; then
        bad "P10: $(basename "$f") reaches into the fault hook"
    fi
done
NECM="$CLIENT/ios/networkextension/CMakeLists.txt"
grep -F 'option(TRIBE_XRAY_FAULT_HOOK "Device verification only: fault injection into the Xray extension" OFF)' "$NECM" > /dev/null \
    || bad "P10: the CMake option of the hook is OFF by default"
# No build script of this tree switches it on (release scripts and CMake live under scripts/, deploy/, client/).
for d in "$CLIENT/../scripts" "$CLIENT/../deploy" "$CLIENT/cmake" "$CLIENT/ios" "$CLIENT/macos"; do
    [ -d "$d" ] || continue
    others="$(grep -rlF 'TRIBE_XRAY_FAULT_HOOK' "$d" 2>/dev/null | grep -v -e '/ios/networkextension/CMakeLists.txt$' || true)"
    [ -z "$others" ] || bad "P10: a build script names TRIBE_XRAY_FAULT_HOOK (no script may switch it on): $others"
done

# ---- P11 (build 147, review round 2 F1 / F2: the tunnel session is one identity) ----
rts="$(code "$RTS")"
has "$rts" 'guard ticket != 0, ticket == tunnel, tunnelOpen else { return nil }' \
    || bad "P11: a restart is admitted only for the current tunnel session that is not stopping, under the generation's lock"
has "$sx" 'guard let admitted = xrayRuntimeSession.beginRestart(tunnel: restartTunnel, protocolName: "xray") else {' \
    || bad "P11: a restart that names its tunnel session takes its generation through beginRestart"
[ "$(printf '%s\n' "$sx" | grep -c 'xrayRuntimeSession.beginSession(')" = "1" ] && [ "$(printf '%s\n' "$sx" | grep -c 'xrayRuntimeSession.beginRestart(')" = "1" ] \
    || bad "P11: startXray takes a generation in exactly two places (a start, a ticketed restart)"
before "$sx" 'UpstreamOsStart.decide(startSource: tribeStartSource, plan: upstreamPlan) == .refuse' 'xrayRuntimeSession.beginRestart(' \
    || bad "P11: nothing is begun before the provider-profile refusal"
has "$stopx" 'guard let admitted = xrayRuntimeSession.beginRestartStop(tunnel: restartTunnel) else {' \
    || bad "P11: the restart's stop of the core is admitted by its tunnel session's ticket"
before "$stopx" 'xrayRuntimeSession.beginRestartStop(tunnel: restartTunnel)' 'tribeScanStopAllIfUsed(reason: "core_stop")' \
    || bad "P11: a restart that lost its tunnel session stops nothing"
before "$stopx" 'xrayRuntimeSession.beginRestartStop(tunnel: restartTunnel)' 'XrayHevStop.execute(' \
    || bad "P11: ... not hev either"
[ "$(printf '%s\n' "$stopx" | grep -c 'xrayRuntimeSession.beginStopReportingHev()')" = "1" ] \
    || bad "P11: stopXray moves the generation in exactly two places (a stop, a ticketed restart's stop)"
has "$rts" 'func beginRestartStop(tunnel ticket: UInt64) -> (generation: UInt64, hevRun: UInt64)? {' \
    || bad "P11: the ticketed stop lives beside the generation"
recp="$(code "$RECP")"
has "$recp" 'stopCore: { [weak self] in self?.stopXray(restartOf: tunnel) { } },' \
    || bad "P11: the keep-tunnel recovery's stop presents its tunnel session's ticket"
has "$roam" 'stopCore: { [weak self] in self?.stopXray { } },' || bad "P11: the stop of a session without the key presents no ticket (build 146)"
has "$recp" 'self.startXray(preservingCounters: true, restartOf: tunnel, completionHandler: done)' \
    || bad "P11: the keep-tunnel recovery's restart presents its tunnel session's ticket"
[ "$(printf '%s\n' "$recp" | grep -c 'startXray(')" = "1" ] || bad "P11: the recovery glue starts the core in one place"
begin="$(sbody "$RECP" 'func xrayBeginRecoverySession() -> UInt64 {')"
before "$begin" 'let tunnel = xrayRuntimeSession.beginTunnel()' 'xrayRecovery.reset(ops: xrayKeepTunnel ? xrayRecoveryOps(tunnel: tunnel) : nil, tunnel: tunnel)' \
    || bad "P11: the recovery engine serves the tunnel session that just began"
cancel="$(sbody "$PTP" 'private func cancelPendingNetworkChangeHandling() {')"
before "$cancel" 'xrayRuntimeSession.endTunnel()' 'xrayRecovery.reset(ops: nil)' || bad "P11: a start and a stop end the tunnel session"
before "$stop" 'cancelPendingNetworkChangeHandling()' 'stopXrayThenReleaseUpstream(completionHandler: completionHandler)' \
    || bad "P11: the tunnel session ends before the stop's own generation move"
has "$hevx" 'guard let tunnel = xrayRuntimeSession.failReportingTunnel(generation: generation) else { return }' \
    || bad "P11: a hev exit is reported with the tunnel session its generation was begun in"
has "$(sbody "$RECP" 'func xrayAnswerStart(')" 'outcome, tunnel: tunnel, keepTunnel: xrayKeepTunnel, osStart: tribeStartSource == nil,' \
    || bad "P11: a start's outcome is answered for its own tunnel session"
has "$(code "$REC")" 'fault(cause: "os_start", error: error, tunnel: tunnel)' || bad "P11: a failed OS start is a fault of its own tunnel session"
has "$roam" 'self.startXray(preservingCounters: true, completionHandler: done)' \
    || bad "P11: the restart of a session without the key presents no ticket (build 146)"

# ---- P12 (build 147, review round 3 F2 / F10: the ticket is compared where the session's state is changed) ----
LIFE="$IOS/XraySocketCallbackLifecycle.swift"
sect="$(sbody "$LIFE" 'private func inSession<T>(')"
before "$sect" 'lock.lock()' 'guard ticket != 0, ticket == tunnel, ops != nil else { return nil }' \
    && before "$sect" 'guard ticket != 0, ticket == tunnel, ops != nil else { return nil }' 'return body(&session)' \
    || bad "P12: inSession compares the ticket under the lock, before the change"
[ "$(printf '%s\n' "$sect" | grep -c 'lock.unlock()')" = "1" ] && has "$sect" 'defer { lock.unlock() }' \
    || bad "P12: inSession holds the lock from the comparison to the end of the change"
[ "$(printf '%s\n' "$engine" | grep -c '&session')" = "1" ] || bad "P12: the session's state is handed out for a change in one place (inSession)"
[ "$(printf '%s\n' "$engine" | grep -cE '^[[:space:]]+session = Session\(\)[[:space:]]*$')" = "1" ] \
    && has "$(sbody "$LIFE" 'func reset(ops newOps: Ops?, tunnel ticket: UInt64 = 0) {')" 'session = Session()' \
    || bad "P12: the session's state is replaced whole in one place (reset)"
if printf '%s\n' "$engine" | grep -E 'session\.[A-Za-z.?]+ (=|\+=|-=) |session\.ledger\.note' > /dev/null; then
    bad "P12: the engine writes the session's state outside reset and inSession"
fi
has "$engine" 'private func attempt(cause: String, reassert: Bool, token: UInt64, completion: ((Error?) -> Void)?) {' \
    && has "$engine" 'let claim = inSession(token, "attempt")' || bad "P12: an attempt claims its slot for the tunnel session it was decided for"
has "$engine" 'guard s.pending?.mark === mark else { return nil }' || bad "P12: a timer's callback acts only while the slot is its own"
for call in 'inSession(token, "hold")' 'inSession(token, "schedule")' 'inSession(token, "timer")' 'inSession(token, "attempt_done")' 'inSession(ticket, "core_lost")'; do
    has "$engine" "$call" || bad "P12: $call - the change is made for the ticket the caller came with"
done

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "ios start park wiring: OK (P1 controller, P2 facade, P3 extension + app log, P4 owner + engine, P5 hev stop + renewer, P6 roam restart + keep-tunnel gate, P7 settings kept, P8 no self-cancel with the key, P9 provider OS start refused, P10 fault hook not in release, P11 one tunnel-session identity, P12 recovery state changed under its ticket)"
