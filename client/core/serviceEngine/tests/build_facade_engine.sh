#!/bin/bash
# Автономная сборка+запуск последовательностей фасада AvpnEngineQml против настоящего ServiceEngine
# (фикс-волна 2026-09-22, зона CL-A, пробелы критика полноты): флаппинг сети не глушит DEAD (GAP-2),
# повтор после дедлайна свитча сохраняет цель и бюджет лечения (GAP-3). По образцу
# build_engine_reliability.sh (QtCore/QtNetwork). OUT — путь бинаря.
set -e
QT="${QT_ROOT:-$HOME/Qt/6.10.2/macos}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$HERE/../../.."
MAIN_CLIENT="${AVPN_MAIN_CLIENT:-$HOME/amnezia-client/client}"
OUT="${OUT:-/tmp/avpn_facade_engine_check}"
SHIM="$(mktemp -d)"
trap 'rm -rf "$SHIM"' EXIT
printf '#pragma once\n#define QKEYCHAIN_EXPORT\n' > "$SHIM/qkeychain_export.h"
SRC="$HERE/.."
# Preprocess the Windows branches without exposing host Qt headers to Q_OS_WIN.
# Compile the small facade handlers in the simulator. Check the GUI wiring separately.
set -o pipefail
windows_source() {
  sed -E '/^[[:space:]]*#[[:space:]]*include/d' "$1" |
    clang++ -E -P -x c++ -DQ_OS_WIN -DAVPN_ENGINE_ENABLED -DAMNEZIA_DESKTOP -
}
windows_source "$SRC/AvpnEngineQml.cpp" > "$SHIM/facade"
windows_source "$SRC/AvpnIntentBridge.cpp" > "$SHIM/bridge"
windows_source "$CLIENT/ui/utils/systemTrayNotificationHandler.cpp" > "$SHIM/tray"
windows_source "$CLIENT/core/controllers/coreSignalHandlers.cpp" > "$SHIM/core"
windows_source "$CLIENT/amneziaApplication.cpp" > "$SHIM/app"
windows_source "$CLIENT/ui/controllers/api/subscriptionUiController.cpp" > "$SHIM/subscription"
windows_source "$CLIENT/core/controllers/selfhosted/installController.cpp" > "$SHIM/install"
windows_source "$CLIENT/core/controllers/coreController.h" > "$SHIM/owner"
windows_source "$CLIENT/ui/controllers/api/subscriptionUiController.h" > "$SHIM/subscription_h"
windows_source "$CLIENT/core/controllers/api/subscriptionController.h" > "$SHIM/api_h"
windows_source "$CLIENT/core/controllers/selfhosted/installController.h" > "$SHIM/install_h"
sed -n '/^bool isLegacyApiSubscription(/,/^}/p; /^bool isApiV2Subscription(/,/^}/p' "$CLIENT/core/utils/serverConfigUtils.cpp" > "$SHIM/kinds.inc"
sed -n '/^    bool startupIntentUnchanged()/p' "$SRC/AvpnEngineQml.h" > "$SHIM/intent.inc"
python3 - "$SHIM" > "$SHIM/windows_handlers.inc" <<'PY'
import re, sys
from pathlib import Path
src = Path(sys.argv[1])
def body(file, signature):
    code = (src / file).read_text()
    start = code.index(signature)
    return code[start:code.index("\n}", start) + 2]

for signature in ("void AvpnEngineQml::stop(", "void AvpnEngineQml::switchToNodeImpl(",
                  "void AvpnEngineQml::selectAutoImpl(", "bool AvpnEngineQml::kickDevice("):
    print(body("facade", signature).replace("AvpnEngineQml::", "", 1))
tray = (src / "tray").read_text()
for action in ("Disconnect", "Quit"):
    callback = tray.split("m_trayAction" + action + " =", 1)[1].split("[this]()", 1)[1].split("});", 1)[0]
    print("void tray" + action + "()", callback.replace("qApp->quit()", "quit()") + "}")
core = body("core", "void CoreSignalHandlers::initNotificationHandler(")
assert re.search(r"&NotificationHandler::disconnectRequested,\s*engine,\s*&avpn::AvpnEngineQml::stop\);", core)
assert "ConnectionUiController::closeConnection" not in core
startup = body("core", "void CoreSignalHandlers::initAutoConnectHandler(")
assert re.search(r"&ConnectionController::openConnectionRequested,\s*engine,\s*&avpn::AvpnEngineQml::savedProfileRequested", startup)
assert "setDefaultServer" not in startup and "openConnectionTo(serverId)" in startup  # 836: restore keeps the default server
facade = (src / "facade").read_text()
assert "observeSavedProfile(state, serverId);" in facade
assert 'emit updateRestoreRequested(intent.value(QStringLiteral("AvpnIntent/serverId")).toString());' in facade
assert "noteUserStart();" in body("facade", "void AvpnEngineQml::start(")
assert "m_pendingProfileId.clear();" in body("facade", "void AvpnEngineQml::noteIntentChange(")
assert "++m_intentSerial;" in body("facade", "void AvpnEngineQml::noteIntentChange(")
assert "noteIntentChange();" in body("facade", "void AvpnEngineQml::stopSession(")
for signal in ("defaultServerRequested", "prepareConfig", "closeConnectionRequested"):
    assert "::" + signal + ", this, cancelRestore)" in startup
subscription = body("subscription", "void SubscriptionUiController::validateConfigFor(")
assert "validateAndUpdateConfig(serverId," in subscription and "getDefaultServerId" not in subscription
assert 'qWarning() << "[avpn restore]' in subscription
with (src / "windows_subscription.inc").open("w") as out:
    api = (src / "api_h").read_text()
    print(api[api.index("struct ProtocolData"):api.index("explicit SubscriptionController")], file=out)
    ui = (src / "subscription_h").read_text()
    print(ui[ui.index("enum class CaptchaFlow"):ui.index("} m_captchaState;")] + "} m_captchaState;", file=out)
    for method in ("validateConfig", "validateConfigFor", "onCaptchaSolved", "onRefreshCaptchaRequested",
                   "resolveUpdateCaptcha", "emitCaptchaUpdateSuccess"):
        print(body("subscription", "void SubscriptionUiController::" + method + "(")
              .replace("SubscriptionUiController::", "", 1), file=out)
install = body("install", "void InstallController::validateConfigFor(")
assert "validateAndPrepareConfig(serverId)" in install
assert re.search(r"if \(complete\)\s*m_restoreWorkers\.addFuture\(future\);", install)
assert re.search(r"m_restoreWorkers\.setCancelOnWait\(true\);\s*m_restoreWorkers\.waitForFinished\(\);", (src / "install_h").read_text())
assert "processEvents" not in subscription and "QTimer::singleShot(kRestoreInputSettleMs, this," in subscription
assert "waitForRestoreWorkers();" in body("install", "InstallController::~InstallController(")
assert re.search(r"~CoreController\(\) override\s*\{\s*if \(m_installController\)\s*m_installController->waitForRestoreWorkers\(\);",
                 (src / "owner").read_text())
assert "noteUserStart(false);" in body("facade", "void AvpnEngineQml::startForDiagnostics(")
assert "Avpn_recordGuiIntent" not in body("facade", "void AvpnEngineQml::stopSession(")
assert re.search(r"if \(recordIntent\)\s*Avpn_recordGuiIntent\(true\);", body("facade", "void AvpnEngineQml::noteUserStart("))
# Use the actual callbacks with a temporary INI and a manually completed validation.
with (src / "windows_startup.inc").open("w") as out:
    for file, method in [("bridge", "Avpn_recordGuiIntent"), ("facade", "AvpnEngineQml::savedProfileRequested"),
                         ("facade", "AvpnEngineQml::observeSavedProfile")]:
        code = body(file, "void " + method + "(")
        print(code.replace("AvpnEngineQml::", "").replace("Vpn::ConnectionState", "Nat").replace("QSettings settings;", ""), file=out)
    print('#include "intent.inc"', file=out)
    print(body("facade", "void AvpnEngineQml::stop(").replace("AvpnEngineQml::", ""), file=out)
    tray_on = core.split("&NotificationHandler::connectRequested, this, ", 1)[1].split("});", 1)[0]
    print("void setup() { auto *engine = this; trayConnect =", tray_on, "};", file=out)
    cancel = startup.split("const auto cancelRestore = ", 1)[1].split("};", 1)[0]
    print("cancelRestore =", cancel, "};", file=out)
    code = startup[startup.index("auto *servers = "):]
    code = code.replace("connect(engine, &avpn::AvpnEngineQml::updateRestoreRequested, this, ", "restore = ")
    code = code.replace("QTimer::singleShot(1000, this, ", "automatic = ")
    print(code.replace("});", "};"), file=out)
assert "stop();" in body("facade", "QString AvpnEngineQml::orbTap(")
assert "stopSession();" in body("facade", "void AvpnEngineQml::sweepNodeFailed(")
assert "Avpn_recordGuiIntent" not in body("facade", "void AvpnEngineQml::guardedStop(")
exit_body = body("app", "AmneziaApplication::~AmneziaApplication(")
assert '"disconnectFromVpn"' in exit_body
assert not re.search(r"disconnectRequested|Avpn_recordGuiIntent|\bstop\(", exit_body)
PY

# The wake path of the facade (CONNECT-INVARIANTS §18) as each desktop compiles it: the production handlers and the code
# they meet (the tick, the uplink and reachability hooks, reconcile, the stop, the judgement of an attempt's result) for
# the simulation in wake_facade_sim.h.
sed -E '/^[[:space:]]*#[[:space:]]*include/d' "$SRC/AvpnEngineQml.cpp" |
  clang++ -E -P -x c++ -DQ_OS_MACOS -DAVPN_ENGINE_ENABLED -DAMNEZIA_DESKTOP - > "$SHIM/facade_macos"
python3 - "$SHIM" <<'PY'
import sys
from pathlib import Path
src = Path(sys.argv[1])
common = ["void daemonWakeEvent", "void onDaemonWakeup", "void onDaemonNetworkChanged", "void wakeLivenessProbe",
          "bool holdWakeProbeForUplink", "void wakeProbeUplinkBack", "void endWakeProbeChain", "void wakeTunnelDead",
          "void wakeKick", "bool wakeProbeEngineLive", "bool syncAttempt", "void giveUpAttempt", "void settleOperation",
          "void noteIntentChange", "void reconcile", "void guardedStop", "void stop"]
systems = {"macos": ("facade_macos", ["bool noteSleepSignal", "bool heldBySystemSleep", "void enterSystemSleep",
                                      "void leaveSystemSleep"]),
           "windows": ("facade", ["void stopSession"])}
for system, (file, extra) in systems.items():
    code = (src / file).read_text()
    def cut(start, end):
        return code.split(start, 1)[1].split(end, 1)[0]
    with (src / ("wake_" + system + ".inc")).open("w") as out:
        for name in common + extra:
            kind, method = name.split()
            signature = kind + " AvpnEngineQml::" + method + "("
            assert code.count(signature) == 1, signature
            start = code.index(signature)
            line = code[start:code.index("\n", start)]
            text = line if line.endswith("}") else code[start:code.index("\n}", start) + 2]
            print(text.replace("AvpnEngineQml::", "", 1), file=out)
        print("void transitionTick() { m_engine.attemptTick();",
              cut("m_engine.attemptTick();", "});\n    m_transitionTimer.start();"), "}", file=out)
        print("void onUplinkChanged(bool up) {",
              cut("&avpn::UplinkMonitor::changed, this, [this](bool up) {",
                  "});\n    connect(m_conn, &VpnConnection::daemonLost"), "}", file=out)
        print("void onReachability(QNetworkInformation::Reachability r) {",
              cut("[this](QNetworkInformation::Reachability r) {",
                  "});\n            connect(ni, &QNetworkInformation::transportMediumChanged"), "}", file=out)
PY

clang++ -std=c++17 -fPIC -include arm_acle.h \
  -I"$SHIM" \
  -I"$QT/include" -I"$QT/include/QtCore" -I"$QT/include/QtNetwork" \
  -I"$QT/lib/QtCore.framework/Headers" -I"$QT/lib/QtNetwork.framework/Headers" \
  -I"$CLIENT" -I"$MAIN_CLIENT" \
  -F"$QT/lib" \
  "$SRC/ServiceEngine.cpp" "$SRC/SubscriptionParser.cpp" "$SRC/Prober.cpp" \
  "$SRC/AwgConfigBuilder.cpp" \
  "$HERE/facade_engine_check.cpp" \
  -framework QtCore -framework QtNetwork -framework Foundation \
  -Wl,-rpath,"$QT/lib" -F"$QT/lib" \
  -o "$OUT"
echo ">>> сборка ок: $OUT"
"$OUT"
