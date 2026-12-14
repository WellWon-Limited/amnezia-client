"""Compile these exact source ranges from the separately checked-out candidate."""
from pathlib import Path
import subprocess
import sys

candidate = Path(sys.argv[1])
output = Path(sys.argv[2])
output.mkdir(parents=True, exist_ok=True)
revision = subprocess.check_output(["git", "-C", candidate, "rev-parse", "HEAD"], text=True).strip()
assert revision == "8918ae84348a0b28e3efa722b64d0f17ae4bff71", revision


def extract(path, start, end):
    source = (candidate / path).read_text(encoding="utf-8")
    assert source.count(start) == 1, start
    begin = source.index(start)
    finish = source.index(end, begin) + len(end)
    print(f"{revision} {path} lines {source.count(chr(10), 0, begin)+1}-{source.count(chr(10), 0, finish)+1}")
    return source[begin:finish] + "\n"


controller = "client/ui/controllers/api/subscriptionUiController.cpp"
core = "client/core/controllers/coreSignalHandlers.cpp"
# The signature shares its opening Q_OS_WIN directive with the preceding method.
# Reinstate the directive to balance the #endif at the start of the extracted body.
(output / "validation.inc").write_text("#ifdef Q_OS_WIN\n" + extract(
    controller, "void SubscriptionUiController::validateConfigFor(", "\n}"), encoding="utf-8")
(output / "restore.inc").write_text(extract(core, "const auto complete = [self = QPointer<CoreSignalHandlers>", "\n            };"), encoding="utf-8")
(output / "cancel.inc").write_text(extract(core, "const auto cancelRestore = ", "};"), encoding="utf-8")
(output / "intent.inc").write_text(extract("client/core/serviceEngine/AvpnEngineQml.h", "bool startupIntentUnchanged() const", "}"), encoding="utf-8")

(output / "handler.inc").write_text(extract("client/vpnConnection.cpp", "void VpnConnection::onConnectionStateChanged(", "\n}"), encoding="utf-8")
