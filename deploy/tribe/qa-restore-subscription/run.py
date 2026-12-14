"""Exercise the actual Windows subscription validator with deterministic reply signals."""
from pathlib import Path
import subprocess
import tempfile

base = Path(__file__).resolve().parent
repo = base.parents[2]
source = (repo / "client/ui/controllers/api/subscriptionUiController.cpp").read_text(encoding="utf-8")
start = source.index("void SubscriptionUiController::validateConfigFor(")
end = source.index("void SubscriptionUiController::setCurrentProtocol(", start)
# The opening Windows preprocessor guard precedes both validateConfig and
# validateConfigFor in the product. Balance it around the extracted function.
body = "#ifdef Q_OS_WIN\n" + source[start:end]
with tempfile.TemporaryDirectory() as temp_dir:
    root = Path(temp_dir)
    (root / "handler.inc").write_text(body, encoding="utf-8")
    (root / "case.cpp").write_text((base / "case.cpp").read_text(), encoding="utf-8")
    (root / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\n"
        "project(subscription_check LANGUAGES CXX)\n"
        "add_executable(subscription_check case.cpp)\n"
        "target_compile_features(subscription_check PRIVATE cxx_std_17)\n"
        "enable_testing()\n"
        "add_test(NAME restore-subscription COMMAND subscription_check)\n"
    )
    subprocess.run(["cmake", "-S", ".", "-B", "out"], cwd=root, check=True)
    subprocess.run(["cmake", "--build", "out", "--config", "Release"], cwd=root, check=True)
    subprocess.run(["ctest", "--test-dir", "out", "-C", "Release", "--verbose"], cwd=root, check=True)
