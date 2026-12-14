"""Verify one pinned original installer before the isolated Windows tray test."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

REPO = "WellWon-Limited/amnezia-client"
SHA = "2539a21da48e7ea2d4a2d5f12f532d419e2cb8ae"
SOURCES = {
    "modern": (49350492859, 322866705, "tribe-windows.yml", "windows_x64", "push"),
    "legacy": (49350927430, 448370304, "tribe-windows7.yml", "windows7_x64", "workflow_dispatch"),
}


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{REPO}/{path}"]))


pin = json.loads(Path(__file__).with_name("artifact.json").read_text())
line = pin["line"]
run, workflow_id, workflow, suffix, event = SOURCES[line]
meta = api(f"actions/runs/{run}")
assert (meta["head_sha"], meta["head_branch"], meta["path"], meta["workflow_id"], meta["event"], meta["run_attempt"]) == (
    SHA, "ci-build", f".github/workflows/{workflow}", workflow_id, event, 1)
assert meta["head_repository"]["full_name"] == REPO
expected_name = f"TribeVPN_5.1.122.152_{suffix}.exe"
asset, = [a for a in api(f"actions/runs/{run}/artifacts")["artifacts"] if a["name"] == expected_name]
assert not asset["expired"] and asset["id"] == pin["id"] and asset["digest"] == pin["digest"]
assert asset["size_in_bytes"] == pin["bytes"] and asset["workflow_run"]["id"] == run
exe = Path(os.environ["RUNNER_TEMP"]) / "TribeVPN-qa-installer.exe"
with exe.open("wb") as stream:
    subprocess.run(["gh", "api", f"repos/{REPO}/actions/artifacts/{asset['id']}/zip"], stdout=stream, check=True)
with exe.open("rb") as stream:
    assert stream.read(2) == b"MZ", "Expected an unarchived original Windows executable"
    stream.seek(0)
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
assert "sha256:" + digest == pin["digest"] and exe.stat().st_size == pin["bytes"]
print(f"Verified {line} original {expected_name} {exe.stat().st_size} bytes, SHA256={digest}")
print(f"Workflow {workflow} ({workflow_id}), run {run}, attempt 1, artifact {asset['id']}, commit {SHA}.")
with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
    print(f"TRIBE_QA_INSTALLER_TYPE={line}", file=env)
