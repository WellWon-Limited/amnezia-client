"""Add exact baseline and installed-version assertions to the original installer smoke."""
from pathlib import Path
import os

script = Path("deploy/tribe/windows-installer-smoke.ps1").read_text(encoding="utf-8")


def inject_after(line, addition):
    global script
    assert script.count(line) == 1, line
    script = script.replace(line, line + "\n" + addition)


inject_after("Invoke-WebRequest -Uri $PublishedUrl -OutFile $published -UseBasicParsing", """
if ((Get-FileHash -LiteralPath $published -Algorithm SHA256).Hash -ne '5c0293cecc3ba102e8c20bb60fb426588ae085661ebadc2d3ee454cd80be021e') {
    throw 'The downloaded baseline differs from the original 151 installer.'
}
""")
installed_version = """
$actualVersion = (Get-Item (Join-Path $installDir 'AmneziaVPN.exe')).VersionInfo.FileVersion
if ($actualVersion -ne 'VERSION') { throw "Expected VERSION, installed $actualVersion" }
Write-Host "Verified installed GUI version $actualVersion."
"""
for operation, version in (("Install $published", "5.1.121.151"), ("Install $setup", "5.1.122.152")):
    matches = [line for line in script.splitlines() if line.startswith(f"Check (({operation}) -eq 0)")]
    inject_after(matches[0], installed_version.replace("VERSION", version))
Path(os.environ["RUNNER_TEMP"], "signed-upgrade-smoke.ps1").write_text(script, encoding="utf-8-sig")
