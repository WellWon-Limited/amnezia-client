# macOS self-update regression checks

Run from the client repository:

```sh
bash client/core/serviceEngine/tests/build_self_update.sh
bash client/core/serviceEngine/tests/build_config_refresh.sh
WW_TEST=1 WW_TEST_ID=self-update python3 -B -m unittest discover \
  -s client/core/serviceEngine/tests -p test_self_update.py -v
```

The Qt runner compiles the real `SelfUpdate.cpp` with QtCore/QtTest, exercises URL
validation, cancellation, stdout/stderr separation, exit-status handling and the
handoff marker. It also compiles the implementation with `MACOS_NE` defined to
check the platform guard. Set `QT_ROOT` to use another installed Qt kit.

The Python suite extracts the embedded production shell script and runs it against
temporary app fixtures. Network, mount, signature and LaunchServices commands are
stubbed; PlistBuddy and file-system operations use local fixtures. It covers live
parent/exit/timeout, cancellation before handoff, successful replacement, download
and verification failures, failed replacement, failed launch and failed rollback.
It does not alter `/Applications`, launch the VPN, use its settings or access keys.

Self-update v2 (2026-09-22, spec tribe-front `docs/superpowers/specs/2026-09-22-macos-self-update-v2-design.md`):

```sh
bash client/core/serviceEngine/tests/build_launch_guard.sh
WW_TEST=1 WW_TEST_ID=launch-guard python3 -B -m unittest discover \
  -s client/core/serviceEngine/tests -p test_launch_guard.py -v
```

`launch_guard_check` covers the pure LaunchGuard logic (pending round-trip, start
decision incl. crash-loop on the third unconfirmed start and stale/foreign records,
rollback report → server JSON). `test_launch_guard.py` runs the embedded rollback
script against fixtures: trusted previous copy swapped in, failed copy kept for
diagnosis, `rollback.json` written, refusal on missing/untrusted previous copy,
parent wait, launch failure. `test_self_update.py` additionally covers the v2
finisher: previous copy kept in the state dir, `pending.json`, watchdog rollback
when the new version dies or never appears, `confirmed` stopping the watchdog,
blocked versions refused before install, download percent lines, background
(`open -g`) vs foreground launch.

Kept copy (diagnosis 11.12.2026): `previous.app` and `failed.app` in the state dir are full
signed bundles with our bundle id, so macOS can start them. Updating such a copy "in place" put the
update into `state/previous.app`; the finisher then cleared that path for the backup and reopened the
old version, so every update downloaded, restarted the app and left the banner. Now a copy started
from the state dir never updates itself: `LaunchGuard::installTarget()` names the installed app
(`previous.json` `"installed"`, else `/Applications/Tribe VPN.app`), and
`launchguard::keptCopyStep` opens it when it already has the recommended version, updates it when it
is older, and refuses when there is none. The prepare script refuses any target inside the state dir
as a backstop. `launch_guard_check` covers the decision, `test_self_update.py` the refusal and the
`"installed"` record.

Kept copy unlaunchable (151+, 11.12.2026): the 150 handover only helps when the kept copy itself is 150+; an
older kept copy runs its old updater and loops. Checked on the office Mac mini (macOS 26.6.2) with a dummy app:
after the finisher's swap, a Dock tile, a login item (BTM "app" item and a legacy session item) and "open by
bundle id" all still resolve to the installed path - bookmarks resolve by path first while something is there.
What does reach the kept copy: Spotlight indexes `state/previous.app` as an application (bundle id
hk.wellwon.vpn, shown as "previous"), and once it has been started it gets a LaunchServices record and can be
pinned / listed in recent apps / reopened at login. So the copy itself must not be an app:
- the finisher keeps the previous version as `state/previous.kept` (a folder: Spotlight sees `public.folder`,
  LaunchServices does not register it, `open` shows it in Finder); `codesign --verify` and the notarization
  check work on it unchanged, `rollback.sh` moves it back to the install path where it is an .app again
  (and keeps the failed version as `failed.kept`); both scripts still accept the old `previous.app`;
- one selection rule for the rollback source, used by the UI (`readPrevious`), the crash-loop check,
  `rollback.sh` and `disarm.sh` (`launchguard::selectPreviousCopy`, `select_previous` in shell): the copy
  `previous.json` names (its folder resolved to the state dir - `..` and symlinks, `pwd -P` / canonicalFilePath -
  and the name previous.kept or previous.app), else with both present the higher CFBundleVersion (versions only
  grow, so the newer kept copy is the last good one; tie: previous.kept), else whichever exists. Records are written
  with the canonical path. LaunchGuard is the one decider: it passes its pick to `disarm.sh` ($4) and `rollback.sh`
  ($8); the shell rule runs only when a script is started without it (the finisher's watchdog), so a damaged
  `previous.json` that Qt rejects but `grep` still reads cannot make them disagree. `test_launch_guard.py` PreviousSelectionCrossCheck runs the same state dirs through the
  C++ rule and the shell and checks that disarm keeps and rollback restores that very version;
- after the installed app confirms, `LaunchGuard::disarmKeptCopies` repairs - only our notarized Developer ID
  build (a dev build copied to /Applications is Developer ID signed but not notarized), only at the recorded install
  path, or without a record at a writable, not translocated location. It heals Dock tiles and login items pointing
  into the state dir (`platforms/macos/AvpnLaunchRefs.mm`; the Dock is restarted only when a tile changed; macOS
  keeps one login item per app, so the intent - installed app + hidden flag - is written to
  `loginitem.pending` first, the stale items of one snapshot are removed, the installed one inserted and verified
  in a fresh snapshot, the old one put back if that fails; the record is cleared only when a snapshot shows the
  INSTALLED app, so even a failed insert AND restore is repaired at the next start). While a login item may still
  point into the state dir (or a repair is pending), disarm.sh gets "refs-open" and parks a copy that is not the
  rollback source as `stale.kept` instead of deleting it - the item's bookmark follows it there and the next start
  still finds and repairs it; `stale.kept` is deleted on a later start with "refs-clear" and runs `disarm.sh`: `lsregister -u` for each leftover `previous.app` /
  `failed.app`, rename to `*.kept` (or drop a stray `previous.app` when the record names `previous.kept`),
  `previous.json` path updated, `lsregister -f` for the installed app; a failed `-f` leaves `disarm.retry` so
  the next confirmed start repeats it. Spotlight (and `mdls`) may keep calling the renamed folder an application
  for a while (stale index), but opening it goes to Finder and no Tribe process starts (checked on the Mac mini).

```sh
bash client/core/serviceEngine/tests/build_launch_refs.sh   # Dock heal on a scratch prefs domain, ARC and non-ARC
```

`launch_guard_check` covers the pure decisions (store paths, candidates, who may disarm, what points into the
state dir); `test_launch_guard.py` runs every rollback test on both layouts plus `disarm.sh`;
`test_self_update.py` checks that the finisher leaves no .app in the state dir.

The config refresh test uses a loopback HTTP server and in-memory storage. It checks
that a running macOS client discovers a changed recommended version without an app
restart and that slow requests do not overlap. The production interval is 15 minutes.
Unchanged subscription refresh intervals retain their existing timer deadline.

## Installation contract

Preparation copies the verified app to a private directory on the destination
volume. The prepare script also emits `percent:N` while downloading (size from a
HEAD request; no size = no percent lines) and refuses an image whose version is
in the server's `blocked_versions` for this platform. The detached finisher acknowledges readiness. Only an explicit `ok:` plus
a normal zero exit permits C++ to atomically create the handoff marker and emit
`installed()`. `AvpnEngineQml` then requests application shutdown.

The finisher requires both the marker and termination of the supplied application
PID. A 30-second shutdown timeout leaves the old app untouched. Replacement uses
renames, with a unique backup; a failed rename or LaunchServices request restores
the old app where possible. If restoration fails, the backup is retained and its
path is shown in the error dialog. Normal completion and successful rollback clean
up temporary app copies. Errors after application exit are written to
`~/Library/Logs/Tribe VPN/self-update.log` and shown in a system alert.

Signature verification uses the system `codesign` with the compiled Team ID and
bundle identifier, plus a separate `notarized` requirement. It does not invoke
Xcode's `stapler`. See Apple's [code-signing requirements documentation](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
and [notarization verification guidance](https://developer.apple.com/forums/topics/code-signing-topic?sortBy=boosts&sortOrder=ASC).

## Remaining release acceptance

These checks validate the installer and controller, not the startup health of a
newly signed VPN release. A successful `open -n` means LaunchServices accepted the
launch; it does not prove the new UI or VPN connection stayed healthy. Before
publishing a release, exercise a signed/notarized DMG update in an isolated macOS
instance and confirm version, settings and connection recovery after relaunch.

The changes shipped in the signed/notarized macOS 5.1.82 (111) release on 2026-09-09,
source tag `macos-5.1.82-111`. The versioned DMG is available at
`https://tribevpn.com/dl/TribeVPN-5.1.82-111.dmg`.
An already running 5.1.78 still uses its old updater and needs a one-time manual
restart or installation to acquire the fixed updater.
