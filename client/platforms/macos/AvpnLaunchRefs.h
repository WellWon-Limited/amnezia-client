// AVPN (macOS self-update, 11.12.2026): references that could still start a kept copy of the app.
// The self-update state dir (<AppData>/update) keeps the previous version for rollback. Older finishers kept it as
// previous.app - a launchable bundle - and a Dock tile, a "recent apps" tile or a login item made while that copy
// ran points at it. heal() points such Dock tiles and login items back at the installed app (and drops recent-app
// tiles), so the kept copy is never started again by them. Qt-free on purpose: tests/launch_refs_check.mm builds
// it standalone. Implementation only on macOS desktop (AvpnLaunchRefs.mm); called from LaunchGuard::disarmKeptCopies.
#pragma once

#include <string>

namespace avpn {
namespace launchrefs {

struct HealOptions
{
    std::string dockDomain = "com.apple.dock"; // tests pass a scratch preferences domain
    bool restartDock = true;                    // the Dock reads its tiles only when it starts
    bool loginItems = true;                     // tests on a shared machine skip the real login items list
};

struct HealResult
{
    int dockRepointed = 0;       // persistent Dock tiles that now open the installed app
    int dockRemoved = 0;         // recent-app tiles (or a duplicate persistent tile) into the state dir, removed
    int loginItemsRepointed = 0; // login items into the state dir, replaced by the installed app
    bool dockRestarted = false;
    bool loginItemsRead = false; // the login items list was available
};

HealResult heal(const std::string &stateDir, const std::string &installedApp, const HealOptions &opts = HealOptions());

} // namespace launchrefs
} // namespace avpn
