// AVPN (macOS self-update, 11.12.2026): references that could still start a kept copy of the app.
// The self-update state dir (<AppData>/update) keeps the previous version for rollback. Older finishers kept it as
// previous.app - a launchable bundle - and a Dock tile, a "recent apps" tile or a login item made while that copy
// ran points at it. heal() points such Dock tiles and login items back at the installed app (and drops recent-app
// tiles), so the kept copy is never started again by them. Qt-free on purpose: tests/launch_refs_check.mm builds
// it standalone. Implementation only on macOS desktop (AvpnLaunchRefs.mm); called from LaunchGuard::disarmKeptCopies.
#pragma once

#include <cstddef>
#include <string>
#include <vector>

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
    // After the repair a login item may still point into the state dir, or a login-item repair is pending, or the
    // list could not be read: LaunchGuard then tells disarm.sh not to delete kept copies (review R2).
    bool loginItemsIntoState = false;
};

HealResult heal(const std::string &stateDir, const std::string &installedApp, const HealOptions &opts = HealOptions());

// Our release identity: Developer ID of team Q7DVH5MCWF, bundle id hk.wellwon.vpn, notarized (stapled ticket, checked
// offline) - of this app's own bundle, or of a bundle on disk (tests). Gates the repair to what we ship (review F2):
// a dev build copied to /Applications (BUILD-MACOS.md §4e) is Developer ID signed too, but not notarized.
bool selfIsReleaseSigned();
bool bundleIsReleaseSigned(const std::string &appPath);

// Session login items behind an interface, so the replace order is testable (review F3).
struct LoginItem
{
    std::string path; // resolved target; empty when it does not resolve
    bool hidden = false;
};

class LoginItemsBackend
{
public:
    virtual ~LoginItemsBackend() = default;
    virtual bool snapshot(std::vector<LoginItem> &out) = 0;
    // Removes the item at this index of the LAST snapshot - that very item (by identity), not whatever sits at this
    // position in the live list now (review R1).
    virtual bool insert(const std::string &path, bool hidden) = 0;
    virtual bool remove(std::size_t index) = 0;
};

// Login items into the state dir are replaced by the installed app. macOS keeps one item per app (an insert of the
// installed copy next to the kept one is silently dropped), so: the intent (installed app + hidden flag) is written
// to pendingFile first, the stale items of one snapshot are removed, the installed one is inserted and must appear in
// a fresh snapshot; if not, the removed items are put back. pendingFile is cleared only when a fresh snapshot shows the
// INSTALLED app (review R2); while it exists the next call retries (inserting the installed app even if no stale item
// is left). Sets HealResult::loginItemsIntoState from a final snapshot.
// loginItemsRepointed counts only verified repairs. pendingFile empty = no persistence (not used by the app).
void healLoginItems(LoginItemsBackend &backend, const std::string &stateDir, const std::string &installedApp,
                    HealResult &r, const std::string &pendingFile);

} // namespace launchrefs
} // namespace avpn
