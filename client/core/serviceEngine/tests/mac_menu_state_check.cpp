// The macOS menu bar's decision (MacMenuState.h). Build + run: tests/build_mac_menu_state.sh (--mutate).
#include "MacMenuState.h"
#include "DebugSnapshot.h" // decideOrbTap: the menu item makes the orb's tap

#include <cstdio>

using namespace avpn;

static int g_fail = 0, g_checks = 0;
#define CHECK(cond, what)                                               \
    do {                                                                \
        ++g_checks;                                                     \
        if (!(cond)) {                                                  \
            ++g_fail;                                                   \
            std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, what); \
        }                                                               \
    } while (0)

static MacMenuInput ready()
{
    MacMenuInput in;
    in.navReady = in.windowShown = in.scannerEnabled = true;
    return in;
}

int main()
{
    MacMenuInput in = ready();
    MacMenuState s = macMenuState(in);
    CHECK(s.status == MacMenuStatus::Disconnected && s.offersConnect && s.connectionEnabled, "off: Connect");
    CHECK(s.navEnabled && s.serversEnabled && s.scannerEnabled && s.closeEnabled && s.minimizeEnabled, "off: all ways open");
    CHECK(s.update == MacMenuUpdate::Check && s.updateEnabled, "no newer version: the check");

    in.connected = true;
    s = macMenuState(in);
    CHECK(s.status == MacMenuStatus::Connected && !s.offersConnect && s.connectionEnabled, "connected: Disconnect");

    in = ready();
    in.busy = true;
    s = macMenuState(in);
    CHECK(s.status == MacMenuStatus::Connecting && !s.offersConnect && s.connectionEnabled, "connecting: can be cancelled");
    in.adopting = true;
    CHECK(!macMenuState(in).connectionEnabled, "taking a live session over: the tap is ignored, the item is off");
    in = ready();
    in.waitingUplink = true;
    s = macMenuState(in);
    CHECK(s.status == MacMenuStatus::Connecting && s.connectionEnabled && !s.offersConnect, "waiting for a network: can be cancelled");
    in = ready();
    in.connected = in.verifying = true;
    CHECK(macMenuState(in).status == MacMenuStatus::Connecting, "traffic not proven yet: not «Connected»");
    in = ready();
    in.busy = in.stopping = in.ownStopping = true;
    s = macMenuState(in);
    CHECK(s.status == MacMenuStatus::Disconnecting && !s.connectionEnabled, "our own stop");
    in.ownStopping = false;
    s = macMenuState(in);
    CHECK(s.status == MacMenuStatus::Disconnected && s.offersConnect && s.connectionEnabled, "a foreign teardown: as the orb");

    // For every state the engine can report the item offers what the orb's tap does.
    for (int bits = 0; bits < 32; ++bits) {
        const bool connected = bits & 1, busy = bits & 2, wanted = bits & 4, own = bits & 8, pendingLive = bits & 16;
        if ((own && (wanted || !busy)) || (pendingLive && (!busy || !wanted)))
            continue; // our own stop is a stop of a busy engine, a take-over is wanted and busy
        in = ready();
        in.connected = connected;
        in.busy = busy;
        in.stopping = busy && !wanted;
        in.ownStopping = own;
        in.adopting = pendingLive;
        s = macMenuState(in);
        if (connected && busy && !wanted && !own)
            continue; // shown as connected; the tap stops, and so says the item (checked above without busy)
        const OrbTap tap = decideOrbTap(connected, busy, wanted, own, false, false, pendingLive);
        if (s.connectionEnabled)
            CHECK(s.offersConnect == (tap == OrbTap::Start), "the item offers what the tap does");
        else
            CHECK(tap == OrbTap::Ignore || tap == OrbTap::StopAgain, "disabled only where the tap does nothing new");
    }

    // updates
    in = ready();
    in.updateState = 1;
    CHECK(macMenuState(in).update == MacMenuUpdate::Install && macMenuState(in).updateEnabled, "newer: Update to X");
    in.navReady = false;
    CHECK(!macMenuState(in).updateEnabled, "the update screen needs the page");
    in = ready();
    in.updateState = 3;
    CHECK(macMenuState(in).update == MacMenuUpdate::Check, "recalled, nothing newer: the check");
    in.newerAvailable = true;
    CHECK(macMenuState(in).update == MacMenuUpdate::Install, "recalled, a newer one: Update to X");
    in.updateChecking = true;
    CHECK(macMenuState(in).update == MacMenuUpdate::Checking && !macMenuState(in).updateEnabled, "a check runs");
    in.selfUpdateBusy = true;
    CHECK(macMenuState(in).update == MacMenuUpdate::Installing && !macMenuState(in).updateEnabled, "an install runs");
    in = ready();
    in.updateState = 2;
    s = macMenuState(in);
    CHECK(!s.connectionEnabled && !s.serversEnabled && !s.scannerEnabled && s.navEnabled
              && s.update == MacMenuUpdate::Install && s.updateEnabled, "a refused version: only the update");
    in.connected = true;
    CHECK(macMenuState(in).connectionEnabled, "a refused version: a live connection can be ended");

    // the screen
    in = ready();
    in.navReady = false;
    s = macMenuState(in);
    CHECK(!s.navEnabled && !s.serversEnabled && !s.scannerEnabled && !s.connectionEnabled, "onboarding: no navigation, no orb");
    CHECK(s.updateEnabled && s.closeEnabled, "onboarding: the check and the window still work");
    in = ready();
    in.scannerEnabled = false;
    CHECK(!macMenuState(in).scannerEnabled && macMenuState(in).serversEnabled, "a build without the Scanner");
    in = ready();
    in.windowMinimized = true;
    CHECK(!macMenuState(in).minimizeEnabled && !macMenuState(in).closeEnabled, "minimized");
    in.windowMinimized = false;
    in.windowShown = false;
    CHECK(!macMenuState(in).minimizeEnabled && !macMenuState(in).closeEnabled, "no window");

    std::printf(g_fail ? "mac_menu_state_check: %d FAILED of %d\n" : "mac_menu_state_check: OK (%2$d checks)\n", g_fail, g_checks);
    return g_fail ? 1 : 0;
}
