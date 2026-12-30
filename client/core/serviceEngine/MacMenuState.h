// client/core/serviceEngine/MacMenuState.h
// AVPN (macOS menu bar): what the menu shows for a state of the engine and of the window. [header-only, pure, no Qt]
// The menu itself: platforms/macos/TribeMenuBar.cpp (macOS desktop only). Checks: tests/build_mac_menu_state.sh.
//
// The connection part repeats what the orb shows (PageConnectTribe showBusy / isOn / engineOwnStopping, in
// that order) and offers what a tap on it does (DebugSnapshot.h decideOrbTap): the menu item makes that tap.
#pragma once

namespace avpn {

struct MacMenuInput {
    // engine (AvpnEngineQml properties of the same names)
    bool connected = false; // state == "connected"
    bool busy = false;
    bool stopping = false;
    bool ownStopping = false;
    bool waitingUplink = false;
    bool adopting = false;
    bool verifying = false;
    int updateState = 0; // 0 none, 1 recommended, 2 this version is refused, 3 this version is recalled
    bool newerAvailable = false;
    bool selfUpdateBusy = false;
    bool updateChecking = false;
    bool scannerEnabled = false;
    // app
    bool navReady = false; // the bottom bar can be used (no onboarding, no blocking operation)
    bool windowShown = false;
    bool windowMinimized = false;
};

enum class MacMenuStatus { Disconnected, Connecting, Disconnecting, Connected };
enum class MacMenuUpdate { Check, Checking, Install, Installing };

struct MacMenuState {
    MacMenuStatus status = MacMenuStatus::Disconnected;
    bool offersConnect = true; // «Подключить», else «Отключить»
    bool connectionEnabled = false;
    MacMenuUpdate update = MacMenuUpdate::Check;
    bool updateEnabled = false;
    bool navEnabled = false;     // settings, support
    bool serversEnabled = false; // the ways to a server: covered on screen while this version is refused
    bool scannerEnabled = false;
    bool minimizeEnabled = false;
    bool closeEnabled = false;
};

// A version the update screen can offer: recommended, or the least one the server still accepts.
inline bool macMenuUpdateOffered(int updateState, bool newerAvailable)
{
    return newerAvailable || updateState == 1 || updateState == 2;
}

inline MacMenuState macMenuState(const MacMenuInput &in)
{
    MacMenuState out;
    const bool pending = in.waitingUplink || in.verifying || (in.busy && !in.stopping);
    if (in.ownStopping) {
        out.status = MacMenuStatus::Disconnecting;
        out.offersConnect = false;
    } else if (pending) {
        out.status = MacMenuStatus::Connecting;
        out.offersConnect = false;
    } else if (in.connected) {
        out.status = MacMenuStatus::Connected;
        out.offersConnect = false;
    }
    // Disabled where the tap does nothing (a live session is being taken over, our own stop is in flight). A refused
    // version covers the orb with the update screen: no new connection, but a live one can still be ended.
    const bool refused = in.updateState == 2;
    out.connectionEnabled = in.navReady && !in.ownStopping && !(in.adopting && pending)
                            && !(refused && out.offersConnect);

    out.update = in.selfUpdateBusy ? MacMenuUpdate::Installing
               : in.updateChecking ? MacMenuUpdate::Checking
               : macMenuUpdateOffered(in.updateState, in.newerAvailable) ? MacMenuUpdate::Install
                                                                         : MacMenuUpdate::Check;
    // The offer opens the update screen of the home page, so it needs the page; the check does not.
    out.updateEnabled = out.update == MacMenuUpdate::Check || (out.update == MacMenuUpdate::Install && in.navReady);

    out.navEnabled = in.navReady;
    out.serversEnabled = in.navReady && !refused;
    out.scannerEnabled = out.serversEnabled && in.scannerEnabled;
    // a minimized window has no buttons on screen to press
    out.closeEnabled = out.minimizeEnabled = in.windowShown && !in.windowMinimized;
    return out;
}

} // namespace avpn
