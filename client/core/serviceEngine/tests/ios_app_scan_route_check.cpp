// AVPN: where a Scanner start goes on iOS (IosAppScanHost.h iosAppScanRouteStart).
// Complaint of 30.12.2026 (iPhone, 5.1.127, Happ on, our VPN off): "the check could not be started" on any network -
// another app's VPN leaves the app's physical path unsatisfied, and the start was refused although the interface is there.
#include "../IosAppScanHost.h"

#include <cstdio>

using namespace avpn;

static int failed = 0;
#define CHECK(x) do { if (!(x)) { ++failed; std::printf("FAIL line %d: %s\n", __LINE__, #x); } } while (0)

int main()
{
    IosAppScanState s; // our tunnel down, the app in front
    s.bindIndex = 23;
    s.pathSatisfied = true;
    CHECK(iosAppScanRouteStart(s, true) == IosAppScanRoute::App);

    s.pathSatisfied = false; // another app's VPN holds the default route
    CHECK(iosAppScanRouteStart(s, true) == IosAppScanRoute::App);
    CHECK(iosAppScanRouteStart(s, false) == IosAppScanRoute::App);

    s.bindIndex = 0; // airplane mode: nothing to bind to
    CHECK(iosAppScanRouteStart(s, true) == IosAppScanRoute::RefuseNoPath);
    CHECK(iosAppScanRouteStart(s, false) == IosAppScanRoute::RefuseNoPath);

    IosAppScanState own; // our own tunnel up: unchanged
    own.tunnelDown = false;
    own.extensionRunning = true;
    own.bindIndex = 11;
    CHECK(iosAppScanRouteStart(own, false) == IosAppScanRoute::App);
    CHECK(iosAppScanRouteStart(own, true) == IosAppScanRoute::Extension); // AmneziaWG, peer unknown to the app
    own.livePeer = IosLivePeer::NotAwg;
    CHECK(iosAppScanRouteStart(own, true) == IosAppScanRoute::App);
    own.bindIndex = 0;
    CHECK(iosAppScanRouteStart(own, false) == IosAppScanRoute::Extension);
    own.extensionRunning = false;
    CHECK(iosAppScanRouteStart(own, false) == IosAppScanRoute::RefuseNoPath);

    std::printf(failed ? "ios_app_scan_route: %d FAILED\n" : "ios_app_scan_route: ok\n", failed);
    return failed ? 1 : 0;
}
