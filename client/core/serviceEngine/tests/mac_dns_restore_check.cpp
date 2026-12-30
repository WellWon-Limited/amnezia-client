// AVPN (release 157): the DNS a macOS service gets back when a tunnel ends (client/platforms/macos/daemon/macdnsrestore.h).
// Complaint of 30.12.2026 (office Mac mini): VPN off, and every service still had the session's 1.1.1.1 / 1.0.0.1.
#include "macdnsrestore.h"

#include <cstdio>

using namespace avpn;

static int failed = 0;
#define CHECK(x) do { if (!(x)) { ++failed; std::printf("FAIL line %d: %s\n", __LINE__, #x); } } while (0)

int main()
{
    const MacServiceDns session{"lan", {}, {"1.1.1.1", "1.0.0.1"}, {}};
    const MacServiceDns byHand{{}, {}, {"1.1.1.1", "8.8.8.8"}, {}};
    const MacServiceDns none;
    MacServiceDns marked = session;
    marked.marked = true;
    const MacServiceDns otherVpn{"corp.example", {"corp.example"}, {"10.0.0.53"}, {}};

    // The complaint: an earlier session was never restored, so the store held ours when this one began.
    CHECK(macDnsGiveBack(session, none) == MacDnsGiveBack::Recorded);   // Wi-Fi: DHCP again
    CHECK(macDnsGiveBack(session, byHand) == MacDnsGiveBack::Recorded); // Ethernet: the person's servers again
    // A healthy session start.
    CHECK(macDnsGiveBack(none, none) == MacDnsGiveBack::Recorded);
    CHECK(macDnsGiveBack(byHand, byHand) == MacDnsGiveBack::Recorded);
    // The person changed the DNS while the VPN was up: nothing was set before, the record is what counts.
    CHECK(macDnsGiveBack(none, byHand) == MacDnsGiveBack::Recorded);
    // Another program's entry, not on record: given back as it was.
    CHECK(macDnsGiveBack(otherVpn, none) == MacDnsGiveBack::Remembered);
    CHECK(macDnsGiveBack(otherVpn, byHand) == MacDnsGiveBack::Remembered);

    // The service start: only a session's entry is a leftover.
    CHECK(isLeftoverSessionDns(session, none, false));
    CHECK(isLeftoverSessionDns(session, byHand, false));
    CHECK(!isLeftoverSessionDns(byHand, byHand, false));
    CHECK(!isLeftoverSessionDns(otherVpn, none, false));
    CHECK(!isLeftoverSessionDns(none, none, false));
    CHECK(!isLeftoverSessionDns(session, session, false)); // on record exactly so: the person's
    // Amnezia writes the same entry without our mark: while a tunnel carries the traffic it may be its live one.
    CHECK(!isLeftoverSessionDns(session, none, true));
    CHECK(isLeftoverSessionDns(marked, none, true)); // ours for certain

    // A second setup without a stop: what was there before our own entry stays remembered.
    CHECK(macDnsRemember(none, false));
    CHECK(macDnsRemember(session, false));
    CHECK(!macDnsRemember(marked, true));
    CHECK(macDnsRemember(otherVpn, true));
    const MacServiceDns searchToo{"lan", {"lan"}, {"192.168.1.1"}, {}};
    CHECK(!isSessionDns(searchToo));
    CHECK(!isSessionDns(MacServiceDns{"lan", {}, {}, {}}));

    std::printf(failed ? "%d FAILED\n" : "mac_dns_restore: OK\n", failed);
    return failed ? 1 : 0;
}
