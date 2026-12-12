// AVPN (release 5.1.122, step 5): the startup daemon probe decision (DaemonTunnelProbe.h) - Windows behind
// features.adopt_live_tunnel_windows (default OFF), macOS exactly as before, other platforms never.
// Build + run: tests/build_daemon_tunnel_probe.sh (--mutate: each rule broken in a copy of the header must fail here).
#include "DaemonTunnelProbe.h"

#include <cstdio>

using avpn::DaemonProbeInputs;
using avpn::DaemonProbePlatform;
using avpn::DaemonProbeStep;
using avpn::daemonProbeStep;

static int g_fail = 0, g_checks = 0;
#define CHECK(cond, what)                                                                  \
    do {                                                                                   \
        ++g_checks;                                                                        \
        if (!(cond)) {                                                                     \
            ++g_fail;                                                                      \
            std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, what);                    \
        }                                                                                  \
    } while (0)

static DaemonProbeStep step(DaemonProbePlatform p, bool adopt, bool adoptWin, bool op, bool connected)
{
    DaemonProbeInputs in;
    in.platform = p;
    in.adoptLiveTunnel = adopt;
    in.adoptLiveTunnelWindows = adoptWin;
    in.operationInFlight = op;
    in.tunnelConnected = connected;
    return daemonProbeStep(in);
}

// The macOS probe before this header (probeDaemonTunnelOnStartup's two early returns), written out as it was.
static DaemonProbeStep macBefore(bool adopt, bool op, bool connected)
{
    if (!adopt)
        return DaemonProbeStep::ObserveOnly;
    if (op || connected)
        return DaemonProbeStep::ObserveOnly;
    return DaemonProbeStep::Probe;
}

int main()
{
    // defaults: the Windows switch is OFF unless the server turns it on
    CHECK(!DaemonProbeInputs().adoptLiveTunnelWindows, "adopt_live_tunnel_windows defaults to OFF");
    CHECK(DaemonProbeInputs().adoptLiveTunnel, "adopt_live_tunnel defaults to ON (as TuningStore::flag)");
    CHECK(step(DaemonProbePlatform::WindowsDaemon, true, DaemonProbeInputs().adoptLiveTunnelWindows, false, false)
              == DaemonProbeStep::Skip, "Windows with the default switch: no probe");

    // macOS: every input combination maps as before; the Windows switch is never read there
    for (int m = 0; m < 16; ++m) {
        const bool adopt = m & 1, win = m & 2, op = m & 4, conn = m & 8;
        CHECK(step(DaemonProbePlatform::MacDaemon, adopt, win, op, conn) == macBefore(adopt, op, conn),
              "macOS: the decision of before, whatever adopt_live_tunnel_windows says");
    }

    // Windows, switch off: Skip whatever else (byte-identical start of before: no socket, no observation)
    for (int m = 0; m < 8; ++m) {
        const bool adopt = m & 1, op = m & 2, conn = m & 4;
        CHECK(step(DaemonProbePlatform::WindowsDaemon, adopt, false, op, conn) == DaemonProbeStep::Skip,
              "Windows, adopt_live_tunnel_windows off: Skip");
    }
    // Windows, switch on but the general kill switch off: Skip (adoption is off everywhere)
    CHECK(step(DaemonProbePlatform::WindowsDaemon, false, true, false, false) == DaemonProbeStep::Skip,
          "Windows, adopt_live_tunnel off: Skip");
    CHECK(step(DaemonProbePlatform::WindowsDaemon, false, true, true, true) == DaemonProbeStep::Skip,
          "Windows, adopt_live_tunnel off, busy: Skip");
    // Windows, both on
    CHECK(step(DaemonProbePlatform::WindowsDaemon, true, true, false, false) == DaemonProbeStep::Probe,
          "Windows, both switches on, idle: Probe");
    CHECK(step(DaemonProbePlatform::WindowsDaemon, true, true, true, false) == DaemonProbeStep::ObserveOnly,
          "Windows, our operation in flight: no probe, observation");
    CHECK(step(DaemonProbePlatform::WindowsDaemon, true, true, false, true) == DaemonProbeStep::ObserveOnly,
          "Windows, already connected: no probe, observation");
    CHECK(step(DaemonProbePlatform::WindowsDaemon, true, true, true, true) == DaemonProbeStep::ObserveOnly,
          "Windows, busy and connected: no probe, observation");

    // other platforms: never
    for (int m = 0; m < 16; ++m) {
        const bool adopt = m & 1, win = m & 2, op = m & 4, conn = m & 8;
        CHECK(step(DaemonProbePlatform::Other, adopt, win, op, conn) == DaemonProbeStep::Skip,
              "iOS / macOS NE / Android / Linux: Skip");
    }

    // this host build (macOS, no Q_OS_* macros without Qt): Other - the facade passes the real platform
    CHECK(avpn::daemonProbePlatformOfBuild() == DaemonProbePlatform::Other, "no Qt platform macro: Other");

    if (g_fail) {
        std::fprintf(stderr, "daemon_tunnel_probe_check: %d of %d checks FAILED\n", g_fail, g_checks);
        return 1;
    }
    std::printf("daemon_tunnel_probe_check: OK (%d checks)\n", g_checks);
    return 0;
}
