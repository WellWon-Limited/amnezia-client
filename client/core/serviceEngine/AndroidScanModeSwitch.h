// client/core/serviceEngine/AndroidScanModeSwitch.h
// AVPN serviceEngine - the Android Scanner's two probe hosts, one at a time: the pure sequencer of a mode change
// between the in-tunnel host (release 140: inside :amneziaXrayService) and the probe-only process :tribeScan, plus the
// pure decisions around it (the mode, the own-tunnel wire value). [header-only, QtCore; no JNI, no timers]
//
// Plan ~/avpn-build/plans/provider-pool/android-scan-process-plan.md v3 §3.1, §3.6 and the lead's amendment A-1; the
// shared names ~/avpn-build/plans/provider-pool/android-scan-process-wire.md §2-§4 (binding).
// Rules (each a test in tests/android_scan_host_check.cpp):
//  - Scan messages are relayed to at most ONE host. A host is enabled only after the other one confirmed it stopped.
//  - ON (legacy -> process): send "in-tunnel off" (scanInTunnelHost(false)); the step completes ONLY on an explicit
//    acknowledgement (SCAN_HOST_STATE with in_tunnel:false) or "no tunnel service is running" (scanInTunnelHost
//    returned false); then the scan process may be bound. Amendment A-1: "not bound by the activity" is not enough -
//    the Kotlin side binds a RUNNING tunnel service briefly; only "not running" lets the flag ride the next bind.
//  - OFF (process -> legacy): the host-local stop-all to the scan process, answered (its own 3 s bound) -> unbind ->
//    only then "in-tunnel on"; complete on an acknowledgement (any in_tunnel state after the delivery: an AmneziaWG
//    service stores and acknowledges with in_tunnel:false) or "no tunnel service is running".
//  - Every wait is bounded by kAndroidScanModeAckMs (6 s); a timeout fails CLOSED: no host relays, the host reads
//    Unavailable (the scan ends host_internal); the next need of the host (retry()) or a new mode starts again.
//  - Nothing here touches the tunnel: "in-tunnel off/on" only closes or opens the in-tunnel probe host
//    (XrayScanHost.stopAllAndClose / open), never the tunnel itself.
// Upstream Amnezia has no counterpart.
#pragma once

#include <QByteArray>
#include <QList>
#include <QtGlobal>

namespace avpn {

// The client switch (android-scan-process-wire.md §3): default false, read only while `scanner` is on.
// 5.1.122 (152): the _v2 key (backend audit 12.12, N13). The old key `scanner_android_probe_process` is retired by the
// server (always published false): builds 147-151 read it and must never enter process mode; only 152+ read _v2.
inline constexpr char kScannerAndroidProbeProcessFlag[] = "scanner_android_probe_process_v2";
// The bound of every step of a mode change (wire §4).
inline constexpr qint64 kAndroidScanModeAckMs = 6000;

// Process mode = the Scanner on AND the switch on AND Xray offered on Android (wire §3; owner 16.11: on Android the
// Scanner's entry points exist only in process mode).
inline bool androidScanProcessMode(bool scanner, bool processSwitch, bool xrayOffered)
{
    return scanner && processSwitch && xrayOffered;
}

// MSG_SCAN_OWN_TUNNEL (wire §1): the app's own tunnel as the scan process needs it on Android 9-10 (plan §3.3).
// Unknown = no connection-state fact yet (a cold start before the activity's status snapshot): sent as "changing",
// never "down" - with Tribe's tunnel up the scan process would read "down" as a VPN that is not ours (vpn_blocked).
enum class AndroidOwnTunnel { Unknown, Down, Changing, Up };
inline const char *androidOwnTunnelName(AndroidOwnTunnel t)
{
    switch (t) {
    case AndroidOwnTunnel::Up: return "up";
    case AndroidOwnTunnel::Unknown:
    case AndroidOwnTunnel::Changing: return "changing";
    case AndroidOwnTunnel::Down: break;
    }
    return "down";
}
// From the app's connection state: connected -> up; any state on the way (preparing, connecting, reconnecting,
// disconnecting) -> changing; disconnected, error -> down.
inline AndroidOwnTunnel androidOwnTunnelOf(bool connected, bool transitional)
{
    return connected ? AndroidOwnTunnel::Up : transitional ? AndroidOwnTunnel::Changing : AndroidOwnTunnel::Down;
}

// The own-tunnel state the host sends with every message to the scan process. Unknown until the first fact (the
// activity's status snapshot after its bind, or a connection-state change); "down" only once the app knows the
// tunnel is down. The scan process re-reads the value only with a message, and the host relays nothing while the
// process reports itself closed (tunnel_changed / vpn_blocked): so a change of the wire value is pushed at once to a
// bound process (pushTo), as a host-local scan_caps carrying it - otherwise "VPN is switching" would never clear
// while the screen stays open.
class AndroidOwnTunnelTracker
{
public:
    AndroidOwnTunnel value() const { return m_value; }
    const char *wire() const { return androidOwnTunnelName(m_value); }
    // A connection-state fact; true = the wire value changed.
    bool set(bool connected, bool transitional)
    {
        const QByteArray before(wire());
        m_value = androidOwnTunnelOf(connected, transitional);
        return before != QByteArray(wire());
    }
    // Whether a change (set() returned true) goes to the scan process now: process mode with :tribeScan bound.
    static bool pushTo(bool processMode, bool processBound, bool changed) { return processMode && processBound && changed; }

private:
    AndroidOwnTunnel m_value = AndroidOwnTunnel::Unknown;
};

class AndroidScanModeSwitch
{
public:
    enum class Cmd {
        InTunnelOff,        // scanInTunnelHost(false); report inTunnelDelivered(its return value)
        InTunnelOn,         // scanInTunnelHost(true); report inTunnelDelivered(its return value)
        ProcessStopAll,     // the host-local scan_stop_all to :tribeScan; report processStopped() on its answer (or none)
        ProcessUnbind,      // TribeScanServiceClient.setWanted(false) (the process exits)
        ProcessBindAllowed, // :tribeScan may be bound now (when the coordinator wants it)
    };
    enum class Relay { None, InTunnel, Process };

    // Release 140 at start: legacy, the in-tunnel host's wish is "on" (its default while never set), no process.
    bool processTarget() const { return m_target; }
    bool failed() const { return m_failed; }
    bool switching() const { return m_wait != Wait::None; }
    qint64 wakeAtMs() const { return m_wait == Wait::None ? -1 : m_deadline; }
    bool processBindAllowed() const { return relay() == Relay::Process; }
    // Who gets scan messages now: never both; nobody while switching or after a failure.
    Relay relay() const
    {
        if (m_failed || m_wait != Wait::None)
            return Relay::None;
        if (m_target && m_in == InTunnel::Off && m_proc == Process::Allowed)
            return Relay::Process;
        if (!m_target && m_in == InTunnel::On && m_proc == Process::Stopped)
            return Relay::InTunnel;
        return Relay::None;
    }

    // The mode wanted now (refreshMode). A change while a step waits is taken when that step completes.
    QList<Cmd> setProcess(bool on, qint64 now)
    {
        if (on == m_target && !m_failed)
            return {};
        m_target = on;
        m_failed = false;
        return drive(now);
    }
    // scanInTunnelHost(...) returned: false = no tunnel service is running (the wish rides the next bind / CONNECT).
    QList<Cmd> inTunnelDelivered(bool serviceRunning, qint64 now)
    {
        if (m_wait != Wait::InTunnelOff && m_wait != Wait::InTunnelOn)
            return {};
        if (serviceRunning) {
            m_delivered = true; // wait for its acknowledgement
            return {};
        }
        return completeInTunnel(now);
    }
    // A SCAN_HOST_STATE of a tunnel service that carries in_tunnel (the in-tunnel host is open / closed).
    QList<Cmd> inTunnelState(bool open, qint64 now)
    {
        if (m_wait == Wait::InTunnelOff && !open && m_delivered)
            return completeInTunnel(now); // closed, answering OUR wish (a state from before it is not an acknowledgement)
        if (m_wait == Wait::InTunnelOn && m_delivered)
            return completeInTunnel(now); // the wish was acknowledged (an AmneziaWG service: stored, in_tunnel:false)
        return {};
    }
    // The host-local stop-all of the scan process was answered (or found no bound process, or its own bound passed).
    QList<Cmd> processStopped(qint64 now)
    {
        if (m_wait != Wait::ProcessStop)
            return {};
        m_wait = Wait::None;
        m_proc = Process::Stopped;
        QList<Cmd> out{Cmd::ProcessUnbind};
        return out + drive(now);
    }
    // The host is needed again after a failure: one more attempt (bounded the same way).
    QList<Cmd> retry(qint64 now)
    {
        if (!m_failed)
            return {};
        m_failed = false;
        return drive(now);
    }
    // Time: a wait past its bound fails closed.
    QList<Cmd> tick(qint64 now)
    {
        if (m_wait == Wait::None || now < m_deadline)
            return {};
        if (m_wait == Wait::ProcessStop)
            m_proc = Process::Stopping; // still bound for all we know: never "stopped" without an answer
        else
            m_in = InTunnel::Unknown;   // the wish was sent, never confirmed
        m_wait = Wait::None;
        m_delivered = false;
        m_failed = true;
        return {};
    }

private:
    enum class InTunnel { On, Off, Unknown };
    enum class Process { Stopped, Stopping, Allowed };
    enum class Wait { None, InTunnelOff, InTunnelOn, ProcessStop };

    QList<Cmd> completeInTunnel(qint64 now)
    {
        m_in = m_wait == Wait::InTunnelOff ? InTunnel::Off : InTunnel::On;
        m_wait = Wait::None;
        m_delivered = false;
        return drive(now);
    }

    QList<Cmd> wait(Wait w, Cmd c, qint64 now)
    {
        m_wait = w;
        m_delivered = false;
        m_deadline = now + kAndroidScanModeAckMs;
        return {c};
    }

    QList<Cmd> drive(qint64 now)
    {
        if (m_wait != Wait::None || m_failed)
            return {};
        if (m_target) {
            if (m_proc != Process::Stopped && m_proc != Process::Allowed)
                return wait(Wait::ProcessStop, Cmd::ProcessStopAll, now); // a stop never confirmed: confirm it first
            if (m_in != InTunnel::Off) {
                m_in = InTunnel::Unknown;
                return wait(Wait::InTunnelOff, Cmd::InTunnelOff, now);
            }
            if (m_proc != Process::Allowed) {
                m_proc = Process::Allowed;
                return {Cmd::ProcessBindAllowed};
            }
            return {};
        }
        if (m_proc != Process::Stopped) {
            m_proc = Process::Stopping;
            return wait(Wait::ProcessStop, Cmd::ProcessStopAll, now);
        }
        if (m_in != InTunnel::On) {
            m_in = InTunnel::Unknown;
            return wait(Wait::InTunnelOn, Cmd::InTunnelOn, now);
        }
        return {};
    }

    bool m_target = false;
    InTunnel m_in = InTunnel::On;
    Process m_proc = Process::Stopped;
    Wait m_wait = Wait::None;
    bool m_delivered = false;
    bool m_failed = false;
    qint64 m_deadline = -1;
};

} // namespace avpn
