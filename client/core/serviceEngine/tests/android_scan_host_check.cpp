// AVPN (Scanner, lane A3): host test (macOS Qt, no device) of the pure parts of the Android probe host
// (client/core/serviceEngine/AndroidScanHost.h): the known caps, the per-action reply bounds (the same table as the
// service side, ScanHostCore.kt), the service state payload, the `gen` of replies over the shared vectors, and the
// request table that binds every asynchronous reply to the request that asked for it (a late or foreign reply is
// dropped, each reply delivered once, the bound expires it). Argument 1: the vectors directory.
#include "AndroidScanHost.h"
#include "ScanHostContract.h"

#include <QFile>
#include <QJsonArray>

#include <cstdio>

using namespace avpn;

static int g_checks = 0, g_failures = 0;
#define EXPECT(cond, msg)                                                                                          \
    do {                                                                                                           \
        ++g_checks;                                                                                                \
        if (!(cond)) {                                                                                             \
            ++g_failures;                                                                                          \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, msg);                                     \
        }                                                                                                          \
    } while (0)

static void testCapsAndBounds()
{
    const ScanHostCaps c = androidScanKnownCaps();
    EXPECT(c.needsVpn && c.maxAwgConcurrent == 0 && c.maxLegConcurrent == 4 && c.maxFullConcurrent == 1, "android caps");
    EXPECT(!c.canVerifyComposite && c.dnsPlan && c.reachStage && c.platform == QLatin1String("android"), "android caps flags");
    EXPECT(androidScanReplyTimeoutMs("{\"action\":\"scan_start\"}") == 6000, "start bound");
    EXPECT(androidScanReplyTimeoutMs("{\"action\":\"scan_add\"}") == 3500, "add bound");
    EXPECT(androidScanReplyTimeoutMs("{\"action\":\"scan_cancel\"}") == 3000, "cancel bound");
    EXPECT(androidScanReplyTimeoutMs(androidScanStopAllRequest()) == 3000, "stop-all bound");
    EXPECT(androidScanReplyTimeoutMs("{\"action\":\"scan_poll\"}") == 2000, "poll bound");
    EXPECT(androidScanReplyTimeoutMs("{nope") == 2000, "unparsable: the short bound");
    for (const char *r : {"scan_start", "scan_add", "scan_poll", "scan_cancel", "scan_freeze", "scan_caps"}) {
        const QByteArray req = QByteArray("{\"action\":\"") + r + "\"}";
        EXPECT(androidScanReplyTimeoutMs(req) <= 6000, "every bound <= 6 s (IScanHost.h)");
    }
    EXPECT(androidScanNoVpnReply() == "{\"error\":\"no_vpn\"}", "no_vpn reply");
}

static void testState()
{
    bool open = false, hasGen = false;
    ScanNetSource g;
    EXPECT(androidScanStateDecode(R"({"open":true,"gen":{"source":"xray_service","epoch":"5eed5eed5eed5eed","counter":3}})", open, hasGen, g),
           "state decodes");
    EXPECT(open && hasGen && g.source == QLatin1String("xray_service") && g.epoch == 0x5eed5eed5eed5eedULL && g.counter == 3, "state values");
    EXPECT(androidScanStateDecode(R"({"open":false})", open, hasGen, g) && !open && !hasGen, "closed, no gen");
    EXPECT(androidScanStateDecode(R"({"open":true,"gen":{"source":"xray_service","epoch":12,"counter":3}})", open, hasGen, g) && !hasGen,
           "a malformed gen is not taken");
    EXPECT(!androidScanStateDecode(R"({"gen":{}})", open, hasGen, g), "open is required");
    EXPECT(!androidScanStateDecode("nope", open, hasGen, g), "not JSON");
}

static void testVectorsGen(const QString &dir)
{
    QFile f(dir + QStringLiteral("/scan_host_vectors.json"));
    EXPECT(f.open(QIODevice::ReadOnly), "vectors readable");
    const QJsonObject root = QJsonDocument::fromJson(f.readAll()).object();
    const QJsonArray replies = root.value(QLatin1String("replies")).toArray();
    int withGen = 0;
    for (const QJsonValue &v : replies) {
        const QJsonObject o = v.toObject();
        const QJsonValue j = o.value(QLatin1String("json"));
        const QByteArray bytes = j.isString() ? j.toString().toUtf8() : QJsonDocument(j.toObject()).toJson(QJsonDocument::Compact);
        ScanNetSource g;
        const bool got = androidScanReplyGen(bytes, g);
        const QJsonObject r = QJsonDocument::fromJson(bytes).object();
        const QString type = r.value(QLatin1String("type")).toString();
        ScanNetSource expect;
        const bool should = !r.contains(QLatin1String("error"))
                            && (type == QLatin1String("scan_caps") || type == QLatin1String("scan_progress"))
                            && scanNetSourceFromJson(r.value(QLatin1String("gen")), expect);
        EXPECT(got == should, qPrintable(QStringLiteral("reply %1: gen read").arg(o.value(QLatin1String("name")).toString())));
        if (got) {
            ++withGen;
            EXPECT(g == expect, "the same element as the contract decoder reads");
        }
    }
    EXPECT(replies.size() >= 30 && withGen >= 10, "vectors: replies with gen");
}

static void testPending()
{
    AndroidScanPending p;
    QList<QByteArray> got1, got2, got3;
    const qint64 a = p.add([&](const QByteArray &b) { got1 << b; }, 1000);
    const qint64 b = p.add([&](const QByteArray &x) { got2 << x; }, 500);
    const qint64 c = p.add([&](const QByteArray &x) { got3 << x; }, 6000);
    EXPECT(a != b && b != c && a != c, "unique ids");
    EXPECT(p.nextDeadlineMs() == 500, "earliest deadline");
    // A reply goes to ITS request only, once.
    auto fb = p.take(b);
    EXPECT(bool(fb), "b pending");
    fb("reply-b");
    EXPECT(!p.take(b), "b delivered once: a second reply for b is dropped");
    EXPECT(got2 == QList<QByteArray>{"reply-b"} && got1.isEmpty() && got3.isEmpty(), "no cross delivery");
    // The bound: a expires at 1000, c does not.
    const QList<AndroidScanPending::ReplyFn> late = p.expire(1000);
    EXPECT(late.size() == 1, "one expired");
    for (const auto &fn : late)
        fn(QByteArray());
    EXPECT(got1 == QList<QByteArray>{QByteArray()}, "an expired request gets the empty answer once");
    EXPECT(!p.take(a), "the late reply of an expired request finds nothing");
    EXPECT(got1.size() == 1, "still once");
    EXPECT(p.size() == 1 && p.nextDeadlineMs() == 6000, "c still pending");
    EXPECT(!p.take(424242), "an unknown id is dropped");
    auto fc = p.take(c);
    fc("reply-c");
    EXPECT(got3 == QList<QByteArray>{"reply-c"} && p.size() == 0 && p.nextDeadlineMs() == -1, "drained");
    const qint64 d = p.add([](const QByteArray &) {}, 1);
    EXPECT(d > c, "ids grow");
    // ids go to Kotlin as an int: within 1..2^31-1, wrapping, never one still pending
    EXPECT(kAndroidScanMaxId == 2147483647, "int range");
    AndroidScanPending w(3);
    const qint64 w1 = w.add([](const QByteArray &) {}, 100), w2 = w.add([](const QByteArray &) {}, 100), w3 = w.add([](const QByteArray &) {}, 100);
    EXPECT(w1 == 1 && w2 == 2 && w3 == 3, "ids 1..max");
    w.take(w2);
    EXPECT(w.add([](const QByteArray &) {}, 100) == 2, "wraps to the first free id, skipping pending ones");
    w.take(w1);
    w.take(w3);
    EXPECT(w.add([](const QByteArray &) {}, 100) == 3 && w.add([](const QByteArray &) {}, 100) == 1, "keeps wrapping");
}


// --- the probe process (android-scan-process-plan.md v3 + amendment A-1; android-scan-process-wire.md) -------------

static void testModeDecision()
{
    EXPECT(androidScanProcessMode(true, true, true), "process mode: scanner + switch + Xray offered");
    EXPECT(!androidScanProcessMode(false, true, true), "no scanner: no process mode");
    EXPECT(!androidScanProcessMode(true, false, true), "switch off: the public behaviour");
    EXPECT(!androidScanProcessMode(true, true, false), "Xray not offered on Android: nothing to probe, no process mode");
    EXPECT(QLatin1String(kScannerAndroidProbeProcessFlag) == QLatin1String("scanner_android_probe_process_v2"), "switch name (wire §3; _v2 since 152)");
    const ScanHostCaps legacy = androidScanKnownCaps(), process = androidScanKnownCaps(true);
    EXPECT(legacy.needsVpn && !process.needsVpn, "known caps: needs_vpn only in the tunnel process (140)");
    EXPECT(process.maxFullConcurrent == legacy.maxFullConcurrent && process.maxLegConcurrent == legacy.maxLegConcurrent
               && process.maxAwgConcurrent == 0 && process.dnsPlan && process.platform == QLatin1String("android"),
           "known caps: the same engine otherwise");
    EXPECT(QByteArray(androidOwnTunnelName(androidOwnTunnelOf(true, false))) == "up", "own tunnel: connected = up");
    EXPECT(QByteArray(androidOwnTunnelName(androidOwnTunnelOf(false, true))) == "changing", "own tunnel: on the way = changing");
    EXPECT(QByteArray(androidOwnTunnelName(androidOwnTunnelOf(false, false))) == "down", "own tunnel: down");
    EXPECT(androidScanNoHostReply() == "{\"error\":\"no_host\"}", "no_host reply (wire §2)");
}

// Integration seam: a cold start with Tribe's tunnel up sent "down" before the activity's status snapshot, which the
// scan process (Android 9-10 path) reads as a VPN that is not ours -> a false vpn_blocked. Unknown is "changing";
// "down" only on a fact; a change of the wire value is pushed to a bound scan process (it re-reads it only with a
// message, and nothing is relayed while it reports tunnel_changed).
static void testOwnTunnelUnknown()
{
    AndroidOwnTunnelTracker t;
    EXPECT(t.value() == AndroidOwnTunnel::Unknown, "own tunnel: unknown before the first fact");
    EXPECT(QByteArray(t.wire()) == "changing", "own tunnel: unknown is sent as changing, never down");
    EXPECT(QByteArray(androidOwnTunnelName(AndroidOwnTunnel::Unknown)) == "changing", "own tunnel: unknown wire name");
    EXPECT(t.set(true, false) && QByteArray(t.wire()) == "up", "own tunnel: the status snapshot says up -> up, changed");
    EXPECT(!t.set(true, false), "own tunnel: the same fact again is no change");
    EXPECT(t.set(false, true) && QByteArray(t.wire()) == "changing", "own tunnel: reconnecting -> changing");
    EXPECT(t.set(false, false) && QByteArray(t.wire()) == "down", "own tunnel: down only on a fact");
    AndroidOwnTunnelTracker u;
    EXPECT(!u.set(false, true), "own tunnel: unknown -> changing sends nothing new");
    EXPECT(AndroidOwnTunnelTracker::pushTo(true, true, true), "own tunnel: a change goes to the bound scan process");
    EXPECT(!AndroidOwnTunnelTracker::pushTo(true, false, true), "own tunnel: no process bound, nothing pushed");
    EXPECT(!AndroidOwnTunnelTracker::pushTo(false, true, true), "own tunnel: release 140 mode, nothing pushed");
    EXPECT(!AndroidOwnTunnelTracker::pushTo(true, true, false), "own tunnel: no change, nothing pushed");
}

// Review R3: a kind-only change of the scan process's pin (the best physical network moved, the same element) is a
// generation change for the coordinator; availability / reason / mode move the availability.
static void testHostMovedByKind()
{
    AndroidScanHostSeen a;
    a.available = true;
    a.hasGen = true;
    a.gen = ScanNetSource{QStringLiteral("scan_service"), 0x1234, 2};
    a.processMode = true;
    a.kind = ScanNetKind::Wifi;
    AndroidScanHostSeen b = a;
    EXPECT(!androidScanHostMoved(a, b).generation && !androidScanHostMoved(a, b).availability, "seen: nothing moved");
    b.kind = ScanNetKind::Cellular;
    EXPECT(androidScanHostMoved(a, b).generation && !androidScanHostMoved(a, b).availability, "seen: kind only = generation moved");
    b = a;
    b.gen.counter = 3;
    EXPECT(androidScanHostMoved(a, b).generation, "seen: counter moved");
    b = a;
    b.reason = QStringLiteral("vpn_blocked");
    EXPECT(androidScanHostMoved(a, b).availability && !androidScanHostMoved(a, b).generation, "seen: reason moved");
}

static void testStateRead()
{
    AndroidScanState st;
    // the scan process, open: its generation, its pin's kind
    EXPECT(androidScanStateRead(R"({"open":true,"gen":{"source":"scan_service","epoch":"5c5c5c5c5c5c5c5c","counter":1},"kind":"wifi","reason":""})", st),
           "process state decodes");
    EXPECT(st.from == AndroidScanState::From::ScanProcess && st.open && st.hasGen && st.kind == ScanNetKind::Wifi && st.reason.isEmpty()
               && androidScanProcessOpen(st),
           "process state: open with its generation = available");
    // open without a generation is not available (plan §3.4 point 1)
    EXPECT(androidScanStateRead(R"({"open":true,"kind":"cellular"})", st) && st.from == AndroidScanState::From::ScanProcess
               && !androidScanProcessOpen(st),
           "process state: open without gen is not available");
    // closed with a reason, no generation: still the scan process (only it sends reason / kind)
    EXPECT(androidScanStateRead(R"({"open":false,"reason":"vpn_blocked","kind":"wifi"})", st) && st.from == AndroidScanState::From::ScanProcess
               && !st.open && st.reason == QLatin1String("vpn_blocked") && !androidScanProcessOpen(st),
           "process state: blocked by another VPN");
    for (const char *r : {"vpn_blocked", "tunnel_changed", "connecting", "network_bind", "no_network", "scan_process"})
        EXPECT(androidScanProcessReason(QLatin1String(r)) == QLatin1String(r), "process reasons of the wire kept");
    EXPECT(androidScanProcessReason(QStringLiteral("something_new")) == QLatin1String("scan_process"), "an unknown reason: scan_process");
    EXPECT(androidScanStateRead(R"({"open":false,"reason":"what"})", st) && st.reason == QLatin1String("scan_process"), "unknown reason mapped");
    EXPECT(androidScanStateRead(R"({"open":false,"kind":"wifi"})", st) && st.reason == QLatin1String("scan_process"),
           "closed without a reason: scan_process");
    // a process gen with a wrong source is not the process's (the in-tunnel host's element)
    EXPECT(androidScanStateRead(R"({"open":true,"gen":{"source":"xray_service","epoch":"5eed5eed5eed5eed","counter":3}})", st)
               && st.from == AndroidScanState::From::TunnelService && st.open && st.hasGen,
           "in-tunnel host state (release 140) stays the tunnel service's");
    // the tunnel service's acknowledgement of SCAN_IN_TUNNEL_HOST
    EXPECT(androidScanStateRead(R"({"open":false,"in_tunnel":false})", st) && st.from == AndroidScanState::From::TunnelService
               && st.hasInTunnel && !st.inTunnel,
           "in_tunnel ack: closed");
    EXPECT(androidScanStateRead(R"({"open":true,"gen":{"source":"xray_service","epoch":"5eed5eed5eed5eed","counter":4},"in_tunnel":true})", st)
               && st.from == AndroidScanState::From::TunnelService && st.hasInTunnel && st.inTunnel && st.open,
           "in_tunnel ack: open, with the in-tunnel host's state");
    // a state carrying in_tunnel is never the scan process's, even with its keys
    EXPECT(androidScanStateRead(R"({"open":false,"in_tunnel":false,"reason":"vpn_blocked"})", st)
               && st.from == AndroidScanState::From::TunnelService,
           "in_tunnel = a tunnel service");
    // the legacy decoder still reads the same payloads (release 140 path)
    bool open = false, hasGen = false;
    ScanNetSource g;
    EXPECT(androidScanStateDecode(R"({"open":true,"gen":{"source":"scan_service","epoch":"5c5c5c5c5c5c5c5c","counter":1},"kind":"wifi"})", open, hasGen, g)
               && open && hasGen,
           "legacy decoder unchanged");
    EXPECT(!androidScanStateRead("nope", st) && !androidScanStateRead(R"({"reason":"vpn_blocked"})", st), "malformed states");
}

using Cmd = AndroidScanModeSwitch::Cmd;
using Relay = AndroidScanModeSwitch::Relay;

static void testModeSwitchOrders()
{
    // release 140 at start: the in-tunnel host relays, nothing is sent
    {
        AndroidScanModeSwitch sw;
        EXPECT(sw.relay() == Relay::InTunnel && !sw.processTarget() && !sw.switching(), "start: the in-tunnel host (140)");
        EXPECT(sw.setProcess(false, 0).isEmpty(), "the same mode: no message (never on in this install = nothing new)");
    }
    // ON: in-tunnel off, the bind only after its acknowledgement
    {
        AndroidScanModeSwitch sw;
        QList<Cmd> c = sw.setProcess(true, 1000);
        EXPECT(c == QList<Cmd>{Cmd::InTunnelOff} && sw.relay() == Relay::None && !sw.processBindAllowed(), "ON: in-tunnel off first");
        EXPECT(sw.inTunnelState(false, 1050).isEmpty() && sw.relay() == Relay::None,
               "ON: a 'closed' state before the wish was delivered is not its acknowledgement");
        EXPECT(sw.inTunnelDelivered(true, 1100).isEmpty() && sw.relay() == Relay::None, "ON: delivered to a running service: wait");
        EXPECT(sw.inTunnelState(true, 1200).isEmpty() && sw.relay() == Relay::None, "ON: a late 'open' state is not the ack");
        EXPECT(sw.tick(1000 + kAndroidScanModeAckMs - 1).isEmpty() && !sw.failed(), "ON: within the bound");
        c = sw.inTunnelState(false, 1300);
        EXPECT(c == QList<Cmd>{Cmd::ProcessBindAllowed} && sw.relay() == Relay::Process && sw.processBindAllowed(), "ON: acked -> bind");
    }
    // ON with no tunnel service running: completes at once (the wish rides the next bind / CONNECT)
    {
        AndroidScanModeSwitch sw;
        sw.setProcess(true, 0);
        EXPECT(sw.inTunnelDelivered(false, 10) == QList<Cmd>{Cmd::ProcessBindAllowed} && sw.relay() == Relay::Process,
               "ON: no running tunnel service = complete");
    }
    // A-1: only "not running" or an explicit acknowledgement completes; a timeout fails closed; the next need retries
    {
        AndroidScanModeSwitch sw;
        sw.setProcess(true, 0);
        sw.inTunnelDelivered(true, 5);
        EXPECT(sw.tick(kAndroidScanModeAckMs).isEmpty() && sw.failed() && sw.relay() == Relay::None && !sw.processBindAllowed(),
               "A-1: no acknowledgement within 6 s = fail closed, no host");
        EXPECT(sw.inTunnelState(false, kAndroidScanModeAckMs + 10).isEmpty() && sw.relay() == Relay::None,
               "A-1: a late ack after the failure does not bind by itself");
        EXPECT(sw.retry(kAndroidScanModeAckMs + 20) == QList<Cmd>{Cmd::InTunnelOff} && !sw.failed(), "retry: off again, bounded again");
        sw.inTunnelDelivered(true, kAndroidScanModeAckMs + 25);
        EXPECT(sw.inTunnelState(false, kAndroidScanModeAckMs + 30) == QList<Cmd>{Cmd::ProcessBindAllowed}, "retry: acked -> bind");
    }
    // OFF: stop-all answered -> unbind -> only then in-tunnel on
    {
        AndroidScanModeSwitch sw;
        sw.setProcess(true, 0);
        sw.inTunnelDelivered(false, 1);
        QList<Cmd> c = sw.setProcess(false, 100);
        EXPECT(c == QList<Cmd>{Cmd::ProcessStopAll} && sw.relay() == Relay::None, "OFF: the process's stop-all first, nobody relays");
        EXPECT(sw.inTunnelState(true, 150).isEmpty(), "OFF: an in-tunnel state before the stop is nothing");
        c = sw.processStopped(200);
        EXPECT(c == (QList<Cmd>{Cmd::ProcessUnbind, Cmd::InTunnelOn}) && sw.relay() == Relay::None, "OFF: unbind, then in-tunnel on");
        EXPECT(sw.inTunnelDelivered(true, 210).isEmpty(), "OFF: wait for the acknowledgement");
        EXPECT(sw.inTunnelState(false, 220).isEmpty() && sw.relay() == Relay::InTunnel,
               "OFF: any acknowledgement (an AmneziaWG service stores it: in_tunnel false) - the 140 relay is back");
    }
    // OFF timeout: fail closed as well
    {
        AndroidScanModeSwitch sw;
        sw.setProcess(true, 0);
        sw.inTunnelDelivered(false, 1);
        sw.setProcess(false, 100);
        sw.processStopped(200);
        sw.inTunnelDelivered(true, 210);
        sw.tick(210 + kAndroidScanModeAckMs);
        EXPECT(sw.failed() && sw.relay() == Relay::None, "OFF: no acknowledgement = no host");
    }
    // the mode flips back while a step waits: the step completes, then the new target
    {
        AndroidScanModeSwitch sw;
        sw.setProcess(true, 0);
        sw.inTunnelDelivered(true, 1);
        EXPECT(sw.setProcess(false, 2).isEmpty(), "flip back while waiting: nothing new yet");
        EXPECT(sw.inTunnelState(false, 3) == QList<Cmd>{Cmd::InTunnelOn}, "then straight back on (the process was never bound)");
        EXPECT(sw.inTunnelDelivered(false, 4).isEmpty() && sw.relay() == Relay::InTunnel, "back to 140");
    }
    // property: random events (a faithful model of the tunnel service) never let both hosts relay or be enabled at once
    {
        quint64 seed = 0x9e3779b97f4a7c15ULL;
        const auto next = [&seed]() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            return seed;
        };
        int violations = 0, binds = 0, offs = 0;
        for (int run = 0; run < 400; ++run) {
            AndroidScanModeSwitch sw;
            // The world: the last in-tunnel wish sent (0 none = 140's "on", 1 off, 2 on), whether a service runs,
            // whether the in-tunnel host may be open (true until an "off" is CONFIRMED), whether :tribeScan is bound.
            int wish = 0;
            bool serviceRunning = next() % 2;
            bool maybeOpen = true;
            bool bound = false;
            bool deliveryDue = false, stopDue = false, offDelivered = false;
            qint64 t = 0;
            const auto apply = [&](const QList<Cmd> &cmds) {
                for (const Cmd c : cmds) {
                    switch (c) {
                    case Cmd::InTunnelOff: wish = 1; deliveryDue = true; offDelivered = false; ++offs; break;
                    case Cmd::InTunnelOn:
                        if (bound)
                            ++violations; // "on" while the scan process is still bound
                        wish = 2;
                        maybeOpen = true;
                        deliveryDue = true;
                        offDelivered = false;
                        break;
                    case Cmd::ProcessStopAll: stopDue = true; break;
                    case Cmd::ProcessUnbind: bound = false; break;
                    case Cmd::ProcessBindAllowed:
                        ++binds;
                        if (maybeOpen)
                            ++violations; // a bind before "off acknowledged / no service running"
                        bound = true;
                        break;
                    }
                }
            };
            for (int step = 0; step < 40; ++step) {
                t += qint64(next() % 2500);
                switch (next() % 7) {
                case 0: apply(sw.setProcess(next() % 2, t)); break;
                case 1: // the JNI call of the last wish returns (only after one was sent)
                    if (deliveryDue) {
                        deliveryDue = false;
                        if (!serviceRunning && wish == 1)
                            maybeOpen = false; // nothing runs: nothing open, and the "off" rides the next start
                        offDelivered = serviceRunning && wish == 1;
                        apply(sw.inTunnelDelivered(serviceRunning, t));
                    }
                    break;
                case 2: { // a tunnel service's state with in_tunnel: true only while it may be open
                    if (!serviceRunning)
                        break;
                    // closed once it applied a delivered "off"; before that it may say either
                    const bool open = maybeOpen ? bool(next() % 2) : false;
                    if (!open && wish == 1 && offDelivered)
                        maybeOpen = false; // a "closed" answering the delivered off
                    apply(sw.inTunnelState(open, t));
                    break;
                }
                case 3:
                    if (stopDue) {
                        stopDue = false;
                        apply(sw.processStopped(t));
                    }
                    break;
                case 4: apply(sw.tick(t)); break;
                case 5: apply(sw.retry(t)); break;
                default: // a tunnel service starts or stops (it starts with the stored wish)
                    serviceRunning = !serviceRunning;
                    if (serviceRunning && wish != 1)
                        maybeOpen = true;
                    break;
                }
                if (sw.relay() == Relay::Process && maybeOpen)
                    ++violations;
                if (sw.relay() == Relay::InTunnel && bound)
                    ++violations;
            }
        }
        EXPECT(violations == 0, "property: never two hosts at once; a bind only after a confirmed off");
        EXPECT(offs > 50, "property: the runs reach the off");
        EXPECT(binds > 50, "property: the runs reach the bind");
    }
}

int main(int argc, char **argv)
{
    const QString dir = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("vectors");
    testCapsAndBounds();
    testState();
    testVectorsGen(dir);
    testPending();
    testModeDecision();
    testOwnTunnelUnknown();
    testHostMovedByKind();
    testStateRead();
    testModeSwitchOrders();
    std::printf("android_scan_host_check: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
