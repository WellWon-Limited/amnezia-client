import Darwin
import Foundation

// AVPN (Scanner, lane L4): the extension's probe host relay (TribeScanHost.swift) against the REAL Go engine -
// awg-apple's libwg-go.a for macOS (the same tribescan package and C exports LibXrayTribeScanMessage /
// LibXrayTribeScanStopAll as the iOS extension links; the platform is "macos-ne"). Built and run by
// run_scan_engine_replay.sh; argument 1 = the vectors directory (client/core/serviceEngine/tests/vectors).
//
// No packet leaves this Mac: no vector scan_start reaches a running scan (each is sent without the interface
// index, so the engine decodes it and then refuses it for that reason alone); the live scans below bind every
// socket to lo0 and point everything at 127.0.0.1 (access checks to :9, AmneziaWG peers to a closed UDP port).
//
// Known difference engine vs contract, asserted as it is so that a change on either side shows here:
// job_total_ms_out_of_range - the app's decoder refuses a per-job total_ms outside 1000..30000
// (bad_request/candidates); the engine ignores a bad value of that host addition (0012 decodeCandidate) and
// decodes the request. The app's encoder never emits one.

private var failures = 0
private var checks = 0

private func expect(_ condition: @autoclosure () -> Bool, _ message: @autoclosure () -> String) {
    checks += 1
    if !condition() {
        failures += 1
        fputs("FAIL: \(message())\n", stderr)
    }
}

private func bytes(_ s: String) -> [UInt8] { Array(s.utf8) }
private func object(_ b: [UInt8]) -> [String: Any]? { (try? JSONSerialization.jsonObject(with: Data(b))) as? [String: Any] }
private func object(_ d: Data) -> [String: Any]? { object([UInt8](d)) }

private func vectorBytes(_ value: Any) -> [UInt8] {
    if let s = value as? String { return bytes(s) }
    guard let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes]) else { return [] }
    return [UInt8](data)
}

private let engine = TribeScanEngine(messageFn: LibXrayTribeScanMessage, stopAllFn: LibXrayTribeScanStopAll)

private final class Fixture {
    let generation = TribeScanPathGeneration(epoch: 0x0123_4567_89ab_cdef)
    let gate = XrayNativeLifecycleGate()
    let loopback = UInt32(if_nametoindex("lo0"))
    var live: TribeScanHost.LivePeer = .notAmneziaWG
    lazy var host = TribeScanHost(
        engine: engine, gate: gate,
        path: { [unowned self] in TribeScanPathInfo(bindIndex: self.loopback, satisfied: true, element: self.generation.element) },
        availableMB: { nil }, liveAwgPeer: { [unowned self] in self.live }, log: { _ in })

    init() { generation.observe(signature: "baseline") }

    func send(_ json: [UInt8]) -> [String: Any]? {
        guard let m = TribeScanHost.scanMessage(of: Data(json)) else { return nil }
        return object(host.handle(m.bytes, action: m.action))
    }

    func send(_ json: String) -> [String: Any]? { send(bytes(json)) }
}

private func genOf(_ v: Any?) -> TribeScanNetElement? {
    guard let g = v as? [String: Any], g["source"] as? String == "ne", let e = g["epoch"] as? String,
          let epoch = UInt64(e, radix: 16), let c = g["counter"] as? Int else { return nil }
    return TribeScanNetElement(epoch: epoch, counter: Int64(c))
}

private func replayRequests(_ dir: String, _ f: Fixture) {
    let path = (dir as NSString).appendingPathComponent("scan_host_vectors.json")
    guard let data = FileManager.default.contents(atPath: path),
          let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
          let requests = root["requests"] as? [[String: Any]] else {
        expect(false, "scan_host_vectors.json readable at \(path)")
        return
    }
    let knownDifferences: [String: (code: String, detail: String)] = [
        "job_total_ms_out_of_range": ("bad_request", "host_options.bind_interface"),
    ]
    var replayed = 0, differences = 0
    for v in requests {
        let name = v["name"] as? String ?? "?"
        let input = vectorBytes(v["json"] as Any)
        let want = v["expect"] as? [String: Any] ?? [:]
        let wantError = want["error"] as? String ?? ""
        let wantDetail = want["detail"] as? String ?? ""
        guard let m = TribeScanHost.scanMessage(of: Data(input)) else { continue } // the provider's, not the host's
        replayed += 1
        let answer: [String: Any]?
        if m.action == "scan_start" {
            // Straight to the engine with gen and no interface index: decoded, then refused for the index only.
            answer = object(engine.message(input, hostOptions: TribeScanHost.hostOptions(element: f.generation.element)))
        } else {
            answer = f.send(input)
        }
        let code = answer?["error"] as? String ?? ""
        let detail = answer?["detail"] as? String ?? ""
        if let known = knownDifferences[name] {
            differences += 1
            expect(code == known.code && detail == known.detail,
                   "request \(name): the known engine difference holds (\(known.code)/\(known.detail)), got \(code)/\(detail)")
        } else if !wantError.isEmpty {
            expect(code == wantError && (wantDetail.isEmpty || detail == wantDetail),
                   "request \(name): the real engine answers \(wantError)/\(wantDetail), got \(code)/\(detail)")
        } else if m.action == "scan_start" {
            expect(code == "bad_request" && detail == "host_options.bind_interface",
                   "request \(name): decoded by the real engine (refused only for the missing interface), got \(code)/\(detail)")
        } else if m.action == "scan_caps" {
            expect(answer?["type"] as? String == "scan_caps", "request \(name): caps")
        } else {
            expect(code == "unknown_scan", "request \(name): decoded by the real engine (no such scan), got \(code)/\(detail)")
        }
    }
    expect(replayed >= 16, "request vectors replayed against the real engine: \(replayed)")
    print("real engine: \(replayed) request vectors replayed through the relay (\(differences) known engine difference: job_total_ms_out_of_range)")
}

private func testCaps(_ f: Fixture) {
    let caps = f.send(#"{"action":"scan_caps"}"#)
    expect(caps?["type"] as? String == "scan_caps" && caps?["version"] as? String == "tribe-scan-v1", "real caps: \(caps ?? [:])")
    expect(genOf(caps?["gen"]) == f.generation.element, "real caps carry the ne element")
    expect(((caps?["max_awg_concurrent"] as? Int) ?? 0) > 0 && ((caps?["kinds"] as? [String]) ?? []).contains("awg_mini"),
           "real caps: the engine's awg_mini pool offered (patch 0014): \(caps?["max_awg_concurrent"] ?? "nil")")
    expect(((caps?["kinds"] as? [String]) ?? []).contains("xray_full"), "real caps: full probes offered")
}

private func testLiveScan(_ f: Fixture) {
    // A scan with no candidate, bound to lo0, access checks to 127.0.0.1:9 (refused at once).
    let start = """
    {"action":"scan_start","version":"tribe-scan-v1","scan_id":"replay-1","deadline_ms":4000,"max_bytes":65536,\
    "limits":{"stage1_sockets":4,"stage1_stagger_ms":0,"per_entry_ip":1,"entry_ip_spacing_ms":0,"stage1_timeout_ms":500,\
    "concurrency":1,"leg_concurrency":0,"awg_concurrency":0,"ttfb_ms":1000,"stall_ms":500,"stall_after_bytes":16384,\
    "total_ms":2000,"netinfo_cost_bytes":10240},"probe":{"base":"https://127.0.0.1:9","path":"/v1/probe",\
    "netinfo_path":"/v1/netinfo","token":"replay-token","warm_bytes":1024,"bytes":65536,"access_asn":null,\
    "access_net_token":null},"candidates":[]}
    """
    let e1 = f.generation.element
    let ack = f.send(start)
    expect(ack?["type"] as? String == "scan_ack" && ack?["scan_id"] as? String == "replay-1", "live scan accepted: \(ack ?? [:])")

    // The opening access attempt: made, no HTTP answer, stamped by the engine with the element of the host options.
    var progress: [String: Any]?
    let until = Date().addingTimeInterval(3)
    repeat {
        usleep(100_000)
        progress = f.send(#"{"action":"scan_poll","scan_id":"replay-1","since":0}"#)
    } while (progress?["access"] as? [String: Any]) == nil && Date() < until
    let opening = progress?["access"] as? [String: Any]
    expect(opening?["attempted"] as? Bool == true && opening?["http_answered"] as? Bool == false,
           "opening attempt made, no HTTP answer: \(opening ?? [:])")
    expect(genOf(opening?["gen"]) == e1, "the opening attempt carries the ne element (engine stamp)")
    expect(genOf(progress?["gen"]) == e1, "progress gen = the element sent with the poll")

    // The path moves: the next poll carries the new element; the attempt keeps the one of its start.
    f.generation.observe(signature: "moved")
    let e2 = f.generation.element
    progress = f.send(#"{"action":"scan_poll","scan_id":"replay-1","since":0}"#)
    expect(genOf(progress?["gen"]) == e2 && e2 != e1, "after a path change the progress carries the new element")
    expect(genOf((progress?["access"] as? [String: Any])?["gen"]) == e1, "the attempt's gen stays the one of its start")

    // Freeze, then cancel: both answered at once; the final total arrives by poll.
    let freeze = f.send(#"{"action":"scan_freeze","scan_id":"replay-1"}"#)
    expect(freeze?["type"] as? String == "scan_freeze_ack" && freeze?["spent"] is Int && freeze?["reserved"] is Int,
           "freeze ack with spent/reserved: \(freeze ?? [:])")
    let t0 = Date()
    let cancel = f.send(#"{"action":"scan_cancel","scan_id":"replay-1"}"#)
    let cancelTook = Date().timeIntervalSince(t0)
    expect(cancel?["type"] as? String == "scan_ack", "cancel ack: \(cancel ?? [:])")
    expect(cancelTook < 1.0, "scan_cancel answered at once (\(cancelTook) s)")
    var final: [String: Any]?
    let finalUntil = Date().addingTimeInterval(4)
    repeat {
        final = f.send(#"{"action":"scan_poll","scan_id":"replay-1","since":0}"#)
        if final?["final"] as? Bool == true { break }
        usleep(100_000)
    } while Date() < finalUntil
    expect(final?["final"] as? Bool == true && final?["done"] as? Bool == true, "polls after the cancel reach the final progress")
    expect((final?["bytes_reserved"] as? Int) == 0 && final?["bytes_spent"] is Int, "final: nothing reserved, the total spent")
    expect(genOf(final?["gen"]) == e2, "the final progress carries the latest element")
    let again = f.send(#"{"action":"scan_poll","scan_id":"replay-1","since":0}"#)
    expect(again?["final"] as? Bool == true && (again?["bytes_spent"] as? Int) == (final?["bytes_spent"] as? Int),
           "every later poll answers the same final")

    // Stop-all through the host (under the gate) after a scan was started: the engine reports stopped.
    expect(f.host.stopAll(reason: "replay"), "stop-all through the real engine")
}

private func hex(_ first: UInt8) -> String { (0..<32).map { String(format: "%02x", first &+ UInt8($0)) }.joined() }

private func awgCandidate(id: String, peerKey: String, port: Int, boundIf: UInt32) -> [String: Any] {
    let uapi = "private_key=\(hex(1))\nlisten_port=0\nreplace_peers=true\npublic_key=\(peerKey)\n"
        + "endpoint=127.0.0.1:\(port)\nreplace_allowed_ips=true\nallowed_ip=127.0.0.2/32\n"
    let config: [String: Any] = ["uapi": uapi, "address": "10.8.0.2/32", "mtu": 1280, "bound_if": Int(boundIf),
                                 "prime_echo_target": NSNull(),
                                 "probe": ["host": "probe.test", "ip": "127.0.0.2", "port": 9] as [String: Any]]
    let data = (try? JSONSerialization.data(withJSONObject: config, options: [.sortedKeys])) ?? Data()
    return ["id": id, "kind": "awg_mini", "config": String(decoding: data, as: UTF8.self), "entry": NSNull(),
            "reach_at_ms": -1, "profile_id": NSNull(), "early_retry": false, "dns_plan": false, "cost_bytes": 85292]
}

/// Two AmneziaWG mini-sessions on loopback: one for the live tunnel's peer (awg_live_peer: refused, never opened),
/// one for another node behind a closed UDP port of 127.0.0.1 (the handshake never comes: error dial).
private func testAwgMiniLoopback() {
    let f = Fixture()
    let livePeerKey = hex(0x40)
    f.live = .known("{\"public_key\":\"\(livePeerKey)\"}")
    var udp = sockaddr_in()
    let closedPort: Int = {
        // A port that was free a moment ago: bind, read it, close (nothing listens there afterwards).
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        defer { close(fd) }
        udp.sin_family = sa_family_t(AF_INET)
        udp.sin_addr.s_addr = inet_addr("127.0.0.1")
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafePointer(to: &udp) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, len) } }
        _ = withUnsafeMutablePointer(to: &udp) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
        return Int(UInt16(bigEndian: udp.sin_port))
    }()
    let start: [String: Any] = [
        "action": "scan_start", "version": "tribe-scan-v1", "scan_id": "replay-awg", "deadline_ms": 5000, "max_bytes": 400000,
        "limits": ["stage1_sockets": 4, "stage1_stagger_ms": 0, "per_entry_ip": 1, "entry_ip_spacing_ms": 0,
                   "stage1_timeout_ms": 500, "concurrency": 1, "leg_concurrency": 0, "awg_concurrency": 2,
                   "awg_handshake_ms": 400, "awg_prime_echoes": 0, "awg_spacing_ms": 50, "ttfb_ms": 1000, "stall_ms": 500,
                   "stall_after_bytes": 16384, "total_ms": 2000, "netinfo_cost_bytes": 10240] as [String: Any],
        "probe": ["base": "https://127.0.0.1:9", "path": "/v1/probe", "netinfo_path": "/v1/netinfo", "token": "replay-token",
                  "warm_bytes": 1024, "bytes": 65536, "access_asn": NSNull(), "access_net_token": NSNull()] as [String: Any],
        "candidates": [awgCandidate(id: "live-node", peerKey: livePeerKey, port: closedPort, boundIf: f.loopback),
                       awgCandidate(id: "other-node", peerKey: hex(0x80), port: closedPort, boundIf: f.loopback)],
    ]
    let request = [UInt8]((try? JSONSerialization.data(withJSONObject: start, options: [.sortedKeys])) ?? Data())
    let ack = f.send(request)
    expect(ack?["type"] as? String == "scan_ack" && (ack?["accepted"] as? Int) == 2, "awg_mini start accepted: \(ack ?? [:])")

    var items: [[String: Any]] = []
    let until = Date().addingTimeInterval(4)
    repeat {
        usleep(150_000)
        let p = f.send(#"{"action":"scan_poll","scan_id":"replay-awg","since":0}"#)
        items = (p?["items"] as? [[String: Any]] ?? []).filter { $0["stage"] as? String == "data" }
    } while items.count < 2 && Date() < until
    let live = items.first { $0["id"] as? String == "live-node" }
    let other = items.first { $0["id"] as? String == "other-node" }
    expect(live?["error"] as? String == "config", "the live tunnel's peer is refused by the runner (\(live?["error"] ?? "none"))")
    expect(other?["error"] as? String == "dial" && (other?["handshake_ok"] as? Bool ?? false) == false,
           "another node without an answer: no handshake, error dial (\(other?["error"] ?? "none"))")
    _ = f.send(#"{"action":"scan_freeze","scan_id":"replay-awg"}"#)
    _ = f.send(#"{"action":"scan_cancel","scan_id":"replay-awg"}"#)
    var final: [String: Any]?
    let finalUntil = Date().addingTimeInterval(4)
    repeat {
        final = f.send(#"{"action":"scan_poll","scan_id":"replay-awg","since":0}"#)
        if final?["final"] as? Bool == true { break }
        usleep(100_000)
    } while Date() < finalUntil
    expect(final?["final"] as? Bool == true && (final?["bytes_reserved"] as? Int) == 0, "the awg scan ends final, nothing reserved")
    expect(f.host.stopAll(reason: "replay"), "stop-all after the awg scan")
}

@main
struct ScanEngineReplayTests {
    static func main() {
        let args = CommandLine.arguments
        guard args.count >= 2 else {
            fputs("usage: scan_engine_replay <vectors dir>\n", stderr)
            exit(2)
        }
        let f = Fixture()
        testCaps(f)
        replayRequests(args[1], f)
        testLiveScan(f)
        testAwgMiniLoopback()
        if failures > 0 {
            fputs("Scan engine replay: \(failures) of \(checks) checks FAILED\n", stderr)
            exit(1)
        }
        print("Scan engine replay passed (\(checks) checks, real engine)")
    }
}
