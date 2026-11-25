#if AVPN_DEV_TOOLS
import Darwin
import Foundation
import NetworkExtension

// AVPN (dev lab, round air-H 25.11): development builds only (-DAVPN_DEV_TOOLS=ON); a store build compiles nothing of
// this file. Two tools for the question "where does the extension's memory go on an Xray session":
//
// 1. Variants of the core config, chosen per tunnel start by a control file the developer copies into the App Group
//    (Library/Caches/tribe-dev/xray-variant.txt, comma-separated tokens; absent or empty = the config as delivered):
//      nofakedns  - no fakedns pool, no "fakedns" DNS server, no "fakedns" in the sniffing override
//      nodns      - no dns section at all (and nofakedns)
//      nosniff    - the inbound without sniffing
//      onerule    - routing = one catch-all rule (tcp,udp) to the first proxy outbound, no balancers, no observatory
//      legonly    - the app's own small config: the bound socks inbound (no sniffing), ONLY the first proxy outbound
//                   (and its direct dialerProxy chain), the own-config policy; no dns, fakedns, routing, observatory
//      rusplit    - the RU ranges of Library/Caches/tribe-dev/ru.txt as excluded system routes (as own rows have them)
//      metrics    - the core's metrics listener on a free 127.0.0.1 port (Go memstats and pprof for the sampler)
// 2. A sampler: one line every 2 s into Library/Caches/tribe-dev/mem.log (phys_footprint, open descriptors and
//    sockets, tun2socks bytes, and with `metrics` the Go runtime's numbers and goroutines), and the core's heap and
//    goroutine profiles at the first crossing of footprint thresholds (heap-<MB>.txt, gor-<MB>.txt).
// Never writes a config value: tokens, counts, sizes and code locations only. devicectl can read and write only
// Library/ of the App Group container, hence the paths.
enum TribeDevXrayLab {
    static let utilityProtocols: Set<String> = ["freedom", "blackhole", "dns", "loopback"]

    static var dir: URL? {
        guard let c = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.hk.wellwon.tribe")
        else { return nil }
        let d = c.appendingPathComponent("Library/Caches/tribe-dev", isDirectory: true)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    static func tokens() -> [String] {
        guard let d = dir, let text = try? String(contentsOf: d.appendingPathComponent("xray-variant.txt"), encoding: .utf8)
        else { return [] }
        return text.split(whereSeparator: { $0 == "," || $0 == "\n" || $0 == " " })
            .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }.filter { !$0.isEmpty }
    }

    static func appendLog(_ line: String) {
        guard let d = dir else { return }
        let url = d.appendingPathComponent("mem.log")
        let data = Data((line + "\n").utf8)
        if let h = try? FileHandle(forWritingTo: url) {
            defer { try? h.close() }
            if let size = try? h.seekToEnd(), size > 8 * 1024 * 1024 { try? h.truncate(atOffset: 0) }
            try? h.write(contentsOf: data)
        } else {
            try? data.write(to: url)
        }
    }

    static func stamp() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "HH:mm:ss.S"
        return f.string(from: Date())
    }

    private static func outbounds(_ json: [String: Any]) -> [[String: Any]] {
        json["outbounds"] as? [[String: Any]] ?? []
    }

    private static func isProxy(_ ob: [String: Any]) -> Bool {
        guard let p = ob["protocol"] as? String else { return false }
        return !utilityProtocols.contains(p)
    }

    private static func countRuleEntries(_ json: [String: Any]) -> (rules: Int, domains: Int, ips: Int) {
        let rules = (json["routing"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
        var d = 0, i = 0
        for r in rules {
            d += (r["domain"] as? [Any])?.count ?? 0
            i += (r["ip"] as? [Any])?.count ?? 0
        }
        return (rules.count, d, i)
    }

    private static func stripFakeDNS(_ json: inout [String: Any]) {
        json.removeValue(forKey: "fakedns")
        if var dns = json["dns"] as? [String: Any], let servers = dns["servers"] as? [Any] {
            dns["servers"] = servers.filter { s in
                if let str = s as? String { return str.lowercased() != "fakedns" }
                if let o = s as? [String: Any], let a = o["address"] as? String { return a.lowercased() != "fakedns" }
                return true
            }
            json["dns"] = dns
        }
        if var ibs = json["inbounds"] as? [[String: Any]] {
            for i in ibs.indices {
                if var sn = ibs[i]["sniffing"] as? [String: Any], let d = sn["destOverride"] as? [String] {
                    sn["destOverride"] = d.filter { $0 != "fakedns" && $0 != "fakedns+others" }
                    ibs[i]["sniffing"] = sn
                }
            }
            json["inbounds"] = ibs
        }
    }

    // A free TCP port on 127.0.0.1 (the metrics listener of the core).
    private static func freeLoopbackPort() -> Int? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let b = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard b == 0 else { return nil }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let g = withUnsafeMutablePointer(to: &bound) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        return g == 0 ? Int(UInt16(bigEndian: bound.sin_port)) : nil
    }

    // Applies the tokens to the core config (after the inbound bind, before the stats keys). Returns the metrics
    // port when `metrics` was asked for.
    static func apply(_ tokens: [String], to json: inout [String: Any], upstream: Bool) -> Int? {
        let before = (try? JSONSerialization.data(withJSONObject: json))?.count ?? 0
        let counts0 = countRuleEntries(json)
        var notes = [String]()
        let set = Set(tokens)
        let proxies = outbounds(json).filter(isProxy)
        let legTag = proxies.first?["tag"] as? String

        if set.contains("legonly"), let leg = proxies.first {
            var chain = [leg]
            var next = ((leg["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["dialerProxy"] as? String
            while let tag = next, chain.count < 4,
                  let ob = outbounds(json).first(where: { ($0["tag"] as? String) == tag }) {
                chain.append(ob)
                next = ((ob["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["dialerProxy"] as? String
            }
            var inbound = (json["inbounds"] as? [[String: Any]])?.first ?? [:]
            inbound.removeValue(forKey: "sniffing")
            let level0: [String: Any] = ["handshake": 5, "connIdle": 300, "uplinkOnly": 2, "downlinkOnly": 5]
            json = ["log": json["log"] ?? ([:] as [String: Any]), "inbounds": [inbound], "outbounds": chain,
                    "policy": ["levels": ["0": level0]]]
            notes.append("legonly:outbounds=\(chain.count)")
        } else {
            if set.contains("nodns") {
                json.removeValue(forKey: "dns")
                notes.append("nodns")
            }
            if set.contains("nofakedns") || set.contains("nodns") {
                stripFakeDNS(&json)
                notes.append("nofakedns")
            }
            if set.contains("nosniff"), var ibs = json["inbounds"] as? [[String: Any]] {
                for i in ibs.indices { ibs[i].removeValue(forKey: "sniffing") }
                json["inbounds"] = ibs
                notes.append("nosniff")
            }
            if set.contains("onerule"), let legTag {
                json["routing"] = ["domainStrategy": "AsIs",
                                   "rules": [["type": "field", "network": "tcp,udp", "outboundTag": legTag]]]
                json.removeValue(forKey: "observatory")
                json.removeValue(forKey: "burstObservatory")
                notes.append("onerule")
            }
        }
        for t in tokens where t.hasPrefix("socksidle=") {
            guard let secs = Int(t.dropFirst("socksidle=".count)), secs > 0,
                  var ibs = json["inbounds"] as? [[String: Any]], !ibs.isEmpty else { continue }
            var st = ibs[0]["settings"] as? [String: Any] ?? [:]
            st["userLevel"] = 7
            ibs[0]["settings"] = st
            json["inbounds"] = ibs
            var policy = json["policy"] as? [String: Any] ?? [:]
            var levels = policy["levels"] as? [String: Any] ?? [:]
            levels["7"] = ["connIdle": secs]
            policy["levels"] = levels
            json["policy"] = policy
            notes.append("socksidle=\(secs)")
        }
        var port: Int?
        if set.contains("metrics"), let p = freeLoopbackPort() {
            json["metrics"] = ["listen": "127.0.0.1:\(p)"]
            port = p
            notes.append("metrics")
        }
        let after = (try? JSONSerialization.data(withJSONObject: json))?.count ?? 0
        let counts1 = countRuleEntries(json)
        let sniff = ((json["inbounds"] as? [[String: Any]])?.first?["sniffing"] as? [String: Any])
        let override = (sniff?["destOverride"] as? [String])?.joined(separator: "+") ?? "-"
        let dnsServers = ((json["dns"] as? [String: Any])?["servers"] as? [Any])?.count ?? 0
        let legKinds = outbounds(json).filter(isProxy).map { ob -> String in
            let ss = ob["streamSettings"] as? [String: Any] ?? [:]
            let st = ob["settings"] as? [String: Any] ?? [:]
            let user = ((st["vnext"] as? [[String: Any]])?.first?["users"] as? [[String: Any]])?.first ?? st
            let flow = (user["flow"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "-"
            let enc = ((user["encryption"] as? String) ?? "-").split(separator: ".").first.map(String.init) ?? "-"
            let dialer = (ss["sockopt"] as? [String: Any])?["dialerProxy"] != nil ? "+dialer" : ""
            return "\(ob["protocol"] as? String ?? "?")/\(ss["network"] as? String ?? "tcp")/\(ss["security"] as? String ?? "none")/flow=\(flow)/enc=\(enc)\(dialer)"
        }
        appendLog("\(stamp()) LEGS \(legKinds.joined(separator: " "))")
        appendLog("\(stamp()) START upstream=\(upstream ? 1 : 0) tokens=[\(tokens.joined(separator: ","))] applied=[\(notes.joined(separator: ","))] bytes=\(before)->\(after) outbounds=\(proxies.count)proxy/\(outbounds(json).count) rules=\(counts0.rules)->\(counts1.rules) domains=\(counts0.domains)->\(counts1.domains) ips=\(counts0.ips)->\(counts1.ips) sniff=\(sniff?["enabled"] as? Bool ?? false):\(override) dns_servers=\(dnsServers) fakedns=\(json["fakedns"] != nil ? 1 : 0) mux=\(outbounds(json).contains { (($0["mux"] as? [String: Any])?["enabled"] as? Bool) == true } ? 1 : 0)")
        return port
    }

    // `doh`: the tunnel's DNS as DNS over HTTPS to Cloudflare (one TCP connection through the tunnel instead of one UDP
    // flow per query). `rusplit`: the RU ranges as excluded system routes (v4 and v6), the own row's split.
    static func applyRoutes(_ tokens: [String], settings: NEPacketTunnelNetworkSettings) {
        if tokens.contains("doh") {
            let doh = NEDNSOverHTTPSSettings(servers: ["1.1.1.1", "1.0.0.1"])
            doh.serverURL = URL(string: "https://cloudflare-dns.com/dns-query")
            settings.dnsSettings = doh
            appendLog("\(stamp()) DNS doh cloudflare")
        }
        guard tokens.contains("rusplit"), let d = dir,
              let text = try? String(contentsOf: d.appendingPathComponent("ru.txt"), encoding: .utf8) else { return }
        let cidrs = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        var v4 = [NEIPv4Route]()
        for c in cidrs {
            if let r = IPv4RouteSpec(cidr: c) {
                v4.append(NEIPv4Route(destinationAddress: r.destinationAddress, subnetMask: r.subnetMask))
            }
        }
        let v6: [NEIPv6Route] = cidrs.compactMap { c in
            guard let s = IPv6RouteSpec(cidr: c) else { return nil }
            return NEIPv6Route(destinationAddress: s.destinationAddress,
                               networkPrefixLength: NSNumber(value: s.networkPrefixLength))
        }
        settings.ipv4Settings?.excludedRoutes = v4
        settings.ipv6Settings?.excludedRoutes = v6
        appendLog("\(stamp()) ROUTES rusplit v4=\(v4.count) v6=\(v6.count)")
    }
}

extension TribeDevXrayLab {
    // hev `misc` overrides: `rw=<ms>` replaces read-write-timeout (tcp and udp, as xray_rw_timeout_ms does on 142),
    // `udpidle=<ms>` adds udp-read-write-timeout (udp only).
    static func hevOverrides(_ tokens: [String], readWriteTimeout: inout Int, base: inout [String]) -> [String] {
        var extra = [String]()
        var touched = false
        for t in tokens where t.hasPrefix("maxsess=") {
            guard let v = Int(t.dropFirst("maxsess=".count)), v > 0 else { continue }
            base.removeAll { $0.hasPrefix("max-session-count:") }
            extra.append("max-session-count: \(v)")
            touched = true
        }
        for t in tokens {
            let kv = t.split(separator: "=", maxSplits: 1).map(String.init)
            guard kv.count == 2, let v = Int(kv[1]), v > 0 else { continue }
            if kv[0] == "rw" { readWriteTimeout = v; touched = true }
            if kv[0] == "udpidle" { extra.append("udp-read-write-timeout: \(v)"); touched = true }
        }
        if touched { appendLog("\(stamp()) HEV read-write-timeout=\(readWriteTimeout) \(extra.joined(separator: " "))") }
        return extra
    }

    // Destinations the core dialled, by network and port, from its own log (info level, this core start only):
    // never a host, only counts.
    static func coreLogSummary() -> String {
        guard let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first, // = xrayCoreLogURL
              let data = try? Data(contentsOf: caches.appendingPathComponent("xray-core.log")),
              let text = String(data: data, encoding: .utf8) else { return "corelog=?" }
        var counts = [String: Int]()
        let patterns: [(NSRegularExpression?, String)] = [
            (try? NSRegularExpression(pattern: #"tunneling request to (tcp|udp):\S*:(\d+)"#), "leg"),
            (try? NSRegularExpression(pattern: #"handling DNS traffic to (tcp|udp):\S*:(\d+)"#), "dnsout"),
            (try? NSRegularExpression(pattern: #"taking detour \[([A-Za-z0-9_-]+)\] for \[(tcp|udp):"#), "detour")]
        for line in text.split(separator: "\n") {
            let l = String(line)
            let r = NSRange(l.startIndex..., in: l)
            for (rx, kind) in patterns {
                guard let m = rx?.firstMatch(in: l, range: r),
                      let n = Range(m.range(at: 1), in: l), let p = Range(m.range(at: 2), in: l) else { continue }
                if kind == "detour" { counts["detour:\(l[n].lowercased()):\(l[p])", default: 0] += 1; continue }
                let port = String(l[p])
                counts["\(kind):\(l[n]):\(["53", "443", "80"].contains(port) ? port : "other")", default: 0] += 1
            }
        }
        return "corelog " + counts.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: " ")
    }
}

// The 2-second sampler of one Xray core start.
final class TribeDevMemSampler {
    static let shared = TribeDevMemSampler()
    private let queue = DispatchQueue(label: "hk.wellwon.tribe.dev.mem")
    private var timer: DispatchSourceTimer?
    private var port: Int?
    private var started = Date()
    private var dumped = Set<Int>()
    private let thresholds = [26, 32, 38, 42, 45, 48]
    private var hev: (() -> (rx: Int, tx: Int))?

    func start(metricsPort: Int?, hevTotals: @escaping () -> (rx: Int, tx: Int)) {
        queue.async { [self] in
            self.timer?.cancel()
            self.port = metricsPort
            self.started = Date()
            self.dumped = []
            self.hev = hevTotals
            let t = DispatchSource.makeTimerSource(queue: self.queue)
            t.schedule(deadline: .now() + 1, repeating: 2, leeway: .milliseconds(200))
            t.setEventHandler { [weak self] in self?.tick() } // the shared sampler lives for the process
            self.timer = t
            t.resume()
        }
    }

    func stop() {
        queue.async {
            self.timer?.cancel()
            self.timer = nil
            TribeDevXrayLab.appendLog("\(TribeDevXrayLab.stamp()) STOP after \(Int(Date().timeIntervalSince(self.started))) s \(TribeDevXrayLab.coreLogSummary())")
        }
    }

    private static func footprintBytes() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let r = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return r == KERN_SUCCESS ? info.phys_footprint : 0
    }

    private static func descriptors() -> (all: Int, sockets: Int) {
        var all = 0, socks = 0
        let top = min(Int32(getdtablesize()), 8192)
        var st = stat()
        for fd in 0..<top where fstat(fd, &st) == 0 {
            all += 1
            if (st.st_mode & S_IFMT) == S_IFSOCK { socks += 1 }
        }
        return (all, socks)
    }

    // A plain HTTP/1.0 GET to the core's metrics listener (no URLSession: its own memory would be measured too).
    static func httpGet(port: Int, path: String, cap: Int = 16 << 20) -> Data? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var tv = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let c = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard c == 0 else { return nil }
        let req = Array("GET \(path) HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n".utf8)
        guard req.withUnsafeBytes({ send(fd, $0.baseAddress, req.count, 0) }) == req.count else { return nil }
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 65536)
        while out.count < cap {
            let n = buf.withUnsafeMutableBytes { recv(fd, $0.baseAddress, 65536, 0) }
            if n <= 0 { break }
            out.append(contentsOf: buf[0..<n])
        }
        guard let sep = out.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        return out.subdata(in: sep.upperBound..<out.count)
    }

    private func goNumbers(_ port: Int) -> String {
        guard let body = Self.httpGet(port: port, path: "/debug/vars"),
              let root = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let m = root["memstats"] as? [String: Any] else { return " go=?" }
        func mb(_ k: String) -> String {
            guard let v = (m[k] as? NSNumber)?.doubleValue else { return "?" }
            return String(format: "%.1f", v / 1_048_576)
        }
        var gor = "?"
        if let g = Self.httpGet(port: port, path: "/debug/pprof/goroutine?debug=1", cap: 4 << 20),
           let text = String(data: g.prefix(200), encoding: .utf8),
           let line = text.split(separator: "\n").first, let n = line.split(separator: " ").last {
            gor = String(n)
        }
        let numGC = (m["NumGC"] as? NSNumber)?.intValue ?? -1
        let objs = (m["HeapObjects"] as? NSNumber)?.intValue ?? -1
        return " go_sys=\(mb("Sys")) heap_alloc=\(mb("HeapAlloc")) heap_inuse=\(mb("HeapInuse")) heap_idle=\(mb("HeapIdle")) heap_rel=\(mb("HeapReleased")) stack=\(mb("StackInuse")) mspan=\(mb("MSpanInuse")) gcsys=\(mb("GCSys")) other=\(mb("OtherSys")) objs=\(objs) numgc=\(numGC) gor=\(gor)"
    }

    private func dump(_ mb: Int, port: Int) {
        guard let d = TribeDevXrayLab.dir else { return }
        if let h = Self.httpGet(port: port, path: "/debug/pprof/heap?debug=1") {
            try? h.write(to: d.appendingPathComponent("heap-\(mb).txt"))
        }
        if let g = Self.httpGet(port: port, path: "/debug/pprof/goroutine?debug=1") {
            try? g.write(to: d.appendingPathComponent("gor-\(mb).txt"))
        }
    }

    private func tick() {
        let fp = Double(Self.footprintBytes()) / 1_048_576
        let fds = Self.descriptors()
        let tun: (rx: Int, tx: Int) = hev?() ?? (rx: 0, tx: 0)
        var line = String(format: "%@ t=+%.0f fp=%.1f fds=%d socks=%d rx=%d tx=%d", TribeDevXrayLab.stamp(),
                          Date().timeIntervalSince(started), fp, fds.all, fds.sockets, tun.rx, tun.tx)
        if let port {
            line += goNumbers(port)
            for t in thresholds where fp >= Double(t) && !dumped.contains(t) {
                dumped.insert(t)
                dump(t, port: port)
                line += " DUMP=\(t) \(TribeDevXrayLab.coreLogSummary())"
                break
            }
        }
        if Int(Date().timeIntervalSince(started)) % 30 < 2 { line += " \(TribeDevXrayLab.coreLogSummary())" }
        TribeDevXrayLab.appendLog(line)
    }
}
#endif
