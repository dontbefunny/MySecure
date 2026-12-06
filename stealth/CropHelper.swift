// MySecure'un bağımsız, sessiz gözlemcisi. Kurulumda kullanıcının seçtiği adla
// derlenir (her kurulum benzersizdir); veri klasörü de bu adı izler.
//
// Sıradan bir yardımcı araç gibi görünür; MySecure'a, Claude'a veya internete
// hiçbir bağlantısı yoktur. Rastgele bir süre bekler, birkaç saniyede sistemin
// anlık görüntüsünü alır (işlemler, CPU/RAM, ağ bağlantıları, başlangıç öğeleri)
// ve yerel bir dosyaya yazıp kapanır. Analiz yapmaz; analiz daha sonra MySecure
// tarafından "sessiz" ve "izlenen" anlar karşılaştırılarak yapılır.
import CommonCrypto
import Darwin
import Foundation

let home = FileManager.default.homeDirectoryForCurrentUser.path
// Veri klasörü çalıştırılabilir dosyanın adını izler (ör. PixelTrim → .../PixelTrim/cache)
let appName = ProcessInfo.processInfo.processName
let outDir = home + "/Library/Application Support/" + appName + "/cache"
let maxSnapshots = 600

// ---------------------------------------------------------------- işlemler
struct Proc {
    var pid: Int32
    var ppid: Int32 = 0
    var uid: UInt32 = 0
    var name = ""
    var path = ""
    var rss: UInt64 = 0
    var cpuNs: UInt64 = 0
    var startSec: UInt64 = 0
}

func listPids() -> [Int32] {
    let n = proc_listallpids(nil, 0)
    guard n > 0 else { return [] }
    var buf = [Int32](repeating: 0, count: Int(n) + 64)
    let got = buf.withUnsafeMutableBytes { proc_listallpids($0.baseAddress, Int32($0.count)) }
    return Array(buf.prefix(Int(max(got, 0)))).filter { $0 > 0 }
}

func readProc(_ pid: Int32) -> Proc {
    var p = Proc(pid: pid)
    var pathBuf = [CChar](repeating: 0, count: 4096)
    if proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count)) > 0 { p.path = String(cString: pathBuf) }

    var bsd = proc_bsdinfo()
    if proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size)) > 0 {
        p.ppid = Int32(bsd.pbi_ppid)
        p.uid = bsd.pbi_uid
        p.startSec = bsd.pbi_start_tvsec
        p.name = withUnsafeBytes(of: bsd.pbi_name) { raw in
            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
        }
        if p.name.isEmpty {
            p.name = withUnsafeBytes(of: bsd.pbi_comm) { raw in String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self) }
        }
    }
    var ti = proc_taskinfo()
    if proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &ti, Int32(MemoryLayout<proc_taskinfo>.size)) > 0 {
        p.rss = ti.pti_resident_size
        p.cpuNs = ti.pti_total_user + ti.pti_total_system
    }
    if p.name.isEmpty && !p.path.isEmpty { p.name = (p.path as NSString).lastPathComponent }
    return p
}

// Mach mutlak zaman birimini nanosaniyeye çevir (Apple Silicon'da 1 ≠ 1 ns)
var tb = mach_timebase_info_data_t()
mach_timebase_info(&tb)
func toNs(_ v: UInt64) -> Double { Double(v) * Double(tb.numer) / Double(tb.denom) }

func sample() -> [Int32: Proc] {
    var m: [Int32: Proc] = [:]
    for pid in listPids() { m[pid] = readProc(pid) }
    return m
}

// ---------------------------------------------------------------- ağ
func ipString(_ ini: in_sockinfo, remote: Bool) -> String {
    var ini = ini
    if ini.insi_vflag & UInt8(INI_IPV4) != 0 {
        var a = remote ? ini.insi_faddr.ina_46.i46a_addr4 : ini.insi_laddr.ina_46.i46a_addr4
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &a, &buf, socklen_t(buf.count))
        return String(cString: buf)
    } else {
        var a = remote ? ini.insi_faddr.ina_6 : ini.insi_laddr.ina_6
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(AF_INET6, &a, &buf, socklen_t(buf.count))
        return String(cString: buf)
    }
}

/// libproc ile her işlemin TCP soketlerini okur (netstat'a gerek yok).
func connections(_ pids: [Int32]) -> [[String: Any]] {
    var out: [[String: Any]] = []
    let fdSize = MemoryLayout<proc_fdinfo>.stride
    for pid in pids {
        let bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard bytes > 0 else { continue }
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(bytes) / fdSize + 16)
        let got = fds.withUnsafeMutableBytes { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count)) }
        guard got > 0 else { continue }
        for fd in fds.prefix(Int(got) / fdSize) where fd.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
            var si = socket_fdinfo()
            let r = proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &si, Int32(MemoryLayout<socket_fdinfo>.size))
            guard r == Int32(MemoryLayout<socket_fdinfo>.size), si.psi.soi_kind == Int32(SOCKINFO_TCP) else { continue }
            let tcp = si.psi.soi_proto.pri_tcp
            let st = tcp.tcpsi_state
            let state: String
            switch st {
            case TSI_S_ESTABLISHED: state = "ESTABLISHED"
            case TSI_S_LISTEN: state = "LISTEN"
            case TSI_S_SYN_SENT: state = "SYN_SENT"
            default: continue
            }
            let ini = tcp.tcpsi_ini
            let raddr = ipString(ini, remote: true)
            let lport = Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_lport)))
            let rport = Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport)))
            if state == "ESTABLISHED" && (raddr.hasPrefix("127.") || raddr == "::1" || raddr.hasPrefix("::ffff:127.")) { continue }
            out.append(["pid": Int(pid), "local": "\(ipString(ini, remote: false)):\(lport)",
                        "remote": state == "LISTEN" ? "*" : "\(raddr):\(rport)", "state": state])
        }
    }
    return out
}

// ---------------------------------------------------------------- başlangıç öğeleri
func launchItems() -> [[String: Any]] {
    let dirs = [home + "/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons"]
    var out: [[String: Any]] = []
    let fm = FileManager.default
    for d in dirs {
        guard let names = try? fm.contentsOfDirectory(atPath: d) else { continue }
        for n in names {
            let p = d + "/" + n
            let attrs = try? fm.attributesOfItem(atPath: p)
            let mtime = (attrs?[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
            var program = ""
            if let data = fm.contents(atPath: p),
               let pl = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] {
                program = (pl["Program"] as? String) ?? ((pl["ProgramArguments"] as? [String])?.joined(separator: " ") ?? "")
            }
            out.append(["path": p, "mtime": mtime, "program": program])
        }
    }
    return out
}

// ---------------------------------------------------------------- kendini doğrulama
func sha256(_ path: String) -> String {
    guard let data = FileManager.default.contents(atPath: path) else { return "" }
    var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
    data.withUnsafeBytes { _ = CC_SHA256($0.baseAddress, CC_LONG(data.count), &digest) }
    return digest.map { String(format: "%02x", $0) }.joined()
}

func selfPath() -> String {
    var buf = [CChar](repeating: 0, count: 4096)
    return proc_pidpath(getpid(), &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : CommandLine.arguments[0]
}

// ---------------------------------------------------------------- görünür davranış: ekran görüntüsü
/// Adına uygun davranır: küçük bölge görüntüleri alır ve hemen siler. Hiçbir görüntü saklanmaz.
func cropShots(count: Int) -> [Bool] {
    var results: [Bool] = []
    let tmp = NSTemporaryDirectory() + "crop-\(getpid())"
    try? FileManager.default.createDirectory(atPath: tmp, withIntermediateDirectories: true)
    for i in 0..<count {
        let w = Int.random(in: 240...520), h = Int.random(in: 160...360)
        let x = Int.random(in: 0...600), y = Int.random(in: 0...400)
        let file = tmp + "/shot\(i).jpg"
        let t = Process()
        t.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
        t.arguments = ["-x", "-t", "jpg", "-R\(x),\(y),\(w),\(h)", file]
        t.standardError = FileHandle.nullDevice
        do { try t.run(); t.waitUntilExit() } catch {}
        results.append(FileManager.default.fileExists(atPath: file))
        try? FileManager.default.removeItem(atPath: file)
        if i < count - 1 { sleep(UInt32.random(in: 4...25)) }
    }
    try? FileManager.default.removeItem(atPath: tmp)
    return results
}

// ---------------------------------------------------------------- ana akış
let args = CommandLine.arguments
let immediate = args.contains("--now")
if !immediate {
    // Tahmin edilebilir bir zamanlama olmasın: 0-12 dakika arası rastgele bekle
    sleep(UInt32.random(in: 0...720))
}

let me = selfPath()
let myHash = sha256(me)
let shots = args.contains("--no-shots") ? [] : cropShots(count: Int.random(in: 1...2))
sleep(UInt32.random(in: 2...10))

let t1 = mach_absolute_time()
let s1 = sample()
sleep(3)
let t2 = mach_absolute_time()
let s2 = sample()
let wallNs = toNs(t2 - t1)

let myPid = getpid()
var procs: [[String: Any]] = []
for (pid, p) in s2 where pid != myPid {
    var cpu = 0.0
    if let a = s1[pid], p.cpuNs >= a.cpuNs, wallNs > 0 {
        cpu = toNs(p.cpuNs - a.cpuNs) / wallNs * 100.0
    }
    procs.append([
        "pid": Int(pid), "ppid": Int(p.ppid), "uid": Int(p.uid), "name": p.name, "path": p.path,
        "rss": p.rss, "cpu": (cpu * 10).rounded() / 10, "start": p.startSec,
    ])
}

let snap: [String: Any] = [
    "v": 1,
    "time": Date().timeIntervalSince1970,
    "trigger": immediate ? "manual" : "scheduled",
    "self": ["path": me, "sha256": myHash, "pid": Int(getpid())],
    "shots": shots,
    "procs": procs,
    "conns": connections(Array(s2.keys)),
    "launch": launchItems(),
    "load": { var l = [Double](repeating: 0, count: 3); getloadavg(&l, 3); return l }(),
]

try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)
let fname = outDir + "/" + String(Int(Date().timeIntervalSince1970)) + ".json"
if let data = try? JSONSerialization.data(withJSONObject: snap) {
    FileManager.default.createFile(atPath: fname, contents: data, attributes: [.posixPermissions: 0o600])
}

// Eski görüntüleri temizle
if let files = try? FileManager.default.contentsOfDirectory(atPath: outDir).filter({ $0.hasSuffix(".json") }).sorted(),
   files.count > maxSnapshots {
    for f in files.prefix(files.count - maxSnapshots) { try? FileManager.default.removeItem(atPath: outDir + "/" + f) }
}
