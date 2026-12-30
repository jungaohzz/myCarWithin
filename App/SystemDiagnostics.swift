import CoreBluetooth
import Darwin
import Foundation
import OSLog

/// Evidence from outside the app: iOS keeps crash reports, daemon preferences, a process table,
/// launchd state and a unified log for CarPlay. The build is TrollStore-signed with
/// no-sandbox, so these reads can actually work; every failed attempt is logged with its
/// reason, so one casting run still shows which channels the device refused.
/// The CarPlay daemon never talks back over iAP2, so this is the only place that can show
/// whether carplayd runs, crashed, was throttled, or tried to connect and was stopped.
final class SystemDiagnostics: @unchecked Sendable {
    static let shared = SystemDiagnostics()

    private let queue = DispatchQueue(label: "CarWithin.systemdiagnostics", qos: .utility)
    // Concurrent so the 60-second log stream no longer queues behind the 70-second
    // capture window; each job owns its fds/pids and AppLog serializes its own writes.
    private let captureQueue = DispatchQueue(label: "CarWithin.systemdiagnostics.capture",
                                             qos: .utility, attributes: .concurrent)
    private var lastScan = Date.distantPast

    // MARK: 本轮诊断进度（真实完成数 / 任务总数）

    private var roundID: UUID?
    private var roundTotal = 0
    private var roundDone = 0
    private var roundHandler: ((Int, Int) -> Void)?
    private let roundLock = NSLock()

    /// 登记本机 CarPlay 启动后这一轮的采集任务总数，每项收口时调 advanceRound(本轮 ID)。
    /// 进度来自真实回调而非时间估算：抓包/监听窗口结束、扫描跑完才计一项。
    @discardableResult
    func beginRound(total: Int, onProgress: @escaping (_ done: Int, _ total: Int) -> Void) -> UUID {
        let count = max(total, 1)
        let id = UUID()
        roundLock.lock()
        roundID = id
        roundTotal = count
        roundDone = 0
        roundHandler = onProgress
        roundLock.unlock()
        onProgress(0, count)
        return id
    }

    func cancelRound() {
        roundLock.lock()
        roundID = nil
        roundTotal = 0
        roundDone = 0
        roundHandler = nil
        roundLock.unlock()
    }

    /// 只认本轮 ID：上一轮迟到的回调（如 70 秒窗口晚到几秒）不能推进新一轮。
    func advanceRound(_ id: UUID) {
        roundLock.lock()
        guard roundTotal > 0, roundID == id else { roundLock.unlock(); return }
        roundDone += 1
        let done = min(roundDone, roundTotal)
        let total = roundTotal
        let handler = roundHandler
        if roundDone >= roundTotal { roundHandler = nil }
        roundLock.unlock()
        if let handler { DispatchQueue.main.async { handler(done, total) } }
    }

    // MARK: 总扫描

    func scan(reason: String, completion: (() -> Void)? = nil) {
        queue.async { [self] in
            defer { completion?() }
            let now = Date()
            guard now.timeIntervalSince(lastScan) >= 60 else {
                AppLog.record("系统诊断扫描跳过（距上次不足 60 秒）· \(reason)")
                return
            }
            lastScan = now
            AppLog.record("系统诊断扫描开始 · \(reason)")
            if let version = NSDictionary(contentsOfFile: "/System/Library/CoreServices/SystemVersion.plist") as? [String: Any] {
                AppLog.record("系统诊断 · 系统版本 \(version["ProductVersion"] ?? "?")（构建 \(version["ProductBuildVersion"] ?? "?")）")
            }
            cwCrumb("诊断·scanPaths")
            scanPaths()
            cwCrumb("诊断·scanCarPlayComponents")
            scanCarPlayComponents()
            cwCrumb("诊断·scanAllMachServices")
            scanAllMachServices()
            cwCrumb("诊断·scanCoreAccessoriesClasses")
            scanCoreAccessoriesClasses()
            cwCrumb("诊断·scanProcessTable")
            scanProcessTable()
            cwCrumb("诊断·scanRemoteProcessImages")
            scanRemoteProcessImages()
            cwCrumb("诊断·scanSharedCache")
            scanSharedCache()
            cwCrumb("诊断·scanFrameworkIntrospection")
            scanFrameworkIntrospection()
            cwCrumb("诊断·scanSocketTable")
            scanSocketTable()
            cwCrumb("诊断·scanKeychainGroups")
            scanKeychainGroups()
            cwCrumb("诊断·scanPortOccupancy")
            scanPortOccupancy([7000, 49152, 53000, 3689, 8866, 8009, 47998, 4000, 4010, 61500, 47000])
            cwCrumb("诊断·scanEntitlements")
            scanEntitlements()
            cwCrumb("诊断·scanComponentDirectories")
            scanComponentDirectories()
            cwCrumb("诊断·scanCarPlayPreferenceFiles")
            scanCarPlayPreferenceFiles()
            cwCrumb("诊断·scanLogDirectories")
            scanLogDirectories()
            cwCrumb("诊断·scanPreferences")
            scanPreferences()
            cwCrumb("诊断·scanDaemons")
            scanDaemons()
            cwCrumb("诊断·scanCarplayBinary")
            scanCarplayBinary()
            cwCrumb("诊断·scanUnifiedLog")
            scanUnifiedLog()
            AppLog.record("系统诊断扫描结束")
        }
    }

    // MARK: 通用命令读取（非阻塞，带时限）

    /// iOS SDK 对 Swift 屏蔽了 Foundation.Process 和 popen/pclose，posix_spawn 是拉起
    /// /bin/sh 的唯一通道。读取设成非阻塞，这样即使被探测的命令不输出，
    /// 也不会卡死扫描队列。waitpid 阻塞回收与 pclose 语义一致：命令自带退出机制。
    private func run(command: String, maxSeconds: TimeInterval, maxLines: Int, tag: String,
                     scope: String = "系统诊断",
                     record: (String) -> Void = { AppLog.record($0) }) {
        var fds = [Int32](repeating: 0, count: 2)
        guard pipe(&fds) == 0 else {
            record("\(scope) · \(tag)：pipe 失败（errno \(errno)）")
            return
        }
        let readFd = fds[0]
        let writeFd = fds[1]

        // Darwin 上 posix_spawn_file_actions_t 是不透明指针 typedef，只能由 init 填充。
        var fileActions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fileActions)
        posix_spawn_file_actions_addclose(&fileActions, readFd)
        posix_spawn_file_actions_adddup2(&fileActions, writeFd, STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&fileActions, writeFd, STDERR_FILENO)
        posix_spawn_file_actions_addclose(&fileActions, writeFd)

        guard let shPath = strdup("/bin/sh"), let dashC = strdup("-c"), let commandC = strdup(command) else {
            posix_spawn_file_actions_destroy(&fileActions)
            close(readFd)
            close(writeFd)
            record("\(scope) · \(tag)：spawn 参数复制失败（内存不足）")
            return
        }
        defer { free(shPath); free(dashC); free(commandC) }
        var argv: [UnsafeMutablePointer<CChar>?] = [shPath, dashC, commandC, nil]

        var pid: pid_t = 0
        let spawnResult = posix_spawn(&pid, shPath, &fileActions, nil, &argv, environ)
        posix_spawn_file_actions_destroy(&fileActions)
        close(writeFd)
        guard spawnResult == 0 else {
            close(readFd)
            record("\(scope) · \(tag)：posix_spawn 失败（错误码 \(spawnResult)，进程启动被拒绝）")
            return
        }

        let flags = fcntl(readFd, F_GETFL)
        if flags >= 0 { _ = fcntl(readFd, F_SETFL, flags | O_NONBLOCK) }
        var pending: [UInt8] = []
        var lines = 0
        var totalBytes = 0
        let deadline = Date().addingTimeInterval(maxSeconds)
        while Date() < deadline {
            var chunk = [UInt8](repeating: 0, count: 4096)
            let count = read(readFd, &chunk, chunk.count)
            if count > 0 {
                pending.append(contentsOf: chunk[0..<count])
            } else if count == 0 {
                if pending.isEmpty { break }
                pending.append(0x0A) // fgets 会补出无换行的末行，EOF 时同样冲刷
            } else if errno == EAGAIN || errno == EINTR {
                usleep(100_000)
            } else {
                break
            }
            while let newline = pending.firstIndex(of: 0x0A) {
                let text = String(decoding: pending[0..<newline], as: UTF8.self)
                    .trimmingCharacters(in: .newlines)
                pending.removeSubrange(0...newline)
                guard !text.isEmpty else { continue }
                totalBytes += text.utf8.count
                if lines < maxLines {
                    record("\(tag)｜\(text.prefix(300))")
                    lines += 1
                }
            }
            if count == 0 { break }
        }
        close(readFd)
        var status: Int32 = 0
        _ = waitpid(pid, &status, 0)
        record("\(scope) · \(tag) 结束：输出 \(lines) 行 / \(totalBytes) 字节")
    }

    // MARK: 路径与崩溃报告

    private var bonjourProbe: BonjourBrowseProbe?
    private var bluetoothProbe: BluetoothStateProbe?

    private func scanPaths() {
        let paths = ["/usr/libexec/carplayd", "/usr/sbin/carplayd", "/usr/libexec/carkitd",
                     "/usr/libexec/airplayd", "/usr/sbin/airplayd", "/usr/libexec/iapd",
                     "/usr/libexec/accessoryd", "/usr/libexec/backboardd",
                     "/usr/bin/log", "/bin/launchctl", "/usr/bin/ps",
                     "/usr/sbin/tcpdump", "/usr/bin/strings", "/usr/bin/grep", "/bin/sh",
                     "/System/Library/PrivateFrameworks/CarPlay.framework/CarPlay",
                     "/System/Library/PrivateFrameworks/CarPlayServices.framework/CarPlayServices",
                     "/System/Library/PrivateFrameworks/CarPlayUIServices.framework/CarPlayUIServices",
                     "/System/Library/PrivateFrameworks/CarKit.framework/CarKit",
                     "/System/Library/PrivateFrameworks/CarAccessoryFramework.framework/CarAccessoryFramework",
                     "/System/Library/LaunchDaemons/com.apple.carplayd.plist",
                     "/System/Library/LaunchDaemons/com.apple.carkitd.plist",
                     "/var/mobile/Library/Logs/CarPlay", "/var/mobile/Library/CarPlay", "/var/db/CarPlay",
                     "/var/mobile/Library/Logs/DiagnosticReports", "/var/mobile/Library/Logs/CrashReporter"]
        let present = paths.map { path -> String in
            guard FileManager.default.fileExists(atPath: path) else { return "\(path)=无" }
            let size = (try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? Int
            return "\(path)=有(\(size.map { "\($0)B" } ?? "大小?"))"
        }
        AppLog.record("系统诊断 · 关键路径：\(present.joined(separator: "，"))")
    }

    // MARK: 系统里装了哪些 CarPlay 组件

    /// iOS 15.6 到底有没有等价进程：列出 launchd 任务清单和 CarPlay 相关框架，
    /// 再从候选二进制里搜 “4301 / StartSession / CarPlay” 字符串——谁实现了
    /// 0x4301 的消费逻辑，字符串就出现在谁里面。
    private func scanCarPlayComponents() {
        let daemons = ["/System/Library/LaunchDaemons", "/System/Library/LaunchAgents"]
        for directory in daemons {
            let items = (try? FileManager.default.contentsOfDirectory(atPath: directory)) ?? []
            let matched = items.filter { name in
                let lower = name.lowercased()
                return lower.contains("carplay") || lower.contains("carkit") || lower.contains("airplay")
                    || lower.contains("accessory") || lower.contains("iap")
            }.sorted()
            AppLog.record("系统诊断 · \(directory) 共 \(items.count) 项，CarPlay/配件相关 \(matched.count) 项：\(matched.prefix(30).joined(separator: "，"))")
            for name in matched.prefix(10) {
                let path = directory + "/" + name
                guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
                      let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
                else {
                    AppLog.record("系统诊断 · 任务 \(name) 不可解析")
                    continue
                }
                let services = (plist["MachServices"] as? [String: Any])?.keys.sorted() ?? []
                let program = (plist["Program"] as? String) ?? (plist["BundleProgram"] as? String) ?? "?"
                let runAtLoad = plist["RunAtLoad"] as? Bool ?? false
                AppLog.record("系统诊断 · 任务 \(name)：程序 \(program)，RunAtLoad=\(runAtLoad)，MachServices=\(services.joined(separator: "，" ) )")
                // launchctl disable 状态写在 /var/db/com.apple.xpc.launchd/disabled.*.plist。
                let disabledPath = "/var/db/com.apple.xpc.launchd/disabled.501.plist"
                if let disabled = try? Data(contentsOf: URL(fileURLWithPath: disabledPath)),
                   let dictionary = try? PropertyListSerialization.propertyList(from: disabled, options: [], format: nil) as? [String: Any] {
                    let label = name.replacingOccurrences(of: ".plist", with: "")
                    if let state = dictionary[label] { AppLog.record("系统诊断 · 禁用状态 \(label) = \(state)") }
                }
            }
        }
        let frameworks = (try? FileManager.default.contentsOfDirectory(atPath: "/System/Library/PrivateFrameworks")) ?? []
        let carFrameworks = frameworks.filter { $0.lowercased().contains("car") }.sorted()
        AppLog.record("系统诊断 · PrivateFrameworks 共 \(frameworks.count) 项，名字含 Car 的 \(carFrameworks.count) 项：\(carFrameworks.prefix(40).joined(separator: "，"))")
        scanBinarySignatures()
    }

    /// 任务文件名不匹配但服务名匹配的情况会被上一个函数漏掉——这里读取全部
    /// plist 的 MachServices 键再过滤，服务名才是 XPC 世界的真实名字。
    private func scanAllMachServices() {
        let directories = ["/System/Library/LaunchDaemons", "/System/Library/LaunchAgents",
                           "/Library/LaunchDaemons", "/Library/LaunchAgents"]
        var all: Set<String> = []
        var total = 0
        for directory in directories {
            let items = (try? FileManager.default.contentsOfDirectory(atPath: directory)) ?? []
            for name in items where name.hasSuffix(".plist") {
                let path = directory + "/" + name
                guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
                      let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
                else { continue }
                total += 1
                if let services = (plist["MachServices"] as? [String: Any])?.keys {
                    all.formUnion(services)
                }
            }
        }
        let matched = all.filter { name in
            let lower = name.lowercased()
            return lower.contains("carplay") || lower.contains("carplayd") || lower.contains("airplay")
                || lower.contains("accessor") || lower.contains("iap") || lower.contains("carp")
        }.sorted()
        AppLog.record("XPC 全量清单 · 解析 \(total) 个 launchd 任务，MachServices 共 \(all.count) 个，配件相关 \(matched.count) 个：\(matched.prefix(50).joined(separator: "，"))")
        probeMachServices(matched)
    }

    /// 进程表是“系统里有没有消费 0x4301 的进程”的直接答案。ps 命令在 iOS 上
    /// 不存在，libproc 是唯一通道（TrollStore 无沙盒下可读全表）。
    private func scanProcessTable() {
        let summary = DirectAccessoryTransport.processListSummary()
        AppLog.record("系统诊断 · 进程表：\(summary)")
        let detail = DirectAccessoryTransport.processDetail(for: ["iapd", "carplay", "accessory", "airplay", "backboard"])
        AppLog.record("系统诊断 · 关键进程详情：\(detail.isEmpty ? "无匹配" : detail)")
    }

    private func scanEntitlements() {
        AppLog.record("系统诊断 · 本进程 entitlements：\(DirectAccessoryTransport.ownEntitlements())")
    }

    /// usr/libexec 是守护进程的家；SpringBoardPlugins 与 CoreServices 是界面侧。
    /// 谁的名字里带 car/play/accessory/iap，谁就可能在消费 CarPlay 会话。
    private func scanComponentDirectories() {
        let targets: [(String, (String) -> Bool)] = [
            ("/usr/libexec", { name in
                let lower = name.lowercased()
                return lower.contains("car") || lower.contains("play") || lower.contains("accessor")
                    || lower.contains("iap") || lower.contains("airport") || lower.contains("wifi")
            }),
            ("/System/Library/SpringBoardPlugins", { _ in true }),
            ("/System/Library/CoreServices", { name in
                let lower = name.lowercased()
                return lower.contains("car") || lower.contains("play") || lower.contains("accessor")
            }),
            ("/Library/LaunchDaemons", { _ in true }),
        ]
        for (directory, filter) in targets {
            let items = (try? FileManager.default.contentsOfDirectory(atPath: directory)) ?? []
            let matched = items.filter(filter).sorted()
            AppLog.record("系统诊断 · \(directory) 共 \(items.count) 项，匹配 \(matched.count) 项：\(matched.prefix(40).joined(separator: "，"))")
        }
        for path in ["/var/jb", "/var/containers/Bundle/trollstore", "/usr/libexec/carplayd"] {
            AppLog.record("系统诊断 · \(path) = \(FileManager.default.fileExists(atPath: path) ? "存在" : "不存在")")
        }
    }

    /// 偏好目录里所有带 carplay/accessory 关键字的域全读出来：
    /// carplayd 若曾在某处留下配置，会在这里出现。
    private func scanCarPlayPreferenceFiles() {
        let directory = "/var/mobile/Library/Preferences"
        let items = (try? FileManager.default.contentsOfDirectory(atPath: directory)) ?? []
        let matched = items.filter { name in
            let lower = name.lowercased()
            return lower.contains("car") || lower.contains("play") || lower.contains("accessor") || lower.contains("iap")
        }.sorted()
        AppLog.record("系统诊断 · 偏好文件：\(directory) 共 \(items.count) 项，匹配 \(matched.count) 项：\(matched.prefix(30).joined(separator: "，"))")
        for name in matched.prefix(15) {
            let path = directory + "/" + name
            let size = (try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? Int ?? -1
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
                  let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
            else {
                AppLog.record("系统诊断 · 偏好文件 \(name) 不可解析（\(size)B）")
                continue
            }
            let keys = plist.keys.sorted().prefix(12)
            AppLog.record("系统诊断 · 偏好文件 \(name) 共 \(plist.count) 键：\(keys.joined(separator: "，"))")
        }
    }

    /// plist 里声明的服务名是权威清单：逐个 bootstrap 查找，命中就真连一次，
    /// 用连接握手结果区分“服务存在但不可见”和“可见但拒绝外部客户端”。
    private func probeMachServices(_ names: [String]) {
        let unique = Array(Set(names)).sorted().filter { name in
            let lower = name.lowercased()
            return lower.contains("car") || lower.contains("air")
                || lower.contains("accessor") || lower.contains("iap")
        }
        guard !unique.isEmpty else {
            AppLog.record("XPC 清单探测 · launchd plist 里没有 Car/Air/配件相关 MachServices")
            return
        }
        AppLog.record("XPC 清单探测 · 候选 \(unique.count) 个：\(unique.prefix(40).joined(separator: "，"))")
        for name in unique.prefix(40) {
            guard let (result, port) = bootstrapLookupResult(name) else { continue }
            if result == 0 {
                AppLog.record("XPC 清单探测 · \(name)：命中（端口 \(port)），开始真实连接")
                DirectAccessoryTransport.xpcProbe(name) { AppLog.record($0) }
            } else {
                AppLog.record("XPC 清单探测 · \(name)：错误码 \(result)")
            }
        }
    }

    /// CoreAccessories 自己导出了哪些 CarPlay 相关类：如果 15.6 的库里就有
    /// 会话/播放类，说明逻辑存在、只差触发条件；没有则是系统版本硬限制的旁证。
    private func scanCoreAccessoriesClasses() {
        let summary = DirectAccessoryTransport.coreAccessoriesClassSummary()
        AppLog.record("系统诊断 · CoreAccessories 类枚举：\(String(summary.prefix(4000)))")
    }

    /// 在候选二进制里找协议字符串：命中 “4301” 等说明该进程实现了 CarPlay 会话启动。
    private func scanBinarySignatures() {
        let binaries = ["/usr/libexec/iapd", "/usr/libexec/backboardd",
                        "/System/Library/PrivateFrameworks/CoreAccessories.framework/CoreAccessories",
                        "/System/Library/PrivateFrameworks/CarPlay.framework/CarPlay",
                        "/System/Library/PrivateFrameworks/CarKit.framework/CarKit",
                        "/System/Library/PrivateFrameworks/CarAccessoryFramework.framework/CarAccessoryFramework"]
        let needles = ["4301", "StartSession", "startSession", "CarPlay", "carplayd", "accessoryd", "iapd"]
        for path in binaries {
            guard let size = (try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? Int,
                  size > 0 else {
                AppLog.record("系统诊断 · 二进制 \(path) 不存在或为空，跳过字符串搜索")
                continue
            }
            guard size < 80 * 1024 * 1024 else {
                AppLog.record("系统诊断 · 二进制 \(path) 太大（\(size)B），跳过字符串搜索")
                continue
            }
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe) else {
                AppLog.record("系统诊断 · 二进制 \(path) 读取失败（\(size)B）")
                continue
            }
            for needle in needles {
                let needleData = Data(needle.utf8)
                var searchStart = data.startIndex
                var hits = 0
                var samples: [String] = []
                while hits < 200, searchStart < data.endIndex,
                      let range = data.range(of: needleData, in: searchStart..<data.endIndex) {
                    hits += 1
                    if samples.count < 3 {
                        let lower = max(data.startIndex, range.lowerBound - 24)
                        let upper = min(data.endIndex, range.upperBound + 24)
                        let context = data[lower..<upper].map { byte -> UInt8 in
                            (32...126).contains(byte) ? byte : 46
                        }
                        samples.append(String(decoding: context, as: UTF8.self))
                    }
                    searchStart = range.upperBound
                }
                if hits > 0 {
                    AppLog.record("系统诊断 · \(path) 含 “\(needle)” \(hits) 次：(命中片段上界 200)\(samples.map { "｜\($0)" }.joined())")
                }
            }
        }
    }

    private func scanLogDirectories() {
        let directories = [
            "/var/mobile/Library/Logs/DiagnosticReports",
            "/var/mobile/Library/Logs/CrashReporter",
            "/var/mobile/Library/Logs",
            "/var/log"
        ]
        for path in directories {
            let items: [String]
            do {
                items = try FileManager.default.contentsOfDirectory(atPath: path)
            } catch {
                AppLog.record("系统诊断 · 目录 \(path) 不可读：\(error.localizedDescription)")
                continue
            }
            AppLog.record("系统诊断 · 目录 \(path) 共 \(items.count) 项")
            let sorted = items.compactMap { name -> (String, Date, URL)? in
                let url = URL(fileURLWithPath: path).appendingPathComponent(name)
                guard let date = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
                else { return nil }
                return (name, date, url)
            }.sorted { $0.1 > $1.1 }
            let recent = sorted.filter { Date().timeIntervalSince($0.1) < 1800 }
            if !recent.isEmpty {
                AppLog.record("系统诊断 · \(path) 最近 30 分钟 \(recent.count) 项：\(recent.prefix(20).map { "\($0.0)（\(Self.stamp($0.1))）" }.joined(separator: "，"))")
            }
            for (name, date, url) in recent {
                let lower = name.lowercased()
                guard lower.contains("carplay") || lower.contains("accessory") || lower.contains("springboard")
                        || lower.contains("backboard") || lower.contains("acc"), name.hasSuffix(".ips") || name.hasSuffix(".crash") || name.hasSuffix(".log")
                else { continue }
                AppLog.record("系统诊断 · 匹配崩溃/诊断文件 \(name)（\(Self.stamp(date))）")
                logHead(of: url, lines: 20)
            }
        }
    }

    private func logHead(of url: URL, lines: Int) {
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else {
            AppLog.record("系统诊断 · \(url.lastPathComponent) 读取失败（大小 \(((try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize) ?? -1)）")
            return
        }
        let head = String(decoding: data.prefix(16384), as: UTF8.self)
        for line in head.split(separator: "\n").prefix(lines) {
            AppLog.record("系统诊断 · \(url.lastPathComponent)｜\(line.prefix(240))")
        }
    }

    // MARK: 远程镜像 / 共享缓存 / 套接字表 / Keychain / 端口占用

    private func logBlock(_ tag: String, _ text: String) {
        for line in text.split(separator: "\n", omittingEmptySubsequences: true) {
            AppLog.record("系统诊断 · \(tag)｜\(line)")
        }
    }

    /// task_for_pid + 远程 dyld 镜像枚举：正在运行的 iapd/backboardd/SpringBoard 是否
    /// 加载了 CarPlay 代码。区分“代码在系统里但没进程用”与“这些进程里根本没有”。
    private func scanRemoteProcessImages() {
        // 12-02 日志证明 15.6 的真实消费者进程是 ACCCarPlayService/carkitd/accessoryd
        // （没有 carplayd/iapd/wifid）；对真实进程做镜像枚举，命中即"应答代码在运行"。
        // bluetoothd/sharingd/mediaremoted 保留：任一加载 CarKit 类都是辅助证据。
        logBlock("远程镜像", DirectAccessoryTransport.remoteImageList(forProcessNames:
            ["ACCCarPlayService", "carkitd", "accessoryd", "backboardd", "SpringBoard", "bluetoothd", "sharingd", "mediaremoted"]))
    }

    /// _dyld_shared_cache_contains_path：CarPlay 相关框架是否存在于系统镜像，
    /// 与是否有进程加载它们无关。
    private func scanSharedCache() {
        logBlock("共享缓存", DirectAccessoryTransport.sharedCacheContainment())
    }

    /// CarKit/CarPlay 框架的类枚举与 Info.plist：会话请求类（CARSessionRequest* 等）
    /// 是否随 15.6 一起发布。存在与否直接决定下一轮能不能做真实请求实验。
    private func scanFrameworkIntrospection() {
        logBlock("框架类", DirectAccessoryTransport.frameworkClassSummary())
    }

    /// 内核 TCP 套接字表原始快照：系统里有没有进程在监听 CarPlay/RTSP 端口。
    private func scanSocketTable() {
        logBlock("套接字表", DirectAccessoryTransport.tcpSocketTableSummary())
    }

    /// 配件相关 Keychain 组：配对凭据是会话准入条件之一。
    private func scanKeychainGroups() {
        logBlock("Keychain", DirectAccessoryTransport.keychainSummary())
        // E7：身份项数据本体 + 与参考 PoC identity 的对比（只打长度与前 32 字节）。
        logBlock("Keychain 身份数据", DirectAccessoryTransport.keychainIdentityDump())
    }

    /// bind 占用探测：本机是否已有进程在监听 CarPlay 相关端口。本 App 自己监听的
    /// 7001/7002/7100/5000/62078 不能进来，否则是自己的监听冒充证据。
    private func scanPortOccupancy(_ ports: [UInt16]) {
        for port in ports {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else {
                AppLog.record("端口占用 · \(port)：socket 失败 errno \(errno)")
                continue
            }
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = port.bigEndian
            address.sin_addr.s_addr = in_addr_t(INADDR_ANY)
            let bound = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if bound == 0 {
                AppLog.record("端口占用 · \(port)：空闲（系统里没有进程监听）")
                close(fd)
            } else {
                let code = errno
                close(fd)
                if code == EADDRINUSE {
                    AppLog.record("端口占用 · \(port)：被占用（有进程在监听）")
                } else {
                    AppLog.record("端口占用 · \(port)：bind 失败 errno \(code)（非占用）")
                }
            }
        }
    }

    // MARK: CarPlay 偏好设置

    private func scanPreferences() {
        let domains = ["com.apple.carplayd", "com.apple.carplay", "com.apple.CoreAccessories",
                       "com.apple.iapd", "com.apple.carkit", "com.apple.AccessorySettings",
                       "com.apple.airplay", "com.apple.MobileBluetooth", "com.apple.bluetoothd",
                       "com.apple.bluetooth"]
        let scopes: [(user: CFString, scope: String, quiet: Bool)] = [
            (kCFPreferencesCurrentUser, "CurrentUser", false),
            (kCFPreferencesAnyUser, "AnyUser", true)
        ]
        for entry in scopes {
            for domain in domains {
                scanPreferenceDomain(domain, user: entry.user, scope: entry.scope, quiet: entry.quiet)
            }
        }
        for file in ["/var/mobile/Library/Preferences/com.apple.carplay.plist",
                     "/var/mobile/Library/Preferences/com.apple.carplayd.plist",
                     "/var/mobile/Library/Preferences/com.apple.CoreAccessories.plist",
                     "/var/mobile/Library/Preferences/com.apple.iapd.plist",
                     "/var/mobile/Library/Preferences/com.apple.AccessorySettings.plist",
                     "/var/mobile/Library/Preferences/com.apple.MobileBluetooth.plist",
                     "/var/mobile/Library/Preferences/com.apple.bluetooth.plist"] {
            let size = (try? FileManager.default.attributesOfItem(atPath: file)[.size] as? Int) ?? nil
            AppLog.record("系统诊断 · 偏好文件 \(file) \(size.map { "\($0) 字节" } ?? "不存在或不可读")")
        }
    }

    private func scanPreferenceDomain(_ domain: String, user: CFString, scope: String, quiet: Bool) {
        let values = CFPreferencesCopyMultiple(nil, domain as CFString,
                                               user, kCFPreferencesAnyHost) as? [String: Any]
        guard let values else {
            // AnyUser 域大多不存在，安静跳过，避免刷屏干扰 CurrentUser 的证据。
            if !quiet { AppLog.record("系统诊断 · 偏好域 \(domain) 读取不到（沙盒或不存在）") }
            return
        }
        let names = values.keys.sorted()
        AppLog.record("系统诊断 · 偏好域 \(domain)（\(scope)）共 \(names.count) 项：\(names.prefix(30).joined(separator: "，"))")
        for name in names.prefix(20) {
            let value = values[name]
            let description: String
            switch value {
            case let number as NSNumber: description = number.stringValue
            case let string as String: description = String(string.prefix(120))
            case let date as Date: description = Self.stamp(date)
            case let data as Data:
                let hex = data.prefix(48).map { String(format: "%02x", $0) }.joined()
                description = "Data \(data.count)B 开头 \(hex)"
            case let array as [Any]: description = "数组 \(array.count) 项：\(String(describing: array.prefix(5)))"
            case let dictionary as [String: Any]: description = "字典 \(dictionary.count) 键：\(dictionary.keys.sorted().prefix(8).joined(separator: "，"))"
            case .some(let other): description = String(describing: type(of: other))
            case .none: description = "nil"
            }
            AppLog.record("系统诊断 · \(domain)（\(scope)）｜\(name) = \(description)")
        }
    }

    // MARK: 守护进程（carplayd 是否运行 / 崩溃 / 被 launchd 节流）

    private func scanDaemons() {
        run(command: #"ps -axo pid,ppid,user,comm 2>&1 | grep -i -E "carplay|accessor|accd|backboard|airplay" | head -40"#,
            maxSeconds: 8, maxLines: 40, tag: "进程清单")
        run(command: #"launchctl list 2>&1 | grep -i -E "carplay|accessor|accd" | head -40"#,
            maxSeconds: 8, maxLines: 40, tag: "launchctl 列表")
        run(command: #"launchctl print system/com.apple.carplayd 2>&1 | head -60"#,
            maxSeconds: 8, maxLines: 60, tag: "carplayd 任务状态")
        run(command: #"launchctl print system/com.apple.accessoryd 2>&1 | head -40"#,
            maxSeconds: 8, maxLines: 40, tag: "accessoryd 任务状态")
    }

    // MARK: carplayd 二进制里的协议线索

    private func scanCarplayBinary() {
        run(command: #"grep -a -o -E ".{0,24}(rtsp|RTSP|7000|4301|StartSession|CarPlay).{0,24}" /usr/libexec/carplayd 2>&1 | head -120"#,
            maxSeconds: 15, maxLines: 120, tag: "carplayd 二进制")
    }

    // MARK: 统一日志（OSLogStore API 通道）

    /// posix_spawn 在 iOS 15.6 的 TrollStore 环境里拿不到 /bin/sh（ENOENT），命令行日志通道
    /// 整体失效。OSLogStore 是 iOS 15 的公开 API，但它只有本进程域——`.system` 作用域在
    /// iOS 上是编译期不可用（macOS 专属，本次 CI 已实测报错），所以这个通道只能看到本 App
    /// 自己的日志，看不到 carplayd。日志里写明这一点，避免把空结果误读成“守护进程没动静”。
    private func openUnifiedLogStore() -> OSLogStore? {
        do {
            let store = try OSLogStore(scope: .currentProcessIdentifier)
            AppLog.record("OSLogStore · 本进程域已打开。边界：`.system` 域在 iOS 上编译期不可用，公开 API 读不到 carplayd 的日志，通道内只有本 App 自己的行")
            return store
        } catch {
            AppLog.record("OSLogStore · 本进程域打开失败：\(error.localizedDescription)（统一日志 API 通道不可用）")
            return nil
        }
    }

    /// 每次扫描各自创建：scan 的 queue 与 streamLogs 的 captureQueue 会并发调用，
    /// DateFormatter 不是线程安全的，不能共享缓存实例。
    private func makeEntryStamp() -> DateFormatter {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss.SSS"
        formatter.locale = Locale(identifier: "en_US_POSIX")
        return formatter
    }

    private func formatUnifiedLine(_ entry: OSLogEntry, stamp: DateFormatter) -> String {
        let time = stamp.string(from: entry.date)
        if let log = entry as? OSLogEntryLog {
            return "\(time) [\(log.process)｜\(log.subsystem)/\(log.category)] \(log.composedMessage)"
        }
        return "\(time) \(String(describing: entry))"
    }

    /// 反向迭代（从新到旧）而不是正向：正向走到日志头部时迭代器可能等待新条目，
    /// 反向永远在历史里走，条数/时间窗先到即停，每次扫描都有界。
    /// 返回本轮收集到的条数；读取失败也记一行，失败本身是证据。
    @discardableResult
    private func sweepUnifiedLog(store: OSLogStore, predicate: NSPredicate, since: TimeInterval,
                                 maxEntries: Int, tag: String, record: (String) -> Void) -> Int {
        do {
            let windowStart = Date().addingTimeInterval(-since)
            let position = store.position(date: windowStart)
            let enumerator = try store.getEntries(with: .reverse, at: position, matching: predicate)
            let stamp = makeEntryStamp()
            var lines: [String] = []
            // OSLogEnumerator 的文档用法是 Sequence for-in；反向顺序走到窗口起点即停。
            for entry in enumerator {
                if entry.date < windowStart { break }
                guard lines.count < maxEntries else { break }
                lines.append(formatUnifiedLine(entry, stamp: stamp))
            }
            lines.reversed().forEach { record("\(tag)｜\($0)") }
            return lines.count
        } catch {
            record("\(tag)｜OSLogStore 读取失败：\(error.localizedDescription)")
            return 0
        }
    }

    /// 近似 log stream：每 2 秒做一次小窗口反向扫描，窗口内条数有限，永不阻塞在
    /// 等待新条目上。每 10 秒记录一次轮询心跳，证明通道活着。死线对齐：剩余时间
    /// 不足 2 秒就只睡剩余量，sweep 自身耗时不再把 N 秒窗口拖成 N×1.15（build 44
    /// 实测 60 秒轮询跑到 69 秒，streamLogs 整体 81 秒，是 12 项诊断的最后一项）。
    private func pollUnifiedLog(store: OSLogStore, predicate: NSPredicate, seconds: Int,
                                tag: String, record: (String) -> Void) {
        let start = Date()
        var cursor = start
        var polls = 0
        while true {
            let remaining = TimeInterval(seconds) - Date().timeIntervalSince(start)
            if remaining <= 0 { break }
            Thread.sleep(forTimeInterval: min(2, remaining))
            let now = Date()
            let window = max(1.0, now.timeIntervalSince(cursor))
            let count = sweepUnifiedLog(store: store, predicate: predicate, since: window,
                                        maxEntries: 150, tag: tag, record: record)
            cursor = now
            polls += 1
            if polls % 5 == 0 {
                record("\(tag)｜轮询心跳：已运行 \(Int(now.timeIntervalSince(start))) 秒，最近窗口 \(count) 条")
            }
        }
    }

    private static let carPlayPredicate = NSPredicate(
        format: "process CONTAINS[c] %@ OR process CONTAINS[c] %@ OR eventMessage CONTAINS[c] %@ OR subsystem CONTAINS[c] %@",
        "carplay", "accessor", "CarPlay", "carplay")

    private static let buttonPredicate = NSPredicate(
        format: "eventMessage CONTAINS[c] %@ OR eventMessage CONTAINS[c] %@ OR eventMessage CONTAINS[c] %@ OR eventMessage CONTAINS[c] %@ OR eventMessage CONTAINS[c] %@ OR eventMessage CONTAINS[c] %@ OR eventMessage CONTAINS[c] %@ OR eventMessage CONTAINS[c] %@ OR eventMessage CONTAINS[c] %@ OR eventMessage CONTAINS[c] %@ OR eventMessage CONTAINS[c] %@ OR subsystem CONTAINS[c] %@ OR process CONTAINS[c] %@",
        "IOHID", "HIDEvent", "hidReport", "keyboard", "button", "knob", "steering", "wheel",
        "mediaRemote", "iAP2", "accessory", "HID", "carplay")

    /// E23 框架回声的谓词：只按子系统匹配，不按消息文本——carPlayPredicate 只认
    /// 消息里含 "CarPlay" 的行，框架自述里不含该词的行（错误、拒绝、状态翻转）
    /// 会漏。本进程自己打的行子系统为空，天然被排除，输出是纯框架视角。
    private static let frameworkEchoPredicate = NSPredicate(
        format: "subsystem CONTAINS[c] %@ OR subsystem CONTAINS[c] %@ OR subsystem CONTAINS[c] %@ OR subsystem CONTAINS[c] %@",
        "carkit", "carplay", "accessor", "iap")

    /// E23 框架回声：进程域 OSLogStore 能读到苹果框架代码在本进程里打的行
    /// （build 44 日志第 734 行实锤：com.apple.carkit/General 的
    /// "starting CarPlay Control advertising over USB"，非我方代码）。CarKit /
    /// CoreAccessories 客户端 API 被调用时会在这些子系统下自述，含失败与拒绝。
    /// 在关键调用后定点抓取，delay 秒缓冲给 XPC 回复与日志落盘；条数写入日志，
    /// 0 行同样是证据（框架无话可说）。daemon 自己的日志不在本进程域，这条
    /// 通道只覆盖"我们进程里框架侧说了什么"。走独立全局队列：captureQueue 被
    /// streamLogs 的 60 秒轮询占着，asyncAfter 挂它会迟到。
    func frameworkEcho(_ tag: String, since: TimeInterval, delay: TimeInterval = 0) {
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + delay) { [self] in
            do {
                let store = try OSLogStore(scope: .currentProcessIdentifier)
                AppLog.record("框架回声·\(tag)｜抓取开始：窗口 \(Int(since)) 秒，子系统 carkit/carplay/accessor/iap，缓冲 \(Int(delay)) 秒")
                let count = sweepUnifiedLog(store: store, predicate: Self.frameworkEchoPredicate, since: since,
                                            maxEntries: 40, tag: "框架回声·\(tag)") { AppLog.record($0) }
                AppLog.record("框架回声·\(tag)｜抓取结束：共 \(count) 行（0 行=框架侧本轮无自述）")
            } catch {
                AppLog.record("框架回声·\(tag)｜OSLogStore 打开失败：\(error.localizedDescription)")
            }
        }
    }

    // MARK: 统一日志（已发生的）

    private func scanUnifiedLog() {
        if let store = openUnifiedLogStore() {
            sweepUnifiedLog(store: store, predicate: Self.carPlayPredicate, since: 300,
                            maxEntries: 120, tag: "系统日志(OSLogStore)") { AppLog.record($0) }
        } else {
            AppLog.record("系统日志 · OSLogStore 不可用，只剩命令行通道")
        }
        let predicate = #"process CONTAINS[c] "carplay" OR senderImagePath CONTAINS[c] "CarPlay" OR subsystem CONTAINS[c] "carplay""#
        run(command: "log show --last 5m --style compact --predicate '\(predicate)' 2>&1 | head -c 150000",
            maxSeconds: 20, maxLines: 120, tag: "系统日志(命令行)")
    }

    // MARK: 按键日志（投屏成功后按键取证）

    /// 车机物理按键若被 iOS 看到，会先经过 HID / BackBoard 再到 carplayd。
    /// 这里把统一日志里的按键相关行（HID、键盘、旋钮、方向盘、iAP2 配件）单独收集成
    /// 按键日志文件，并附上 App 自己发出的 HID 报告作为格式参照，便于分析按键如何回传。
    func collectButtonLogs(seconds: Int) {
        captureQueue.async { [self] in
            ButtonLog.shared.startSession()
            ButtonLog.record("开始收集 · 约 \(seconds) 秒 · 请在收集期间按下车上的按键")
            if let store = openUnifiedLogStore() {
                ButtonLog.record("按键日志通道 · OSLogStore（本进程域；系统域在 iOS 上不可用，车机按键若走 carplayd 这里看不到）")
                sweepUnifiedLog(store: store, predicate: Self.buttonPredicate, since: 180,
                                maxEntries: 300, tag: "最近 3 分钟") { ButtonLog.record($0) }
                pollUnifiedLog(store: store, predicate: Self.buttonPredicate, seconds: seconds,
                               tag: "实时") { ButtonLog.record($0) }
            } else {
                ButtonLog.record("按键日志通道 · OSLogStore 不可用，退回命令行（本机已证实 ENOENT）")
            }
            run(command: "log show --last 3m --style compact --predicate '\(Self.buttonShellPredicate)' 2>&1 | head -c 200000",
                maxSeconds: 25, maxLines: 300, tag: "最近 3 分钟(命令行)", scope: "按键日志", record: ButtonLog.record)
            ButtonLog.record("收集结束")
        }
    }

    /// 仅供命令行通道使用的谓词字符串（与 buttonPredicate 同一筛选口径）。
    private static let buttonShellPredicate = #"(eventMessage CONTAINS[c] "IOHID" OR eventMessage CONTAINS[c] "HIDEvent" OR eventMessage CONTAINS[c] "hidReport" OR eventMessage CONTAINS[c] "keyboard" OR eventMessage CONTAINS[c] "button" OR eventMessage CONTAINS[c] "knob" OR eventMessage CONTAINS[c] "steering" OR eventMessage CONTAINS[c] "wheel" OR eventMessage CONTAINS[c] "mediaRemote" OR eventMessage CONTAINS[c] "iAP2" OR eventMessage CONTAINS[c] "accessory" OR subsystem CONTAINS[c] "HID" OR process CONTAINS[c] "carplay")"#

    // MARK: 实时日志流 / 网络抓包（投屏窗口内调用）

    /// 在投屏尝试期间实时记录 CarPlay 相关系统日志：daemon 的拒绝/崩溃会当场出现，
    /// 不用等它写进归档。OSLogStore 轮询通道优先；命令行通道作为对照保留。
    func streamLogs(seconds: Int, completion: (() -> Void)? = nil) {
        captureQueue.async { [self] in
            defer { completion?() }
            AppLog.record("实时系统日志开始 · 约 \(seconds) 秒 · CarPlay 相关")
            if let store = openUnifiedLogStore() {
                // 入口只补会话启动前的 8 秒：+12 秒的 scan 已扫 300 秒历史，60 秒
                // 入口窗是纯重复（OSLogStore 反向读 200 条实测要 12 秒，纯浪费）。
                sweepUnifiedLog(store: store, predicate: Self.carPlayPredicate, since: 8,
                                maxEntries: 200, tag: "实时系统日志(OSLogStore)") { AppLog.record($0) }
                pollUnifiedLog(store: store, predicate: Self.carPlayPredicate, seconds: seconds,
                               tag: "实时系统日志(OSLogStore)") { AppLog.record($0) }
            } else {
                AppLog.record("实时系统日志 · OSLogStore 不可用，退回命令行通道")
            }
            let predicate = #"process CONTAINS[c] "carplay" OR subsystem CONTAINS[c] "carplay" OR eventMessage CONTAINS[c] "CarPlay""#
            run(command: "log stream --style compact --predicate '\(predicate)' 2>&1 & TS=$!; sleep \(seconds); kill -TERM $TS 2>/dev/null",
                maxSeconds: Double(seconds) + 6, maxLines: 200, tag: "实时系统日志(命令行)")
        }
    }

    /// tcpdump 判断守护进程到底有没有向本机端口发起连接：抓到了就是自己这一侧的问题，
    /// 抓不到就是 carplayd 根本没尝试。没有 tcpdump 或没权限同样写入日志。
    func captureNetwork(interface: String, seconds: Int, completion: (() -> Void)? = nil) {
        captureQueue.async { [self] in
            defer { completion?() }
            cwCrumb("诊断·captureNetwork")
            guard FileManager.default.fileExists(atPath: "/usr/sbin/tcpdump") else {
                AppLog.record("网络抓包跳过 · 本机没有 /usr/sbin/tcpdump（只能靠监听器和回连自测间接判断）")
                return
            }
            let filter = interface == "lo0" ? "tcp port 7000" : "tcp port 7000 or arp"
            AppLog.record("网络抓包开始 · \(interface) · 约 \(seconds) 秒 · 过滤 \(filter)")
            run(command: "tcpdump -n -i \(interface) -c 120 \"\(filter)\" 2>&1 & TP=$!; sleep \(seconds); kill -TERM $TP 2>/dev/null",
                maxSeconds: Double(seconds) + 6, maxLines: 120, tag: "抓包 \(interface)")
        }
    }

    // MARK: UDP 套接字探针（监听表 + 端口占用）

    /// mDNS 发现与 AirPlay 媒体都走 UDP；TCP 表看不到 UDP 监听器。
    /// 这里既抓内核 UDP 表原始快照，也对常用 UDP 端口做 bind 占用探测。
    func udpProbe(completion: (() -> Void)? = nil) {
        captureQueue.async { [self] in
            defer { completion?() }
            cwCrumb("诊断·udpProbe")
            logBlock("UDP 套接字表", DirectAccessoryTransport.udpSocketTableSummary())
            // 5353 不在此探测：mdnsQuery 并发 bind 5353，两个探针互抢会让结果变成假“被独占”。
            // 5353 的占用情况由 mdnsQuery 自己的 bind 结果给出。
            for port: UInt16 in [62078, 7000, 7100, 49152, 3689] {
                let fd = socket(AF_INET, SOCK_DGRAM, 0)
                guard fd >= 0 else {
                    AppLog.record("UDP 占用 · \(port)：socket 失败 errno \(errno)")
                    continue
                }
                var reuse: Int32 = 1
                _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
                var address = sockaddr_in()
                address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                address.sin_family = sa_family_t(AF_INET)
                address.sin_port = port.bigEndian
                address.sin_addr.s_addr = in_addr_t(INADDR_ANY)
                let bound = withUnsafePointer(to: &address) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                if bound == 0 {
                    AppLog.record("UDP 占用 · \(port)：空闲（没有进程独占监听）")
                    let reused = setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &reuse, socklen_t(MemoryLayout<Int32>.size))
                    if reused == 0 {
                        AppLog.record("UDP 占用 · \(port)：SO_REUSEPORT 可用（5353 可与其他 mDNS 响应器共享）")
                    }
                } else {
                    let code = errno
                    AppLog.record("UDP 占用 · \(port)：bind 失败 errno \(code)（\(code == EADDRINUSE ? "被独占" : "非占用")）")
                }
                close(fd)
            }
        }
    }

    // MARK: 原始 mDNS 查询（不依赖 NSNetService）

    /// 手写 PTR 查询打到 224.0.0.251:5353 并监听应答。NetServiceBrowser 走的是同一个
    /// mDNSResponder，但这里直接看线上有没有响应方：完全没有应答说明系统连 mDNS 侧
    /// 的 CarPlay 发现都没有发布。
    func mdnsQuery(names: [String], seconds: Int, completion: (() -> Void)? = nil) {
        captureQueue.async { [self] in
            defer { completion?() }
            cwCrumb("诊断·mdnsQuery")
            let fd = socket(AF_INET, SOCK_DGRAM, 0)
            guard fd >= 0 else {
                AppLog.record("mDNS 查询 · socket 失败 errno \(errno)")
                return
            }
            defer { close(fd) }
            var reuse: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
            _ = setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &reuse, socklen_t(MemoryLayout<Int32>.size))
            var local = sockaddr_in()
            local.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            local.sin_family = sa_family_t(AF_INET)
            local.sin_port = UInt16(5353).bigEndian
            local.sin_addr.s_addr = in_addr_t(INADDR_ANY)
            let bound = withUnsafePointer(to: &local) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bound == 0 else {
                AppLog.record("mDNS 查询 · bind 5353 失败 errno \(errno)（mDNSResponder 独占端口，本身即证据）")
                return
            }
            // 组播必须显式绑接口：默认路由可能是蜂窝，查询会从错误链路出去、应答也回不来。
            var group = ip_mreq()
            group.imr_multiaddr.s_addr = inet_addr("224.0.0.251")
            group.imr_interface.s_addr = in_addr_t(INADDR_ANY)
            var outbound = in_addr()
            let wifi = ReceiverConfiguration.wifiIPv4Address()
            let hasInterface = wifi.map { inet_pton(AF_INET, $0, &outbound) == 1 } ?? false
            if hasInterface { group.imr_interface.s_addr = outbound.s_addr }
            let joined = setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &group,
                                    socklen_t(MemoryLayout<ip_mreq>.size))
            let bindResult = "mDNS 查询 · bind 5353 成功，224.0.0.251 组加入\(joined == 0 ? "成功" : "失败 errno \(errno)")"
            if let wifi, hasInterface {
                let set = setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &outbound,
                                     socklen_t(MemoryLayout<in_addr>.size))
                AppLog.record("\(bindResult) · 发送接口 en0 \(wifi) \(set == 0 ? "已设定" : "设定失败 errno \(errno)")")
            } else {
                AppLog.record("\(bindResult) · en0 无 IPv4，按默认接口发送（可能走蜂窝）")
            }
            var target = sockaddr_in()
            target.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            target.sin_family = sa_family_t(AF_INET)
            target.sin_port = UInt16(5353).bigEndian
            target.sin_addr.s_addr = inet_addr("224.0.0.251")
            for name in names {
                var query = Data([0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                for label in name.split(separator: ".") {
                    query.append(UInt8(label.utf8.count))
                    query.append(contentsOf: label.utf8)
                }
                query.append(0)
                query.append(contentsOf: [0, 12, 0, 1]) // PTR IN
                let sent = query.withUnsafeBytes { bytes in
                    withUnsafePointer(to: &target) { pointer in
                        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            sendto(fd, bytes.baseAddress, bytes.count, 0, $0,
                                   socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
                AppLog.record("mDNS 查询 · 已发送 \(name) PTR 查询（\(sent) 字节）")
            }
            let deadline = Date().addingTimeInterval(TimeInterval(seconds))
            var selfFrames = 0
            var selfQueries = 0
            var externalResponses = 0
            // 只解问题段；压缩指针（0xC0）不会出现在问题名里。
            func decodeQuestionName(_ packet: [UInt8], at start: Int) -> (String, Int)? {
                var labels: [String] = []
                var cursor = start
                while cursor < packet.count {
                    let length = Int(packet[cursor])
                    if length == 0 { return (labels.joined(separator: "."), cursor + 1) }
                    if (length & 0xC0) != 0 { return nil }
                    let begin = cursor + 1
                    guard begin + length <= packet.count,
                          let label = String(bytes: packet[begin..<begin + length], encoding: .utf8)
                    else { return nil }
                    labels.append(label)
                    cursor = begin + length
                }
                return nil
            }
            while Date() < deadline {
                var buffer = [UInt8](repeating: 0, count: 1616)
                var source = sockaddr_in()
                var sourceLength = socklen_t(MemoryLayout<sockaddr_in>.size)
                let count = withUnsafeMutablePointer(to: &source) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        recvfrom(fd, &buffer, buffer.count, MSG_DONTWAIT, $0, &sourceLength)
                    }
                }
                if count > 0 {
                    var host = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    var peer = source.sin_addr
                    _ = inet_ntop(AF_INET, &peer, &host, socklen_t(INET_ADDRSTRLEN))
                    let peerHost = String(cString: host)
                    // 本机 5353 上同时能看到：我们原始查询的组播回环、mDNSResponder 的
                    // 代答/浏览、以及我们自己的 NetServiceBrowser。只有其他地址发来的
                    // QR=1 帧才算“外部响应方”，否则自己的回声会被误报成应答。
                    let isResponse = count > 2 && (buffer[2] & 0x80) != 0
                    let answers = count > 7 ? Int(buffer[6]) << 8 | Int(buffer[7]) : 0
                    var detail = ""
                    var sawCarPlayCtrl = false
                    if !isResponse, count > 12 {
                        let questions = Int(buffer[4]) << 8 | Int(buffer[5])
                        var questionNames: [String] = []
                        var offset = 12
                        for _ in 0..<min(questions, 2) {
                            guard let (name, next) = decodeQuestionName(buffer, at: offset) else { break }
                            questionNames.append(name)
                            offset = next + 4
                        }
                        if !questionNames.isEmpty { detail = " · 查询 \(questionNames.joined(separator: "、"))" }
                        // E8：_carplay-ctrl 的查询帧单独立行。mDNSResponder 汇聚本机所有
                        // 订阅者，源端口 5353 无法归因进程；发起者要到系统日志里对照
                        // NWConcrete_nw_browser 的创建行（attribution: developer = 本 App）。
                        sawCarPlayCtrl = questionNames.contains { $0.contains("carplay-ctrl") }
                    }
                    let isSelf = wifi == peerHost
                    if isSelf {
                        selfFrames += 1
                        if !isResponse { selfQueries += 1 }
                    } else if isResponse {
                        externalResponses += 1
                    }
                    if sawCarPlayCtrl {
                        AppLog.record("mDNS 帧 · ⚑ _carplay-ctrl 查询：来自 \(peerHost):\(UInt16(bigEndian: source.sin_port)) · \(isSelf ? "本机发起（经 mDNSResponder 汇聚；发起进程对照系统日志 NWConcrete_nw_browser 行）" : "外部")\(detail)")
                    }
                    let hex = buffer[0..<min(count, 64)].map { String(format: "%02x", $0) }.joined()
                    AppLog.record("mDNS 帧 · 来自 \(peerHost):\(UInt16(bigEndian: source.sin_port)) · \(isResponse ? "响应（应答 \(answers)）" : "查询")\(detail) · \(count) 字节 · 开头 \(hex) · \(isSelf ? "本机回环" : "外部")")
                } else {
                    usleep(50_000)
                }
            }
            let selfSummary = selfFrames > 0
                ? "本机回声 \(selfFrames) 帧（查询 \(selfQueries)、响应 \(selfFrames - selfQueries)），不计为应答"
                : "无本机回声"
            AppLog.record("mDNS 查询结束 · \(names.count) 个查询：外部应答 \(externalResponses) 个 · \(selfSummary)\(externalResponses == 0 ? "——本网段没有 CarPlay/AirPlay 响应方" : "")")
        }
    }

    // MARK: 蓝牙状态（无线 CarPlay 的蓝牙前置条件）

    /// 无线 CarPlay 先用蓝牙完成配对与信道协商；蓝牙关闭/受限/未授权都会让
    /// 会话在到达 0x4301 之前就失败。这里只读状态、不扫描，3 秒内收口。
    func bluetoothState(seconds: Int, completion: (() -> Void)? = nil) {
        DispatchQueue.main.async { [self] in
            cwCrumb("诊断·bluetoothState")
            let probe = BluetoothStateProbe()
            bluetoothProbe = probe
            probe.start(seconds: seconds) {
                completion?()
            }
        }
    }

    // MARK: Darwin 通知监听（会话启动广播）

    /// carplayd 要启动 CarPlay 会话，通常会在系统里广播 Darwin 通知（进程间事件通道，
    /// 不需要沙盒权限就能订阅）。名字是推测的，但订阅成本为零：一旦命中，
    /// 就说明 15.6 里确实有代码在发起会话，再看是谁。
    func listenDarwinNotifications(seconds: Int, completion: (() -> Void)? = nil) {
        captureQueue.async { [self] in
            defer { completion?() }
            cwCrumb("诊断·darwinNotify")
            let names = ["com.apple.carplayd.sessionStarted",
                         "com.apple.carplayd.sessionStart",
                         "com.apple.carplayd.sessionRequested",
                         "com.apple.carplay.sessionStarted",
                         "com.apple.carplay.sessionStart",
                         "com.apple.carkit.sessionStarted",
                         "com.apple.iap2.sessionStarted",
                         "com.apple.CoreAccessories.sessionStarted",
                         // 12-02 日志证明 15.6 没有 carplayd，真实进程是 carkitd/
                         // accessoryd/ACCCarPlayService；命名空间跟着真实进程走。
                         "com.apple.carkitd.sessionStarted",
                         "com.apple.carkitd.sessionStart",
                         "com.apple.accessoryd.sessionStarted",
                         "com.apple.accessoryd.accessoryAttached",
                         "com.apple.iapd.sessionStarted",
                         "com.apple.iap2d.sessionStarted",
                         "com.apple.iap.connected",
                         "com.apple.acc.sessionStarted",
                         "com.apple.CarPlayApp.sessionStarted",
                         "com.apple.carkit.sessionUpdate",
                         "com.apple.carplay.sessionUpdate"]
            AppLog.record("Darwin 通知监听开始 · \(seconds) 秒 · \(names.count) 个候选名（名字为推测，命中即强证据）")
            var tokens: [(Int32, String)] = []
            let hitLock = NSLock()
            var hits = 0
            for name in names {
                let token = CWDarwinNotifyRegister(name, DispatchQueue.global(qos: .utility)) {
                    hitLock.lock(); hits += 1; hitLock.unlock()
                    AppLog.record("Darwin 通知命中 · \(name)")
                }
                if token > 0 { tokens.append((token, name)) } else {
                    AppLog.record("Darwin 通知注册失败 · \(name)：token \(token)")
                }
            }
            Thread.sleep(forTimeInterval: TimeInterval(seconds))
            for (token, _) in tokens { CWDarwinNotifyCancel(token) }
            hitLock.lock(); let hitCount = hits; hitLock.unlock()
            AppLog.record("Darwin 通知监听结束 · 已注册 \(tokens.count)/\(names.count) 个名称（注册总是成功，命中才算证据）· 本轮命中 \(hitCount) 次")
        }
    }

    // MARK: 多端口监听（系统可能回连到别的端口）

    /// 0x4301 里的端口是我们替系统填的，但真机可能按自己的表回连其他端口。
    /// 同时监听 CarPlay/AirPlay 常用端口：任何来源的连接都记下来，哪怕端口不对。
    /// bind 失败也是证据——说明已有进程占着这个端口。
    func listenProbePorts(_ ports: [UInt16], seconds: Int, completion: (() -> Void)? = nil) {
        captureQueue.async { [self] in
            cwCrumb("诊断·listenPorts")
            var descriptors: [Int32] = []
            for port in ports {
                let fd = socket(AF_INET, SOCK_STREAM, 0)
                guard fd >= 0 else {
                    AppLog.record("端口监听 · \(port)：socket 失败 errno \(errno)")
                    continue
                }
                var reuse: Int32 = 1
                _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
                var address = sockaddr_in()
                address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                address.sin_family = sa_family_t(AF_INET)
                address.sin_port = port.bigEndian
                address.sin_addr.s_addr = in_addr_t(INADDR_ANY)
                let bound = withUnsafePointer(to: &address) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                guard bound == 0 else {
                    AppLog.record("端口监听 · \(port)：bind 失败 errno \(errno)（端口已被其他进程占用或无权限）")
                    close(fd)
                    continue
                }
                guard listen(fd, 8) == 0 else {
                    AppLog.record("端口监听 · \(port)：listen 失败 errno \(errno)")
                    close(fd)
                    continue
                }
                AppLog.record("端口监听 · \(port)：已监听，等待系统回连")
                descriptors.append(fd)
                DispatchQueue.global(qos: .utility).async {
                    while true {
                        var peer = sockaddr_in()
                        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
                        let client = withUnsafeMutablePointer(to: &peer) { pointer in
                            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                                accept(fd, $0, &length)
                            }
                        }
                        if client < 0 { return }
                        var host = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                        var peerAddress = peer.sin_addr
                        _ = inet_ntop(AF_INET, &peerAddress, &host, socklen_t(INET_ADDRSTRLEN))
                        let source = String(cString: host)
                        AppLog.record("端口监听 · \(port)：收到连接，来源 \(source):\(UInt16(bigEndian: peer.sin_port))")
                        close(client)
                    }
                }
            }
            guard !descriptors.isEmpty else {
                AppLog.record("端口监听 · 没有端口监听成功")
                completion?()
                return
            }
            captureQueue.asyncAfter(deadline: .now() + .seconds(seconds)) { [self] in
                for fd in descriptors { close(fd) }
                AppLog.record("端口监听 · 结束，关闭 \(descriptors.count) 个监听端口")
                completion?()
            }
        }
    }

    // MARK: Bonjour（系统是否广播 CarPlay 服务）

    /// 无线 CarPlay 的发现走 Bonjour：如果系统里有任何会话组件在广播
    /// _carplay/_airplay/_raop 服务，浏览这里就能看到；全空则说明根本没有。
    func browseCarPlayServices(seconds: Int, completion: (() -> Void)? = nil) {
        // NetServiceBrowser 依赖 run loop，必须在主线程启动。
        DispatchQueue.main.async { [self] in
            cwCrumb("诊断·bonjourBrowse")
            let probe = BonjourBrowseProbe()
            bonjourProbe = probe
            probe.start(types: ["_carplay._tcp.", "_carplay-rtsp._tcp.", "_airplay._tcp.",
                                "_raop._tcp.", "_iapp._tcp.", "_appletv-v2._tcp."], seconds: seconds,
                        completion: completion)
        }
    }

    // MARK: 自检：本机监听端口能否回连

    /// 证明 RTSP 端口在本机可回连；这样如果抓包也看不到 carplayd 的包，
    /// 就能确定是守护进程没尝试，而不是我们的监听器有问题。
    func selfConnectTest(port: UInt16, completion: (() -> Void)? = nil) {
        captureQueue.async {
            defer { completion?() }
            cwCrumb("诊断·selfConnect")
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else {
                AppLog.record("回连自测 · socket 创建失败（errno \(errno)）")
                return
            }
            defer { close(fd) }
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = port.bigEndian
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            let result = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                    connect(fd, sockaddrPointer, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if result == 0 {
                AppLog.record("回连自测 · 成功连上 127.0.0.1:\(port)，设备监听端口可回连（carplayd 若尝试连接一定能到达）")
            } else {
                let code = errno
                AppLog.record("回连自测 · 连接 127.0.0.1:\(port) 失败 errno \(code)（\(String(cString: strerror(code)))）")
            }
        }
    }

    // MARK: 尝试让 launchd 启动 carplayd

    /// iOS 15 上 carplayd 可能根本没被拉起或被节流；kickstart 不需要重启、失败也能看原因。
    func kickstartCarPlayDaemon(completion: (() -> Void)? = nil) {
        captureQueue.async { [self] in
            defer { completion?() }
            cwCrumb("诊断·kickstart")
            AppLog.record("carplayd 启动实验 · launchctl kickstart system/com.apple.carplayd")
            run(command: "launchctl kickstart system/com.apple.carplayd 2>&1; echo 退出码=$?",
                maxSeconds: 6, maxLines: 20, tag: "carplayd 启动实验")
        }
    }

    // MARK: XPC 直探（不依赖任何外部进程的守护进程证据通道）

    /// dlsym 动态解析 bootstrap_look_up/bootstrap_port，避免链接期依赖；TrollStore 平台
    /// 签名 + no-sandbox 下，launchd 命名空间里能查到什么、被拒绝到什么程度都是证据。
    private func bootstrapLookupResult(_ service: String) -> (kernReturn: Int32, port: UInt32)? {
        typealias Lookup = @convention(c) (UInt32, UnsafePointer<CChar>, UnsafeMutablePointer<UInt32>) -> Int32
        guard let lookupSymbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "bootstrap_look_up") else { return nil }
        guard let portSymbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "bootstrap_port") else { return nil }
        let lookup = unsafeBitCast(lookupSymbol, to: Lookup.self)
        let bootstrapPort = portSymbol.assumingMemoryBound(to: UInt32.self).pointee
        var port: UInt32 = 0
        let result = service.withCString { pointer in
            lookup(bootstrapPort, pointer, &port)
        }
        return (result, port)
    }

    /// 逐个查找候选 Mach 服务名。NSXPCConnection 的 machServiceName 初始化在 iOS 上
    /// 编译期不可用（macOS 专属），能做的握手就是 bootstrap_look_up：kern_return 0
    /// 表示服务在 launchd 里注册且本 App 的命名空间可见，错误码则表示不可见。这就是
    /// 本实验的证据终点，不再有“连接存活”这一步。
    func probeCarPlayXPC(completion: (() -> Void)? = nil) {
        captureQueue.async { [self] in
            defer { completion?() }
            cwCrumb("诊断·xpcProbe")
            let candidates = [
                "com.apple.carplayd",
                "com.apple.carplayd.app.service",
                "com.apple.carplayd.control",
                "com.apple.carplayd.control.service",
                "com.apple.carplayd.service",
                "com.apple.carplayd.agent",
                "com.apple.CarPlayServer",
                "com.apple.CarPlay",
                "com.apple.carkitd",
                "com.apple.CarKit",
                "com.apple.airplayd",
                "com.apple.airplayd.service",
                "com.apple.accessoryd",
                "com.apple.coreaccessoriesd",
                "com.apple.CoreAccessories.server",
                "com.apple.iapd",
                "com.apple.iap2d",
                "com.apple.wifid",
            ]
            AppLog.record("XPC 探测开始 · bootstrap 查找 \(candidates.count) 个候选 Mach 服务名（iOS 上 NSXPC 只支持 listener 端点，服务名查找结果就是证据终点）")
            for name in candidates {
                guard let (result, port) = bootstrapLookupResult(name) else {
                    AppLog.record("XPC 探测 · \(name)：bootstrap_look_up 符号解析失败")
                    continue
                }
                if result == 0 {
                    AppLog.record("XPC 探测 · \(name)：bootstrap 命中（端口 \(port)）——服务已注册且对本 App 可见")
                } else {
                    AppLog.record("XPC 探测 · \(name)：bootstrap 错误码 \(result)（服务不在 App 可见的命名空间）")
                }
            }
            AppLog.record("XPC 探测结束")
        }
    }

    private static func stamp(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "MM-dd HH:mm:ss"
        formatter.locale = Locale(identifier: "en_US_POSIX")
        return formatter.string(from: date)
    }
}

/// 只读蓝牙状态：CBCentralManager 的 state 回调说明系统是否允许本 App 使用蓝牙。
/// 回调在主队列（manager 在主队列创建），3 秒后销毁，不停留任何扫描。
final class BluetoothStateProbe: NSObject, CBCentralManagerDelegate {
    private var manager: CBCentralManager?
    private var completion: (() -> Void)?
    private var finished = false

    func start(seconds: Int, completion: @escaping () -> Void) {
        self.completion = completion
        AppLog.record("蓝牙状态 · 创建 CBCentralManager（只读状态，不扫描）")
        manager = CBCentralManager(delegate: self, queue: .main)
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(seconds)) { [weak self] in
            self?.finish(reason: "\(seconds) 秒到时")
        }
    }

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        let state: String
        switch central.state {
        case .poweredOn: state = "poweredOn（可用）"
        case .poweredOff: state = "poweredOff（蓝牙已关闭）"
        case .unauthorized: state = "unauthorized（权限被拒绝）"
        case .unsupported: state = "unsupported（此设备不支持）"
        case .resetting: state = "resetting"
        case .unknown: state = "unknown"
        @unknown default: state = "未知值 \(central.state.rawValue)"
        }
        AppLog.record("蓝牙状态 · CBCentralManager.state = \(state)")
        // poweredOn 后立刻结束：状态就是证据，不需要等待。
        if central.state != .unknown && central.state != .resetting { finish(reason: "状态已确定") }
    }

    private func finish(reason: String) {
        guard !finished else { return }
        finished = true
        AppLog.record("蓝牙状态 · 探针结束（\(reason)）")
        manager?.delegate = nil
        manager = nil
        let handler = completion
        completion = nil
        handler?()
    }
}

/// NetServiceBrowser 需要 Objective-C 运行时承担 delegate 回调；
/// 结果全部写进日志，不依赖任何系统进程配合。
final class BonjourBrowseProbe: NSObject, NetServiceBrowserDelegate, NetServiceDelegate {
    private var browsers: [NetServiceBrowser] = []
    private var services: [NetService] = []
    private var seen: Set<String> = []

    func start(types: [String], seconds: Int, completion: (() -> Void)? = nil) {
        AppLog.record("Bonjour 浏览开始 · \(seconds) 秒 · 类型 \(types.joined(separator: "，"))")
        for type in types {
            let browser = NetServiceBrowser()
            browser.delegate = self
            browser.searchForServices(ofType: type, inDomain: "local.")
            browsers.append(browser)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(seconds)) { [weak self] in
            guard let self else { return }
            for browser in self.browsers { browser.stop() }
            self.browsers.removeAll()
            AppLog.record(self.seen.isEmpty
                ? "Bonjour 浏览结束 · 未发现任何 CarPlay/AirPlay 服务（系统侧没有广播）"
                : "Bonjour 浏览结束 · 共发现 \(self.seen.count) 个服务")
            completion?()
        }
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        let key = "\(service.type)|\(service.name)"
        guard !seen.contains(key) else { return }
        seen.insert(key)
        AppLog.record("Bonjour 发现 · \(service.type) \(service.name)（\(service.domain)）")
        service.delegate = self
        services.append(service)
        service.resolve(withTimeout: 2)
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didNotSearch errorDict: [String: NSNumber]) {
        AppLog.record("Bonjour 浏览失败 · \(errorDict)")
    }

    func netServiceDidResolveAddress(_ sender: NetService) {
        AppLog.record("Bonjour 解析 · \(sender.type) \(sender.name) → \(sender.hostName ?? "?"):\(sender.port)")
    }

    func netService(_ sender: NetService, didNotResolve errorDict: [String: NSNumber]) {
        AppLog.record("Bonjour 解析失败 · \(sender.type) \(sender.name)：\(errorDict)")
    }
}
