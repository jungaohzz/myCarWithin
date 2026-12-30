import Foundation

/// Main-queue session for the direct accessory transport.
final class SameDeviceProbe {
    private let transport = DirectAccessoryTransport()
    private var parser = IAP2Parser()
    private var generation = UUID()
    private var active = false
    private var linked = false
    private var authenticated = false
    private var identified = false
    private var sequence: UInt8 = 0x10
    private var acknowledgement: UInt8 = 0
    private var lastPayloadSequence: UInt8?
    private var session: UInt8 = 1
    private var identity: AccessoryIdentity?
    private var configuration: ReceiverConfiguration?
    private var messageBytes = Data()
    private var requested = false
    private var controlConnected = false
    private var expectsLocalControl = true
    private var sessionRequests = 0
    private var packetsReceived = 0
    private var messagesReceived = 0
    private var chunksReceived = 0
    private var startedAt = DispatchTime.now()
    private var heartbeatTimer: DispatchSourceTimer?
    // iOS 15 实验开关：同一轮日志里能看到实际使用的组合。
    private var experimentTransportType: UInt = 2
    private var effectiveTransportType: UInt = 2
    private var experimentWifiOnly = false
    private var experimentSkipWifi = false
    private var experimentLoopback = false
    // 0x4300 提供的传输标识：系统为本机端点生成的值，0x4301 匹配实验用它回填参数 3。
    private var availableTransports: [(type: UInt8, identifier: String)] = []
    /// 0x4300 通告的传输 type，跨会话保留：0x1D01 在收到 0x4300 之前发送，
    /// 只有第二次会话才可能带上系统给的 type。
    private var announcedTransportType: UInt8?
    private var experimentMatchIdent = false
    private var experimentAccSelfAuth = true
    private var experimentEndpointInitSelf = true
    private var experimentPropertyHandlers = true
    private var experimentExplicitPublish = false
    private var experimentStopSession = false
    private var experimentSweepTypes = true
    private var experimentConnInitSelf = true
    /// 0x4300 到达后调用 CarKit 自己的会话请求 API（CARSessionRequestClient）。
    private var experimentCarKitRequest = true
    private var carKitRequestTried = false
    /// 按门铃后的 currentSession 轮询：固定采样点会漏掉短暂出现的会话对象，
    /// 0.1 秒轮询 + 变化检测才有完整时间线（拒绝回滚可能只有几十毫秒）。
    private var sessionStatusTimer: DispatchSourceTimer?
    /// TCP 套接字表轮询的上次记录数。-2 表示还没采过基线。
    private var socketRecordsLast: Int = -2
    var onLog: ((String) -> Void)?

    private func hexPreview(_ data: Data, limit: Int = 96) -> String {
        let text = data.prefix(limit).map { String(format: "%02X", $0) }.joined(separator: " ")
        return data.count > limit ? "\(text) …（共 \(data.count) 字节）" : text
    }
    var onFinished: ((String) -> Void)?
    var onStage: ((String) -> Void)?

    func start(configuration: ReceiverConfiguration, identity: AccessoryIdentity, expectsLocalControl: Bool = true) {
        let previousStop = startedAt
        stop(); active = true; self.identity = identity; self.configuration = configuration
        cwCrumb("本机CarPlay·启动")
        // 上一次会话的销毁在 accessoryd 侧异步结算：间隔太短时新旧对象的销毁/创建
        // 会交错（12-02 崩溃 122152 即 5 秒 3 次启动）。把间隔打出来，崩没崩都有据可查。
        let gapMs = Int((DispatchTime.now().uptimeNanoseconds - previousStop.uptimeNanoseconds) / 1_000_000)
        onLog?("会话间隔 · 距上一次会话启动 \(gapMs) 毫秒（小于 2000 毫秒时旧销毁可能未结算完，有崩溃风险）")
        self.expectsLocalControl = expectsLocalControl
        startedAt = .now()
        let defaults = UserDefaults.standard
        // 一键重置（v3 键族）：清掉历次实验留下的所有旧值（含用户手动打开、后来被证明
        // 破坏协议的三个开关：仅 Wi-Fi 声明砍掉 0x1D01 的 USB/蓝牙传输组导致 0x1D03 拒绝，
        // 跳过 Wi-Fi 凭据、显式发布连接同样偏离已验证的黄金组合）。默认值=12-02 早上
        // 完整跑通那份日志的配置：自证/自填/回填/0x4302 探测全开，破坏性三开关全关。
        let legacyKeys = ["localWifiOnlyIdent", "localSkipWifi", "localLoopbackSession",
                          "localExplicitPublish", "localMatch4300Ident", "localMatch4300Ident2",
                          "localStopSessionProbe", "localStopSessionProbe2",
                          "localAccSelfAuth", "localEndpointInitSelf", "localPropertyHandlers",
                          "localSweepTypes", "localConnInitSelf", "localTransportType"]
        for key in legacyKeys { defaults.removeObject(forKey: key) }
        let rawTransport = defaults.object(forKey: "localTransportType3") as? Int ?? 2
        experimentTransportType = [1, 3, 8].contains(rawTransport) ? UInt(rawTransport) : 2
        experimentWifiOnly = defaults.object(forKey: "localWifiOnlyIdent3") as? Bool ?? false
        experimentSkipWifi = defaults.object(forKey: "localSkipWifi3") as? Bool ?? false
        experimentLoopback = defaults.object(forKey: "localLoopbackSession3") as? Bool ?? false
        experimentMatchIdent = defaults.object(forKey: "localMatch4300Ident3") as? Bool ?? true
        experimentAccSelfAuth = defaults.object(forKey: "localAccSelfAuth3") as? Bool ?? true
        experimentEndpointInitSelf = defaults.object(forKey: "localEndpointInitSelf3") as? Bool ?? true
        experimentPropertyHandlers = defaults.object(forKey: "localPropertyHandlers3") as? Bool ?? true
        experimentExplicitPublish = defaults.object(forKey: "localExplicitPublish3") as? Bool ?? false
        experimentStopSession = defaults.object(forKey: "localStopSessionProbe3") as? Bool ?? true
        experimentSweepTypes = defaults.object(forKey: "localSweepTypes3") as? Bool ?? true
        experimentConnInitSelf = defaults.object(forKey: "localConnInitSelf3") as? Bool ?? true
        experimentCarKitRequest = defaults.object(forKey: "localCarKitSession3") as? Bool ?? true
        transport.registerPropertyHandlers = experimentPropertyHandlers
        transport.publishExplicitly = experimentExplicitPublish
        effectiveTransportType = experimentTransportType
        let os = ProcessInfo.processInfo.operatingSystemVersion
        let wifi = configuration.ssid.isEmpty ? "Wi-Fi 未填写"
            : "Wi-Fi \(configuration.ssid)/信道 \(configuration.wifiChannel)/\(configuration.password.isEmpty ? "开放网络" : "密码 \(configuration.password.utf8.count) 字节")"
        stage("本机 CarPlay 启动 · iOS \(os.majorVersion).\(os.minorVersion).\(os.patchVersion) · 配件 \(configuration.deviceID) · 回调 \(configuration.address):\(configuration.port) · \(wifi) · 传输类型 \(experimentTransportType) · 期望控制连接=\(expectsLocalControl) · 实验：0x1D01 仅 Wi-Fi 声明=\(experimentWifiOnly ? "是" : "否")，0x4301 跳过 Wi-Fi 凭据=\(experimentSkipWifi ? "是" : "否")，0x4301 目标=127.0.0.1=\(experimentLoopback ? "是" : "否")，0x4301 标识回填 0x4300=\(experimentMatchIdent ? "是" : "否")，ACC 自证=\(experimentAccSelfAuth ? "开" : "关")，端点 iAP2_Initialized 自填=\(experimentEndpointInitSelf ? "开" : "关")，属性回调注册=\(experimentPropertyHandlers ? "开" : "关")，显式发布连接=\(experimentExplicitPublish ? "是" : "否")，0x4302 探测=\(experimentStopSession ? "开" : "关")，连接类型扫描=\(experimentSweepTypes ? "开" : "关")，连接 iAP2_Initialized 自填=\(experimentConnInitSelf ? "开" : "关")，CarKit 会话请求=\(experimentCarKitRequest ? "开" : "关")")
        onLog?("本机传输能力（CoreAccessories）：" + String(DirectAccessoryTransport.apiSummary().prefix(1500)))
        // 0x4300 的系统生成标识长得像 en0 MAC（28:02:44:b1:2b:c2）；把本机 MAC 打出来比对。
        // iOS 可能对 App 返回 02:00:00:00:00:00，这本身也是证据。
        onLog?("本机 en0 MAC · \(ReceiverConfiguration.wifiMACAddress() ?? "读取失败")（用于比对 0x4300 系统生成标识）")
        // 0x4301 要有人应答，系统侧就得有消费者进程在跑。libproc 只读快照，
        // 不碰任何 ACC 对象，无竞态面。needle 用子串：12-02 日志证明 15.6 的
        // 真实进程名是 ACCCarPlayService/carkitd/accessoryd（没有 carplayd），
        // "carplayd" 这种全名匹配会漏掉 ACCCarPlayService。
        let procDetail = DirectAccessoryTransport.processDetail(for: ["carplay", "carkit", "iap", "accessor"])
        onLog?("系统 CarPlay 相关进程 · \(procDetail.isEmpty ? "未发现 CarPlay/配件类进程（0x4301 无人应答的直接解释）" : procDetail)")
        transport.onDiagnostic = { [weak self] message in
            self?.onLog?(message)
        }
        if !AppLog.localCarPlaySupport.supported { onLog?("警告：\(AppLog.localCarPlaySupport.summary)") }
        if experimentSweepTypes {
            onLog?("ACC 类型扫描 · 创建并销毁类型 0–5 的临时连接，映射本机接受哪些连接类型")
            transport.sweepConnectionTypes()
        }
        let run = generation
        transport.onData = { [weak self] data in self?.receive(data) }
        do {
            // Type 2 is the Wi-Fi accessory connection; type 8 is the iOS 15 experiment.
            do {
                try transport.start(withIdentifier: configuration.deviceID, transportType: experimentTransportType)
            } catch {
                guard experimentTransportType != 2 else { throw error }
                onLog?("传输类型 \(experimentTransportType) 失败（\(error.localizedDescription)），回退传输类型 2")
                effectiveTransportType = 2
                try transport.start(withIdentifier: configuration.deviceID, transportType: 2)
            }
            stage("已创建本机配件端点（传输类型 \(effectiveTransportType)，CoreAccessories 连接类型 \(transport.connectionTypeDescription ?? "?")），正在建立 iAP2")
            transport.dumpConnectionState("端点创建后基线")
            startHeartbeat()
            pollSocketTable(atSecond: 0, run: run)
            try transport.send(IAP2Packet.presence)
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { [weak self] in
                guard let self, self.active, self.generation == run else { return }
                do {
                    cwCrumb("本机CarPlay·发SYN")
                    let syn = IAP2Packet(control: 0x80, sequence: self.sequence, acknowledgement: 0, session: 0,
                        payload: Data([1, 5, 8, 0, 7, 0xd0, 0, 0xfa, 3, 3, 1, 0, 1]))
                    try self.transport.send(syn.encoded())
                } catch { self.finish("本机传输写入失败：\(error.localizedDescription)") }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 20) { [weak self] in
                guard let self, self.active, self.generation == run, !self.requested else { return }
                self.finish("会话启动超时（链路=\(self.linked)，认证=\(self.authenticated)，识别=\(self.identified)，已收 \(self.packetsReceived) 个 iAP2 包/\(self.messagesReceived) 条消息）")
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 45) { [weak self] in
                guard let self, self.active, self.generation == run, self.expectsLocalControl, !self.controlConnected else { return }
                let support = AppLog.localCarPlaySupport
                if !support.supported {
                    self.finish("未收到 CarPlay 控制连接：\(support.summary)。已发送 \(self.sessionRequests) 次 0x4301 启动请求，等待 45 秒仍无 TCP 回连——这是系统版本限制，检查 Wi-Fi 参数无法解决。请在 iOS 16.0–16.6.1 设备上测试本机 CarPlay。")
                } else {
                    self.finish("未收到 CarPlay 控制连接（已发送 \(self.sessionRequests) 次 0x4301，等待 45 秒），请检查 Wi-Fi 名称和密码后重试。兼容信道通常可保持默认值。")
                }
            }
        } catch { finish("本机传输失败：\(error.localizedDescription)") }
    }
    func stop() {
        cwCrumb("本机CarPlay·停止")
        active = false; generation = UUID(); transport.stop(); transport.onData = nil; parser = IAP2Parser()
        heartbeatTimer?.cancel(); heartbeatTimer = nil
        sessionStatusTimer?.cancel(); sessionStatusTimer = nil
        identity = nil; configuration = nil; messageBytes = Data(); sequence = 0x10; acknowledgement = 0
        session = 1; lastPayloadSequence = nil; linked = false; authenticated = false; identified = false; requested = false; controlConnected = false
        carKitRequestTried = false
        availableTransports = []
        sessionRequests = 0; packetsReceived = 0; messagesReceived = 0; chunksReceived = 0; startedAt = .now()
        socketRecordsLast = -2
    }

    /// 等待窗口内每 5 秒轮询内核 TCP 表：回连尝试即使失败也会先留下一条 socket
    /// 记录（SYN_SENT 也是记录）。计数变化时打印全表 hex 供离线解码。
    /// sysctl 与 hex 拼串放到并发全局队列：5 秒节奏不受主队列上的 dump/收包阻塞；
    /// 状态更新与记日志跳回主队列（socketRecordsLast 只在主线程碰，onLog 消费方在主线程）。
    private func pollSocketTable(atSecond second: Int, run: UUID) {
        guard active, generation == run else { return }
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let count = DirectAccessoryTransport.tcpSocketRecordCount()
            let summary = count >= 0 ? DirectAccessoryTransport.tcpSocketTableSummary() : ""
            DispatchQueue.main.async {
                guard let self, self.active, self.generation == run else { return }
                if count >= 0 {
                    if self.socketRecordsLast == -2 {
                        self.onLog?("TCP 表轮询基线 · \(count) 条记录（之后每 5 秒轮询，计数变化即打印全表）")
                    } else if count != self.socketRecordsLast {
                        self.onLog?("TCP 表轮询 · \(second) 秒：记录数 \(self.socketRecordsLast) → \(count)（有进程建立/关闭了连接）：\(String(summary.prefix(600)))")
                    }
                    self.socketRecordsLast = count
                } else {
                    self.onLog?("TCP 表轮询 · \(second) 秒：sysctl 读取失败")
                }
                guard second + 5 <= 45 else { return }
                DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
                    self?.pollSocketTable(atSecond: second + 5, run: run)
                }
            }
        }
    }

    /// 0x4301 前后各探一轮 Mach 服务：受理会话请求可能让系统动态注册服务，
    /// bootstrap 错误码从 1102（命名空间不可见）变成别的值——前后差异即证据。
    /// xpcProbe 自含异步、连上即取消，无副作用；回调可能来自任意队列，跳回主队列再记日志。
    private func probeMachServices(tag: String) {
        let candidates = ["com.apple.carkitd", "com.apple.accessoryd", "com.apple.iapd",
                           "com.apple.iap2d", "com.apple.CarPlayApp.service"]
        for name in candidates {
            DirectAccessoryTransport.xpcProbe(name) { [weak self] message in
                DispatchQueue.main.async {
                    self?.onLog?("XPC 复探（\(tag)）· \(message)")
                }
            }
        }
        // 猜的名字全部"连接无效"而进程明明在跑：补一轮按 plist 注册名的真实探测。
        DirectAccessoryTransport.probeRealMachServices(tag) { [weak self] message in
            DispatchQueue.main.async {
                self?.onLog?("真实 Mach 复探（\(tag)）· \(message)")
            }
        }
    }

    /// 每 10 秒一行，证明 iAP2 链路本身仍然活着——CarPlay 守护进程不回连时，
    /// 这行日志区分“链路死了”和“系统不理我们”。
    private func startHeartbeat() {
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + 10, repeating: 10)
        var beats = 0
        timer.setEventHandler { [weak self] in
            guard let self, self.active else { return }
            beats += 1
            let live = ReceiverConfiguration.wifiIPv4Address() ?? "无 en0 地址"
            self.onLog?("本机 iAP2 心跳 #\(beats)：包 \(self.packetsReceived)/消息 \(self.messagesReceived)，链路=\(self.linked ? "是" : "否")，认证=\(self.authenticated ? "是" : "否")，识别=\(self.identified ? "是" : "否")，0x4301 已发 \(self.sessionRequests) 次，控制连接=\(self.controlConnected ? "是" : "否")，\(self.transport.authSummary())，当前 en0=\(live)")
        }
        timer.resume()
        heartbeatTimer = timer
    }
    func didConnectControl() {
        guard active else { return }
        controlConnected = true
        stage("CarPlay 控制连接已建立，正在协商会话")
    }
    private func requestSession(_ configuration: ReceiverConfiguration) throws {
        cwCrumb("iAP2·请求会话0x4301")
        let wifi: AccessoryMessages.WiFi?
        if experimentSkipWifi {
            wifi = nil
        } else {
            wifi = try AccessoryMessages.WiFi(ssid: configuration.ssid, password: configuration.password,
                                              channel: configuration.wifiChannel)
        }
        sessionRequests += 1
        let target = experimentLoopback ? "127.0.0.1" : configuration.address
        if !experimentLoopback {
            let live = ReceiverConfiguration.wifiIPv4Address() ?? "无 en0 地址"
            if live != configuration.address {
                onLog?("警告：0x4301 告知的地址 \(configuration.address) 与当前 en0 \(live) 不一致；守护进程若按此地址回连会连到错误主机")
            }
        }
        // 0x4301 参数矩阵：标识（参数 3）在 0x4300 的两个系统标识间轮换已证双空；
        // 剩余未验证变量只有参数 4（一直空串）与参数 5（一直 "509.11"）。矩阵轮换：
        // 每条 0x4301 都是独立消息，一 run 同时采齐 6 种组合的应答数据。
        // 509.11 = AirPlayOSBuildNumber 常见值；参数 4 在参考项目里也是空串，
        // 变体试 "1"（可能的 playout 参数）与其他 build 号。
        let variants: [AccessoryMessages.SessionVariant] = [
            .init(name: "基线(参数4空,参数5=509.11)"),
            .init(name: "参数4=1", parameter4: "1"),
            .init(name: "参数5=496.41", parameter5: "496.41"),
            .init(name: "参数4=1,参数5=496.41", parameter4: "1", parameter5: "496.41"),
            .init(name: "参数4=AA:58:FA:98:4F:61", parameter4: "AA:58:FA:98:4F:61"),
            .init(name: "参数4=AirPlay", parameter4: "AirPlay"),
        ]
        let variant = variants[(sessionRequests - 1) % variants.count]
        var deviceID = configuration.deviceID
        if experimentMatchIdent, !availableTransports.isEmpty {
            let ordered = availableTransports.sorted {
                $0.identifier.contains(":") && !$1.identifier.contains(":")
            }
            deviceID = ordered[(sessionRequests - 1) % ordered.count].identifier
            onLog?("0x4301 标识实验（第 \(sessionRequests) 次）：参数 3 回填 0x4300 提供的 \(deviceID)（原 \(configuration.deviceID)）")
        }
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds - startedAt.uptimeNanoseconds) / 1_000_000_000
        let wifiText = wifi.map {
            "Wi-Fi \($0.ssid)（信道 \(Int($0.channel))，\($0.password.isEmpty ? "开放" : "密码 \($0.password.utf8.count) 字节")）"
        } ?? "不携带 Wi-Fi 组（实验）"
        onLog?(String(format: "第 %d 次发送 0x4301 启动 CarPlay（启动后 %.1f 秒）：目标 %@:%d，%@，标识 %@，认证=%@，识别=%@，变体=%@%@",
            sessionRequests, elapsed, target, Int(configuration.port), wifiText,
            deviceID, authenticated ? "是" : "否", identified ? "是" : "否", variant.name,
            experimentLoopback ? "，回环实验（真实监听地址 \(configuration.address)）" : ""))
        try send(AccessoryMessages.startSession(address: target, port: configuration.port,
            deviceID: deviceID, wifi: wifi, variant: variant), logFullPayload: wifi?.password.isEmpty != false)
    }
    private func stage(_ message: String) { onLog?(message); onStage?(message) }
    private func finish(_ message: String) {
        onLog?(message)
        onLog?("本机 iAP2 会话结束：收到 \(packetsReceived) 个包、\(messagesReceived) 条消息，发送 0x4301 共 \(sessionRequests) 次")
        stop(); onFinished?(message)
    }
    private func ack() throws {
        try transport.send(IAP2Packet(control: 0x40, sequence: sequence, acknowledgement: acknowledgement, session: 0).encoded())
    }
    private func send(_ message: IAP2Message, logFullPayload: Bool = false) throws {
        cwCrumb(String(format: "iAP2·发送0x%04X", message.id))
        sequence &+= 1
        let payload = try message.encoded()
        let fields = message.parameters
            .map { "\($0.id)=\($0.value.count)B" }
            .joined(separator: "，")
        // 0x4301 的字节要逐个核对（标识回填实验看的就是参数 3 的原文）：
        // 开放网络/无 Wi-Fi 组时全量打印；带密码的网络仍只记字段结构。
        let content: String
        if message.id == 0x4301 {
            content = logFullPayload ? "：\(hexPreview(payload, limit: 512))" : "（含 Wi-Fi 凭据，不打印内容）"
        } else {
            content = "：\(hexPreview(payload, limit: 320))"
        }
        onLog?(String(format: "发送 iAP2 消息 0x%04X（%d 个参数\(fields.isEmpty ? "" : "：\(fields)")，%d 字节，seq=%d）%@",
                      message.id, message.parameters.count, payload.count, Int(sequence), content))
        try transport.send(IAP2Packet(control: 0x40, sequence: sequence, acknowledgement: acknowledgement,
            session: session, payload: payload).encoded())
    }
    private func receive(_ data: Data) {
        guard active else { return }
        cwCrumb("iAP2·解析数据块")
        do {
            chunksReceived += 1
            if chunksReceived <= 4000 {
                onLog?(String(format: "iAP2 原始数据块 #%d：%d 字节：%@", chunksReceived, data.count, hexPreview(data, limit: 48)))
            }
            for event in try parser.append(data) {
                switch event {
                case .presence: onLog?("本机 iOS 服务已响应 iAP2 在线探测")
                case .packet(let packet):
                    packetsReceived += 1
                    // 握手期数据量很小；上限放宽到 4000 个包，保证一次连接就留下全部证据。
                    if packetsReceived <= 4000 {
                        onLog?(String(format: "iAP2 收到包 #%d：control=0x%02X seq=%d ack=%d session=%d 载荷=%d 字节：%@",
                            packetsReceived, Int(packet.control), Int(packet.sequence), Int(packet.acknowledgement),
                            Int(packet.session), packet.payload.count, hexPreview(packet.payload, limit: 96)))
                    }
                    acknowledgement = packet.sequence
                    if packet.control & 0x20 != 0 { throw ProtocolError.malformed("iOS 重置了 iAP2 链路") }
                    if packet.control & 0x80 != 0 {
                        guard packet.payload.count >= 13 else { throw ProtocolError.malformed("iAP2 SYN 长度不足") }
                        session = packet.payload[packet.payload.startIndex + 10]
                        linked = true; try ack(); stage("本机 iAP2 链路已连接，正在等待配件认证")
                        continue
                    }
                    guard linked, packet.session == session, !packet.payload.isEmpty else { continue }
                    try ack()
                    if lastPayloadSequence == packet.sequence { continue }
                    lastPayloadSequence = packet.sequence
                    guard messageBytes.count + packet.payload.count <= 65535 else { throw ProtocolError.limitExceeded("iAP2 控制消息重组") }
                    messageBytes.append(packet.payload)
                    while messageBytes.count >= 6 {
                        let count = Int(messageBytes[messageBytes.startIndex + 2]) * 256 + Int(messageBytes[messageBytes.startIndex + 3])
                        guard count >= 6 else { throw ProtocolError.malformed("控制消息长度") }
                        guard messageBytes.count >= count else { break }
                        let message = try IAP2Message.parse(Data(messageBytes.prefix(count)))
                        messageBytes = Data(messageBytes.dropFirst(count))
                        try handle(message)
                        if !active { return }
                    }
                }
            }
        } catch { finish("本机配件会话失败：\(error.localizedDescription)") }
    }
    private func handle(_ message: IAP2Message) throws {
        guard let identity, let configuration else { return }
        cwCrumb(String(format: "iAP2·收包0x%04X", message.id))
        messagesReceived += 1
        let bytes = message.parameters.reduce(0) { $0 + $1.value.count }
        onLog?(String(format: "收到 iAP2 消息 0x%04X（%d 个参数，载荷合计 %d 字节）", message.id, message.parameters.count, bytes))
        if messagesReceived <= 2000 {
            for parameter in message.parameters {
                onLog?(String(format: "  参数 %d（0x%04X）：%d 字节 %@", parameter.id, parameter.id,
                              parameter.value.count, hexPreview(parameter.value, limit: 64)))
            }
        }
        switch message.id {
        case 0xaa00:
            try send(IAP2Message(id: 0xaa01, parameters: [IAP2Parameter(id: 0, value: identity.certificateChain)]))
        case 0xaa02:
            guard let challenge = message.parameters.first(where: { $0.id == 0 })?.value else { throw ProtocolError.malformed("缺少认证挑战") }
            try send(IAP2Message(id: 0xaa03, parameters: [IAP2Parameter(id: 0, value: identity.sign(challenge: challenge))]))
        case 0xaa04: finish("iOS 拒绝了配件认证（0xAA04）")
        case 0xaa05:
            authenticated = true; stage("iOS 已接受配件认证")
            // iAP2 层认证刚通过：此刻 CoreAccessories 的连接级认证状态是最关键的证据，
            // 也是自证实验（把连接标成已认证）的最佳时机。
            // 热路径不再跑 dumpConnectionState：12-02 三份日志证明它是纯竞态风险（同配置
            // 一份跑通两份崩，崩点都在 dump 序列中途被并发释放），而签名/快照证据已采齐。
            // 状态证据交给 attemptSelfAuthentication 的返回行与 +5s/+40s 定时快照。
            if experimentAccSelfAuth {
                cwCrumb("认证·自证实验")
                transport.attemptSelfAuthentication()
            }
            if experimentConnInitSelf {
                cwCrumb("认证·连接iAP2_Initialized自填")
                let accepted = transport.setConnectionProperty("iAP2_Initialized", value: NSNumber(value: true))
                onLog?("连接属性自填 · iAP2_Initialized=true 调用\(accepted ? "完成" : "未发出")")
            }
        case 0x1d00:
            // 0x4300 通告的传输 type=1 语义未破译（WiFi 组现声明 type=3）。上一会话
            // 若已收到 0x4300，本会话的 0x1D01 就用系统给的 type 回填——系统认不认
            // type 匹配，是 0x4301 零应答的候选解释之一。
            let announcedType = announcedTransportType
            if let announcedType {
                onLog?("0x1D01 type 实验 · WiFi 传输组 type 回填 0x4300 通告的 \(announcedType)（原 3）")
            }
            try send(AccessoryMessages.identification(name: configuration.name, deviceID: configuration.deviceID,
                                                       wifiOnly: experimentWifiOnly, wifiTransportType: announcedType.map { UInt16($0) }))
        case 0x1d02:
            identified = true; stage("iOS 已接受配件识别，正在等待 CarPlay 可用通知")
            // 日志里端点属性 iAP2_Initialized 一直是 <null>：补一次显式写入，
            // 看 CoreAccessories 接受、拒绝还是忽略——三种结果都是证据。
            // 写属性后的读回验证（写后端点属性行）保留；完整快照留给定时任务，热路径不跑。
            if experimentEndpointInitSelf {
                cwCrumb("识别·端点iAP2_Initialized自填")
                let accepted = transport.setEndpointProperty("iAP2_Initialized", value: NSNumber(value: true))
                onLog?("端点属性自填 · iAP2_Initialized=true 调用\(accepted ? "完成" : "未发出")")
            }
        case 0x1d03:
            let rejected = message.parameters.map { String(format: "%04X:%@", $0.id, $0.value.prefix(32).map { String(format: "%02X", $0) }.joined()) }.joined(separator: ",")
            finish("iOS 拒绝了配件识别（0x1D03）：\(rejected)")
        case 0x4300:
            guard authenticated, identified else { throw ProtocolError.malformed("认证或识别完成前收到 CarPlay 可用通知") }
            var transports: [(type: UInt8, identifier: String)] = []
            for group in message.parameters {
                let nested = try IAP2Parameter.parse(group.value)
                if let value = nested.first(where: { $0.id == 0 })?.value.first {
                    let fields = nested.map { "\($0.id)=\($0.value.count)字节/\(hexPreview($0.value, limit: 32))" }
                        .joined(separator: "；")
                    onLog?("CarPlay 可用传输 \(group.id)：type=\(value)（\(fields)）")
                    if let identifier = nested.first(where: { $0.id == 1 })?.value,
                       let text = String(data: identifier, encoding: .utf8) {
                        transports.append((value, text.trimmingCharacters(in: CharacterSet(charactersIn: "\0"))))
                    }
                }
            }
            availableTransports = transports
            announcedTransportType = transports.first?.type
            if !transports.isEmpty {
                onLog?("0x4300 系统生成标识：\(transports.map { "type=\($0.type)/\($0.identifier)" }.joined(separator: "，"))")
            }
            if controlConnected || (!expectsLocalControl && requested) {
                onLog?("0x4300：已有控制连接或已请求过会话，跳过重复 0x4301（控制连接=\(controlConnected)）")
                return
            }
            try requestSession(configuration)
            // 首个 0x4301 发出前后各探一轮 Mach 服务，错误码变化=系统动了状态机。
            probeMachServices(tag: "首个 0x4301 后")
            // 旗舰实验：0x4300 已证明系统侧 CarPlay 栈活着，但四通道全静默说明
            // accessoryd 不翻译 0x4301。改走系统自己的发起路径：CarKit 的
            // CARSessionRequestClient.startSessionWithHost。纯 ObjC runtime，
            // 与 ACC 共享对象零交集，主队列同步调用。
            if experimentCarKitRequest && !carKitRequestTried {
                carKitRequestTried = true
                onLog?("CarKit 会话请求 · 0x4300 到达后改走系统自身发起路径（CARSessionRequestClient.startSessionWithHost）")
                // E13：把自己广告成一台“车”。广告由 mDNSResponder 托管，退后台冻结也不
                // 撤销；诱饵端口的内核 backlog 在冻结期继续收连接，回前台后逐条补记。
                DirectAccessoryTransport.startCarPlayControlAdvertisement { [weak self] message in
                    DispatchQueue.main.async { self?.onLog?(message) }
                }
                // 守护进程持有什么 entitlement，暗示它可能对客户端要求什么。
                DirectAccessoryTransport.logDaemonEntitlements { [weak self] message in
                    DispatchQueue.main.async { self?.onLog?(message) }
                }
                // E22：合法 CarPlay 客户端（SpringBoard 等）的 entitlement——它们有而
                // 我们没有的键就是候选准入钥匙（carkitd/accessoryd 主动拒的标准理由）。
                DirectAccessoryTransport.logCarPlayClientEntitlements { [weak self] message in
                    DispatchQueue.main.async { self?.onLog?(message) }
                }
                // E6 只读预言机 + E9 参考 PoC 权利对比：资格判定是"消息没人应答"之外
                // 独立可问的一条线，ACCCarPlayService 常驻进程直答。
                DirectAccessoryTransport.logACCCarPlayOracles { [weak self] message in
                    DispatchQueue.main.async { self?.onLog?(message) }
                }
                DirectAccessoryTransport.logReferencePoCEntitlements { [weak self] message in
                    DispatchQueue.main.async { self?.onLog?(message) }
                }
                DirectAccessoryTransport.attemptCarKitSessionRequest(
                    withDisplayName: configuration.name, deviceID: configuration.deviceID,
                    port: UInt(configuration.port)) { [weak self] message in
                    DispatchQueue.main.async {
                        self?.onLog?(message)
                    }
                }
                // E23 框架回声：CarKit 客户端代码在我们进程里、com.apple.carkit 等
                // 子系统下自述（含拒绝/失败）——进程域读得到，按子系统过滤定点抓。
                SystemDiagnostics.shared.frameworkEcho("CarKit会话请求后", since: 30, delay: 2)
                // 按门铃后的系统侧回读：会话对象出现/消失的时刻是“门开没开”的最直接
                // 证据。carkitd 拒绝并回滚可能只有几十毫秒，0.1 秒轮询给足余量
                // （快于 0.1 秒的翻转还会由 CarKit 回调行兜底，两条独立通道）。
                // 只记变化行 + 每 5 秒心跳，450 次采样不会刷成 450 行。
                let run = generation
                sessionStatusTimer?.cancel()
                let timer = DispatchSource.makeTimerSource(queue: .main)
                timer.schedule(deadline: .now(), repeating: .milliseconds(100), leeway: .milliseconds(25))
                var tick = 0
                var lastSnapshot = "（初始）"
                var changes = 0
                timer.setEventHandler { [weak self] in
                    guard let self, self.active, self.generation == run else {
                        timer.cancel()
                        return
                    }
                    tick += 1
                    guard let snapshot = DirectAccessoryTransport.carKitCurrentSessionSnapshot() else {
                        self.onLog?("CarKit 会话状态 · CARSessionStatus 结构性不可用（第 \(tick) 次采样起停止轮询）")
                        timer.cancel()
                        if self.sessionStatusTimer === timer { self.sessionStatusTimer = nil }
                        return
                    }
                    if snapshot != lastSnapshot {
                        changes += 1
                        self.onLog?(String(format: "CarKit 会话状态 · 门铃后 %.1f 秒：%@ → %@（变化 #%d）",
                                           Double(tick) / 10, lastSnapshot, snapshot, changes))
                        lastSnapshot = snapshot
                    } else if tick % 50 == 0 {
                        self.onLog?(String(format: "CarKit 会话状态 · 门铃后 %.1f 秒：持续 %@（第 %d 次采样）",
                                           Double(tick) / 10, snapshot, tick))
                    }
                    if tick >= 450 {
                        timer.cancel()
                        if self.sessionStatusTimer === timer { self.sessionStatusTimer = nil }
                        self.onLog?("CarKit 会话状态 · 轮询结束：450 次采样，状态变化 \(changes) 次，终态 \(lastSnapshot)")
                    }
                }
                sessionStatusTimer = timer
                timer.resume()
                // +30 秒：变体 4(+18s)/直连守护进程(+27s)都已发生，0x4302 探测在 +38s，
                // 这个窗口内查两件“资格”证据：CarPlay 外壳视角的会话状态、配对车辆持久记录。
                let shellRun = generation
                DispatchQueue.main.asyncAfter(deadline: .now() + 30) { [weak self] in
                    guard let self, self.active, self.generation == shellRun else { return }
                    DirectAccessoryTransport.logCarPlayShellProbe { [weak self] message in
                        DispatchQueue.main.async { self?.onLog?(message) }
                    }
                    DirectAccessoryTransport.logPairedVehicles { [weak self] message in
                        DispatchQueue.main.async { self?.onLog?(message) }
                    }
                    // E10/E11：两条活 CoreAccessories XPC 连接的协议表面（+30 秒时
                    // transport-server 已带我们全部 iAP2 流量跑通，连接必然活着）。
                    DirectAccessoryTransport.logCoreAccessoriesXPCInterfaces { [weak self] message in
                        DispatchQueue.main.async { self?.onLog?(message) }
                    }
                    // E16（build 45 起单独跑）：直呼 carPlayStartSessionForConnectionID。
                    // 旧 E20 六连呼已退役——四组 ACK 对照证明它一跑就掐死传输连接；E16
                    // 独跑后链路死活（心跳/ACK）就是 E16 清白与否的直接 A/B。identifier
                    // 用 0x4300 系统生成标识（MAC 风格优先）。
                    let systemIdentifier = self.availableTransports.first(where: { $0.identifier.contains(":") })?.identifier
                        ?? self.availableTransports.first?.identifier
                    self.transport.attemptDirectCarPlaySessionStart(systemIdentifier) { [weak self] message in
                        DispatchQueue.main.async { self?.onLog?(message) }
                    }
                    // E23 框架回声：E16 直呼 CarKit/ACC 框架后的框架侧自述，XPC
                    // 回复与日志落盘给 3 秒缓冲。
                    SystemDiagnostics.shared.frameworkEcho("E16直呼后", since: 12, delay: 3)
                    // E12：补 CarKit 侧配对记录（saveVehicle 写入实验）。
                    DirectAccessoryTransport.attemptVehiclePairingWrite { [weak self] message in
                        DispatchQueue.main.async { self?.onLog?(message) }
                    }
                    // E12 的 fetch/save 在几秒后才发生，回声窗口给到 8 秒缓冲、
                    // since 盖住 E16 起的整段。
                    SystemDiagnostics.shared.frameworkEcho("E12写配对后", since: 18, delay: 8)
                    // E14/E15/E21 也在这最后一扇守卫窗里排队：E14 内部先等 12 秒才动手杀
                    // carkitd（E12 的 fetch/save 回复到齐之后），各阶段全部排在会话
                    // finish 的 generation 换代之后——不受影响；E15/E21 磁盘扫描立刻跑。
                    DirectAccessoryTransport.restartCarkitdAndReprobe { [weak self] message in
                        DispatchQueue.main.async { self?.onLog?(message) }
                    }
                    DirectAccessoryTransport.daemonBinaryArchaeology { [weak self] message in
                        DispatchQueue.main.async { self?.onLog?(message) }
                    }
                }
            }
            if !requested {
                // 0x4301 被系统受理后属性表是否变化，是“谁消费了启动请求”的直接证据。
                let run = generation
                DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
                    guard let self, self.active, self.generation == run else { return }
                    self.transport.dumpConnectionState("首个 0x4301 后 5 秒")
                }
            }
            if !requested && expectsLocalControl {
                let run = generation
                for delay in [3.0, 6.0, 9.0, 15.0, 25.0, 35.0] {
                    DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
                        guard let self, self.active, self.generation == run, !self.controlConnected else { return }
                        do { try self.requestSession(configuration) }
                        catch { self.finish("会话重试失败：\(error)") }
                    }
                }
            }
            requested = true
            // 40 秒时（超时前最后一刻）再快照一次：系统在整段窗口内的任何属性变化都能看到。
            if !controlConnected {
                let run = generation
                DispatchQueue.main.asyncAfter(deadline: .now() + 40) { [weak self] in
                    guard let self, self.active, self.generation == run else { return }
                    self.transport.dumpConnectionState("等待 40 秒后（超时前）")
                    self.probeMachServices(tag: "40 秒复探")
                    // E20 收敛版（+40 秒）：全部 0x4301/0x4302 已发完，一次 NSUUID 单
                    // 读回——它若仍掐线也零损失，若回数据即杀线假设验证大丰收。
                    // Swift 导入名是 attemptServerReadback：导入器按“省略多余词”规则
                    // 把 Transport 去掉（与类名 DirectAccessoryTransport 的末词匹配）。
                    self.transport.attemptServerReadback { [weak self] message in
                        DispatchQueue.main.async { self?.onLog?(message) }
                    }
                    // E23 框架回声：E20 单读回后的框架侧反应（链路死亡/存活时
                    // CoreAccessories 客户端日志会不同）。
                    SystemDiagnostics.shared.frameworkEcho("E20读回后", since: 14, delay: 3)
                }
            }
            if experimentStopSession {
                // 0x4302 = StopSession：真实接收端会在会话结束后发它；
                // 若系统对它有应答（如 0x4303 RejectSession），说明会话层还在，只是不启动。
                // 定在 38 秒（最后一次 0x4301 在 35.3 秒之后）：先让重试全部发完，
                // 探测消息不会污染重试；仍在 45 秒窗口内，应答来得及被记进日志。
                let run = generation
                DispatchQueue.main.asyncAfter(deadline: .now() + 38) { [weak self] in
                    guard let self, self.active, self.generation == run, !self.controlConnected else { return }
                    do {
                        let wifi = self.experimentSkipWifi ? nil : try AccessoryMessages.WiFi(
                            ssid: configuration.ssid, password: configuration.password,
                            channel: configuration.wifiChannel)
                        // 与 0x4301 标识实验一致：参数 3 也用 0x4300 回填值（MAC 优先），
                        // 否则探测消息带着旧标识，守护进程可能根本匹配不上。
                        var probeID = configuration.deviceID
                        if self.experimentMatchIdent, !self.availableTransports.isEmpty {
                            probeID = self.availableTransports.first { $0.identifier.contains(":") }?.identifier
                                ?? self.availableTransports[0].identifier
                        }
                        let start = try AccessoryMessages.startSession(
                            address: self.experimentLoopback ? "127.0.0.1" : configuration.address,
                            port: configuration.port, deviceID: probeID, wifi: wifi)
                        self.onLog?("0x4302 探测 · 发送 StopSession（参数 3 标识 \(probeID)），观察系统是否回复或改变属性")
                        try self.send(IAP2Message(id: 0x4302, parameters: start.parameters),
                            logFullPayload: wifi?.password.isEmpty != false)
                    } catch {
                        self.onLog?("0x4302 探测 · 构造或发送失败：\(error)")
                    }
                }
            }
            stage(expectsLocalControl
                ? "已请求在 \(configuration.address):\(configuration.port) 启动 CarPlay，会话正在等待 TCP 连接"
                : "已向 \(configuration.name)（\(configuration.address):\(configuration.port)）请求 CarPlay。请保持此 App 运行并查看 iPad 画面。")
        default: onLog?(String(format: "未处理的配件消息 0x%04X", message.id))
        }
    }
}
