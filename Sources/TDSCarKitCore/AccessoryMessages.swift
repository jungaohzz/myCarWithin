import Foundation

/// iAP2 accessory identification and wireless session request fields.
public enum AccessoryMessages {
    public struct WiFi {
        public let ssid: String
        public let password: String
        public let channel: UInt8
        public init(ssid: String, password: String, channel: UInt8 = 36) throws {
            guard (1...32).contains(ssid.utf8.count), !ssid.contains("\0"),
                  password.isEmpty || ((8...63).contains(password.utf8.count) && !password.contains("\0")),
                  (1...196).contains(channel) else {
                throw ProtocolError.malformed("Wi-Fi name, password or channel")
            }
            self.ssid = ssid; self.password = password; self.channel = channel
        }
    }
    private static func string(_ id: UInt16, _ value: String) -> IAP2Parameter {
        IAP2Parameter(id: id, value: Data(value.utf8) + Data([0]))
    }
    private static func group(_ id: UInt16, _ values: [IAP2Parameter]) throws -> IAP2Parameter {
        IAP2Parameter(id: id, value: try values.reduce(into: Data()) { $0.append(try $1.encoded()) })
    }
    /// `wifiOnly` drops the USBHost and Bluetooth transport groups. iOS 15's CarPlay daemon
    /// may follow the first declared transport instead of the Wi-Fi one, so the experiment
    /// lets the accessory declare only WiFiCarPlay. `wifiTransportType` overrides the
    /// Wi-Fi group's type byte (normally 3): 0x4300 announced type=1 transports, and
    /// whether identification must match that type is unverified.
    public static func identification(name: String, deviceID: String, wifiOnly: Bool = false,
                                      wifiTransportType: UInt16? = nil) throws -> IAP2Message {
        let mac = deviceID.split(separator: ":").compactMap { UInt8($0, radix: 16) }
        guard mac.count == 6 else { throw ProtocolError.malformed("accessory device ID") }
        var fields = [string(0, name), string(1, "CP-Receiver-1"), string(2, "OEM"), string(3, "SN000001"),
            string(4, "1.0.0"), string(5, "1.0.0"),
            IAP2Parameter(id: 6, value: Data([0x43, 1])), IAP2Parameter(id: 7, value: Data([0x43, 0])),
            IAP2Parameter(id: 8, value: Data([0])), IAP2Parameter(id: 9, value: Data([0, 0])),
            string(12, "en"), string(13, "en")]
        if !wifiOnly {
            fields.append(try group(16, [IAP2Parameter(id: 0, value: Data([0, 1])), string(1, "USBHost"),
                IAP2Parameter(id: 2, value: Data()), IAP2Parameter(id: 3, value: Data([1])), IAP2Parameter(id: 4, value: Data())]))
            fields.append(try group(17, [IAP2Parameter(id: 0, value: Data([0, 2])), string(1, "Bluetooth"),
                IAP2Parameter(id: 2, value: Data()), IAP2Parameter(id: 3, value: Data(mac))]))
        }
        let declaredType = wifiTransportType.map { type in
            Data([UInt8(truncatingIfNeeded: type >> 8), UInt8(truncatingIfNeeded: type)])
        } ?? Data([0, 3])
        fields.append(try group(24, [IAP2Parameter(id: 0, value: declaredType), string(1, "WiFiCarPlay"),
            IAP2Parameter(id: 2, value: Data()), IAP2Parameter(id: 4, value: Data())]))
        return IAP2Message(id: 0x1d01, parameters: fields)
    }
    /// 0x4301 参数矩阵变体。0x4300 到访但 7 次 0x4301 零应答（TCP 表无新建、
    /// Darwin 通知零命中）后，唯一没动过的可疑参数只剩 4（固定空串）与 5
    /// （固定 "509.11"）；加上 0x4300 参数组内 type=1 的语义未破译。
    public struct SessionVariant: Equatable {
        public let name: String
        public let parameter4: String
        public let parameter5: String
        public init(name: String, parameter4: String = "", parameter5: String = "509.11") {
            self.name = name; self.parameter4 = parameter4; self.parameter5 = parameter5
        }
    }
    public static let baselineVariant = SessionVariant(name: "基线")
    public static func startSession(address: String, port: UInt16, deviceID: String, wifi: WiFi? = nil,
                                     variant: SessionVariant = baselineVariant) throws -> IAP2Message {
        // sendCarPlayStartSessionManual calls appendU32TLV for parameter 2.
        let portBytes = Data([0, 0, UInt8(truncatingIfNeeded: port >> 8), UInt8(truncatingIfNeeded: port)])
        var fields = [try group(0, [string(0, address)])]
        if let wifi {
            // Wireless group with single-byte channel and security fields.
            fields.append(try group(1, [string(0, wifi.ssid), string(1, wifi.password),
                IAP2Parameter(id: 2, value: Data([wifi.channel])), string(3, address),
                IAP2Parameter(id: 4, value: Data([wifi.password.isEmpty ? 0 : 2]))]))
        }
        fields += [IAP2Parameter(id: 2, value: portBytes), string(3, deviceID),
                   string(4, variant.parameter4), string(5, variant.parameter5)]
        return IAP2Message(id: 0x4301, parameters: fields)
    }
}
