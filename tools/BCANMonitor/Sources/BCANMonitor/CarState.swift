import Foundation

// Signal map: 2026 Honda Civic Si body CAN (B-CAN), 125 kbit/s, 29-bit IDs.
// Source: docs/civic_si_2026_bcan.md (sessions S1-S14). Parked/idle only.
enum SignalID {
    static let powerMode:   UInt32 = 0x0EF88318  // byte3: 00 OFF, 07 ACC, 08 ON, 0A crank, 09 run
    static let ignition:    UInt32 = 0x12F89018  // byte3 bit2
    static let rpm:         UInt32 = 0x12F85050  // bytes1-2 BE, rpm
    static let doorsLeft:   UInt32 = 0x12F83018  // byte0: 0x80 driver, 0x20 rear-left
    static let doorsRight:  UInt32 = 0x12F84018  // byte0: 0x40 passenger, 0x10 rear-right
    static let lockDriver:  UInt32 = 0x12F83130  // byte0: 0x04 locked, 0x08 unlocked
    static let lockPass:    UInt32 = 0x12F83230  // byte0: 0x00 locked, 0x08 unlocked
    static let lockRL:      UInt32 = 0x12F84118  // byte0: 0x00 locked, 0x80 unlocked
    static let lockRR:      UInt32 = 0x12F84218  // byte0: 0x00 locked, 0x80 unlocked
    static let security:    UInt32 = 0x12F81018  // byte1: 00 disarmed, 80 arming, 40 armed
    static let fobCommand:  UInt32 = 0x0EF81218  // byte0: 04 unlock driver, 02 unlock all, 01 lock

    static let all: [(UInt32, String)] = [
        (powerMode, "Power mode"), (ignition, "Ignition"), (rpm, "Engine RPM"),
        (doorsLeft, "Doors (left)"), (doorsRight, "Doors (right)"),
        (lockDriver, "Lock: driver"), (lockPass, "Lock: passenger"),
        (lockRL, "Lock: rear left"), (lockRR, "Lock: rear right"),
        (security, "Security"), (fobCommand, "Fob command"),
    ]
}

enum Door: String, CaseIterable, Identifiable {
    case driver = "Driver"
    case passenger = "Passenger"
    case rearLeft = "Rear left"
    case rearRight = "Rear right"
    var id: String { rawValue }
}

enum PowerMode: Equatable {
    case off, acc, on, cranking, running, other(UInt8)

    init(_ v: UInt8) {
        switch v {
        case 0x00: self = .off
        case 0x07: self = .acc
        case 0x08: self = .on
        case 0x0A: self = .cranking
        case 0x09: self = .running
        default: self = .other(v)
        }
    }

    var label: String {
        switch self {
        case .off: return "OFF"
        case .acc: return "ACC"
        case .on: return "ON"
        case .cranking: return "CRANKING"
        case .running: return "ENGINE RUNNING"
        case .other(let v): return String(format: "UNKNOWN (0x%02X)", v)
        }
    }

    var accessoryOn: Bool { self == .acc || self == .on || self == .running }
    var ignitionOn: Bool { self == .on || self == .cranking || self == .running }
}

struct RawSignal {
    var hex: String
    var lastSeen: Date
}

struct CarState {
    var powerMode: PowerMode?
    var ignitionBit: Bool?
    var rpm: Int?
    var doorOpen: [Door: Bool] = [:]
    var doorUnlocked: [Door: Bool] = [:]
    var security: UInt8?
    var lastFob: (code: UInt8, at: Date)?
    var raw: [UInt32: RawSignal] = [:]
    var lastFrameAt: Date?

    var securityLabel: String {
        guard let s = security else { return "—" }
        switch s {
        case 0x00: return "Disarmed"
        case 0x80: return "Arming"
        case 0x40: return "Armed"
        default: return String(format: "Unknown (0x%02X)", s)
        }
    }

    static func fobLabel(_ code: UInt8) -> String {
        switch code {
        case 0x04: return "Unlock (driver)"
        case 0x02: return "Unlock (all doors)"
        case 0x01: return "Lock"
        default: return String(format: "Unknown (0x%02X)", code)
        }
    }

    /// Apply one frame. Returns human-readable descriptions of any decoded changes.
    mutating func apply(_ f: CANFrame, at now: Date) -> [String] {
        lastFrameAt = now
        guard f.ext else { return [] }
        var events: [String] = []
        let d = f.data

        func update<T: Equatable>(_ old: inout T?, _ new: T, _ describe: (T) -> String) {
            if old != new {
                events.append(describe(new))
                old = new
            }
        }

        switch f.id {
        case SignalID.powerMode where d.count > 3:
            update(&powerMode, PowerMode(d[3])) { "Power mode → \($0.label)" }
        case SignalID.ignition where d.count > 3:
            update(&ignitionBit, d[3] & 0x04 != 0) { "Ignition bit → \($0 ? "on" : "off")" }
        case SignalID.rpm where d.count > 2:
            let v = Int(d[1]) << 8 | Int(d[2])
            let wasTurning = (rpm ?? 0) > 0
            rpm = v
            if (v > 0) != wasTurning { events.append(v > 0 ? "Engine turning (\(v) rpm)" : "Engine stopped") }
        case SignalID.doorsLeft where d.count > 0:
            setDoor(.driver, open: d[0] & 0x80 != 0, &events)
            setDoor(.rearLeft, open: d[0] & 0x20 != 0, &events)
        case SignalID.doorsRight where d.count > 0:
            setDoor(.passenger, open: d[0] & 0x40 != 0, &events)
            setDoor(.rearRight, open: d[0] & 0x10 != 0, &events)
        case SignalID.lockDriver where d.count > 0:
            setLock(.driver, unlocked: d[0] & 0x08 != 0, &events)
        case SignalID.lockPass where d.count > 0:
            setLock(.passenger, unlocked: d[0] & 0x08 != 0, &events)
        case SignalID.lockRL where d.count > 0:
            setLock(.rearLeft, unlocked: d[0] & 0x80 != 0, &events)
        case SignalID.lockRR where d.count > 0:
            setLock(.rearRight, unlocked: d[0] & 0x80 != 0, &events)
        case SignalID.security where d.count > 1:
            let old = security
            security = d[1]
            if old != d[1] { events.append("Security → \(securityLabel)") }
        case SignalID.fobCommand where d.count > 0:
            lastFob = (d[0], now)
            events.append("Fob: \(CarState.fobLabel(d[0]))")
        default:
            return []
        }
        raw[f.id] = RawSignal(hex: f.hex, lastSeen: now)
        return events
    }

    private mutating func setDoor(_ door: Door, open: Bool, _ events: inout [String]) {
        if doorOpen[door] != open {
            if doorOpen[door] != nil || open { events.append("\(door.rawValue) door \(open ? "opened" : "closed")") }
            doorOpen[door] = open
        }
    }

    private mutating func setLock(_ door: Door, unlocked: Bool, _ events: inout [String]) {
        if doorUnlocked[door] != unlocked {
            events.append("\(door.rawValue) door \(unlocked ? "unlocked" : "locked")")
            doorUnlocked[door] = unlocked
        }
    }
}
