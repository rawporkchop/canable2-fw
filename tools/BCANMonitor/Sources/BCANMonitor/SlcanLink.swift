import Foundation
import Darwin

enum LinkError: Error, CustomStringConvertible {
    case open(String)
    case io(String)
    case disconnected
    case timeout(String)
    case refused(String)
    case unsafe(String)

    var description: String {
        switch self {
        case .open(let s): return "Could not open port: \(s)"
        case .io(let s): return "Serial I/O error: \(s)"
        case .disconnected: return "Adapter disconnected"
        case .timeout(let c): return "No reply to '\(c)'"
        case .refused(let c): return "Refusing to send transmit command '\(c)'"
        case .unsafe(let s): return s
        }
    }
}

/// Minimal raw POSIX serial port (USB CDC: the baud rate is ignored by the adapter).
final class SerialPort {
    private let fd: Int32

    init(path: String) throws {
        fd = Darwin.open(path, O_RDWR | O_NOCTTY | O_NONBLOCK)
        guard fd >= 0 else { throw LinkError.open(String(cString: strerror(errno))) }
        var t = termios()
        tcgetattr(fd, &t)
        cfmakeraw(&t)
        cfsetspeed(&t, speed_t(B115200))
        t.c_cflag |= tcflag_t(CLOCAL | CREAD)
        tcsetattr(fd, TCSANOW, &t)
        tcflush(fd, TCIOFLUSH)
    }

    deinit { Darwin.close(fd) }

    func write(_ text: String) throws {
        let bytes = Array(text.utf8)
        var off = 0
        while off < bytes.count {
            let n = bytes.withUnsafeBufferPointer { Darwin.write(fd, $0.baseAddress! + off, bytes.count - off) }
            if n < 0 {
                if errno == EAGAIN { usleep(1000); continue }
                throw LinkError.io(String(cString: strerror(errno)))
            }
            off += n
        }
    }

    /// Wait up to `timeoutMs` for data. Returns [] on timeout.
    func read(timeoutMs: Int32) throws -> [UInt8] {
        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let r = poll(&p, 1, timeoutMs)
        if r < 0 { if errno == EINTR { return [] }; throw LinkError.io(String(cString: strerror(errno))) }
        if r == 0 { return [] }
        if p.revents & Int16(POLLHUP | POLLERR | POLLNVAL) != 0 { throw LinkError.disconnected }
        var buf = [UInt8](repeating: 0, count: 4096)
        let n = Darwin.read(fd, &buf, buf.count)
        if n == 0 { throw LinkError.disconnected }
        if n < 0 {
            if errno == EAGAIN { return [] }
            throw LinkError.io(String(cString: strerror(errno)))
        }
        return Array(buf[0..<n])
    }
}

/// One received CAN frame.
struct CANFrame {
    let id: UInt32
    let ext: Bool
    let data: [UInt8]

    private static let fdLen: [Int: Int] = [9: 12, 10: 16, 11: 20, 12: 24, 13: 32, 14: 48, 15: 64]

    /// Parse an slcan frame line (without the trailing CR). Returns nil if it isn't a frame.
    init?(slcan line: String) {
        let c = Array(line.utf8)
        guard let k = c.first else { return nil }
        let ext: Bool, fd: Bool, rtr: Bool
        switch Character(UnicodeScalar(k)) {
        case "t": (ext, fd, rtr) = (false, false, false)
        case "T": (ext, fd, rtr) = (true, false, false)
        case "r": (ext, fd, rtr) = (false, false, true)
        case "R": (ext, fd, rtr) = (true, false, true)
        case "d", "b": (ext, fd, rtr) = (false, true, false)
        case "D", "B": (ext, fd, rtr) = (true, true, false)
        default: return nil
        }
        let idLen = ext ? 8 : 3
        guard c.count >= 2 + idLen,
              let id = UInt32(String(decoding: c[1..<(1 + idLen)], as: UTF8.self), radix: 16),
              let dlc = Int(String(UnicodeScalar(c[1 + idLen])), radix: 16)
        else { return nil }
        let n = rtr ? 0 : (fd ? (CANFrame.fdLen[dlc] ?? dlc) : min(dlc, 8))
        let start = 2 + idLen
        guard c.count >= start + 2 * n else { return nil }
        var d = [UInt8]()
        d.reserveCapacity(n)
        for j in 0..<n {
            let s = start + 2 * j
            guard let b = UInt8(String(decoding: c[s..<(s + 2)], as: UTF8.self), radix: 16) else { return nil }
            d.append(b)
        }
        self.id = id
        self.ext = ext
        self.data = d
    }

    var hex: String { data.map { String(format: "%02X", $0) }.joined(separator: " ") }
}

/// A reply from the firmware that isn't a CAN frame.
enum Reply: Equatable {
    case ack            // "\r"
    case nak            // "\a"
    case line(String)   // e.g. V or ? reply, without the CR
}

/// slcan protocol layer. Not thread-safe: use from one thread only.
/// It is impossible to send a transmit command through this class.
final class SlcanLink {
    private let port: SerialPort
    private var buf: [UInt8] = []
    private(set) var pending: [Reply] = []
    var onFrame: (CANFrame) -> Void = { _ in }

    private static let transmitCommands: Set<Character> = ["t", "T", "r", "R", "d", "D", "b", "B"]

    init(port: SerialPort) { self.port = port }

    func send(_ cmd: String) throws {
        if let c = cmd.first, SlcanLink.transmitCommands.contains(c) {
            throw LinkError.refused(cmd)
        }
        try port.write(cmd + "\r")
    }

    /// Read whatever arrives within `timeoutMs`, dispatch frames, queue replies.
    func pump(timeoutMs: Int32) throws {
        for b in try port.read(timeoutMs: timeoutMs) {
            switch b {
            case 0x07:
                pending.append(.nak)
            case 0x0D:
                if buf.isEmpty {
                    pending.append(.ack)
                } else {
                    let line = String(decoding: buf, as: UTF8.self)
                    buf.removeAll(keepingCapacity: true)
                    if let f = CANFrame(slcan: line) { onFrame(f) } else { pending.append(.line(line)) }
                }
            default:
                buf.append(b)
                if buf.count > 256 { buf.removeAll(keepingCapacity: true) }
            }
        }
    }

    func takeReply() -> Reply? { pending.isEmpty ? nil : pending.removeFirst() }

    func discardReplies() { pending.removeAll() }

    /// Send a command and wait for the next reply (frames keep being dispatched meanwhile).
    func command(_ cmd: String, timeout: TimeInterval = 1.0) throws -> Reply {
        discardReplies()
        try send(cmd)
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if let r = takeReply() { return r }
            try pump(timeoutMs: 20)
        }
        throw LinkError.timeout(cmd)
    }
}

/// Parse "?MODE=SILENT BUS=OPEN ..." into a dictionary.
func parseStatus(_ line: String) -> [String: String]? {
    guard line.hasPrefix("?") else { return nil }
    var out: [String: String] = [:]
    for part in line.dropFirst().split(separator: " ") {
        let kv = part.split(separator: "=", maxSplits: 1)
        if kv.count == 2 { out[String(kv[0])] = String(kv[1]) }
    }
    return out
}
