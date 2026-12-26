import Foundation
import SwiftUI

struct LogEvent: Identifiable {
    let id = UUID()
    let t: TimeInterval   // seconds since connect
    let text: String
}

enum Phase: Equatable {
    case idle, connecting, listening, failed
}

/// UI model. Only touched on the main thread.
final class MonitorModel: ObservableObject {
    @Published var ports: [String] = []
    @Published var selectedPort = ""
    @Published var allowNonRO = false
    @Published var phase: Phase = .idle
    @Published var statusText = "Not connected"
    @Published var firmware = ""
    @Published var lastStatusLine = ""
    @Published var car = CarState()
    @Published var events: [LogEvent] = []
    @Published var framesPerSecond: Double = 0
    @Published var steps: [String] = []

    private var session: Session?

    init() { refreshPorts() }

    func refreshPorts() {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: "/dev")) ?? []
        ports = names.filter { $0.hasPrefix("cu.usbmodem") }.sorted().map { "/dev/" + $0 }
        if !ports.contains(selectedPort) { selectedPort = ports.first ?? "" }
    }

    func connect() {
        guard session == nil, !selectedPort.isEmpty else { return }
        car = CarState()
        events = []
        steps = []
        firmware = ""
        lastStatusLine = ""
        framesPerSecond = 0
        phase = .connecting
        statusText = "Connecting…"
        let s = Session(path: selectedPort, allowNonRO: allowNonRO, model: self)
        session = s
        s.start()
    }

    func disconnect() { session?.stop() }

    /// Called on app quit: stop and give the session a moment to send C.
    func shutdown() {
        guard let s = session else { return }
        s.stop()
        s.waitUntilFinished(timeout: 1.0)
    }

    // Callbacks from the session thread (already hopped to main).
    func sessionStep(_ text: String) { steps.append(text) }

    func sessionListening(firmware: String, status: String) {
        self.firmware = firmware
        lastStatusLine = status
        phase = .listening
        statusText = "Listening (silent, read-only verified)"
    }

    func sessionUpdate(car: CarState, events newEvents: [LogEvent], fps: Double?, status: String?) {
        self.car = car
        if !newEvents.isEmpty {
            events.insert(contentsOf: newEvents.reversed(), at: 0)
            if events.count > 500 { events.removeLast(events.count - 500) }
        }
        if let fps { framesPerSecond = fps }
        if let status { lastStatusLine = status }
    }

    func sessionEnded(error: String?) {
        session = nil
        if let error {
            phase = .failed
            statusText = error
        } else {
            phase = .idle
            statusText = "Disconnected (channel closed)"
        }
    }
}

/// Owns the serial port on a dedicated thread.
final class Session {
    private let path: String
    private let allowNonRO: Bool
    private weak var model: MonitorModel?
    private let lock = NSLock()
    private var stopFlag = false
    private let finished = DispatchSemaphore(value: 0)

    init(path: String, allowNonRO: Bool, model: MonitorModel) {
        self.path = path
        self.allowNonRO = allowNonRO
        self.model = model
    }

    func start() {
        let t = Thread { [self] in run() }
        t.name = "slcan-session"
        t.start()
    }

    func stop() { lock.lock(); stopFlag = true; lock.unlock() }

    func waitUntilFinished(timeout: TimeInterval) { _ = finished.wait(timeout: .now() + timeout) }

    private var shouldStop: Bool { lock.lock(); defer { lock.unlock() }; return stopFlag }

    private func onMain(_ body: @escaping (MonitorModel) -> Void) {
        DispatchQueue.main.async { [weak model] in if let model { body(model) } }
    }

    private func step(_ s: String) { onMain { $0.sessionStep(s) } }

    /// Problem with a status reply, or nil if it is safe.
    private func statusProblem(_ st: [String: String]?, needOpen: Bool) -> String? {
        guard let st else { return "no valid '?' status reply (stock firmware?)" }
        if st["MODE"] != "SILENT" { return "MODE=\(st["MODE"] ?? "?") (expected SILENT)" }
        if !allowNonRO && st["RO"] != "1" { return "RO=\(st["RO"] ?? "?") (expected 1: read-only build)" }
        if needOpen {
            if st["BUS"] != "OPEN" { return "BUS=\(st["BUS"] ?? "?") (expected OPEN)" }
            if st["HW"] != "MON" { return "HW=\(st["HW"] ?? "?") (expected MON: controller not in bus-monitoring mode)" }
        }
        return nil
    }

    private func run() {
        var link: SlcanLink?
        var errorText: String?
        do {
            step("Opening \(path)")
            let port = try SerialPort(path: path)
            let l = SlcanLink(port: port)
            link = l

            // Let the CDC link settle and drop anything left over.
            usleep(300_000)
            try l.pump(timeoutMs: 100)
            l.discardReplies()

            // 1. Close (always OK) and identify the firmware.
            _ = try l.command("C")
            guard case .line(let fw) = try l.command("V"), fw.contains("silentfix") else {
                throw LinkError.unsafe("Not the silentfix firmware: stock firmware cannot do silent mode. Refusing.")
            }
            step("Firmware: \(fw)")

            // 2. Silent mode and 125 kbit/s, each confirmed with \r.
            for (cmd, what) in [("M1", "silent / bus-monitoring mode"), ("S4", "125 kbit/s")] {
                let r = try l.command(cmd)
                guard r == .ack else { throw LinkError.unsafe("\(cmd) was not confirmed (reply \(r))") }
                step("\(cmd) confirmed: \(what)")
            }

            // 3. Verify before opening.
            guard case .line(let pre) = try l.command("?") else { throw LinkError.unsafe("No '?' status reply") }
            if let p = statusProblem(parseStatus(pre), needOpen: false) { throw LinkError.unsafe("Pre-open check failed: \(p)") }
            if parseStatus(pre)?["BITRATE"] != "S4" { throw LinkError.unsafe("Pre-open check failed: bitrate is not S4") }
            step("Pre-open: \(pre)")

            // 4. Open and verify the controller really is in bus-monitoring mode.
            guard try l.command("O") == .ack else { throw LinkError.unsafe("O was not confirmed") }
            guard case .line(let post) = try l.command("?") else { throw LinkError.unsafe("No '?' status reply after open") }
            if let p = statusProblem(parseStatus(post), needOpen: true) { throw LinkError.unsafe("Post-open check failed: \(p)") }
            step("Post-open: \(post)")
            onMain { $0.sessionListening(firmware: fw, status: post) }

            try listen(l)
        } catch {
            errorText = "\(error)"
        }

        // Always leave the adapter closed and silent.
        if let l = link {
            try? l.send("C")
            try? l.send("M1")
        }
        let e = errorText
        onMain { $0.sessionEnded(error: e) }
        finished.signal()
    }

    private func listen(_ l: SlcanLink) throws {
        let t0 = Date()
        var car = CarState()
        var pendingEvents: [LogEvent] = []
        var dirty = false
        var frames = 0
        var lastFpsAt = Date()
        var lastPublish = Date.distantPast
        var lastPoll = Date()
        var unanswered = 0
        var latestStatus: String?

        l.onFrame = { f in
            let now = Date()
            frames += 1
            for e in car.apply(f, at: now) {
                pendingEvents.append(LogEvent(t: now.timeIntervalSince(t0), text: e))
            }
            dirty = true
        }

        while !shouldStop {
            try l.pump(timeoutMs: 20)

            // Handle status replies arriving between frames.
            while let r = l.takeReply() {
                if case .line(let s) = r, s.hasPrefix("?") {
                    if let p = statusProblem(parseStatus(s), needOpen: true) {
                        throw LinkError.unsafe("Status check failed while running: \(p). Channel closed.")
                    }
                    unanswered = 0
                    latestStatus = s
                }
            }

            let now = Date()
            if now.timeIntervalSince(lastPoll) >= 2.0 {
                if unanswered >= 3 { throw LinkError.unsafe("Adapter stopped answering status queries; cannot verify silent mode.") }
                try l.send("?")
                unanswered += 1
                lastPoll = now
            }

            var fps: Double?
            if now.timeIntervalSince(lastFpsAt) >= 1.0 {
                fps = Double(frames) / now.timeIntervalSince(lastFpsAt)
                frames = 0
                lastFpsAt = now
            }

            // Publish at most ~20 times a second.
            if fps != nil || ((dirty || latestStatus != nil) && now.timeIntervalSince(lastPublish) >= 0.05) {
                let snapshot = car, evs = pendingEvents, st = latestStatus, f = fps
                pendingEvents.removeAll()
                latestStatus = nil
                dirty = false
                lastPublish = now
                onMain { $0.sessionUpdate(car: snapshot, events: evs, fps: f, status: st) }
            }
        }
    }
}
