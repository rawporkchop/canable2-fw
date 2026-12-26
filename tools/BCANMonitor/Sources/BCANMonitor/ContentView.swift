import SwiftUI

struct ContentView: View {
    @EnvironmentObject var model: MonitorModel

    var body: some View {
        VStack(spacing: 0) {
            ConnectionBar()
            Divider()
            HStack(alignment: .top, spacing: 16) {
                VStack(spacing: 16) {
                    PowerCard()
                    SecurityCard()
                }
                .frame(width: 270)
                DoorsCard()
                    .frame(minWidth: 280)
                EventLogCard()
                    .frame(minWidth: 260)
            }
            .padding(16)
            Divider()
            DetailsSection()
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
        }
    }
}

// MARK: - Connection

struct ConnectionBar: View {
    @EnvironmentObject var model: MonitorModel

    var body: some View {
        HStack(spacing: 12) {
            Picker("Port", selection: $model.selectedPort) {
                if model.ports.isEmpty { Text("No /dev/cu.usbmodem* found").tag("") }
                ForEach(model.ports, id: \.self) { Text($0).tag($0) }
            }
            .frame(width: 330)
            .disabled(model.phase == .connecting || model.phase == .listening)

            Button { model.refreshPorts() } label: { Image(systemName: "arrow.clockwise") }
                .help("Rescan serial ports")
                .disabled(model.phase == .connecting || model.phase == .listening)

            Toggle("Allow non-RO build", isOn: $model.allowNonRO)
                .toggleStyle(.checkbox)
                .help("Accept the normal silentfix build. Silent mode is still required and verified.")
                .disabled(model.phase == .connecting || model.phase == .listening)

            if model.phase == .connecting || model.phase == .listening {
                Button("Disconnect") { model.disconnect() }
            } else {
                Button("Connect") { model.connect() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.selectedPort.isEmpty)
            }

            Spacer()

            if model.phase == .listening {
                Text(String(format: "%.0f frames/s", model.framesPerSecond))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }
            StatusPill()
        }
        .padding(12)
    }
}

struct StatusPill: View {
    @EnvironmentObject var model: MonitorModel

    var color: Color {
        switch model.phase {
        case .idle: return .gray
        case .connecting: return .yellow
        case .listening: return .green
        case .failed: return .red
        }
    }

    var body: some View {
        HStack(spacing: 6) {
            Circle().fill(color).frame(width: 10, height: 10)
            Text(model.statusText).lineLimit(2)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(color.opacity(0.15), in: Capsule())
        .frame(maxWidth: 420, alignment: .trailing)
    }
}

// MARK: - Cards

struct Card<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(.headline).foregroundStyle(.secondary)
            content
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
    }
}

struct Indicator: View {
    let label: String
    let on: Bool?

    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(on == nil ? Color.gray.opacity(0.3) : (on! ? Color.green : Color.gray.opacity(0.5)))
                .frame(width: 12, height: 12)
            Text(label).font(.callout)
        }
    }
}

struct PowerCard: View {
    @EnvironmentObject var model: MonitorModel

    var modeColor: Color {
        switch model.car.powerMode {
        case .none: return .secondary
        case .off: return .secondary
        case .acc: return .blue
        case .on: return .orange
        case .cranking: return .purple
        case .running: return .green
        case .other: return .red
        }
    }

    var body: some View {
        Card(title: "Power") {
            Text(model.car.powerMode?.label ?? "—")
                .font(.system(size: 26, weight: .bold, design: .rounded))
                .foregroundStyle(modeColor)
            HStack(spacing: 14) {
                Indicator(label: "ACC", on: model.car.powerMode?.accessoryOn)
                Indicator(label: "IGN", on: model.car.powerMode?.ignitionOn)
                Indicator(label: "Engine", on: model.car.rpm.map { $0 > 0 })
            }
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                Text(model.car.rpm.map { "\($0)" } ?? "—")
                    .font(.system(size: 34, weight: .semibold, design: .rounded))
                    .monospacedDigit()
                Text("rpm").foregroundStyle(.secondary)
            }
            if let ign = model.car.ignitionBit, let mode = model.car.powerMode, ign != mode.ignitionOn {
                Label("Ignition bit (\(ign ? "on" : "off")) disagrees with power mode", systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        }
    }
}

struct SecurityCard: View {
    @EnvironmentObject var model: MonitorModel

    var body: some View {
        Card(title: "Security & fob") {
            HStack {
                Image(systemName: model.car.security == 0x40 ? "shield.lefthalf.filled" : "shield")
                Text(model.car.securityLabel).font(.title3.weight(.semibold))
            }
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                if let fob = model.car.lastFob {
                    Text("Last fob: \(CarState.fobLabel(fob.code)), \(Int(ctx.date.timeIntervalSince(fob.at)))s ago")
                        .font(.callout)
                } else {
                    Text("Last fob: —").font(.callout).foregroundStyle(.secondary)
                }
            }
        }
    }
}

struct DoorTile: View {
    let door: Door
    let open: Bool?
    let unlocked: Bool?

    var body: some View {
        VStack(spacing: 8) {
            Text(door.rawValue).font(.headline)
            Text(open == nil ? "—" : (open! ? "OPEN" : "Closed"))
                .font(.title2.weight(.bold))
                .foregroundStyle(open == true ? Color.orange : Color.primary)
            HStack(spacing: 4) {
                Image(systemName: unlocked == nil ? "questionmark.circle" : (unlocked! ? "lock.open.fill" : "lock.fill"))
                Text(unlocked == nil ? "—" : (unlocked! ? "Unlocked" : "Locked"))
            }
            .foregroundStyle(unlocked == true ? Color.red : (unlocked == false ? Color.green : Color.secondary))
        }
        .frame(maxWidth: .infinity, minHeight: 110)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(open == true ? Color.orange.opacity(0.18) : Color.gray.opacity(0.08))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(open == true ? Color.orange : Color.gray.opacity(0.3), lineWidth: open == true ? 2 : 1)
        )
    }
}

struct DoorsCard: View {
    @EnvironmentObject var model: MonitorModel

    func tile(_ d: Door) -> some View {
        DoorTile(door: d, open: model.car.doorOpen[d], unlocked: model.car.doorUnlocked[d])
    }

    var body: some View {
        Card(title: "Doors (top view)") {
            VStack(spacing: 10) {
                Label("FRONT", systemImage: "chevron.up").font(.caption).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                HStack(spacing: 10) { tile(.driver); tile(.passenger) }
                HStack(spacing: 10) { tile(.rearLeft); tile(.rearRight) }
                Text("REAR").font(.caption).foregroundStyle(.secondary).frame(maxWidth: .infinity)
            }
            .padding(10)
            .background(RoundedRectangle(cornerRadius: 28).stroke(Color.gray.opacity(0.4), lineWidth: 2))
        }
    }
}

struct EventLogCard: View {
    @EnvironmentObject var model: MonitorModel

    var body: some View {
        Card(title: "Events (newest first)") {
            if model.events.isEmpty {
                Text("Decoded changes appear here.").foregroundStyle(.secondary).font(.callout)
            }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 3) {
                    ForEach(model.events) { e in
                        HStack(alignment: .firstTextBaseline) {
                            Text(String(format: "%8.3f", e.t)).monospacedDigit().foregroundStyle(.secondary)
                            Text(e.text)
                        }
                        .font(.system(.callout, design: .monospaced))
                    }
                }
            }
            .frame(maxHeight: .infinity)
        }
    }
}

// MARK: - Details

struct DetailsSection: View {
    @EnvironmentObject var model: MonitorModel
    @State private var showRaw = true
    @State private var showSteps = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                HStack(spacing: 16) {
                    if let s = model.lastStatusLine.isEmpty ? nil : model.lastStatusLine {
                        Text(s).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                    }
                    if model.phase == .listening {
                        if let last = model.car.lastFrameAt, ctx.date.timeIntervalSince(last) < 2 {
                            EmptyView()
                        } else {
                            Label("No frames for 2 s: bus asleep?", systemImage: "moon.zzz")
                                .font(.caption).foregroundStyle(.orange)
                        }
                    }
                }
            }
            DisclosureGroup("Raw signals", isExpanded: $showRaw) {
                TimelineView(.periodic(from: .now, by: 1)) { ctx in
                    Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 2) {
                        ForEach(SignalID.all, id: \.0) { id, name in
                            GridRow {
                                Text(String(format: "0x%08X", id))
                                Text(name).foregroundStyle(.secondary)
                                Text(model.car.raw[id]?.hex ?? "—")
                                Text(model.car.raw[id].map { String(format: "%.1fs ago", ctx.date.timeIntervalSince($0.lastSeen)) } ?? "")
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .font(.system(.caption, design: .monospaced))
                }
            }
            DisclosureGroup("Connection checks", isExpanded: $showSteps) {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(Array(model.steps.enumerated()), id: \.offset) { _, s in
                        Text("✓ " + s).font(.system(.caption, design: .monospaced))
                    }
                }
            }
        }
    }
}
