import SwiftUI
import AppKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    var model: MonitorModel?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Running as a plain SwiftPM executable: become a regular foreground app.
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ notification: Notification) {
        model?.shutdown()   // closes the CAN channel (C) before exiting
    }
}

@main
struct BCANMonitorApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = MonitorModel()

    var body: some Scene {
        WindowGroup("Civic B-CAN Monitor") {
            ContentView()
                .environmentObject(model)
                .frame(minWidth: 900, minHeight: 640)
                .onAppear { delegate.model = model }
        }
    }
}
