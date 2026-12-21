import AppKit
import Combine
import SwiftUI
import WebKit

@MainActor
final class MailAppModel: ObservableObject {
    enum Screen {
        case setup
        case starting
        case ready
        case failed(String)
    }

    static weak var current: MailAppModel?

    @Published var screen: Screen
    @Published var mailboxName = ""
    @Published var password = ""

    let dataDirectory: URL
    private var serviceHandle: UInt?

    init() {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        dataDirectory = support.appendingPathComponent("Vesper Mail", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: dataDirectory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let configured = FileManager.default.fileExists(
            atPath: dataDirectory.appendingPathComponent("server.conf").path
        )
        screen = configured ? .starting : .setup
        Self.current = self
        if case .starting = screen { startService() }
    }

    func completeSetup() {
        guard !mailboxName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              (12...128).contains(password.utf8.count) else {
            screen = .failed(NSLocalizedString("password_validation", comment: ""))
            return
        }
        screen = .starting
        let path = dataDirectory.path
        let mailboxName = mailboxName
        let password = password
        self.password = ""
        Task {
            let result = await Task.detached {
                createLocalMailbox(dataPath: path, mailboxName: mailboxName, password: password)
            }.value
            if result == 0 { startService() }
            else { screen = .failed(NSLocalizedString("setup_failed", comment: "")) }
        }
    }

    func startService() {
        guard serviceHandle == nil else { return }
        screen = .starting
        let path = dataDirectory.path
        Task {
            let handle = await Task.detached { startLocalService(dataPath: path) }.value
            guard let handle else {
                screen = .failed(NSLocalizedString("service_failed", comment: ""))
                return
            }
            serviceHandle = handle
            await waitForWebService()
        }
    }

    func stopService() {
        if let serviceHandle {
            stopLocalService(handle: serviceHandle)
            self.serviceHandle = nil
        }
    }

    private func waitForWebService() async {
        let url = URL(string: "http://127.0.0.1:8080")!
        for _ in 0..<120 {
            if (try? await URLSession.shared.data(from: url)) != nil {
                screen = .ready
                return
            }
            try? await Task.sleep(for: .milliseconds(250))
        }
        screen = .failed(NSLocalizedString("service_timeout", comment: ""))
    }
}

final class MailAppDelegate: NSObject, NSApplicationDelegate {
    func applicationWillTerminate(_ notification: Notification) {
        MailAppModel.current?.stopService()
    }
}

@main
struct VesperMailApp: App {
    @NSApplicationDelegateAdaptor(MailAppDelegate.self) private var appDelegate
    @StateObject private var model = MailAppModel()

    var body: some Scene {
        WindowGroup("Vesper Mail") {
            Group {
                switch model.screen {
                case .setup:
                    SetupView(model: model)
                case .starting:
                    ProgressView("Starting Vesper Mail…")
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                case .ready:
                    MailWebView()
                case .failed(let message):
                    FailureView(message: message, retry: model.startService)
                }
            }
            .frame(minWidth: 980, minHeight: 680)
        }
        .windowResizability(.contentSize)
    }
}

struct SetupView: View {
    @ObservedObject var model: MailAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Vesper Mail").font(.system(size: 30, weight: .semibold))
            Text("Your address will look like name@vesper.test. It works only on this device; this preview does not use a public domain.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Form {
                HStack(spacing: 0) {
                    TextField("Mailbox name", text: $model.mailboxName)
                        .autocorrectionDisabled()
                    Text("@vesper.test").foregroundStyle(.secondary)
                }
                SecureField("Password (at least 12 characters)", text: $model.password)
                Text("Use at least 12 characters. Numbers are allowed; avoid obvious sequences. This same password opens your mailbox and protects your encryption keys. It cannot be reset.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if case .failed(let message) = model.screen {
                Text(message).foregroundStyle(.red).textSelection(.enabled)
            }
            HStack {
                Spacer()
                Button("Get started") { model.completeSetup() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(model.password.utf8.count < 12 || model.mailboxName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(32)
        .frame(width: 520)
    }
}

struct FailureView: View {
    let message: String
    let retry: () -> Void

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "exclamationmark.triangle").font(.largeTitle)
            Text("Vesper Mail could not start").font(.title2.weight(.semibold))
            Text(message).foregroundStyle(.secondary).textSelection(.enabled)
            Button("Try again", action: retry)
        }
        .padding(36)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct MailWebView: NSViewRepresentable {
    func makeNSView(context: Context) -> WKWebView {
        let view = WKWebView(frame: .zero)
        view.load(URLRequest(url: URL(string: "http://127.0.0.1:8080")!))
        return view
    }

    func updateNSView(_ view: WKWebView, context: Context) {}
}
