import SwiftUI
import WebKit

@MainActor
final class IOSMailModel: ObservableObject {
    enum Screen {
        case setup
        case starting
        case ready
        case failed(String)
    }

    @Published var screen: Screen
    @Published var mailboxName = ""
    @Published var password = ""

    private let dataDirectory: URL
    private var serviceHandle: UInt?
    private var activation = 0
    private var sceneIsActive = false

    init() {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        dataDirectory = support.appendingPathComponent("Vesper Mail", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: dataDirectory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        screen = FileManager.default.fileExists(
            atPath: dataDirectory.appendingPathComponent("server.conf").path
        ) ? .starting : .setup
    }

    func setSceneActive(_ active: Bool) {
        sceneIsActive = active
        activation &+= 1
        if active {
            startService()
        } else {
            stopService()
        }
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
            if result == 0 {
                if sceneIsActive { startService() }
            } else {
                screen = .failed(NSLocalizedString("setup_failed", comment: ""))
            }
        }
    }

    private func startService() {
        guard serviceHandle == nil else { return }
        let generation = activation
        let path = dataDirectory.path
        screen = .starting
        Task {
            let handle = await Task.detached { startLocalService(dataPath: path) }.value
            guard let handle else {
                if sceneIsActive && generation == activation {
                    screen = .failed(NSLocalizedString("service_failed", comment: ""))
                }
                return
            }
            guard sceneIsActive && generation == activation else {
                stopLocalService(handle: handle)
                return
            }
            serviceHandle = handle
            let url = URL(string: "http://127.0.0.1:8080")!
            for _ in 0..<120 {
                guard sceneIsActive && generation == activation else { return }
                if (try? await URLSession.shared.data(from: url)) != nil {
                    screen = .ready
                    return
                }
                try? await Task.sleep(for: .milliseconds(250))
            }
            screen = .failed(NSLocalizedString("service_timeout", comment: ""))
        }
    }

    private func stopService() {
        if let serviceHandle {
            stopLocalService(handle: serviceHandle)
            self.serviceHandle = nil
        }
    }
}

@main
struct VesperMailMobileApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var model = IOSMailModel()

    var body: some Scene {
        WindowGroup {
            Group {
                switch model.screen {
                case .setup:
                    IOSSetupView(model: model)
                case .starting:
                    ProgressView("Starting Vesper Mail…")
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                case .ready:
                    MobileMailWebView()
                        .ignoresSafeArea(edges: .bottom)
                case .failed(let message):
                    VStack(spacing: 16) {
                        Image(systemName: "exclamationmark.triangle").font(.largeTitle)
                        Text("Vesper Mail could not start").font(.title2.weight(.semibold))
                        Text(message).foregroundStyle(.secondary).multilineTextAlignment(.center)
                        Button("Try again") { model.setSceneActive(true) }
                    }
                    .padding(28)
                }
            }
            .onAppear { model.setSceneActive(scenePhase == .active) }
            .onChange(of: scenePhase) { _, phase in
                model.setSceneActive(phase == .active)
            }
        }
    }
}

struct IOSSetupView: View {
    @ObservedObject var model: IOSMailModel

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("Your address will look like name@vesper.test. It works only on this device; this preview does not use a public domain.")
                        .foregroundStyle(.secondary)
                }
                Section("Mailbox") {
                    HStack(spacing: 0) {
                    TextField("Mailbox name", text: $model.mailboxName)
                            .textContentType(.username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.asciiCapable)
                        Text("@vesper.test").foregroundStyle(.secondary)
                    }
                    Text("Your mailbox is only available on this device.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    SecureField("Password (at least 12 characters)", text: $model.password)
                        .textContentType(.newPassword)
                    Text("Use at least 12 characters. Numbers are allowed; avoid obvious sequences. This same password opens your mailbox and protects your encryption keys. It cannot be reset.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                if case .failed(let message) = model.screen {
                    Text(message).foregroundStyle(.red).textSelection(.enabled)
                }
                Button("Get started") { model.completeSetup() }
                    .disabled(model.password.utf8.count < 12 || model.mailboxName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            .navigationTitle("Vesper Mail")
        }
    }
}

struct MobileMailWebView: UIViewRepresentable {
    func makeUIView(context: Context) -> WKWebView {
        let view = WKWebView(frame: .zero)
        view.load(URLRequest(url: URL(string: "http://127.0.0.1:8080")!))
        return view
    }

    func updateUIView(_ view: WKWebView, context: Context) {}
}
