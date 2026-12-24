import AVFoundation
import SwiftUI
import ZeroEnclaveCore

#if ZE_LINK

extension ServerFailure {
    var message: String {
        switch self {
        case .Unavailable: String(localized: "The server cannot be reached.")
        case .Refused, .NotACode: String(localized: "This code is not valid.")
        case .NotAnAddress: String(localized: "This address is not valid.")
        case .Busy: String(localized: "Too many attempts. Try again later.")
        case .NoSpace: String(localized: "The server is full")
        case .WrongPassword: String(localized: "Wrong master password.")
        case .VaultThere: String(localized: "There is already a vault on the server")
        case .NoVault: String(localized: "There is no vault on the server.")
        case .Failed: String(localized: "Something went wrong.")
        }
    }
}

/// What is known about the scanned server. Every line shown for it is what really happened.
enum ServerCheck: Equatable {
    case connecting([String])
    case passed(ServerFacts)

    /// Long enough to read every line.
    static let showTime: Duration = .milliseconds(5200)
    fileprivate static let lineTime: Duration = .milliseconds(480)

    var isEmptyServer: Bool {
        if case .passed(let facts) = self { return !facts.hasVault }
        return false
    }
}

struct ServerFacts: Equatable {
    /// In the order they were tried.
    let addresses: [String]
    /// The one that answered.
    let address: String
    let version: String
    let milliseconds: Int
    let hasVault: Bool
    /// Fingerprint of this device.
    let device: String
}

extension AnyTransition {
    /// The next step grows in gently instead of cutting over.
    static var growing: AnyTransition {
        .asymmetric(
            insertion: .scale(scale: 0.92).combined(with: .opacity),
            removal: .scale(scale: 1.04).combined(with: .opacity))
    }
}

extension Animation {
    static let growing = Animation.spring(duration: 0.55, bounce: 0.12)
}

/// The short check after the scan, as a little console. Technical status lines stay English in
/// every language.
private struct ServerCheckView: View {
    let check: ServerCheck

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var shown = 1
    @State private var pulsing = false
    @State private var cursor = true

    private struct Line {
        let text: String
        var value = ""
        var ok = true
    }

    private static func host(_ address: String) -> String {
        address.replacing("https://", with: "")
    }

    private var facts: ServerFacts? {
        if case .passed(let facts) = check { return facts }
        return nil
    }

    private var lines: [Line] {
        guard let facts else {
            guard case .connecting(let addresses) = check else { return [] }
            return [Line(text: "connecting \(Self.host(addresses.first ?? ""))", value: "…")]
        }
        // Addresses before the one that answered did not.
        var out = facts.addresses.prefix { $0 != facts.address }
            .map { Line(text: "connecting \(Self.host($0))", value: "no answer", ok: false) }
        out += [
            Line(text: "connecting \(Self.host(facts.address))", value: "ok"),
            Line(text: "tls certificate", value: "trusted"),
            Line(text: "handshake", value: "\(facts.milliseconds) ms"),
            Line(text: "server key", value: "verified"),
            Line(text: "device paired", value: facts.device),
            Line(text: "enclave link server", value: facts.version),
            Line(text: "vault", value: facts.hasVault ? "found" : "ready"),
        ]
        return out
    }

    private var done: Bool { facts != nil && shown >= lines.count }
    private var progress: Double {
        guard facts != nil else { return 0.08 }
        return max(0.08, Double(shown) / Double(lines.count))
    }

    var body: some View {
        VStack(spacing: 24) {
            emblem
            VStack(alignment: .leading, spacing: 14) {
                console
                bar
            }
            .padding(18)
            .background(Color(white: 0.09), in: .rect(cornerRadius: 22))
            .overlay { RoundedRectangle(cornerRadius: 22).strokeBorder(.white.opacity(0.08)) }
            .environment(\.colorScheme, .dark)
        }
        .frame(maxWidth: 400)
        .sensoryFeedback(.impact(weight: .light), trigger: shown)
        .sensoryFeedback(.success, trigger: done) { _, new in new }
        .task {
            guard !reduceMotion else { return }
            withAnimation(.easeOut(duration: 1.6).repeatForever(autoreverses: false)) { pulsing = true }
            withAnimation(.easeInOut(duration: 0.5).repeatForever()) { cursor = false }
        }
        .task(id: facts) {
            guard facts != nil else { return }
            for count in 1...lines.count {
                withAnimation(.growing) { shown = count }
                try? await Task.sleep(for: ServerCheck.lineTime)
            }
        }
    }

    private var emblem: some View {
        ZStack {
            ForEach(0..<2, id: \.self) { ring in
                Circle()
                    .stroke(Theme.mint.opacity(0.5), lineWidth: 2)
                    .scaleEffect(pulsing ? 1.5 + 0.3 * Double(ring) : 1)
                    .opacity(pulsing || done ? 0 : 0.8)
            }
            Circle().fill(Theme.mint.opacity(0.14))
            Image(systemName: done ? "checkmark" : "server.rack")
                .font(.system(size: 34, weight: .semibold))
                .foregroundStyle(Theme.mint)
                .contentTransition(.symbolEffect(.replace))
        }
        .frame(width: 92, height: 92)
        .padding(.vertical, 20)
        .accessibilityHidden(true)
    }

    private var console: some View {
        VStack(alignment: .leading, spacing: 9) {
            ForEach(Array(lines.prefix(shown).enumerated()), id: \.offset) { _, line in
                HStack(spacing: 8) {
                    Text(verbatim: "›").foregroundStyle(Theme.mint)
                    Text(verbatim: line.text)
                        .foregroundStyle(.white.opacity(0.85))
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                        .truncationMode(.middle)
                    Spacer(minLength: 8)
                    Text(verbatim: line.value)
                        .foregroundStyle(line.ok ? Theme.mint : .orange)
                        .fixedSize()
                }
                .accessibilityElement(children: .combine)
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
            if !done {
                RoundedRectangle(cornerRadius: 1)
                    .fill(Theme.mint)
                    .frame(width: 8, height: 15)
                    .opacity(cursor ? 1 : 0.15)
                    .accessibilityHidden(true)
            }
        }
        .font(.footnote.monospaced())
        // The card keeps its size while the lines come in.
        .frame(maxWidth: .infinity, minHeight: 196, alignment: .topLeading)
    }

    private var bar: some View {
        GeometryReader { proxy in
            Capsule().fill(.white.opacity(0.1))
                .overlay(alignment: .leading) {
                    Capsule()
                        .fill(LinearGradient(
                            colors: [Theme.mint.opacity(0.5), Theme.mint], startPoint: .leading, endPoint: .trailing))
                        .frame(width: proxy.size.width * progress)
                        .shadow(color: Theme.mint.opacity(0.6), radius: 6)
                        .animation(.growing, value: progress)
                }
        }
        .frame(height: 6)
        .accessibilityHidden(true)
    }
}

/// Scans the pairing code of the server's admin page or of a connected device, then shows the
/// check of the server in the same place.
struct ServerScanStep: View {
    let busy: Bool
    let message: String?
    var check: ServerCheck?
    /// Turns Enclave Link on, in the same place, once an empty server has passed.
    var activateTitle: LocalizedStringKey = "Turn on Enclave Link"
    var onActivate: (() -> Void)?
    let onCode: (ServerCode) -> Void

    /// The website has it in German and English.
    private static var guide: URL {
        let german = Bundle.main.preferredLocalizations.first?.hasPrefix("de") == true
        return URL(string: "https://zeroenclave.com/\(german ? "de" : "en")/link-server")!
    }

    @Environment(\.openURL) private var openURL
    @Environment(\.scenePhase) private var scenePhase
    @State private var camera = AVCaptureDevice.authorizationStatus(for: .video)
    /// A new scanner after a code that did not work.
    @State private var attempt = 0
    @State private var canActivate = false
    @State private var isChecked = false
    @State private var typing = false
    @Environment(\.isLowScreen) private var isLow
    @Environment(\.isTight) private var isTight

    var body: some View {
        ScrollView {
            VStack(spacing: isTight ? 12 : isLow ? 16 : 24) {
                if let check {
                    Text(isChecked ? "Connected" : "Checking server…")
                        .font(.title2.weight(.bold))
                        .contentTransition(.opacity)
                        .padding(.top, 16)
                    ServerCheckView(check: check)
                        .transition(.growing)
                    if let onActivate, canActivate {
                        activation(onActivate)
                            .transition(.growing)
                    }
                } else if typing {
                    ServerTypedEntry(busy: busy, message: message, onCode: onCode)
                        .transition(.growing)
                    Button("Scan pairing code") { typing = false }
                        .font(.subheadline)
                        .disabled(busy)
                } else {
                    FlowHeader(
                        icon: "qrcode.viewfinder", title: Text("Scan pairing code"),
                        subtitle: message
                            ?? String(localized: "The admin page of the server and connected devices show the code."),
                        isError: message != nil, hidesIconWhenLow: true)
                    scanner
                        .aspectRatio(1, contentMode: .fit)
                        // Smaller on a low screen: the other ways to enter the code stay visible.
                        .frame(maxWidth: isLow ? 230 : 360)
                        .clipShape(.rect(cornerRadius: 24))
                        .transition(.scale(scale: 0.35).combined(with: .opacity))
                    pasteButton
                    Button("Enter the code by hand") { typing = true }
                        .font(.subheadline)
                        .disabled(busy)
                    // Only where a server is set up, not where one is joined.
                    if onActivate != nil {
                        Link("Guide: set up Enclave Link Server", destination: Self.guide)
                            .font(.subheadline)
                    }
                }
            }
            .padding(.horizontal, 24)
            .padding(.vertical, isTight ? 8 : isLow ? 16 : 24)
            .frame(maxWidth: .infinity)
            .keyboardScrollEnd()
            .animation(.growing, value: check)
            .animation(.growing, value: canActivate)
            .animation(.growing, value: typing)
        }
        .endsAboveKeyboard([message ?? "", "\(typing)"])
        .scrollBounceBehavior(.basedOnSize)
        .onChange(of: message) { if message != nil { attempt += 1 } }
        .task(id: check) {
            canActivate = false
            isChecked = false
            guard case .passed = check else { return }
            try? await Task.sleep(for: ServerCheck.showTime - .milliseconds(1200))
            guard !Task.isCancelled else { return }
            isChecked = true
            canActivate = check?.isEmptyServer == true
        }
        .onChange(of: scenePhase) { camera = AVCaptureDevice.authorizationStatus(for: .video) }
        .task {
            guard camera == .notDetermined else { return }
            _ = await AVCaptureDevice.requestAccess(for: .video)
            camera = AVCaptureDevice.authorizationStatus(for: .video)
        }
    }

    private func activation(_ action: @escaping () -> Void) -> some View {
        VStack(spacing: 14) {
            if let message { Notice(verbatim: message) }
            Button(action: action) {
                Group { if busy { ProgressView() } else { Text(activateTitle) } }
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.glassProminent)
            .foregroundStyle(Theme.onAccent)
            .controlSize(.large)
            .disabled(busy)
            Text("Photos are uploaded while the app is open.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: 360)
    }

    private var pasteButton: some View {
        PasteButton(payloadType: String.self) { texts in
            guard let text = texts.first(where: { serverParsePairing(text: $0) != nil }) else { return }
            Task { @MainActor in onCode(.scanned(text)) }
        }
        .buttonBorderShape(.capsule)
        .disabled(busy)
    }

    @ViewBuilder private var scanner: some View {
        switch camera {
        case .authorized:
            QRScanner { text in
                guard !busy, serverParsePairing(text: text) != nil else { return false }
                onCode(.scanned(text))
                return true
            }
            .id(attempt)
            .accessibilityLabel("Scan pairing code")
        case .notDetermined:
            Color(.secondarySystemBackground)
        default:
            ZStack {
                Color(.secondarySystemBackground)
                Button("Allow camera access in Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                }
                .padding()
            }
        }
    }
}

/// Pairing without a camera: address and code, as the admin page shows them. The code proves the
/// server as well, so there is nothing to compare.
struct ServerTypedEntry: View {
    let busy: Bool
    let message: String?
    let onCode: (ServerCode) -> Void

    private enum Field { case address, code }

    @State private var address = ""
    @State private var code = ""
    @FocusState private var focus: Field?
    @Environment(\.isTight) private var isTight

    private var isComplete: Bool { !address.isEmpty && code.count == 23 }

    /// Four blocks of five in capitals, however the code was typed or pasted.
    nonisolated static func blocks(_ text: String) -> String {
        let characters = Array(text.uppercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber) }.prefix(20))
        return stride(from: 0, to: characters.count, by: 5)
            .map { String(characters[$0..<min($0 + 5, characters.count)]) }
            .joined(separator: "-")
    }

    var body: some View {
        VStack(spacing: isTight ? 14 : 24) {
            FlowHeader(
                icon: "keyboard", title: Text("Enter the code by hand"),
                subtitle: message ?? String(localized: "The admin page of the server shows address and code."),
                isError: message != nil)
            VStack(spacing: 12) {
                field(Text(verbatim: "enclave-link.example.com"), text: $address, .address)
                    .accessibilityLabel("Server address")
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    .submitLabel(.next)
                    .onSubmit { focus = .code }
                field(Text(verbatim: "XXXXX-XXXXX-XXXXX-XXXXX"), text: $code, .code)
                    .accessibilityLabel("Pairing code")
                    .textInputAutocapitalization(.characters)
                    .keyboardType(.asciiCapable)
                    .submitLabel(.go)
                    .onSubmit(connect)
                    .onChange(of: code) {
                        let blocks = Self.blocks(code)
                        if blocks != code { code = blocks }
                    }
            }
            Button(action: connect) {
                Group { if busy { ProgressView() } else { Text("Connect") } }.frame(maxWidth: .infinity)
            }
            .buttonStyle(.glassProminent)
            .foregroundStyle(Theme.onAccent)
            .controlSize(.large)
            .disabled(!isComplete || busy)
        }
        .frame(maxWidth: 400)
        .onAppear { focus = .address }
    }

    private func field(_ prompt: Text, text: Binding<String>, _ value: Field) -> some View {
        TextField(text: text, prompt: prompt) { prompt }
            .font(.body.monospaced())
            // A long address with a port keeps its end.
            .minimumScaleFactor(0.5)
            .truncationMode(.middle)
            .multilineTextAlignment(.center)
            .autocorrectionDisabled()
            .focused($focus, equals: value)
            .padding(14)
            .background(Color(.secondarySystemBackground), in: .rect(cornerRadius: 16))
            .disabled(busy)
    }

    private func connect() {
        guard isComplete, !busy else { return }
        let address = address.trimmingCharacters(in: .whitespacesAndNewlines)
        onCode(.typed(address: address, code: code))
    }
}

/// The master password of the vault on the server.
struct ServerPasswordStep: View {
    let busy: Bool
    let message: String?
    let onPassword: (String) -> Void

    @State private var password = ""
    @FocusState private var focused: Bool
    @Environment(\.isTight) private var isTight

    var body: some View {
        ScrollView {
            VStack(spacing: isTight ? 14 : 24) {
                FlowHeader(
                    icon: "lock.fill", title: Text("There is a vault on the server"),
                    subtitle: message ?? String(localized: "Enter its master password."), isError: message != nil)
                PasswordInput(title: "Master password", text: $password, onSubmit: submit, focus: $focused)
                Button(action: submit) {
                    Group { if busy { ProgressView() } else { Text("Continue") } }.frame(maxWidth: .infinity)
                }
                .buttonStyle(.glassProminent)
                .foregroundStyle(Theme.onAccent)
                .controlSize(.large)
                .disabled(password.isEmpty || busy)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, isTight ? 8 : 24)
            .frame(maxWidth: 520)
            .frame(maxWidth: .infinity)
            .keyboardScrollEnd()
        }
        .endsAboveKeyboard([password, message ?? ""])
        .scrollBounceBehavior(.basedOnSize)
        .autoFocus($focused)
        .onChange(of: message) {
            guard message != nil else { return }
            password = ""
            focused = true
        }
    }

    private func submit() {
        guard !password.isEmpty, !busy else { return }
        onPassword(password)
    }
}

/// A device without a vault: code, master password, and the vault opens while it loads.
struct ServerJoinFlow: View {
    let vault: VaultService
    let onDone: () -> Void

    @Environment(LinkService.self) private var link
    @State private var connected = false
    @State private var check: ServerCheck?
    @State private var busy = false
    @State private var message: String?

    var body: some View {
        NavigationStack {
            ZStack {
                if connected {
                    ServerPasswordStep(busy: busy, message: message, onPassword: join)
                        .transition(.growing)
                } else {
                    ServerScanStep(busy: busy, message: message, check: check, onCode: connect)
                        .transition(.growing)
                }
            }
            .animation(.growing, value: connected)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", systemImage: "xmark") {
                        link.leaveServerSetup()
                        onDone()
                    }
                    .disabled(busy)
                }
            }
        }
        .interactiveDismissDisabled()
    }

    private func work(_ action: @escaping () async throws -> Void) {
        guard !busy else { return }
        busy = true
        message = nil
        Task {
            defer { busy = false }
            do { try await action() } catch { message = VaultService.message(for: error) }
        }
    }

    private func connect(_ code: ServerCode) {
        work {
            check = .connecting(code.addresses)
            do {
                let facts = try await link.connectServer(code)
                guard facts.hasVault else { throw ServerFailure.NoVault }
                check = .passed(facts)
            } catch {
                check = nil
                throw error
            }
            try await Task.sleep(for: ServerCheck.showTime)
            connected = true
        }
    }

    private func join(_ password: String) {
        work {
            try await link.openServerVault(password: password)
            try await link.useServer()
            try await link.join()
            vault.vaultAppeared()
            // The password was right a moment ago: no second lock screen.
            _ = await vault.unlock(password: password)
            onDone()
        }
    }
}

/// Lets one more device in: a QR code that works once and for ten minutes.
struct AddDeviceView: View {
    let vault: VaultService
    let onDone: () -> Void

    @Environment(LinkService.self) private var link
    @State private var password = ""
    @State private var invitation: ServerInvitation?
    @State private var connected = false
    @State private var busy = false
    @State private var message: String?
    @FocusState private var focused: Bool
    @Environment(\.isTight) private var isTight

    var body: some View {
        NavigationStack {
            ScrollView {
                Group {
                    if let invitation { codeStep(invitation) } else { passwordStep }
                }
                .padding(.horizontal, 24)
                .padding(.vertical, isTight ? 8 : 24)
                .frame(maxWidth: 520)
                .frame(maxWidth: .infinity)
                .keyboardScrollEnd()
            }
            .endsAboveKeyboard([password, message ?? ""])
            .scrollBounceBehavior(.basedOnSize)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close", systemImage: "xmark", action: onDone)
                }
            }
        }
        .onDisappear {
            password = ""
            if invitation != nil, !connected { link.cancelInvitation() }
        }
    }

    private var passwordStep: some View {
        VStack(spacing: isTight ? 14 : 24) {
            FlowHeader(
                icon: "iphone.gen3.radiowaves.left.and.right", title: Text("Confirm with master password"),
                subtitle: message ?? "", isError: message != nil)
            PasswordInput(title: "Master password", text: $password, onSubmit: verify, focus: $focused)
            Button(action: verify) {
                Group { if busy { ProgressView() } else { Text("Continue") } }.frame(maxWidth: .infinity)
            }
            .buttonStyle(.glassProminent)
            .foregroundStyle(Theme.onAccent)
            .controlSize(.large)
            .disabled(password.isEmpty || busy)
        }
        .autoFocus($focused)
    }

    private func codeStep(_ invitation: ServerInvitation) -> some View {
        let until = Date(timeIntervalSince1970: Double(invitation.expiresMs) / 1000)
        return VStack(spacing: 24) {
            FlowHeader(
                icon: connected ? "checkmark.circle.fill" : "qrcode",
                title: connected ? Text("Device added") : Text("Add device"),
                subtitle: connected
                    ? "" : String(localized: "Scan this code on the other device when setting up Enclave Link."))
            if !connected {
                if let image = QRCode.image(invitation.code) {
                    Image(uiImage: image)
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .padding(16)
                        .background(.white, in: .rect(cornerRadius: 24))
                        .frame(maxWidth: 320)
                        .accessibilityLabel("Pairing code")
                }
                Text("Valid until \(until.formatted(date: .omitted, time: .shortened))")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .task {
            // Closes the code as soon as it is used.
            guard let before = await link.serverDeviceCount() else { return }
            while !connected, !Task.isCancelled, until > .now {
                try? await Task.sleep(for: .seconds(3))
                if let now = await link.serverDeviceCount(), now > before { connected = true }
            }
        }
    }

    private func verify() {
        guard !password.isEmpty, !busy else { return }
        busy = true
        message = nil
        Task {
            defer { busy = false }
            guard await vault.verifyPassword(password) else {
                password = ""
                message = String(localized: "Wrong master password.")
                focused = true
                return
            }
            password = ""
            do { invitation = try await link.invite() } catch { message = VaultService.message(for: error) }
        }
    }
}

enum QRCode {
    /// One pixel per module; scaled up without smoothing.
    static func image(_ text: String) -> UIImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage, let image = CIContext().createCGImage(output, from: output.extent)
        else { return nil }
        return UIImage(cgImage: image)
    }
}

#endif
