import SwiftUI
import ZeroEnclaveCore

#if ZE_LINK

/// Sheet flows that need the master password: turning Link on (with iCloud or the user's own
/// server, and the choice when a vault is there already) and opening the vault that replaced this one.
struct LinkSetupFlow: View {
    enum Mode {
        case setup, openNew
        /// From iCloud to the own server or back, while Link is on.
        case switchStorage
    }

    private enum Step { case password, storage, scan, serverPassword, ready, done, occupied, linkPassword, replaceLocal }
    private enum Choice { case merge, useRemote, useLocal }

    let vault: VaultService
    var mode = Mode.setup
    let onDone: () -> Void

    @Environment(LinkService.self) private var link
    @State private var step = Step.password
    /// Master password of this vault; kept until the flow ends (adopt and replace erase it).
    @State private var password = ""
    @State private var linkPassword = ""
    @State private var choice = Choice.merge
    /// What was tapped in the storage step; nothing at first, so that both are looked at.
    @State private var picked: LinkService.Storage?
    /// The storage all later steps work with, set before any of them appears.
    @State private var storage = LinkService.Storage.iCloud
    @State private var check: ServerCheck?
    @State private var busy = false
    @State private var message: String?
    @State private var confirmReplaceRemote = false
    @State private var showBackup = false
    @State private var showCloud = false
    @Environment(\.isTight) private var isTight
    @FocusState private var focused: Bool

    var body: some View {
        NavigationStack {
            // Each step its own view in one place, so that the next one can grow in.
            ZStack {
                Group {
                    switch step {
                    case .password: passwordStep
                    case .storage: storageStep
                    case .scan: 
                        ServerScanStep(
                            busy: busy, message: message, check: check,
                            activateTitle: mode == .switchStorage ? "Switch to this server" : "Turn on Enclave Link",
                            onActivate: { enable(replace: false) }, onCode: connect)
                    case .serverPassword: ServerPasswordStep(busy: busy, message: message, onPassword: openServerVault)
                    case .ready: readyStep
                    case .done: doneStep
                    case .occupied: occupiedStep
                    case .linkPassword: linkPasswordStep
                    case .replaceLocal: replaceStep
                    }
                }
                .id(step)
                .transition(.growing)
            }
            .animation(.growing, value: step)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if step != .done {
                        Button("Cancel", systemImage: "xmark", action: cancel).disabled(busy)
                    }
                }
            }
        }
        .interactiveDismissDisabled(busy || step == .done)
        .onDisappear {
            password = ""
            linkPassword = ""
        }
        .sheet(isPresented: $showBackup) {
            NavigationStack {
                BackupSettingsView(vault: vault)
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) { Button("Done") { showBackup = false } }
                    }
            }
            .privacyCover()
        }
        .sheet(isPresented: $showCloud) {
            NavigationStack {
                LinkCloudSeesView()
                    .navigationDestination(for: SettingsView.Route.self) { _ in LinkFilesView() }
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) { Button("Done") { showCloud = false } }
                    }
            }
        }
        .confirmSheet(
            isPresented: $confirmReplaceRemote, systemImage: "exclamationmark.triangle.fill",
            title: "Use the vault on this device",
            message: onServer
                ? "The vault on the server is deleted. Other devices keep their copy."
                : "The vault in iCloud is deleted. Other devices keep their copy.",
            actions: [
                ConfirmAction(
                    title: onServer ? "Delete the vault on the server" : "Delete the vault in iCloud", role: .destructive
                ) { enable(replace: true) }
            ])
    }

    private var onServer: Bool { storage == .server }

    private func cancel() {
        if mode != .openNew, step != .done { link.leaveServerSetup() }
        onDone()
    }

    // MARK: Steps

    private var storageStep: some View {
        page(
            FlowHeader(
                icon: "externaldrive.connected.to.line.below.fill", step: Text("Step 2 of 3"),
                title: Text("Choose storage"), subtitle: "")
        ) {
            VStack(spacing: 10) {
                storageRow(.iCloud, Text(verbatim: "iCloud"), "Uses the iCloud storage of your Apple Account.")
                storageRow(
                    .server, Text(verbatim: "Enclave Link Server"), "Your own hosted server for your photos and documents.")
            }
            primaryButton("Continue", disabled: picked == nil) {
                guard let picked else { return }
                message = nil
                storage = picked
                step = onServer ? .scan : .ready
            }
            compareButton
        }
    }

    private var passwordStep: some View {
        page(
            FlowHeader(
                icon: "arrow.triangle.2.circlepath", step: mode == .setup ? Text("Step 1 of 3") : nil,
                title: Text("Confirm with master password"), subtitle: message ?? "", isError: message != nil)
        ) {
            PasswordInput(title: "Master password", text: $password, onSubmit: verify, focus: $focused)
            primaryButton("Continue", disabled: password.isEmpty, action: verify)
        }
        .autoFocus($focused)
    }

    private var readyStep: some View {
        page(
            FlowHeader(
                icon: "lock.icloud.fill", step: mode == .setup ? Text("Step 3 of 3") : nil,
                title: mode == .setup ? Text("Ready to upload") : Text("Switch to iCloud"),
                subtitle: message ?? "",
                isError: message != nil)
        ) {
            VStack(alignment: .leading, spacing: 20) {
                point("lock.shield.fill", "Encrypted before upload", "iCloud receives the same encrypted files as this device.")
                point("iphone.gen3", "Continues in the background", "iCloud finishes uploading, even when the app is closed.")
            }
            if mode == .switchStorage {
                Text("The vault stays on the server. Other devices sync with the server until they are switched as well.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            primaryButton(
                mode == .switchStorage ? "Switch to iCloud" : "Turn on Enclave Link", disabled: false
            ) { enable(replace: false) }
            if mode == .switchStorage { compareButton }
        }
    }

    private var doneStep: some View {
        page(
            FlowHeader(
                icon: "checkmark.circle.fill",
                title: mode == .switchStorage ? Text("Storage switched") : Text("Enclave Link is on"),
                subtitle: onServer
                    ? String(localized: "The vault now syncs with your server.")
                    : String(localized: "The vault now syncs with iCloud."))
        ) {
            primaryButton("Done", disabled: false, action: onDone)
        }
    }

    private var occupiedStep: some View {
        page(
            FlowHeader(
                icon: onServer ? "server.rack" : "icloud.fill",
                title: onServer
                    ? Text("There is already a vault on the server") : Text("There is already a vault in iCloud"),
                subtitle: message ?? "", isError: message != nil)
        ) {
            VStack(spacing: 10) {
                choiceRow(
                    .merge, "Merge both",
                    onServer
                        ? "The contents of this device move into the vault from the server. Its master password then applies. Inner Enclaves on this device are deleted."
                        : "The contents of this device move into the vault from iCloud. Its master password then applies. Inner Enclaves on this device are deleted."
                )
                choiceRow(
                    .useRemote, onServer ? "Use the vault from the server" : "Use the vault from iCloud",
                    "The vault and all Inner Enclaves on this device are deleted.")
                choiceRow(
                    .useLocal, "Use the vault on this device",
                    onServer
                        ? "The vault on the server is deleted. Other devices keep their copy."
                        : "The vault in iCloud is deleted. Other devices keep their copy.")
            }
            .disabled(busy)
            primaryButton("Continue", disabled: false) {
                message = nil
                switch choice {
                case .merge:
                    step = .linkPassword
                    // Already entered to get to the vault on the server.
                    if !linkPassword.isEmpty { adopt() }
                case .useRemote: step = .replaceLocal
                case .useLocal: confirmReplaceRemote = true
                }
            }
        }
    }

    private var linkPasswordStep: some View {
        page(
            FlowHeader(
                icon: "icloud.fill", title: Text("Merge both"),
                subtitle: message
                    ?? (busy || onServer ? "" : String(localized: "Enter the master password of the vault in iCloud.")),
                isError: message != nil)
        ) {
            if busy {
                mergeProgress
            } else {
                PasswordInput(title: "Master password", text: $linkPassword, onSubmit: adopt, focus: $focused)
                primaryButton("Merge", disabled: linkPassword.isEmpty, action: adopt)
            }
        }
        .autoFocus($focused)
        .task(id: busy) {
            guard busy else { return }
            // Nobody touches the screen meanwhile; neither the vault nor the display may lock.
            UIApplication.shared.isIdleTimerDisabled = true
            defer { UIApplication.shared.isIdleTimerDisabled = false }
            while !Task.isCancelled {
                vault.noteActivity()
                try? await Task.sleep(for: .seconds(20))
            }
        }
    }

    /// What is going on, how far it is, and a way out.
    private var mergeProgress: some View {
        let (title, percent): (LocalizedStringKey, Int) =
            switch link.adoptPhase {
            case .loading(let percent):
                (onServer ? "Loading the vault from the server…" : "Loading the vault from iCloud…", percent)
            case .merging(let percent): ("Merging contents…", percent)
            case .uploading(let percent):
                (onServer ? "Uploading to the server…" : "Uploading to iCloud…", percent)
            case nil: ("Finishing…", 0)
            }
        return VStack(spacing: 16) {
            Text(title).font(.headline).multilineTextAlignment(.center)
            // Without a number yet, something that moves instead of an empty bar.
            if percent > 0 {
                ProgressView(value: Double(percent), total: 100)
                Text(Double(percent) / 100, format: .percent.precision(.fractionLength(0)))
                    .font(.subheadline.monospacedDigit())
                    .foregroundStyle(.secondary)
            } else {
                ProgressView()
            }
            Text("Keep the app open until this is done.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            if link.adoptPhase != nil {
                Button("Cancel") { link.cancelAdopt() }
                    .buttonStyle(.glass)
                    .controlSize(.large)
            }
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .contain)
    }

    private var replaceStep: some View {
        page(
            FlowHeader(
                icon: "exclamationmark.triangle.fill", title: link.storage == .server
                    ? Text("Use the vault from the server") : Text("Use the vault from iCloud"),
                subtitle: message ?? String(localized: "The vault and all Inner Enclaves on this device are deleted."),
                isError: message != nil)
        ) {
            Button { showBackup = true } label: {
                Text("Create backup first").frame(maxWidth: .infinity)
            }
            .buttonStyle(.glass)
            .controlSize(.large)
            .disabled(busy)
            Button(role: .destructive, action: replaceLocal) {
                Group {
                    if busy { ProgressView() } else { Text("Delete and continue") }
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.glassProminent)
            .foregroundStyle(Theme.onAccent)
            .tint(.red)
            .controlSize(.large)
            .disabled(busy)
        }
    }

    // MARK: Pieces

    private var compareButton: some View {
        Button("Storage locations compared") { showCloud = true }
            .font(.subheadline)
            .disabled(busy)
    }

    private func page<Header: View, Content: View>(
        _ header: Header, @ViewBuilder content: () -> Content
    ) -> some View {
        ScrollView {
            VStack(spacing: 0) {
                header
                VStack(spacing: 16) { content() }
                    .padding(.horizontal, 24)
                    .padding(.top, isTight ? 14 : 24)
            }
            .padding(.vertical, isTight ? 8 : 24)
            .frame(maxWidth: 520)
            .frame(maxWidth: .infinity)
            .keyboardScrollEnd()
        }
        .endsAboveKeyboard([password, linkPassword, message ?? ""])
        .scrollBounceBehavior(.basedOnSize)
        .scrollDismissesKeyboard(.interactively)
    }

    private func primaryButton(_ title: LocalizedStringKey, disabled: Bool, action: @escaping () -> Void)
        -> some View
    {
        Button(action: action) {
            Group {
                if busy { ProgressView() } else { Text(title) }
            }
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.glassProminent)
        .foregroundStyle(Theme.onAccent)
        .controlSize(.large)
        .disabled(disabled || busy)
    }

    private func point(_ symbol: String, _ title: LocalizedStringKey, _ text: LocalizedStringKey) -> some View {
        HStack(alignment: .top, spacing: 16) {
            Image(systemName: symbol)
                .font(.title2)
                .foregroundStyle(Theme.mint)
                .frame(width: 32)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.headline)
                Text(text).font(.subheadline).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func choiceRow(_ value: Choice, _ title: LocalizedStringKey, _ detail: LocalizedStringKey) -> some View {
        optionRow(isSelected: choice == value, title: Text(title), detail: detail) { choice = value }
    }

    private func optionRow(
        isSelected: Bool, title: Text, detail: LocalizedStringKey, select: @escaping () -> Void
    ) -> some View {
        Button(action: select) {
            OptionLabel(isSelected: isSelected, title: title, detail: detail)
                .contentShape(.rect(cornerRadius: 16))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    // MARK: Actions

    private static func text(for error: Error) -> String {
        (error as? VaultFailure)?.message ?? VaultService.message(for: error)
    }

    /// Checks the master password of this vault, then moves on.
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
            focused = false
            switch mode {
            case .setup: step = .storage
            case .openNew: step = .replaceLocal
            case .switchStorage:
                storage = link.storage == .iCloud ? .server : .iCloud
                step = onServer ? .scan : .ready
            }
        }
    }

    private func storageRow(_ value: LinkService.Storage, _ title: Text, _ detail: LocalizedStringKey) -> some View {
        optionRow(isSelected: picked == value, title: title, detail: detail) { picked = value }
    }

    /// The scanned code: an empty server is ready at once. For a vault that is there, the own
    /// master password is tried first: after a new installation it is the same vault.
    private func connect(_ code: ServerCode) {
        guard !busy else { return }
        busy = true
        message = nil
        Task {
            defer { busy = false }
            do {
                check = .connecting(code.addresses)
                let facts = try await link.connectServer(code)
                check = .passed(facts)
                // An empty server: the button to turn Link on appears below the check.
                guard facts.hasVault else { return }
                try await Task.sleep(for: ServerCheck.showTime)
                do {
                    try await link.openServerVault(password: password)
                    linkPassword = password
                    await finishServer()
                } catch ServerFailure.WrongPassword where mode == .switchStorage {
                    // Not this vault: nothing is merged or replaced on the way.
                    throw ServerFailure.VaultThere
                } catch ServerFailure.WrongPassword {
                    step = .serverPassword
                }
            } catch {
                check = nil
                message = Self.text(for: error)
            }
        }
    }

    private func openServerVault(_ entered: String) {
        guard !busy else { return }
        busy = true
        message = nil
        Task {
            defer { busy = false }
            do {
                try await link.openServerVault(password: entered)
                linkPassword = entered
                await finishServer()
            } catch {
                message = Self.text(for: error)
            }
        }
    }

    /// Link on with the vault on the server, or the choice if it is another one.
    private func finishServer() async {
        do {
            if mode == .switchStorage {
                try await link.switchStorage()
            } else {
                try await link.useServer()
                try await link.enable()
            }
            step = .done
        } catch ZeError.RemoteOccupied where mode != .switchStorage {
            step = .occupied
        } catch {
            check = nil
            message = Self.text(for: error)
        }
    }

    private func enable(replace: Bool) {
        guard !busy else { return }
        busy = true
        message = nil
        Task {
            defer { busy = false }
            do {
                if mode == .switchStorage {
                    try await link.switchStorage()
                } else {
                    if onServer { try await link.useServer() }
                    try await link.enable(replace: replace)
                }
                step = .done
            } catch ZeError.RemoteOccupied where mode != .switchStorage {
                step = .occupied
            } catch {
                if mode == .switchStorage { check = nil }
                message = Self.text(for: error)
            }
        }
    }

    /// "Merge both": on success the vault service shows the lock screen and this sheet goes with it.
    private func adopt() {
        guard !linkPassword.isEmpty, !busy else { return }
        busy = true
        message = nil
        let (local, remote) = (password, linkPassword)
        linkPassword = ""
        Task {
            defer { busy = false }
            do {
                try await link.adopt(localPassword: local, linkPassword: remote)
            } catch is CancellationError {
                step = .occupied
            } catch {
                message = Self.text(for: error)
                focused = true
            }
        }
    }

    private func replaceLocal() {
        guard !busy else { return }
        busy = true
        message = nil
        let value = password
        Task {
            defer { busy = false }
            do {
                try await link.replaceLocal(password: value)
            } catch {
                message = Self.text(for: error)
            }
        }
    }
}

#endif
