import SwiftUI

/// The cryptography page of the website, much shortened: the scheme of the keys, then the parts one by one.
struct EncryptionInfoView: View {
    /// Follows Dynamic Type instead of a fixed point size.
    @ScaledMetric(relativeTo: .largeTitle) private var iconSize: CGFloat = 56

    var body: some View {
        List {
            Section {
                VStack(spacing: 12) {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: iconSize))
                        .symbolRenderingMode(.hierarchical)
                        .foregroundStyle(Theme.mint)
                        .accessibilityHidden(true)
                    Text("Encrypted on your device")
                        .font(.title2.weight(.bold))
                    Text("The vault opens with the master password or the recovery key. \(Biometry.current.name) and PIN work only on the device they were set up on.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .listRowBackground(Color.clear)
            }

            Section { KeySchema().padding(.vertical, 8) }

            Section("From password to encrypted file") {
                InfoRow(
                    icon: "key.fill", title: "Argon2id", value: "64 MiB",
                    detail: "Derives the key from the master password. Each attempt takes 64 MiB of memory and about one second, which slows down password guessing.")
                InfoRow(
                    icon: "key.horizontal.fill", title: "Vault key", value: "256-bit",
                    detail: "Random key for all vault content. Stored only wrapped with AES-256-GCM.")
                InfoRow(
                    icon: "arrow.triangle.branch", title: "HKDF-SHA256", value: "RFC 5869",
                    detail: "Derives a separate subkey for each purpose (domain separation).")
                InfoRow(
                    icon: "photo.on.rectangle.angled", title: "AES-256-GCM", value: "NIST SP 800-38D",
                    detail: "Each file has its own random key and is encrypted in 1 MiB segments. Modification, reordering and truncation are detected.")
                InfoRow(
                    icon: "square.grid.2x2.fill", title: "Thumbnails, albums and folders",
                    detail: "Thumbnails, page previews, album and folder names, file names, dates and page counts are encrypted as well.")
                InfoRow(
                    icon: "doc.text.fill", title: "Documents",
                    detail: "PDFs open from memory only and never as a file. Scans are built and encrypted in memory and never reach the photo library.")
            }

            Section("More ways into the vault") {
                InfoRow(
                    icon: "lifepreserver.fill", title: "Recovery key", value: "256-bit",
                    detail: "Opens the vault without the master password and lets you set a new one. Not stored by the app.")
                InfoRow(
                    icon: Biometry.current.symbol, title: LocalizedStringKey(Biometry.current.name),
                    detail: Biometry.current.keyDetail)
                InfoRow(
                    icon: "circle.grid.3x3.fill", title: "PIN",
                    detail: "Works only together with a key in the keychain of this device. After one wrong PIN, PIN and \(Biometry.current.name) stay locked until you enter the master password or the recovery key.")
            }

            Section("When the vault leaves the device") {
                InfoRow(
                    icon: "arrow.triangle.2.circlepath", title: "Enclave Link",
                    detail: "Syncs the vault only in encrypted form. Neither iCloud nor your Enclave Link Server receives a key that opens it.")
                InfoRow(
                    icon: "server.rack", title: "ZELT", value: "ML-KEM-1024",
                    detail: "Encrypts the connection to your Enclave Link Server a second time inside HTTPS, with a new key for every session.")
                InfoRow(
                    icon: "person.crop.circle.badge.checkmark", title: "No account",
                    detail: "No registration and no analytics. Zero Enclave runs no server of its own.")
            }

            Section("On your device") {
                InfoRow(
                    icon: "lock.iphone", title: "iOS Data Protection",
                    detail: "iOS protects the vault on this device as well: its files cannot be read while the device is locked (Data Protection: Complete).")
                InfoRow(
                    icon: "eye.slash.fill", title: "Capture protection",
                    detail: "Screenshots, screen recordings and mirroring do not show the photos, videos and documents in the vault, or open notes.")
            }

            Section {
                InfoRow(
                    icon: "chevron.left.forwardslash.chevron.right", title: "Open Source", value: "GPLv3",
                    detail: "The whole app is open source. The cryptography comes from open-source libraries, among them RustCrypto and AWS-LC.")
                websiteLink
            } header: {
                Text("Verifiable")
            } footer: {
                Text(
                    "Standards used: Argon2id (RFC 9106), HKDF (RFC 5869), AES-GCM (NIST SP 800-38D), ChaCha20-Poly1305 (RFC 8439), ML-KEM (FIPS 203), HPKE (RFC 9180)."
                )
            }
        }
        .navigationTitle("Encryption")
        .navigationBarTitleDisplayMode(.inline)
    }

    private var websiteLink: some View {
        Link(destination: AboutView.Site.cryptography(language: AboutView.Site.language)) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Cryptography in detail").foregroundStyle(Theme.ink)
                    Text(verbatim: "zeroenclave.com").font(.footnote).foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: "arrow.up.forward")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
            }
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }
}

private struct InfoRow: View {
    let icon: String
    let title: LocalizedStringKey
    /// Technical identifier, shown verbatim.
    var value: String?
    let detail: LocalizedStringKey

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: icon)
                .foregroundStyle(Theme.mint)
                .frame(width: 24)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline) {
                    Text(title).font(.body.weight(.semibold))
                    Spacer(minLength: 8)
                    if let value {
                        Text(verbatim: value)
                            .font(.footnote.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
                Text(detail)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }
}

#Preview {
    NavigationStack { EncryptionInfoView() }
}
