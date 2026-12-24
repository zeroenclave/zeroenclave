import SwiftUI
import ZeroEnclaveCore

#if ZE_LINK

/// "Storage locations compared": a sample photo next to encrypted sample bytes, then what stays hidden
/// from iCloud and from a server, and what does not. The same page for both, whichever is in use.
/// It gets no vault on purpose: nothing from the vault may appear here.
struct LinkCloudSeesView: View {
    @Environment(LinkService.self) private var link
    @State private var files: [CloudFile] = []
    @ScaledMetric(relativeTo: .footnote) private var scaledColumn: CGFloat = 56

    /// One line of the table. `true`: the storage can see it.
    private struct Fact: Identifiable {
        let id: Int
        let text: LocalizedStringResource
        let iCloud: Bool
        let server: Bool
    }

    /// A server gets packs of equal size (core/src/link/server/packstore.rs), so it knows how many
    /// there are, but nothing about the files in them. Each device reports its name and model to it.
    private static let facts = [
        Fact(id: 0, text: "Photos, videos and documents", iCloud: false, server: false),
        Fact(id: 1, text: "Names and albums", iCloud: false, server: false),
        Fact(id: 2, text: "Dates taken and places", iCloud: false, server: false),
        Fact(id: 3, text: "Master password", iCloud: false, server: false),
        Fact(id: 4, text: "Number and size of the files", iCloud: true, server: false),
        Fact(id: 5, text: "Apple Account", iCloud: true, server: false),
        Fact(id: 6, text: "Size of the vault", iCloud: true, server: true),
        Fact(id: 7, text: "Connected devices", iCloud: true, server: true),
        Fact(id: 8, text: "Times of syncing", iCloud: true, server: true),
        Fact(id: 9, text: "IP address", iCloud: true, server: true),
    ]

    var body: some View {
        Form {
            Section {
                comparison
                Text("Neither Apple nor whoever runs the server can read the contents.")
            }
            Section {
                columnTitles
                ForEach(Self.facts) { row($0) }
            } footer: {
                HStack(spacing: 20) {
                    legend("Hidden", seen: false)
                    legend("Visible", seen: true)
                }
                .accessibilityHidden(true)
            }
            Section {
                if !files.isEmpty {
                    NavigationLink(value: SettingsView.Route.linkFiles) { Text("Files in iCloud") }
                }
                Link(destination: AboutView.Site.openSource) {
                    HStack {
                        Text("View source code")
                        Spacer()
                        Image(systemName: "arrow.up.forward")
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(.tertiary)
                            .accessibilityHidden(true)
                    }
                }
                .foregroundStyle(Theme.ink)
            }
        }
        .navigationTitle("Storage locations compared")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: link.revision) {
            files = link.isOn && link.storage == .iCloud ? await link.cloudFiles() : []
        }
    }

    // MARK: Table

    /// Grows with the text, but leaves room for the first column.
    private var column: CGFloat { min(scaledColumn, 80) }

    private var columnTitles: some View {
        HStack(spacing: 0) {
            Spacer()
            Text(verbatim: "iCloud").frame(width: column)
            Text("Server").frame(width: column)
        }
        .font(.footnote)
        .foregroundStyle(.secondary)
        .lineLimit(1)
        .minimumScaleFactor(0.6)
        .accessibilityHidden(true)
    }

    private func row(_ fact: Fact) -> some View {
        HStack(spacing: 0) {
            Text(fact.text).frame(maxWidth: .infinity, alignment: .leading)
            symbol(seen: fact.iCloud).frame(width: column)
            symbol(seen: fact.server).frame(width: column)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(fact.text))
        .accessibilityValue(
            Text(verbatim: "iCloud: \(Self.word(fact.iCloud)), \(String(localized: "Server")): \(Self.word(fact.server))"))
    }

    private static func word(_ seen: Bool) -> String {
        seen ? String(localized: "Visible") : String(localized: "Hidden")
    }

    private func symbol(seen: Bool) -> some View {
        Image(systemName: seen ? "eye" : "lock.fill")
            .foregroundStyle(seen ? AnyShapeStyle(.secondary) : AnyShapeStyle(Theme.mint))
    }

    private func legend(_ text: LocalizedStringKey, seen: Bool) -> some View {
        HStack(spacing: 6) {
            symbol(seen: seen)
            Text(text)
        }
    }

    // MARK: Comparison

    private var comparison: some View {
        HStack(alignment: .top, spacing: 12) {
            tile("On this device") { SamplePhoto() }
            tile("Encrypted") {
                Text(verbatim: Self.hex(Self.sampleBytes))
                    .font(.system(size: 13, design: .monospaced))
                    .lineSpacing(3)
                    .foregroundStyle(.secondary)
                    .minimumScaleFactor(0.5)
                    .padding(10)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(.fill.tertiary)
                    .accessibilityLabel("Encrypted data")
            }
        }
        .padding(.vertical, 4)
    }

    private func tile(_ title: LocalizedStringKey, @ViewBuilder content: () -> some View) -> some View {
        VStack(spacing: 8) {
            content()
                .aspectRatio(1, contentMode: .fit)
                .clipShape(.rect(cornerRadius: 14))
            Text(title).font(.footnote).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
    }

    /// Made up, but built like the start of a real file (core/src/object.rs): "ZENO", version, kind,
    /// two IDs, the chunk size, then random bytes.
    nonisolated static let sampleBytes = Data([
        0x5a, 0x45, 0x4e, 0x4f, 0x00, 0x01, 0x01, 0x00, 0xd9, 0xe5, 0x60, 0xe0,
        0x03, 0x9e, 0xbb, 0x97, 0x13, 0x4d, 0xd4, 0x7c, 0x3d, 0x30, 0x4a, 0xf8,
        0x40, 0x98, 0x4d, 0x0a, 0x3d, 0xbf, 0xb9, 0xee, 0x08, 0x37, 0x3d, 0x49,
        0x47, 0xe1, 0xaa, 0xa3, 0x00, 0x10, 0x00, 0x00, 0x78, 0x92, 0x6b, 0x7b,
        0x9b, 0xf4, 0x61, 0x11, 0xc5, 0x45, 0xac, 0x6a, 0x8d, 0xd4, 0xa9, 0xde,
        0x9e, 0x94, 0xca, 0xdc, 0xd1, 0xff, 0x76, 0x0f, 0x8e, 0x9a, 0xd9, 0x5d,
    ])

    /// Rows of six bytes: `5a 45 4f 31 02 9c`
    nonisolated static func hex(_ data: Data) -> String {
        let bytes = data.map { String(format: "%02x", $0) }
        return stride(from: 0, to: bytes.count, by: 6)
            .map { bytes[$0..<min($0 + 6, bytes.count)].joined(separator: " ") }
            .joined(separator: "\n")
    }

    static func size(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
    }
}

/// The real file list of the open vault in iCloud.
struct LinkFilesView: View {
    @Environment(LinkService.self) private var link
    @State private var files: [CloudFile] = []

    var body: some View {
        List {
            Section {
                ForEach(files, id: \.id) { file in
                    HStack {
                        Text(verbatim: Self.shortID(file.id))
                        Spacer()
                        Text(verbatim: LinkCloudSeesView.size(file.size)).foregroundStyle(.secondary)
                    }
                    .font(.callout.monospaced())
                    .accessibilityElement(children: .combine)
                }
            } footer: {
                if !files.isEmpty {
                    Text("\(files.count) files · \(LinkCloudSeesView.size(files.reduce(0) { $0 + $1.size }))")
                }
            }
        }
        .navigationTitle("Files in iCloud")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: link.revision) { files = await link.cloudFiles() }
    }

    /// `3f/3fa91c0e…7b2d.zeo`
    static func shortID(_ id: String) -> String {
        id.count > 24 ? id.prefix(13) + "…" + id.suffix(8) : id
    }
}

#endif
