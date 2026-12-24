import SwiftUI

struct GalleryCell: View {
    let store: LibraryStore
    let item: LibraryItem
    let isSelecting: Bool
    let isSelected: Bool

    @State private var image: UIImage?
    #if ZE_LINK
        @Environment(LinkService.self) private var link
    #endif

    /// A trashed item hidden from All Photos (locked album) shows no preview in the trash.
    private var isLockedInTrash: Bool { item.trashedAt != nil && item.hiddenInAll }

    var body: some View {
        Color.secondary.opacity(0.15)
            .aspectRatio(1, contentMode: .fit)
            .overlay {
                if isLockedInTrash {
                    Image(systemName: "lock.fill")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                } else if item.isNote || item.isFile {
                    Text(item.documentTitle)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .lineLimit(3)
                        .padding(8)
                } else if let image {
                    SecureImage(image: image, contentMode: .scaleAspectFill)
                }
            }
            .clipped()
            .overlay(alignment: .bottomLeading) {
                if item.isVideo { videoBadge } else if item.isDocument { documentBadge }
            }
            .overlay(alignment: .bottomTrailing) {
                if let days = item.daysLeftInTrash() { daysBadge(days) }
            }
            #if ZE_LINK
                .overlay(alignment: .topLeading) {
                    // The original is still in iCloud; opening the photo loads it first.
                    if link.isOn, !isLockedInTrash, let id = item.originalID, !linkLocal(id) {
                        Image(systemName: "icloud.fill")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.white)
                            .padding(5)
                            .background(.black.opacity(0.35), in: .circle)
                            .padding(5)
                            .accessibilityHidden(true)
                    }
                }
                .onChange(of: link.percent) { _, _ in
                    guard image == nil, !isLockedInTrash else { return }
                    Task { image = await store.thumbnail(for: item, large: false) }
                }
            #endif
            .overlay(alignment: .topTrailing) {
                if isSelecting {
                    Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                        .font(.title3)
                        .foregroundStyle(isSelected ? Theme.mint : .white)
                        .shadow(radius: 2)
                        .padding(6)
                }
            }
            .contentShape(.rect)
            .task(id: item.id) {
                guard !isLockedInTrash else { return }
                image = await store.thumbnail(for: item, large: false)
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(label)
            .accessibilityAddTraits(isSelected ? [.isButton, .isSelected] : .isButton)
    }

    #if ZE_LINK
        /// Read on every pass update (`link.percent`), so the badge goes once the file arrives.
        private func linkLocal(_ id: String) -> Bool {
            _ = link.percent
            return link.isLocal(id)
        }
    #endif

    private var videoBadge: some View {
        HStack(spacing: 4) {
            Image(systemName: "video.fill")
            if let seconds = item.durationSeconds {
                Text(Duration.seconds(seconds), format: .time(pattern: .minuteSecond))
            }
        }
        .font(.caption2.weight(.semibold))
        .foregroundStyle(.white)
        .padding(.horizontal, 6)
        .padding(.vertical, 3)
        .background(.black.opacity(0.55), in: .capsule)
        .padding(6)
    }

    /// Documents share the trash with photos; the badge tells them apart.
    private var documentBadge: some View {
        HStack(spacing: 4) {
            if item.isNote {
                Image(systemName: "note.text")
            } else if item.isFile {
                Image(systemName: item.fileSymbol)
            } else {
                Image(systemName: "doc.text.fill")
                Text(verbatim: "PDF")
            }
        }
        .font(.caption2.weight(.semibold))
        .foregroundStyle(.white)
        .padding(.horizontal, 6)
        .padding(.vertical, 3)
        .background(.black.opacity(0.55), in: .capsule)
        .padding(6)
    }

    private func daysBadge(_ days: Int) -> some View {
        Text("\(days) days")
            .font(.caption2.weight(.semibold))
            .foregroundStyle(.white)
            .padding(.horizontal, 6)
            .padding(.vertical, 3)
            .background(.black.opacity(0.55), in: .capsule)
            .padding(6)
    }

    private var label: Text {
        let date = item.date.formatted(date: .abbreviated, time: .omitted)
        if item.isVideo { return Text("Video, \(date)") }
        if item.isNote { return Text("Note, \(item.documentTitle), \(date)") }
        if item.isDocument { return Text("Document, \(item.documentTitle), \(date)") }
        return Text("Photo, \(date)")
    }
}
