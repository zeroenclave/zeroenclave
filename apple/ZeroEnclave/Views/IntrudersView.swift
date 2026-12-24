import SwiftUI

/// Navigation value that opens the intruder photos.
struct IntrudersRoute: Hashable {}

/// When the owner last looked at the intruder photos; newer ones count as new.
enum IntrudersSeen {
    static let key = "intrudersSeenAt"

    static func date(_ defaults: UserDefaults = .standard) -> Date {
        Date(timeIntervalSince1970: defaults.double(forKey: key))
    }

    static func markSeen(_ defaults: UserDefaults = .standard) {
        defaults.set(Date().timeIntervalSince1970, forKey: key)
    }
}

/// Card at the top of Albums: the system album "Intruders".
struct IntrudersCard: View {
    let store: LibraryStore

    private var newCount: Int {
        let seen = IntrudersSeen.date()
        return store.intruders.filter { $0.date > seen }.count
    }

    var body: some View {
        NavigationLink(value: IntrudersRoute()) {
            HStack(spacing: 14) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.title2)
                    .foregroundStyle(.orange)
                    .frame(width: 44, height: 44)
                    .background(.orange.opacity(0.15), in: .rect(cornerRadius: 12))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Intruders").font(.headline)
                    Text("\(store.intruders.count) photos of failed unlocks")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if newCount > 0 {
                    Text("\(newCount) new")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(.orange.opacity(0.2), in: .capsule)
                        .foregroundStyle(.orange)
                }
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
            }
            .padding(14)
            .background(.fill.tertiary, in: .rect(cornerRadius: 20))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }
}

/// Timeline of intruder photos, grouped by day, newest first.
struct IntrudersView: View {
    let store: LibraryStore
    let onShare: (LibraryItem) -> Void

    @State private var deleting: LibraryItem?
    @State private var deletingAll = false

    private var days: [(day: Date, items: [LibraryItem])] {
        let calendar = Calendar.current
        let groups = Dictionary(grouping: store.intruders) { calendar.startOfDay(for: $0.date) }
        return groups.keys.sorted(by: >).map { day in
            (day, groups[day, default: []].sorted { $0.date > $1.date })
        }
    }

    var body: some View {
        List {
            if store.intruders.isEmpty {
                ContentUnavailableView {
                    Label("No intruders", systemImage: "checkmark.shield")
                } description: {
                    Text("Photos of failed unlocks appear here.")
                }
                .listRowBackground(Color.clear)
            }
            ForEach(days, id: \.day) { group in
                Section {
                    ForEach(group.items) { item in
                        NavigationLink {
                            IntruderDetailView(store: store, item: item, onShare: onShare) { deleting = item }
                        } label: {
                            IntruderRow(store: store, item: item)
                        }
                        .swipeActions {
                            Button("Delete", systemImage: "trash", role: .destructive) { deleting = item }
                        }
                    }
                } header: {
                    Text(group.day.formatted(.relative(presentation: .named, unitsStyle: .wide)).capitalized)
                        .textCase(nil)
                }
            }
        }
        .navigationTitle("Intruders")
        .toolbar {
            if !store.intruders.isEmpty {
                ToolbarItem(placement: .primaryAction) {
                    Button("Delete all", systemImage: "trash") { deletingAll = true }
                }
            }
        }
        .onAppear { IntrudersSeen.markSeen() }
        .confirmSheet(
            item: $deleting, systemImage: "trash", title: "Delete this photo?",
            message: "The photo is deleted for good."
        ) { item in
            [ConfirmAction(title: "Delete photo", role: .destructive) { delete([item.id]) }]
        }
        .confirmSheet(
            isPresented: $deletingAll, systemImage: "trash", title: "Delete all intruder photos?",
            message: "The photos are deleted for good.",
            actions: [
                ConfirmAction(title: "Delete all", role: .destructive) {
                    delete(Set(store.intruders.map(\.id)))
                }
            ]
        )
    }

    private func delete(_ ids: Set<String>) {
        Task { _ = await store.deletePermanently(ids: ids) }
    }
}

private struct IntruderRow: View {
    let store: LibraryStore
    let item: LibraryItem

    @State private var image: UIImage?

    var body: some View {
        HStack(spacing: 12) {
            IntruderThumb(image: image)
                .frame(width: 52, height: 64)
            VStack(alignment: .leading, spacing: 2) {
                Text(item.intruderAttempt?.title ?? "Failed unlock")
                    .font(.body.weight(.medium))
                Text(item.date.formatted(date: .omitted, time: .shortened))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
        .task(id: item.id) { image = await store.thumbnail(for: item, large: false) }
    }
}

private struct IntruderThumb: View {
    let image: UIImage?

    var body: some View {
        Color.secondary.opacity(0.15)
            .overlay {
                if let image {
                    SecureImage(image: image, contentMode: .scaleAspectFill)
                } else {
                    Image(systemName: "person.crop.square")
                        .foregroundStyle(.secondary)
                }
            }
            .clipShape(.rect(cornerRadius: 8))
    }
}

/// One intruder photo with what happened.
struct IntruderDetailView: View {
    let store: LibraryStore
    let item: LibraryItem
    let onShare: (LibraryItem) -> Void
    let onDelete: () -> Void

    @State private var image: UIImage?

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                Color.secondary.opacity(0.15)
                    .aspectRatio(3 / 4, contentMode: .fit)
                    .overlay {
                        if let image {
                            SecureImage(image: image, contentMode: .scaleAspectFill)
                        } else {
                            ProgressView()
                        }
                    }
                    .clipShape(.rect(cornerRadius: 20))
                VStack(spacing: 0) {
                    row("Attempt", Text(item.intruderAttempt?.title ?? "Failed unlock"))
                    Divider()
                    row("Time", Text(item.date.formatted(date: .complete, time: .standard)))
                    if let consequence = item.intruderAttempt?.consequence {
                        Divider()
                        row("Then", Text(consequence))
                    }
                }
                .padding(.horizontal, 16)
                .background(.fill.tertiary, in: .rect(cornerRadius: 16))
                Text("Taken with the front camera after the failed attempt. A hint, not proof.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .padding()
            .frame(maxWidth: 520)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle(item.date.formatted(date: .abbreviated, time: .shortened))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .bottomBar) {
                Button("Share", systemImage: "square.and.arrow.up") { onShare(item) }
                Spacer()
                Button("Delete", systemImage: "trash", role: .destructive, action: onDelete)
            }
        }
        .task(id: item.id) { image = await store.thumbnail(for: item, large: true) }
    }

    private func row(_ label: LocalizedStringKey, _ value: Text) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label).foregroundStyle(.secondary)
            Spacer(minLength: 16)
            value.multilineTextAlignment(.trailing)
        }
        .font(.subheadline)
        .padding(.vertical, 12)
    }
}

/// Shown once after an unlock when someone tried to get in since the last one.
struct IntruderReportSheet: View {
    let report: IntruderReport
    let onShow: () -> Void
    let onDeleteAll: () -> Void

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.system(size: 44))
                    .foregroundStyle(.orange)
                    .padding(.top, 32)
                    .accessibilityHidden(true)
                VStack(spacing: 8) {
                    Text("\(report.entries.count) intruder attempts")
                        .font(.title2.bold())
                    Text("Since your last unlock, someone tried to open your vault.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal)
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(alignment: .top, spacing: 10) {
                        ForEach(report.entries) { entry in
                            VStack(alignment: .leading, spacing: 6) {
                                IntruderThumb(image: entry.image)
                                    .frame(width: 120, height: 150)
                                Text(entry.attempt.title)
                                    .font(.caption.weight(.medium))
                                    .lineLimit(2)
                                    .fixedSize(horizontal: false, vertical: true)
                                Text(entry.date.formatted(date: .omitted, time: .shortened))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            .frame(width: 120, alignment: .leading)
                        }
                    }
                    .padding(.horizontal)
                }
            }
        }
        .scrollBounceBehavior(.basedOnSize)
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 10) {
                Button {
                    dismiss()
                    onShow()
                } label: {
                    Text("Show").frame(maxWidth: .infinity)
                }
                .buttonStyle(.glassProminent)
                .foregroundStyle(Theme.onAccent)
                .controlSize(.large)
                Button("Delete all", role: .destructive) {
                    dismiss()
                    onDeleteAll()
                }
            }
            .padding(.horizontal)
            .padding(.bottom)
        }
        .presentationDetents([.fraction(0.75), .large])
    }
}
