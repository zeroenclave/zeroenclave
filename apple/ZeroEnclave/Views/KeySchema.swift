import SwiftUI

/// Which key opens which, from the ways into the vault down to one encrypted file: the scheme of the
/// cryptography page on the website, drawn so that it follows language, appearance and text size.
struct KeySchema: View {
    /// Least width of one of the three ways in; below that they stand on top of each other.
    @ScaledMetric(relativeTo: .caption) private var entryWidth: CGFloat = 92

    private static let gap: CGFloat = 8
    private static let railWidth: CGFloat = 20

    var body: some View {
        ViewThatFits(in: .horizontal) {
            scheme { sideBySide }
            scheme { stacked }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(
            "The master password, the recovery key and \(Biometry.current.name) or PIN each open the vault key. The vault key opens the key of each file."
        )
    }

    private func scheme(@ViewBuilder entries: () -> some View) -> some View {
        VStack(spacing: 0) {
            entries()
            box("Vault key", Text(verbatim: "256-bit"), icon: "key.horizontal.fill", isAccent: true)
            arrow
            box("File key", Text("One per file"), icon: "key.fill")
            arrow
            box("Encrypted file", Text(verbatim: "AES-256-GCM"), icon: "lock.doc.fill")
        }
    }

    // MARK: Ways in

    private var sideBySide: some View {
        VStack(spacing: 0) {
            HStack(spacing: Self.gap) {
                entry("Master password", Text(verbatim: "Argon2id · 64 MiB"))
                entry("Recovery key", Text(verbatim: "256-bit"))
                entry("\(Biometry.current.name) or PIN", nil)
            }
            .fixedSize(horizontal: false, vertical: true)
            JoinLines(gap: Self.gap)
                .stroke(Theme.mint, style: Self.line)
                .frame(height: 32)
        }
    }

    private var stacked: some View {
        VStack(spacing: 0) {
            VStack(spacing: 0) {
                railed(isFirst: true) { entry("Master password", Text(verbatim: "Argon2id · 64 MiB")) }
                railed { entry("Recovery key", Text(verbatim: "256-bit")) }
                railed { entry("\(Biometry.current.name) or PIN", nil) }
            }
            RailEnd(inset: Self.railWidth / 2)
                .stroke(Theme.mint, style: Self.line)
                .frame(height: 32)
        }
    }

    private func railed(isFirst: Bool = false, @ViewBuilder content: () -> some View) -> some View {
        HStack(spacing: 0) {
            content().padding(.vertical, Self.gap / 2)
            Rail(isFirst: isFirst)
                .stroke(Theme.mint, style: Self.line)
                .frame(width: Self.railWidth)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func entry(_ title: LocalizedStringKey, _ detail: Text?) -> some View {
        labels(title, detail, font: .caption)
            .padding(.horizontal, 6)
            .padding(.vertical, 10)
            .frame(minWidth: entryWidth, idealWidth: entryWidth, maxWidth: .infinity, maxHeight: .infinity)
            .background(.fill.tertiary, in: .rect(cornerRadius: 12))
    }

    // MARK: Parts

    private static let line = StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round)

    private func box(_ title: LocalizedStringKey, _ detail: Text, icon: String, isAccent: Bool = false) -> some View {
        HStack(spacing: 10) {
            Image(systemName: icon).foregroundStyle(Theme.mint)
            labels(title, detail, font: .subheadline)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(minWidth: 180)
        .background(
            isAccent ? AnyShapeStyle(Theme.mint.opacity(0.15)) : AnyShapeStyle(.fill.tertiary), in: .rect(cornerRadius: 12)
        )
        .overlay {
            if isAccent { RoundedRectangle(cornerRadius: 12).strokeBorder(Theme.mint, lineWidth: 1.5) }
        }
    }

    private func labels(_ title: LocalizedStringKey, _ detail: Text?, font: Font) -> some View {
        VStack(spacing: 2) {
            Text(title).font(font.weight(.semibold))
            if let detail { detail.font(.caption2).foregroundStyle(.secondary) }
        }
        .multilineTextAlignment(.center)
        .fixedSize(horizontal: false, vertical: true)
    }

    private var arrow: some View {
        ArrowDown().stroke(Theme.mint, style: Self.line).frame(width: 10, height: 24)
    }
}

extension Path {
    /// Arrow tip that ends just above `point`, so it does not touch the box below.
    fileprivate mutating func addTip(at point: CGPoint) {
        move(to: CGPoint(x: point.x - 4, y: point.y - 6))
        addLine(to: CGPoint(x: point.x, y: point.y - 2))
        addLine(to: CGPoint(x: point.x + 4, y: point.y - 6))
    }
}

private struct ArrowDown: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: rect.midX, y: rect.minY + 2))
        path.addLine(to: CGPoint(x: rect.midX, y: rect.maxY - 2))
        path.addTip(at: CGPoint(x: rect.midX, y: rect.maxY))
        return path
    }
}

/// From the middle of three equally wide boxes to one point below.
private struct JoinLines: Shape {
    let gap: CGFloat

    func path(in rect: CGRect) -> Path {
        var path = Path()
        let width = (rect.width - 2 * gap) / 3
        let bus = rect.minY + rect.height * 0.45
        let left = rect.minX + width / 2
        let right = rect.maxX - width / 2
        path.move(to: CGPoint(x: left, y: rect.minY + 2))
        path.addLine(to: CGPoint(x: left, y: bus))
        path.addLine(to: CGPoint(x: right, y: bus))
        path.addLine(to: CGPoint(x: right, y: rect.minY + 2))
        path.move(to: CGPoint(x: rect.midX, y: rect.minY + 2))
        path.addLine(to: CGPoint(x: rect.midX, y: rect.maxY - 2))
        path.addTip(at: CGPoint(x: rect.midX, y: rect.maxY))
        return path
    }
}

/// Beside one of the stacked boxes: from its edge to the line that runs down.
private struct Rail: Shape {
    let isFirst: Bool

    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: rect.minX + 2, y: rect.midY))
        path.addLine(to: CGPoint(x: rect.midX, y: rect.midY))
        path.move(to: CGPoint(x: rect.midX, y: isFirst ? rect.midY : rect.minY))
        path.addLine(to: CGPoint(x: rect.midX, y: rect.maxY))
        return path
    }
}

/// From the line beside the stacked boxes back to the middle.
private struct RailEnd: Shape {
    let inset: CGFloat

    func path(in rect: CGRect) -> Path {
        var path = Path()
        let bus = rect.minY + rect.height * 0.35
        path.move(to: CGPoint(x: rect.maxX - inset, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX - inset, y: bus))
        path.addLine(to: CGPoint(x: rect.midX, y: bus))
        path.addLine(to: CGPoint(x: rect.midX, y: rect.maxY - 2))
        path.addTip(at: CGPoint(x: rect.midX, y: rect.maxY))
        return path
    }
}

#Preview {
    KeySchema().padding()
}
