import SwiftUI

extension EnvironmentValues {
    /// Links what was tapped with the page it opens, so the page grows out of it and shrinks back.
    @Entry var zoom: Namespace.ID?
}

extension View {
    /// The tapped button or tile; rows with a chevron open their page from the right instead. IDs are unique on everything that can be on screen or behind it, so a
    /// photo in an album and the same one in All Photos need different ones.
    func zoomSource(_ id: String) -> some View { modifier(ZoomSource(id: id)) }

    /// The page: pushed, as a sheet or full screen. Without a visible source it just scales in, and
    /// with Reduce Motion iOS fades it.
    func zooms(from id: String) -> some View { modifier(ZoomPage(id: id)) }
}

extension ToolbarContent {
    @ToolbarContentBuilder
    func zoomSource(_ id: String, in zoom: Namespace.ID?) -> some ToolbarContent {
        if let zoom { matchedTransitionSource(id: id, in: zoom) } else { self }
    }
}

private struct ZoomSource: ViewModifier {
    let id: String
    @Environment(\.zoom) private var zoom

    func body(content: Content) -> some View {
        if let zoom { content.matchedTransitionSource(id: id, in: zoom) } else { content }
    }
}

private struct ZoomPage: ViewModifier {
    let id: String
    @Environment(\.zoom) private var zoom

    func body(content: Content) -> some View {
        if let zoom { content.navigationTransition(.zoom(sourceID: id, in: zoom)) } else { content }
    }
}
