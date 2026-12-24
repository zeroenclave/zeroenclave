import SwiftUI

/// Top left while selecting: selects every visible item, or clears them once all are selected.
struct SelectAllButton: View {
    let ids: [String]
    @Binding var selection: Set<String>

    private var allSelected: Bool { !ids.isEmpty && selection.isSuperset(of: ids) }

    var body: some View {
        Button(allSelected ? "Deselect All" : "Select All") {
            if allSelected { selection.subtract(ids) } else { selection.formUnion(ids) }
        }
        .disabled(ids.isEmpty)
    }
}
