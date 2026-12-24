import SwiftUI

extension View {
    /// Alert with a name field; `onConfirm` only receives a valid, trimmed name.
    func albumNameAlert(
        _ title: LocalizedStringKey, confirm: LocalizedStringKey, isPresented: Binding<Bool>,
        text: Binding<String>, placeholder: LocalizedStringKey = "Album name",
        onConfirm: @escaping (String) -> Void
    ) -> some View {
        alert(title, isPresented: isPresented) {
            TextField(placeholder, text: text)
                .multilineTextAlignment(.center)
            Button("Cancel", role: .cancel) {}
            Button(confirm) {
                if let name = AlbumName.validated(text.wrappedValue) { onConfirm(name) }
            }
            .disabled(AlbumName.validated(text.wrappedValue) == nil)
        }
    }
}
