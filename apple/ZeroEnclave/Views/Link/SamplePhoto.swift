import SwiftUI

/// A drawn landscape that stands for "a photo" on explaining pages, so they never show the vault.
/// Looks the same in light and dark, like a photo does.
struct SamplePhoto: View {
    var body: some View {
        Canvas { context, size in
            let w = size.width
            let h = size.height
            let horizon = h * 0.72

            func ridge(_ points: [(CGFloat, CGFloat)]) -> Path {
                var path = Path()
                path.move(to: CGPoint(x: 0, y: horizon))
                for (x, y) in points { path.addLine(to: CGPoint(x: w * x, y: h * y)) }
                path.addLine(to: CGPoint(x: w, y: horizon))
                path.closeSubpath()
                return path
            }
            func vertical(_ colors: [Color], _ from: CGFloat, _ to: CGFloat) -> GraphicsContext.Shading {
                .linearGradient(
                    Gradient(colors: colors), startPoint: CGPoint(x: 0, y: from), endPoint: CGPoint(x: 0, y: to))
            }

            // Sky
            context.fill(
                Path(CGRect(origin: .zero, size: size)),
                with: vertical(
                    [
                        Color(red: 0.29, green: 0.47, blue: 0.72), Color(red: 0.62, green: 0.73, blue: 0.85),
                        Color(red: 0.98, green: 0.83, blue: 0.66),
                    ], 0, horizon))
            // Sun with its glow
            let sun = CGPoint(x: w * 0.68, y: h * 0.36)
            context.fill(
                Path(ellipseIn: CGRect(x: sun.x - w * 0.32, y: sun.y - w * 0.32, width: w * 0.64, height: w * 0.64)),
                with: .radialGradient(
                    Gradient(colors: [.white.opacity(0.75), .white.opacity(0)]), center: sun, startRadius: 0,
                    endRadius: w * 0.32))
            context.fill(
                Path(ellipseIn: CGRect(x: sun.x - w * 0.07, y: sun.y - w * 0.07, width: w * 0.14, height: w * 0.14)),
                with: .color(Color(red: 1, green: 0.97, blue: 0.88)))
            // Far ridge, hazy
            context.fill(
                ridge([
                    (0, 0.50), (0.12, 0.43), (0.22, 0.48), (0.38, 0.33), (0.47, 0.41), (0.55, 0.38), (0.72, 0.52),
                    (0.86, 0.46), (1, 0.54),
                ]),
                with: vertical(
                    [Color(red: 0.44, green: 0.53, blue: 0.68), Color(red: 0.70, green: 0.72, blue: 0.77)],
                    h * 0.33, horizon))
            // Near ridge
            context.fill(
                ridge([
                    (0, 0.60), (0.10, 0.56), (0.24, 0.64), (0.40, 0.66), (0.56, 0.60), (0.74, 0.50), (0.84, 0.56),
                    (1, 0.47),
                ]),
                with: vertical(
                    [Color(red: 0.17, green: 0.29, blue: 0.36), Color(red: 0.25, green: 0.40, blue: 0.42)],
                    h * 0.47, horizon))
            // Water with the light of the sun
            context.fill(
                Path(CGRect(x: 0, y: horizon, width: w, height: h - horizon)),
                with: vertical(
                    [Color(red: 0.62, green: 0.66, blue: 0.68), Color(red: 0.18, green: 0.32, blue: 0.45)], horizon, h))
            for (index, width) in [0.24, 0.17, 0.21, 0.12, 0.15].enumerated() {
                let y = horizon + h * (0.025 + 0.05 * CGFloat(index))
                context.fill(
                    Path(
                        roundedRect: CGRect(x: sun.x - w * width / 2, y: y, width: w * width, height: h * 0.010),
                        cornerRadius: h * 0.005),
                    with: .color(Color(red: 1, green: 0.93, blue: 0.80).opacity(0.65 - 0.1 * Double(index))))
            }
        }
        .accessibilityHidden(true)
    }
}
