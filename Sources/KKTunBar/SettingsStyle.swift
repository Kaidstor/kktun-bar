import SwiftUI

struct SettingsBackground: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceTransparency) private var solid
    var sidebar = false

    var body: some View {
        let dark = scheme == .dark
        let colors: [Color] = dark
            ? [Color(red: 0.079, green: 0.066, blue: 0.145), Color(red: 0.103, green: 0.081, blue: 0.205)]
            : [Color(red: 0.96, green: 0.96, blue: 0.99), Color(red: 0.92, green: 0.92, blue: 0.98)]
        ZStack {
            if !solid { Backdrop() }
            LinearGradient(colors: colors, startPoint: .top, endPoint: .bottom)
                .opacity(solid ? 1 : sidebar ? 0.87 : 0.96)
            if sidebar { Color.white.opacity(dark ? 0.035 : 0.26) }
        }.ignoresSafeArea()
    }

    private struct Backdrop: NSViewRepresentable {
        func makeNSView(context: Context) -> NSVisualEffectView {
            let view = NSVisualEffectView()
            view.material = .sidebar
            view.blendingMode = .behindWindow
            view.state = .active
            return view
        }
        func updateNSView(_ view: NSVisualEffectView, context: Context) {}
    }
}

struct SettingsIcon: View {
    let symbol: String
    let tint: Color
    var size: CGFloat = 22

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: size * 0.25, style: .continuous)
        Image(systemName: symbol)
            .font(.system(size: size * 0.62, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(tint.gradient, in: shape)
            .overlay(shape.strokeBorder(.white.opacity(0.18), lineWidth: 0.7))
            .shadow(color: .black.opacity(0.12), radius: 1, y: 1)
            .accessibilityHidden(true)
    }

    init(_ symbol: String, _ tint: Color, size: CGFloat = 22) {
        self.symbol = symbol
        self.tint = tint
        self.size = size
    }

    init(group: WatchGroup, size: CGFloat = 22) {
        switch group.name {
        case "Gemini": self.init("sparkles", .indigo, size: size)
        case "Codex": self.init("terminal", .teal, size: size)
        case "Claude": self.init("asterisk", Color(red: 0.83, green: 0.43, blue: 0.30), size: size)
        default: self.init(group.icon, .blue, size: size)
        }
    }
}

struct SettingsCard<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) { content }
            .padding(.horizontal, 12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.white.opacity(scheme == .dark ? 0.035 : 0.78),
                        in: RoundedRectangle(cornerRadius: 13, style: .continuous))
    }
}

struct SettingsRow<Trailing: View>: View {
    let title: String
    let detail: String?
    @ViewBuilder let trailing: Trailing

    init(_ title: String, detail: String? = nil, @ViewBuilder trailing: () -> Trailing) {
        self.title = title
        self.detail = detail
        self.trailing = trailing()
    }

    var body: some View {
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                if let detail {
                    Text(detail).font(.system(size: 12)).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
            trailing
        }
        .padding(.vertical, 10)
        .frame(minHeight: 46)
    }
}

struct SettingsButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13, weight: .medium))
            .padding(.horizontal, 12).frame(height: 26)
            .background(.primary.opacity(configuration.isPressed ? 0.18 : 0.085),
                        in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .opacity(enabled ? 1 : 0.45)
    }
}

struct SettingsLinkStyle: ButtonStyle {
    var selected: Bool = false
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .padding(.horizontal, 7).frame(height: 34)
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
            .background(.primary.opacity(configuration.isPressed ? 0.13 : selected ? 0.085 : hovering ? 0.045 : 0),
                        in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            .onHover { hovering = $0 }
            .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

struct SettingsDetail<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.displayScale) private var scale
    @Environment(\.accessibilityReduceTransparency) private var opaque
    @State private var scrolled = false
    @ViewBuilder let content: Content

    var body: some View {
        ScrollView {
            content.onGeometryChange(for: Bool.self) {
                $0.frame(in: .scrollView(axis: .vertical)).minY < -0.5
            } action: { scrolled = $0 }
        }
        .withoutSystemEdge()
        .safeAreaInset(edge: .top, spacing: 0) {
            ZStack(alignment: .bottom) {
                if scrolled {
                    let tint = scheme == .dark
                        ? Color(red: 0.104, green: 0.094, blue: 0.184)
                        : Color(red: 0.95, green: 0.95, blue: 0.985)
                    LinearGradient(colors: [tint, tint.opacity(opaque ? 1 : 0.83)], startPoint: .top, endPoint: .bottom)
                    Rectangle().fill(.primary.opacity(0.10)).frame(height: 1 / scale).offset(y: 1 / scale)
                }
            }
            .frame(maxWidth: .infinity).frame(height: 52)
        }
    }
}

extension View {
    func sidebarHeader<Header: View>(height: CGFloat, @ViewBuilder _ header: () -> Header) -> some View {
        withoutSystemEdge().mask {
            VStack(spacing: 0) {
                LinearGradient(stops: [
                    .init(color: .clear, location: 0.34),
                    .init(color: .black.opacity(0.42), location: 0.62),
                    .init(color: .black, location: 1)
                ], startPoint: .top, endPoint: .bottom)
                .frame(height: height)
                Color.black
                LinearGradient(colors: [.black, .clear], startPoint: .top, endPoint: .bottom)
                    .frame(height: 12)
            }.ignoresSafeArea()
        }
        .safeAreaInset(edge: .top, spacing: 0) {
            header().frame(height: height, alignment: .bottom)
        }
    }

    @ViewBuilder fileprivate func withoutSystemEdge() -> some View {
        if #available(macOS 26, *) {
            scrollEdgeEffectHidden(true, for: .top)
        } else {
            self
        }
    }

    func blurUnderHeader() -> some View {
        visualEffect { content, proxy in
            // The scroll coordinate origin already includes the header inset.
            let y = proxy.frame(in: .scrollView(axis: .vertical)).midY
            return content.blur(radius: min(2.5, max(0, -y / 24)))
        }
    }

    @ViewBuilder func settingsCapsule() -> some View {
        if #available(macOS 26.0, *) {
            glassEffect(.regular, in: Capsule())
        } else {
            background(.primary.opacity(0.09), in: Capsule())
        }
    }
}
