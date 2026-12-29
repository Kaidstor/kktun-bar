import SwiftUI

struct SectionTabs: NSViewRepresentable {
    @Binding var section: Int
    let labels: [String]

    final class Coordinator: NSObject {
        let selection: Binding<Int>

        init(_ selection: Binding<Int>) { self.selection = selection }

        @MainActor @objc func selectSection(_ control: NSSegmentedControl) {
            selection.wrappedValue = control.selectedSegment
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator($section) }

    func makeNSView(context: Context) -> NSSegmentedControl {
        let control = NSSegmentedControl(labels: labels, trackingMode: .selectOne,
                                         target: context.coordinator, action: #selector(Coordinator.selectSection(_:)))
        control.segmentDistribution = .fillEqually
        control.setContentHuggingPriority(.defaultLow, for: .horizontal)
        control.setAccessibilityLabel("Показать")
        return control
    }

    func updateNSView(_ control: NSSegmentedControl, context: Context) {
        for (index, label) in labels.enumerated() where control.label(forSegment: index) != label {
            control.setLabel(label, forSegment: index)
        }
        if control.selectedSegment != section { control.selectedSegment = section }
    }
}
