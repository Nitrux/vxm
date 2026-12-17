import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui

ColumnLayout
{
    required property var dialog
    property alias cpuSlider: cpuCoresSlider
    property alias memorySlider: memorySlider

    Layout.fillWidth: true
    spacing: dialog.spacing
    visible: dialog.editing || dialog.customConfigurationEnabled

    Maui.SectionItem
    {
        Layout.fillWidth: true
        enabled: dialog.editable
        visible: dialog.editing || dialog.customConfigurationEnabled
        flat: true
        leftPadding: 0
        rightPadding: 0
        template.content: Label
        {
            text: cpuCoresSlider.enabled ? qsTranslate("NewVirtualMachineDialog", "%1").arg(Math.round(cpuCoresSlider.value)) : "—"
        }
        label1.text: qsTranslate("NewVirtualMachineDialog", "CPU cores")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Number of CPU cores assigned to the VM.")
        label2.wrapMode: Text.Wrap
    }

    Slider
    {
        visible: dialog.editing || dialog.customConfigurationEnabled
        id: cpuCoresSlider
        Layout.fillWidth: true
        from: 1
        to: Math.max(from, dialog.maximumCpuCores)
        stepSize: 1
        onMoved: if (dialog.editing) dialog.customConfigurationEnabled = true
        snapMode: Slider.SnapAlways
        enabled: (dialog.editable) && (dialog.maximumCpuCores >= 1)
    }

    Item
    {
        enabled: dialog.editable
        Layout.fillWidth: true
        visible: (dialog.editing || dialog.customConfigurationEnabled) && (cpuCoresSlider.enabled)
        implicitHeight: childrenRect.height

        Rectangle
        {
            // The strip shows recommendations independently of the current value.
            readonly property real recommendedMaximum: dialog.hardwareLimits.recommendedCpuCores
            readonly property real recommendedFraction: cpuCoresSlider.to > cpuCoresSlider.from
                ? Math.max(0, Math.min(1, (recommendedMaximum + cpuCoresSlider.stepSize / 2 - cpuCoresSlider.from)
                    / (cpuCoresSlider.to - cpuCoresSlider.from)))
                : (recommendedMaximum >= cpuCoresSlider.from ? 1 : 0)
            x: cpuCoresSlider.leftPadding + cpuCoresSlider.handle.width / 2
            width: cpuCoresSlider.availableWidth - cpuCoresSlider.handle.width
            height: Maui.Style.space.small / 2
            color: Maui.Theme.neutralBackgroundColor

            Rectangle
            {
                x: cpuCoresSlider.mirrored ? parent.width - width : 0
                width: parent.width * parent.recommendedFraction
                height: parent.height
                color: Maui.Theme.positiveBackgroundColor
            }
        }

        Repeater
        {
            id: cpuMarks
            model: Math.min(5, Math.max(1, dialog.maximumCpuCores - cpuCoresSlider.from + 1))

            Label
            {
                required property int index
                readonly property real capacity: Math.round(cpuCoresSlider.from
                    + (cpuCoresSlider.to - cpuCoresSlider.from) * index / Math.max(1, cpuMarks.count - 1))
                readonly property real fraction: cpuCoresSlider.to > cpuCoresSlider.from
                    ? (capacity - cpuCoresSlider.from) / (cpuCoresSlider.to - cpuCoresSlider.from) : 0
                readonly property real markPosition: cpuCoresSlider.leftPadding
                    + cpuCoresSlider.handle.width / 2
                    + (cpuCoresSlider.availableWidth - cpuCoresSlider.handle.width)
                      * (cpuCoresSlider.mirrored ? 1 - fraction : fraction)
                x: Math.max(0, Math.min(parent.width - implicitWidth, markPosition - implicitWidth / 2))
                text: qsTranslate("NewVirtualMachineDialog", "\n%1").arg(capacity)
                horizontalAlignment: index === 0 ? Text.AlignLeft
                    : index === cpuMarks.count - 1 ? Text.AlignRight : Text.AlignHCenter
                font.pointSize: Maui.Style.fontSizes.small

                Label
                {
                    x: parent.markPosition - parent.x - implicitWidth / 2
                    text: "│"
                    font: parent.font
                    transform: Scale { yScale: 0.5 }
                }
            }
        }
    }

    Maui.SectionItem
    {
        Layout.fillWidth: true
        enabled: dialog.editable
        visible: dialog.editing || dialog.customConfigurationEnabled
        flat: true
        leftPadding: 0
        rightPadding: 0
        template.content: Label
        {
            text: memorySlider.enabled ? qsTranslate("NewVirtualMachineDialog", "%1 GiB").arg(Math.round(memorySlider.value)) : "—"
        }
        label1.text: qsTranslate("NewVirtualMachineDialog", "Memory (GiB)")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Amount of memory assigned to the VM.")
        label2.wrapMode: Text.Wrap
    }

    Slider
    {
        visible: dialog.editing || dialog.customConfigurationEnabled
        id: memorySlider
        Layout.fillWidth: true
        from: 4
        to: Math.max(from, dialog.maximumMemoryGiB)
        stepSize: 1
        onMoved: if (dialog.editing) dialog.customConfigurationEnabled = true
        snapMode: Slider.SnapAlways
        enabled: (dialog.editable) && (dialog.maximumMemoryGiB >= 4)
    }

    Item
    {
        enabled: dialog.editable
        Layout.fillWidth: true
        visible: (dialog.editing || dialog.customConfigurationEnabled) && (memorySlider.enabled)
        implicitHeight: childrenRect.height

        Rectangle
        {
            // The strip shows recommendations independently of the current value.
            readonly property real recommendedMaximum: dialog.hardwareLimits.recommendedMemoryGiB
            readonly property real recommendedFraction: memorySlider.to > memorySlider.from
                ? Math.max(0, Math.min(1, (recommendedMaximum + memorySlider.stepSize / 2 - memorySlider.from)
                    / (memorySlider.to - memorySlider.from)))
                : (recommendedMaximum >= memorySlider.from ? 1 : 0)
            x: memorySlider.leftPadding + memorySlider.handle.width / 2
            width: memorySlider.availableWidth - memorySlider.handle.width
            height: Maui.Style.space.small / 2
            color: Maui.Theme.neutralBackgroundColor

            Rectangle
            {
                x: memorySlider.mirrored ? parent.width - width : 0
                width: parent.width * parent.recommendedFraction
                height: parent.height
                color: Maui.Theme.positiveBackgroundColor
            }
        }

        Repeater
        {
            id: memoryMarks
            model: Math.min(5, Math.max(1, dialog.maximumMemoryGiB - memorySlider.from + 1))

            Label
            {
                required property int index
                readonly property real capacity: Math.round(memorySlider.from
                    + (memorySlider.to - memorySlider.from) * index / Math.max(1, memoryMarks.count - 1))
                readonly property real fraction: memorySlider.to > memorySlider.from
                    ? (capacity - memorySlider.from) / (memorySlider.to - memorySlider.from) : 0
                readonly property real markPosition: memorySlider.leftPadding
                    + memorySlider.handle.width / 2
                    + (memorySlider.availableWidth - memorySlider.handle.width)
                      * (memorySlider.mirrored ? 1 - fraction : fraction)
                x: Math.max(0, Math.min(parent.width - implicitWidth, markPosition - implicitWidth / 2))
                text: qsTranslate("NewVirtualMachineDialog", "\n%1 GiB").arg(capacity)
                horizontalAlignment: index === 0 ? Text.AlignLeft
                    : index === memoryMarks.count - 1 ? Text.AlignRight : Text.AlignHCenter
                font.pointSize: Maui.Style.fontSizes.small

                Label
                {
                    x: parent.markPosition - parent.x - implicitWidth / 2
                    text: "│"
                    font: parent.font
                    transform: Scale { yScale: 0.5 }
                }
            }
        }
    }
}
