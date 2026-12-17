import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui

ColumnLayout
{
    required property var dialog
    property alias modeField: graphicsModeField
    property alias displayDeviceField: displayDeviceField
    property alias accelerationField: accelerationField
    property alias renderField: renderField
    property alias gpuField: gpuField

    Layout.fillWidth: true
    spacing: dialog.spacing
    visible: dialog.editing || dialog.customConfigurationEnabled

    Maui.SectionItem
    {
        Layout.fillWidth: true
        enabled: dialog.editable
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "Graphics mode")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Use a virtual display or assign a dedicated GPU to the VM.")
        label2.wrapMode: Text.Wrap
    }

    ComboBox
    {
        popup.enter: Transition
        {
            PropertyAction { property: "scale"; value: 1 }
            NumberAnimation
            {
                property: "opacity"
                from: 0
                to: 1
                duration: Maui.Style.enableEffects ? Maui.Style.units.shortDuration : 0
            }
        }
        enabled: dialog.editable
        id: graphicsModeField
        Layout.fillWidth: true
        textRole: "label"
        valueRole: "value"
        model: dialog.architecture === "x86_64" && dialog.launchRequirements.hostArchitecture === "x86_64"
            ? graphicsModes : standardMode
        ListModel
        {
            id: graphicsModes
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Standard display"); value: "standard" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "GPU passthrough"); value: "passthrough" }
        }
        ListModel
        {
            id: standardMode
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Standard display"); value: "standard" }
        }
    }

    Maui.SectionItem
    {
        Layout.fillWidth: true
        enabled: dialog.editable
        visible: graphicsModeField.currentValue === "standard"
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "Display adapter")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Choose an adapter supported by the guest operating system.")
        label2.wrapMode: Text.Wrap
    }

    ComboBox
    {
        popup.enter: Transition
        {
            PropertyAction { property: "scale"; value: 1 }
            NumberAnimation
            {
                property: "opacity"
                from: 0
                to: 1
                duration: Maui.Style.enableEffects ? Maui.Style.units.shortDuration : 0
            }
        }
        enabled: dialog.editable
        visible: graphicsModeField.currentValue === "standard"
        id: displayDeviceField
        Layout.fillWidth: true
        textRole: "label"
        valueRole: "value"
        model: dialog.architecture === "aarch64" ? armDisplay : x86Displays
        ListModel
        {
            id: x86Displays
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Virtio"); value: "virtio" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "QXL"); value: "qxl" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "VGA"); value: "vga" }
        }
        ListModel
        {
            id: armDisplay
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Virtio"); value: "virtio" }
        }
    }

    Maui.SectionItem
    {
        enabled: dialog.editable
        leftPadding: 0
        rightPadding: 0
        Layout.fillWidth: true
        flat: true
        label1.text: qsTranslate("NewVirtualMachineDialog", "Virtual 3D Acceleration")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Use a host GPU to accelerate Virtio graphics.")
        label2.wrapMode: Text.Wrap
        visible: dialog.editing && (graphicsModeField.currentValue === "standard")

        template.content: Switch { id: accelerationField; enabled: dialog.editable && displayDeviceField.currentValue === "virtio";  }
    }

    Maui.SectionItem
    {
        enabled: dialog.editable
        leftPadding: 0
        rightPadding: 0
        Layout.fillWidth: true
        flat: true
        label1.text: qsTranslate("NewVirtualMachineDialog", "Rendering GPU")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Selected automatically. Choose another GPU if needed.")
        label2.wrapMode: Text.Wrap
        visible: dialog.editing && (graphicsModeField.currentValue === "standard" && accelerationField.checked)

    }

    ComboBox
    {
        visible: dialog.editing && (graphicsModeField.currentValue === "standard" && accelerationField.checked)
        id: renderField
        Layout.fillWidth: true
        enabled: dialog.editable && dialog.renderDeviceChoices.length > 0
        textRole: "label"
        valueRole: "value"
        model: dialog.renderDeviceChoices
        displayText: count > 0 ? currentText : qsTranslate("NewVirtualMachineDialog", "No rendering GPU available")
        popup.enter: Transition
        {
            PropertyAction { property: "scale"; value: 1 }
            NumberAnimation
            {
                property: "opacity"
                from: 0
                to: 1
                duration: Maui.Style.enableEffects ? Maui.Style.units.shortDuration : 0
            }
        }
        delegate: MenuItem
        {
            required property var modelData
            required property int index
            width: ListView.view.width
            text: modelData.label
            enabled: modelData.selectable
            highlighted: renderField.highlightedIndex === index
        }
    }

    Maui.FlexSectionItem
    {
        Layout.fillWidth: true
        visible: renderField.visible && !dialog.renderDeviceAvailable
        flat: false
        iconSource: "emblem-warning"
        label1.text: qsTranslate("NewVirtualMachineDialog", "Rendering GPU Unavailable")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Choose an accessible GPU or turn off Virtual 3D Acceleration.")
        label2.wrapMode: Text.Wrap
    }

    Maui.SectionItem
    {
        enabled: dialog.editable
        leftPadding: 0
        rightPadding: 0
        Layout.fillWidth: true
        flat: true
        label1.text: qsTranslate("NewVirtualMachineDialog", "GPU")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Choose a dedicated GPU. The primary host GPU is unavailable for passthrough.")
        label2.wrapMode: Text.Wrap
        visible: graphicsModeField.currentValue === "passthrough"

    }

    ComboBox
    {
        visible: graphicsModeField.currentValue === "passthrough"
        id: gpuField
        Layout.fillWidth: true
        enabled: dialog.editable && dialog.dedicatedGpuCount > 0
        textRole: "label"
        valueRole: "value"
        model: dialog.gpuChoices
        delegate: MenuItem
        {
            required property var modelData
            required property int index
            width: ListView.view.width
            text: modelData.label
            enabled: modelData.selectable
            highlighted: gpuField.highlightedIndex === index
        }
    }

    Maui.FlexSectionItem
    {
        Layout.fillWidth: true
        visible: graphicsModeField.currentValue === "passthrough"
        flat: false
        wide: true
        iconSource: "emblem-warning"
        label1.text: qsTranslate("NewVirtualMachineDialog", "GPU Passthrough Setup")
        label1.wrapMode: Text.NoWrap
        label1.maximumLineCount: 1
        label2.text: qsTranslate("NewVirtualMachineDialog", "Reserves non-host GPUs. Reboot required.")
        label2.wrapMode: Text.NoWrap
        label2.maximumLineCount: 1
        label2.elide: Text.ElideRight

        Button
        {
            text: dialog.preparingGpu ? qsTranslate("NewVirtualMachineDialog", "Enabling Static Binding…")
                : dialog.gpuBindingEnabled ? qsTranslate("NewVirtualMachineDialog", "Reboot Required") : qsTranslate("NewVirtualMachineDialog", "Enable")
            enabled: dialog.editable && dialog.dedicatedGpuCount > 0 && !dialog.gpuBindingEnabled
            onClicked:
            {
                dialog.preparingGpu = true
                dialog.gpuPreparationMessage = ""
                machineManager.enableGpuBinding()
            }
        }
    }

    Maui.FlexSectionItem
    {
        Layout.fillWidth: true
        visible: graphicsModeField.currentValue === "passthrough"
            && (dialog.gpuPreparationMessage.length > 0 || dialog.dedicatedGpuCount === 0)
        flat: false
        iconSource: dialog.gpuBindingEnabled ? "emblem-info" : "emblem-warning"
        label1.text: dialog.gpuPreparationMessage.length > 0 ? dialog.gpuPreparationMessage
            : dialog.gpuDiscoveryError.length > 0 ? qsTranslate("NewVirtualMachineDialog", "Could not detect GPUs: %1").arg(dialog.gpuDiscoveryError)
            : qsTranslate("NewVirtualMachineDialog", "No dedicated non-host GPU was detected.")
        label1.wrapMode: Text.Wrap
    }
}
