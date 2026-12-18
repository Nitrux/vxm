import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui
import ".."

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
        model: dialog.architecture === "x86_64" && dialog.hardwareLimits.hostArchitecture === "x86_64"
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
        readonly property bool activeBinding: ["active", "failed-disable"].includes(dialog.gpuBindingState)
        readonly property bool rebootPending: ["pending-enable", "pending-disable"].includes(dialog.gpuBindingState)
        id: bindingBanner
        iconSource: dialog.gpuBindingState === "active" ? "emblem-default" : "emblem-warning"
        label1.text: bindingBanner.activeBinding ? qsTranslate("NewVirtualMachineDialog", "Static binding active")
            : dialog.gpuBindingState === "pending-enable" ? qsTranslate("NewVirtualMachineDialog", "Reboot to activate static binding")
            : dialog.gpuBindingState === "pending-disable" ? qsTranslate("NewVirtualMachineDialog", "Reboot to disable static binding")
            : dialog.gpuBindingState === "failed-enable" ? qsTranslate("NewVirtualMachineDialog", "Static binding inactive")
            : qsTranslate("NewVirtualMachineDialog", "GPU Passthrough Setup")
        label1.wrapMode: Text.Wrap
        label1.elide: Text.ElideNone
        label2.text: dialog.gpuBindingState === "active" ? qsTranslate("NewVirtualMachineDialog", "Dedicated GPUs are reserved for virtual machines. Disable static binding to return them to the host after a reboot.")
            : dialog.gpuBindingState === "pending-enable" ? qsTranslate("NewVirtualMachineDialog", "Static binding is configured. Restart the host before using GPU passthrough.")
            : dialog.gpuBindingState === "pending-disable" ? qsTranslate("NewVirtualMachineDialog", "Restart the host to return the reserved GPUs to the host.")
            : dialog.gpuBindingState === "failed-enable" ? qsTranslate("NewVirtualMachineDialog", "Static binding did not become active after the reboot. Activate it again.")
            : dialog.gpuBindingState === "failed-disable" ? qsTranslate("NewVirtualMachineDialog", "Static binding is still active after the reboot. Disable it again.")
            : qsTranslate("NewVirtualMachineDialog", "Reserves dedicated GPUs for virtual machines. Restart the host to apply.")
        label2.wrapMode: Text.Wrap
        label2.elide: Text.ElideNone

        Button
        {
            id: bindingButton
            text: bindingBanner.rebootPending ? qsTranslate("NewVirtualMachineDialog", "Reboot")
                : bindingBanner.activeBinding ? qsTranslate("NewVirtualMachineDialog", "Disable") : qsTranslate("NewVirtualMachineDialog", "Enable")
            enabled: !machineManager.busy && (bindingBanner.rebootPending
                || (dialog.editable && (bindingBanner.activeBinding || dialog.dedicatedGpuCount > 0)))
            contentItem: Item
            {
                implicitWidth: Math.max(bindingLabel.implicitWidth, bindingSpinner.implicitWidth)
                implicitHeight: Math.max(bindingLabel.implicitHeight, bindingSpinner.implicitHeight)
                Label
                {
                    id: bindingLabel
                    anchors.centerIn: parent
                    text: bindingButton.text
                    font: bindingButton.font
                    color: bindingButton.palette.buttonText
                    visible: !dialog.preparingGpu
                }
                ActionBusyIndicator
                {
                    id: bindingSpinner
                    anchors.centerIn: parent
                    running: dialog.preparingGpu
                }
            }
            onClicked:
            {
                dialog.gpuPreparationMessage = ""
                if (bindingBanner.rebootPending) machineManager.rebootHost()
                else if (bindingBanner.activeBinding) machineManager.disableGpuBinding()
                else machineManager.enableGpuBinding()
            }
        }
    }

    Maui.FlexSectionItem
    {
        Layout.fillWidth: true
        visible: graphicsModeField.currentValue === "passthrough"
            && (dialog.gpuPreparationMessage.length > 0 || dialog.dedicatedGpuCount === 0)
        flat: false
        iconSource: "emblem-warning"
        label1.text: dialog.gpuPreparationMessage.length > 0 ? dialog.gpuPreparationMessage
            : dialog.gpuDiscoveryError.length > 0 ? qsTranslate("NewVirtualMachineDialog", "Could not detect GPUs: %1").arg(dialog.gpuDiscoveryError)
            : qsTranslate("NewVirtualMachineDialog", "No dedicated non-host GPU was detected.")
        label1.wrapMode: Text.Wrap
    }
}
