import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui

ColumnLayout
{
    required property var dialog
    property alias modeField: networkModeField
    property alias deviceField: networkDeviceField
    property alias bridgeField: bridgeField
    property alias tapField: tapField

    Layout.fillWidth: true
    spacing: dialog.spacing
    visible: dialog.editing

    Maui.SectionItem
    {
        enabled: dialog.editable
        visible: dialog.editing
        leftPadding: 0
        rightPadding: 0
        Layout.fillWidth: true
        flat: true
        label1.text: qsTranslate("NewVirtualMachineDialog", "Network mode")
        label2.text: qsTranslate("NewVirtualMachineDialog", "User NAT, a host bridge, TAP/vhost, or disconnected.")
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
        visible: dialog.editing
        id: networkModeField
        onActivated:
        {
            if (currentValue === "tap") networkDeviceField.currentIndex = networkDeviceField.indexOfValue("virtio")
        }
        Layout.fillWidth: true
        enabled: dialog.editable
        textRole: "label"
        valueRole: "value"
        model: ListModel
        {
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "NAT"); value: "user" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Bridge"); value: "bridge" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "TAP (vhost)"); value: "tap" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Disconnected"); value: "none" }
        }
    }

    Maui.SectionItem
    {
        enabled: dialog.editable
        visible: dialog.editing
        leftPadding: 0
        rightPadding: 0
        Layout.fillWidth: true
        flat: true
        label1.text: qsTranslate("NewVirtualMachineDialog", "Network adapter")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Choose an adapter supported by the guest.")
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
        visible: dialog.editing
        id: networkDeviceField
        Layout.fillWidth: true
        enabled: dialog.editable && networkModeField.currentValue !== "tap"
        textRole: "label"
        valueRole: "value"
        model: ListModel
        {
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Intel E1000e"); value: "e1000e" }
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
        label1.text: qsTranslate("NewVirtualMachineDialog", "Bridge")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Existing host bridge; requires the QEMU bridge helper.")
        label2.wrapMode: Text.Wrap
        visible: dialog.editing && (networkModeField.currentValue === "bridge")

    }

    Maui.TextField
    {
        visible: dialog.editing && (networkModeField.currentValue === "bridge")
        id: bridgeField
        Layout.fillWidth: true
        enabled: dialog.editable
        placeholderText: qsTranslate("NewVirtualMachineDialog", "br0")
    }

    Maui.SectionItem
    {
        Layout.fillWidth: true
        visible: dialog.editing && networkModeField.currentValue === "tap"
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "TAP interface")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Existing persistent TAP interface owned by your user. Requires access to /dev/vhost-net.")
        label2.wrapMode: Text.Wrap
    }
    Maui.TextField
    {
        id: tapField
        Layout.fillWidth: true
        visible: dialog.editing && networkModeField.currentValue === "tap"
        enabled: dialog.editable
        placeholderText: qsTranslate("NewVirtualMachineDialog", "tap0")
    }

}
