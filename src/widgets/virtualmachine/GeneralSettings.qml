import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui

ColumnLayout
{
    required property var dialog
    property alias nameField: machineNameField

    Layout.fillWidth: true
    spacing: dialog.spacing

    Maui.SectionItem
    {
        Layout.fillWidth: true
        enabled: dialog.editable
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "VM name")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Name shown in the virtual machine library.")
        label2.wrapMode: Text.Wrap
    }

    Maui.TextField
    {
        enabled: dialog.editable
        id: machineNameField
        Layout.fillWidth: true
        Maui.Controls.status: text.trim().length > 0 ? Maui.Controls.Normal : Maui.Controls.Negative
        placeholderText: qsTranslate("NewVirtualMachineDialog", "my-new-vm")
    }

    Label
    {
        enabled: dialog.editable
        Layout.fillWidth: true
        visible: machineNameField.text.trim().length === 0
        text: qsTranslate("NewVirtualMachineDialog", "Enter a virtual machine name.")
        font.pointSize: Maui.Style.fontSizes.small
        color: Maui.Theme.negativeBackgroundColor
        opacity: 0.6
        wrapMode: Text.NoWrap
        elide: Text.ElideRight
    }

    Maui.SectionItem
    {
        visible: !dialog.editing
        Layout.fillWidth: true
        enabled: dialog.editable
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "Custom VM configuration")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Choose settings manually. Otherwise, VxM assigns them automatically.")
        label2.wrapMode: Text.Wrap

        template.content: Switch
        {
            checked: dialog.customConfigurationEnabled
            onToggled: dialog.customConfigurationEnabled = checked
        }
    }
}
