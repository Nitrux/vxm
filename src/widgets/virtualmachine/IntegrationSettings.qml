import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui
import org.mauikit.filebrowsing as FB

ColumnLayout
{
    required property var dialog
    required property string networkMode
    property alias forwardsField: forwardsField
    property alias clipboardField: clipboardField
    property alias transferField: transferField
    property alias usbField: usbField

    Layout.fillWidth: true
    spacing: dialog.spacing
    visible: dialog.editing

    Maui.SectionItem
    {
        visible: dialog.editing
        Layout.fillWidth: true
        enabled: dialog.editable
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "Host integration")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Show optional clipboard, file sharing, USB and port forwarding settings.")
        label2.wrapMode: Text.Wrap
        template.content: Switch
        {
            checked: dialog.integrationSettingsVisible
            onToggled: dialog.integrationSettingsVisible = checked
        }
    }

    Maui.SectionItem
    {
        enabled: dialog.editable
        visible: dialog.editing && dialog.integrationSettingsVisible
        leftPadding: 0
        rightPadding: 0
        Layout.fillWidth: true
        flat: true
        label1.text: qsTranslate("NewVirtualMachineDialog", "Shared clipboard")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Share clipboard text with the host.")
        label2.wrapMode: Text.Wrap

        template.content: Switch { id: clipboardField; enabled: dialog.editable;  }
    }

    Maui.SectionItem
    {
        enabled: dialog.editable
        visible: dialog.editing && dialog.integrationSettingsVisible
        leftPadding: 0
        rightPadding: 0
        Layout.fillWidth: true
        flat: true
        label1.text: qsTranslate("NewVirtualMachineDialog", "File transfer")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Allow dropping local files into the console.")
        label2.wrapMode: Text.Wrap

        template.content: Switch { id: transferField; enabled: dialog.editable;  }
    }

    Maui.SectionItem
    {
        enabled: dialog.editable
        visible: dialog.editing && dialog.integrationSettingsVisible
        leftPadding: 0
        rightPadding: 0
        Layout.fillWidth: true
        flat: true
        label1.text: qsTranslate("NewVirtualMachineDialog", "Shared folder")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Choose a host folder to share with the guest.")
        label2.wrapMode: Text.Wrap
        template.content: Button
        {
            id: sharedFolderField
            text: qsTranslate("NewVirtualMachineDialog", "Browse")
            onClicked: sharedFolderPicker.createObject(dialog.parent).open()
        }
    }

    RowLayout
    {
        Layout.fillWidth: true
        enabled: dialog.editable
        visible: dialog.editing && dialog.integrationSettingsVisible && dialog.sharedFolderPath.length > 0
        spacing: Maui.Style.space.small
        Label
        {
            Layout.fillWidth: true
            text: dialog.sharedFolderPath
            font.pointSize: Maui.Style.fontSizes.small
            elide: Text.ElideMiddle
        }
        ToolButton
        {
            icon.name: "edit-clear"
            text: qsTranslate("NewVirtualMachineDialog", "Stop Sharing Folder")
            display: ToolButton.IconOnly
            ToolTip.visible: hovered
            ToolTip.text: text
            onClicked: dialog.sharedFolderPath = ""
        }
    }

    Maui.SectionItem
    {
        enabled: dialog.editable
        visible: dialog.editing && dialog.integrationSettingsVisible
        leftPadding: 0
        rightPadding: 0
        Layout.fillWidth: true
        flat: true
        label1.text: qsTranslate("NewVirtualMachineDialog", "USB redirection")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Select individual devices from the console menu.")
        label2.wrapMode: Text.Wrap

        template.content: Switch { id: usbField; enabled: dialog.editable;  }
    }

    Maui.SectionItem
    {
        enabled: dialog.editable
        leftPadding: 0
        rightPadding: 0
        Layout.fillWidth: true
        flat: true
        label1.text: qsTranslate("NewVirtualMachineDialog", "Port forwarding")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Host-to-guest rules, separated by semicolons.")
        label2.wrapMode: Text.Wrap
        visible: dialog.editing && dialog.integrationSettingsVisible && networkMode === "user"

    }

    Maui.TextField
    {
        visible: dialog.editing && dialog.integrationSettingsVisible && networkMode === "user"
        id: forwardsField
        Layout.fillWidth: true
        enabled: dialog.editable
        placeholderText: qsTranslate("NewVirtualMachineDialog", "tcp:2222:22")
    }
    Component
    {
        id: sharedFolderPicker
        FB.FileDialog
        {
            mode: FB.FileDialog.Modes.Open
            singleSelection: true
            currentPath: dialog.sharedFolderPath.length > 0 ? "file://" + dialog.sharedFolderPath.split("/").map(encodeURIComponent).join("/") : FB.FM.homePath()
            browser.settings.onlyDirs: true
            onUrlsSelected: (urls) =>
            {
                if (!urls.length || !FB.FM.isDir(urls[0])) return
                const url = urls[0].toString()
                if (url.startsWith("file://")) dialog.sharedFolderPath = decodeURIComponent(url.replace(/^file:\/\//, ""))
            }
            onClosed: destroy()
        }
    }
}
