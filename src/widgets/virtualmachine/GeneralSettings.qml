import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui
import org.mauikit.filebrowsing as FB

ColumnLayout
{
    required property var dialog
    property alias nameField: machineNameField
    property alias storageSlot: storageSlot
    property alias secureBootField: secureBootField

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

    Maui.FlexSectionItem
    {
        Layout.fillWidth: true
        enabled: dialog.editable
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "VM logo")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Choose an image for this VM.")
        label2.wrapMode: Text.Wrap

        Button
        {
            text: qsTranslate("NewVirtualMachineDialog", "Browse")
            onClicked: logoPicker.createObject(dialog.parent).open()
        }
        ToolButton
        {
            visible: dialog.logo.toString().length > 0
            icon.name: "edit-clear"
            text: qsTranslate("NewVirtualMachineDialog", "Reset Logo")
            display: ToolButton.IconOnly
            ToolTip.visible: hovered
            ToolTip.text: text
            onClicked: dialog.logo = ""
        }
    }

    Component
    {
        id: logoPicker
        FB.FileDialog
        {
            mode: FB.FileDialog.Modes.Open
            singleSelection: true
            browser.settings.filters: ["*.png", "*.jpg", "*.jpeg", "*.svg", "*.webp", "*.PNG", "*.JPG", "*.JPEG", "*.SVG", "*.WEBP"]
            onUrlsSelected: (urls) =>
            {
                if (!urls.length || !FB.FM.fileExists(urls[0]) || FB.FM.isDir(urls[0])) return
                dialog.logo = urls[0]
            }
            onClosed: destroy()
        }
    }

    Maui.SectionItem
    {
        Layout.fillWidth: true
        enabled: dialog.editable
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "Installation image")
        label2.text: qsTranslate("NewVirtualMachineDialog", "ISO image used to install the guest operating system.")
        label2.wrapMode: Text.Wrap

        template.content: Button
        {
            text: qsTranslate("NewVirtualMachineDialog", "Browse")
            onClicked: installationImagePicker.createObject(dialog.parent).open()
        }

    }

    RowLayout
    {
        Layout.fillWidth: true
        enabled: dialog.editable
        visible: dialog.installationImage.length > 0
        spacing: Maui.Style.space.small
        Label
        {
            Layout.fillWidth: true
            text: dialog.installationImageName
            font.pointSize: Maui.Style.fontSizes.small
            elide: Text.ElideMiddle
        }
        ToolButton
        {
            visible: dialog.editing
            icon.name: "media-eject"
            text: qsTranslate("NewVirtualMachineDialog", "Eject Installation Image")
            display: ToolButton.IconOnly
            ToolTip.visible: hovered
            ToolTip.text: text
            onClicked: { dialog.installationImage = ""; dialog.installationImageName = "" }
        }
    }

    Label
    {
        enabled: dialog.editable
        Layout.fillWidth: true
        visible: !dialog.editing && dialog.installationImage.length === 0
        text: qsTranslate("NewVirtualMachineDialog", "Select an installation image.")
        font.pointSize: Maui.Style.fontSizes.small
        color: Maui.Theme.negativeBackgroundColor
        opacity: 0.6
        wrapMode: Text.NoWrap
        elide: Text.ElideRight
    }

    Component
    {
        id: installationImagePicker

        FB.FileDialog
        {
            mode: FB.FileDialog.Modes.Open
            singleSelection: true
            browser.settings.filters: ["*.iso", "*.ISO"]
            onUrlsSelected: (urls) =>
            {
                if (!urls.length || !FB.FM.fileExists(urls[0]) || FB.FM.isDir(urls[0]))
                    return
                dialog.installationImage = urls[0].toString()
                dialog.installationImageName = FB.FM.getFileInfo(urls[0]).name
            }
            onClosed: destroy()
        }
    }

    Maui.SectionItem
    {
        Layout.fillWidth: true
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "Architecture")
        label2.text: dialog.editing ? qsTranslate("NewVirtualMachineDialog", "Architecture is fixed when the VM is created.")
            : qsTranslate("NewVirtualMachineDialog", "Other architectures are emulated.")
        label2.wrapMode: Text.Wrap

        template.content: ComboBox
        {
            Layout.preferredWidth: Maui.Style.units.gridUnit * 6
            enabled: dialog.editable && !dialog.editing
            textRole: "label"
            valueRole: "value"
            currentIndex: dialog.architecture === "aarch64" ? 1 : 0
            model: ListModel
            {
                ListElement { label: qsTranslate("NewVirtualMachineDialog", "x86-64"); value: "x86_64" }
                ListElement { label: qsTranslate("NewVirtualMachineDialog", "ARM64"); value: "aarch64" }
            }
            onActivated: dialog.architecture = currentValue
            popup.enter: Transition
            {
                PropertyAction { property: "scale"; value: 1 }
                NumberAnimation { property: "opacity"; from: 0; to: 1; duration: Maui.Style.enableEffects ? Maui.Style.units.shortDuration : 0 }
            }
        }
    }

    ColumnLayout
    {
        id: storageSlot
        Layout.fillWidth: true
        visible: !dialog.editing
    }

    Maui.SectionItem
    {
        Layout.fillWidth: true
        visible: dialog.editing || dialog.customConfigurationEnabled
        enabled: dialog.editable
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "Secure Boot")
        label2.text: dialog.editing
            ? (dialog.savedConfiguration.secureBootState === "enabled" ? qsTranslate("NewVirtualMachineDialog", "Firmware setting: Enabled.")
               : dialog.savedConfiguration.secureBootState === "disabled" ? qsTranslate("NewVirtualMachineDialog", "Firmware setting: Disabled.")
               : dialog.savedConfiguration.secureBootState === "setup" ? qsTranslate("NewVirtualMachineDialog", "Firmware is in Setup Mode; platform keys are not enrolled.")
               : dialog.savedConfiguration.secureBootState === "uninitialized" ? qsTranslate("NewVirtualMachineDialog", "Firmware will be initialized at the first boot.")
               : qsTranslate("NewVirtualMachineDialog", "Firmware setting is unavailable."))
               + " " + qsTranslate("NewVirtualMachineDialog", "Changes apply at the next boot.")
            : qsTranslate("NewVirtualMachineDialog", "Verify signed boot software using this VM's enrolled certificates.")
        label2.wrapMode: Text.Wrap
    }
    ComboBox
    {
        id: secureBootField
        Layout.fillWidth: true
        visible: dialog.editing || dialog.customConfigurationEnabled
        enabled: dialog.editable
        textRole: "label"
        valueRole: "value"
        model: ListModel
        {
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Disabled"); value: "disabled" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Enabled"); value: "enabled" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Keep current firmware setting"); value: "preserve" }
        }
        popup.enter: Transition { PropertyAction { property: "scale"; value: 1 } }
    }
}
