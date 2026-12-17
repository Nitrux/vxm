import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui
import org.mauikit.filebrowsing as FB

ColumnLayout
{
    required property var dialog
    property alias storageSlider: storageSizeSlider
    property alias diskDeviceField: diskDeviceField

    Layout.fillWidth: true
    spacing: dialog.spacing

    Maui.SectionItem
    {
        Layout.fillWidth: true
        enabled: dialog.editable
        flat: true
        leftPadding: 0
        rightPadding: 0
        template.content: Label
        {
            text: storageSizeSlider.enabled ? qsTranslate("NewVirtualMachineDialog", "%1 GiB").arg(Math.round(storageSizeSlider.value)) : "—"
        }
        visible: !dialog.editing
        label1.text: qsTranslate("NewVirtualMachineDialog", "VM storage (GiB)")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Capacity of the VM's virtual disk.")
        label2.wrapMode: Text.Wrap
    }

    Slider
    {
        visible: !dialog.editing
        id: storageSizeSlider
        Layout.fillWidth: true
        from: 1
        to: Math.max(from, dialog.maximumStorageGiB)
        stepSize: 1
        snapMode: Slider.SnapAlways
        enabled: (dialog.editable) && (dialog.maximumStorageGiB >= 1)
    }

    Item
    {
        enabled: dialog.editable
        Layout.fillWidth: true
        visible: (!dialog.editing) && (storageSizeSlider.enabled)
        implicitHeight: childrenRect.height

        Rectangle
        {
            // The strip shows recommendations independently of the current value.
            // Keep 10% of currently free storage outside the recommended range.
            readonly property real recommendedMaximum: Math.floor(storageSizeSlider.to * 0.9)
            readonly property real recommendedFraction: storageSizeSlider.to > storageSizeSlider.from
                ? Math.max(0, Math.min(1, (recommendedMaximum + storageSizeSlider.stepSize / 2 - storageSizeSlider.from)
                    / (storageSizeSlider.to - storageSizeSlider.from)))
                : (recommendedMaximum >= storageSizeSlider.from ? 1 : 0)
            x: storageSizeSlider.leftPadding + storageSizeSlider.handle.width / 2
            width: storageSizeSlider.availableWidth - storageSizeSlider.handle.width
            height: Maui.Style.space.small / 2
            color: Maui.Theme.neutralBackgroundColor

            Rectangle
            {
                x: storageSizeSlider.mirrored ? parent.width - width : 0
                width: parent.width * parent.recommendedFraction
                height: parent.height
                color: Maui.Theme.positiveBackgroundColor
            }
        }

        Repeater
        {
            id: storageMarks
            model: Math.min(5, Math.max(1, dialog.maximumStorageGiB))

            Label
            {
                required property int index
                readonly property real capacity: Math.round(storageSizeSlider.from
                    + (storageSizeSlider.to - storageSizeSlider.from) * index / Math.max(1, storageMarks.count - 1))
                readonly property real fraction: storageSizeSlider.to > storageSizeSlider.from
                    ? (capacity - storageSizeSlider.from) / (storageSizeSlider.to - storageSizeSlider.from) : 0
                readonly property real markPosition: storageSizeSlider.leftPadding
                    + storageSizeSlider.handle.width / 2
                    + (storageSizeSlider.availableWidth - storageSizeSlider.handle.width)
                      * (storageSizeSlider.mirrored ? 1 - fraction : fraction)
                x: Math.max(0, Math.min(parent.width - implicitWidth, markPosition - implicitWidth / 2))
                text: qsTranslate("NewVirtualMachineDialog", "\n%1 GiB").arg(capacity)
                horizontalAlignment: index === 0 ? Text.AlignLeft
                    : index === storageMarks.count - 1 ? Text.AlignRight : Text.AlignHCenter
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

    Label
    {
        enabled: dialog.editable
        Layout.fillWidth: true
        visible: (!dialog.editing) && (dialog.maximumStorageGiB < 1)
        text: qsTranslate("NewVirtualMachineDialog", "Less than 1 GiB of storage is available.")
        font.pointSize: Maui.Style.fontSizes.small
        color: Maui.Theme.negativeBackgroundColor
        opacity: 0.6
        wrapMode: Text.NoWrap
        elide: Text.ElideRight
    }

    Maui.SectionItem
    {
        enabled: dialog.editable
        leftPadding: 0
        rightPadding: 0
        Layout.fillWidth: true
        flat: true
        visible: dialog.editing
        label1.text: qsTranslate("NewVirtualMachineDialog", "Storage controller")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Changing this requires compatible drivers inside the guest.")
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
        id: diskDeviceField
        Layout.fillWidth: true
        enabled: dialog.editable
        textRole: "label"
        valueRole: "value"
        model: dialog.architecture === "aarch64" ? armStorage : x86Storage
        ListModel
        {
            id: x86Storage
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "SATA"); value: "sata" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Virtio"); value: "virtio" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "NVMe"); value: "nvme" }
        }
        ListModel
        {
            id: armStorage
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Virtio"); value: "virtio" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "NVMe"); value: "nvme" }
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
}
