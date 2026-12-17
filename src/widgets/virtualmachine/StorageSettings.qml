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
    property alias ioField: ioField
    property alias cacheField: cacheField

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
            text: dialog.editing || storageSizeSlider.enabled
                ? qsTranslate("NewVirtualMachineDialog", "%1 GiB").arg(Math.round(storageSizeSlider.value)) : "—"
        }
        label1.text: qsTranslate("NewVirtualMachineDialog", "Main VM storage")
        label2.text: dialog.editing
            ? qsTranslate("NewVirtualMachineDialog", "Expand guest partitions after increasing capacity.")
            : qsTranslate("NewVirtualMachineDialog", "Capacity of the VM's virtual disk.")
        label2.wrapMode: Text.Wrap
    }

    Slider
    {
        id: storageSizeSlider
        Layout.fillWidth: true
        from: dialog.editing ? Number(dialog.savedConfiguration.diskSizeGiB || 1) : 1
        to: Math.max(from, dialog.editing ? from + dialog.maximumStorageGiB : dialog.maximumStorageGiB)
        stepSize: 1
        snapMode: Slider.SnapAlways
        enabled: (dialog.editable) && (dialog.maximumStorageGiB >= 1)
    }

    Item
    {
        enabled: dialog.editable
        Layout.fillWidth: true
        visible: storageSizeSlider.enabled
        implicitHeight: childrenRect.height

        Rectangle
        {
            // The strip shows recommendations independently of the current value.
            // Keep 10% of currently free storage outside the recommended range.
            readonly property real recommendedMaximum: storageSizeSlider.to - Math.ceil(dialog.maximumStorageGiB * 0.1)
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
            model: Math.min(5, Math.max(1, storageSizeSlider.to - storageSizeSlider.from + 1))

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

    Maui.FlexSectionItem
    {
        Layout.fillWidth: true
        visible: dialog.editing
        enabled: dialog.editable
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "Additional virtual disks")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Attach another virtual disk to the VM.")
        label2.wrapMode: Text.Wrap
        Button
        {
            text: qsTranslate("NewVirtualMachineDialog", "Add")
            onClicked: additionalDiskDialog.createObject(dialog.parent).open()
        }
    }

    Repeater
    {
        model: dialog.editing ? (dialog.savedConfiguration.additionalDisks || []) : []
        delegate: Maui.FlexSectionItem
        {
            required property string modelData
            Layout.fillWidth: true
            enabled: dialog.editable
            flat: true
            leftPadding: 0
            rightPadding: 0
            label1.text: modelData
            label2.text: qsTranslate("NewVirtualMachineDialog", "Additional Virtio virtual disk")
            label2.wrapMode: Text.Wrap
            ToolButton
            {
                icon.name: "edit-delete"
                text: qsTranslate("NewVirtualMachineDialog", "Delete Virtual Disk")
                display: ToolButton.IconOnly
                Maui.Controls.status: Maui.Controls.Negative
                ToolTip.visible: hovered
                ToolTip.text: text
                onClicked: dialog.storageOperationRequested("remove-disk", {filename: modelData})
            }
        }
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
        visible: dialog.editing
        enabled: dialog.editable
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "Disk I/O")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Virtio disks use dedicated I/O threads. io_uring requires host and QEMU support.")
        label2.wrapMode: Text.Wrap
    }
    ComboBox
    {
        id: ioField
        Layout.fillWidth: true
        visible: dialog.editing
        enabled: dialog.editable
        textRole: "label"
        valueRole: "value"
        model: ListModel
        {
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Threaded"); value: "threads" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "io_uring"); value: "io_uring" }
        }
        popup.enter: Transition { PropertyAction { property: "scale"; value: 1 } }
    }
    Maui.SectionItem
    {
        Layout.fillWidth: true
        visible: dialog.editing
        enabled: dialog.editable
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTranslate("NewVirtualMachineDialog", "Host disk cache")
        label2.text: qsTranslate("NewVirtualMachineDialog", "Direct I/O bypasses the host page cache. Both modes honor guest flush requests.")
        label2.wrapMode: Text.Wrap
    }
    ComboBox
    {
        id: cacheField
        Layout.fillWidth: true
        visible: dialog.editing
        enabled: dialog.editable
        textRole: "label"
        valueRole: "value"
        model: ListModel
        {
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Host cache"); value: "writeback" }
            ListElement { label: qsTranslate("NewVirtualMachineDialog", "Direct I/O"); value: "none" }
        }
        popup.enter: Transition { PropertyAction { property: "scale"; value: 1 } }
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
        id: additionalDiskDialog
        Maui.InfoDialog
        {
            id: addDialog
            title: qsTranslate("NewVirtualMachineDialog", "Add Virtual Disk")
            standardButtons: Dialog.Apply | Dialog.Cancel
            padding: 0
            spacing: Maui.Style.space.small
            width: parent ? Math.min(implicitWidth, parent.width - leftMargin - rightMargin) : implicitWidth
            height: parent ? Math.min(implicitHeight, parent.height - topMargin - bottomMargin) : implicitHeight
            Binding { target: addDialog.contentItem; property: "rightPadding"; value: Maui.Style.contentMargins + addDialog.contentItem.effectiveScrollBarWidth }
            Binding { target: addDialog.footer; property: "padding"; value: Maui.Style.contentMargins }
            Component.onCompleted:
            {
                standardButton(Dialog.Apply).text = qsTranslate("NewVirtualMachineDialog", "Add")
                standardButton(Dialog.Apply).enabled = Qt.binding(() => additionalDiskSlider.enabled)
            }
            onApplied:
            {
                if (!additionalDiskSlider.enabled) return
                dialog.storageOperationRequested("add-disk", {diskSizeGiB: Math.round(additionalDiskSlider.value)})
                close()
            }
            onRejected: close()
            onClosed: destroy()

            Maui.SectionItem
            {
                Layout.fillWidth: true
                flat: true
                leftPadding: 0
                rightPadding: 0
                label1.text: qsTranslate("NewVirtualMachineDialog", "Capacity (GiB)")
                label2.text: qsTranslate("NewVirtualMachineDialog", "Capacity of the additional virtual disk.")
                label2.wrapMode: Text.Wrap
                template.content: Label { text: qsTranslate("NewVirtualMachineDialog", "%1 GiB").arg(Math.round(additionalDiskSlider.value)) }
            }
            Slider
            {
                id: additionalDiskSlider
                Layout.fillWidth: true
                from: 1
                to: Math.max(from, dialog.maximumStorageGiB)
                stepSize: 1
                snapMode: Slider.SnapAlways
                enabled: dialog.editable && dialog.maximumStorageGiB >= 1
            }

            Item
            {
                enabled: dialog.editable
                Layout.fillWidth: true
                visible: additionalDiskSlider.enabled
                implicitHeight: childrenRect.height

                Rectangle
                {
                    // The strip shows recommendations independently of the current value.
                    // Keep 10% of currently free storage outside the recommended range.
                    readonly property real recommendedMaximum: additionalDiskSlider.to - Math.ceil(dialog.maximumStorageGiB * 0.1)
                    readonly property real recommendedFraction: additionalDiskSlider.to > additionalDiskSlider.from
                        ? Math.max(0, Math.min(1, (recommendedMaximum + additionalDiskSlider.stepSize / 2 - additionalDiskSlider.from)
                            / (additionalDiskSlider.to - additionalDiskSlider.from)))
                        : (recommendedMaximum >= additionalDiskSlider.from ? 1 : 0)
                    x: additionalDiskSlider.leftPadding + additionalDiskSlider.handle.width / 2
                    width: additionalDiskSlider.availableWidth - additionalDiskSlider.handle.width
                    height: Maui.Style.space.small / 2
                    color: Maui.Theme.neutralBackgroundColor

                    Rectangle
                    {
                        x: additionalDiskSlider.mirrored ? parent.width - width : 0
                        width: parent.width * parent.recommendedFraction
                        height: parent.height
                        color: Maui.Theme.positiveBackgroundColor
                    }
                }

                Repeater
                {
                    id: additionalDiskMarks
                    model: Math.min(5, Math.max(1, additionalDiskSlider.to - additionalDiskSlider.from + 1))

                    Label
                    {
                        required property int index
                        readonly property real capacity: Math.round(additionalDiskSlider.from
                            + (additionalDiskSlider.to - additionalDiskSlider.from) * index / Math.max(1, additionalDiskMarks.count - 1))
                        readonly property real fraction: additionalDiskSlider.to > additionalDiskSlider.from
                            ? (capacity - additionalDiskSlider.from) / (additionalDiskSlider.to - additionalDiskSlider.from) : 0
                        readonly property real markPosition: additionalDiskSlider.leftPadding
                            + additionalDiskSlider.handle.width / 2
                            + (additionalDiskSlider.availableWidth - additionalDiskSlider.handle.width)
                              * (additionalDiskSlider.mirrored ? 1 - fraction : fraction)
                        x: Math.max(0, Math.min(parent.width - implicitWidth, markPosition - implicitWidth / 2))
                        text: qsTranslate("NewVirtualMachineDialog", "\n%1 GiB").arg(capacity)
                        horizontalAlignment: index === 0 ? Text.AlignLeft
                            : index === additionalDiskMarks.count - 1 ? Text.AlignRight : Text.AlignHCenter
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
