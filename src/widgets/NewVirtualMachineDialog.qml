import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui
import org.mauikit.filebrowsing as FB

Maui.InfoDialog
{
    id: control
    title: qsTr("New Virtual Machine")
    padding: 0
    spacing: Maui.Style.space.small
    width: parent ? Math.min(implicitWidth, parent.width - leftMargin - rightMargin) : implicitWidth
    height: parent ? Math.min(implicitHeight, parent.height - topMargin - bottomMargin) : implicitHeight
    standardButtons: Dialog.Ok | Dialog.Cancel

    property bool customConfigurationEnabled: false
    property string installationImage: ""
    property string installationImageName: ""
    property real maximumStorageGiB: 0
    property var hardwareLimits: ({cpuCores: 0, memoryGiB: 0, recommendedCpuCores: 0, recommendedMemoryGiB: 0})

    // Creation saves a VM record and disk; booting is a separate operation.
    signal creationRequested(var configuration)

    Binding
    {
        target: control.contentItem
        property: "rightPadding"
        value: Maui.Style.contentMargins + control.contentItem.effectiveScrollBarWidth
    }

    Binding
    {
        target: control.footer
        property: "padding"
        value: Maui.Style.contentMargins
    }

    Component.onCompleted:
    {
        const createButton = standardButton(Dialog.Ok)
        createButton.text = qsTr("Create")
        createButton.enabled = Qt.binding(() => machineNameField.text.trim().length > 0
                                         && control.installationImage.length > 0
                                         && control.maximumStorageGiB >= 1
                                         && (!control.customConfigurationEnabled
                                             || (cpuCoresSlider.enabled && memorySlider.enabled)))
    }

    Maui.FlexSectionItem
    {
        flat: true
        leftPadding: 0
        rightPadding: 0
        wide: false
        label1.text: qsTr("VM name")
        label2.text: qsTr("Name used to identify the virtual machine in the sidebar.")
        label2.wrapMode: Text.Wrap

        ColumnLayout
        {
            Layout.fillWidth: true
            spacing: Maui.Style.defaultSpacing

            Maui.TextField
            {
                id: machineNameField
                Layout.fillWidth: true
                Maui.Controls.status: text.trim().length > 0 ? Maui.Controls.Normal : Maui.Controls.Negative
                placeholderText: qsTr("my-new-vm")
            }

            Label
            {
                Layout.fillWidth: true
                visible: machineNameField.text.trim().length === 0
                text: qsTr("Enter a virtual machine name.")
                font.pointSize: Maui.Style.fontSizes.small
                color: Maui.Theme.negativeBackgroundColor
                opacity: 0.6
                wrapMode: Text.NoWrap
                elide: Text.ElideRight
            }
        }
    }

    Maui.FlexSectionItem
    {
        flat: true
        leftPadding: 0
        rightPadding: 0
        wide: false
        label1.text: qsTr("Installation image")
        label2.text: qsTr("ISO image used to install the guest operating system.")
        label2.wrapMode: Text.Wrap

        template.content: Button
        {
            text: qsTr("Browse")
            onClicked: installationImagePicker.createObject(control.parent).open()
        }

        ColumnLayout
        {
            Layout.fillWidth: true
            spacing: Maui.Style.defaultSpacing

            Label
            {
                Layout.fillWidth: true
                visible: control.installationImage.length > 0
                text: control.installationImageName
                font.pointSize: Maui.Style.fontSizes.small
                elide: Text.ElideMiddle
            }

            Label
            {
                Layout.fillWidth: true
                visible: control.installationImage.length === 0
                text: qsTr("Select an installation image.")
                font.pointSize: Maui.Style.fontSizes.small
                color: Maui.Theme.negativeBackgroundColor
                opacity: 0.6
                wrapMode: Text.NoWrap
                elide: Text.ElideRight
            }
        }
    }

    Maui.FlexSectionItem
    {
        flat: true
        leftPadding: 0
        rightPadding: 0
        wide: false
        template.content: Label
        {
            text: storageSizeSlider.enabled ? qsTr("%1 GiB").arg(Math.round(storageSizeSlider.value)) : "—"
        }
        label1.text: qsTr("VM storage (GiB)")
        label2.text: qsTr("Capacity of the VM's virtual disk.")
        label2.wrapMode: Text.Wrap

        ColumnLayout
        {
            Layout.fillWidth: true
            spacing: Maui.Style.defaultSpacing

            Slider
            {
                id: storageSizeSlider
                Layout.fillWidth: true
                from: 1
                to: Math.max(from, control.maximumStorageGiB)
                stepSize: 1
                snapMode: Slider.SnapAlways
                enabled: control.maximumStorageGiB >= 1
            }

            Item
            {
                Layout.fillWidth: true
                visible: storageSizeSlider.enabled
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
                    model: Math.min(5, Math.max(1, control.maximumStorageGiB))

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
                        text: qsTr("\n%1 GiB").arg(capacity)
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
                Layout.fillWidth: true
                visible: control.maximumStorageGiB < 1
                text: qsTr("Less than 1 GiB of storage is available.")
                font.pointSize: Maui.Style.fontSizes.small
                color: Maui.Theme.negativeBackgroundColor
                opacity: 0.6
                wrapMode: Text.NoWrap
                elide: Text.ElideRight
            }
        }
    }

    Maui.FlexSectionItem
    {
        flat: true
        leftPadding: 0
        rightPadding: 0
        wide: false
        label1.text: qsTr("Graphics mode")
        label2.text: qsTr("Use a virtual display or assign a dedicated GPU to the VM.")
        label2.wrapMode: Text.Wrap

        ComboBox
        {
            id: graphicsModeField
            Layout.fillWidth: true
            textRole: "label"
            valueRole: "value"
            model: ListModel
            {
                ListElement { label: qsTr("Standard display"); value: "standard" }
                ListElement { label: qsTr("GPU passthrough"); value: "passthrough" }
            }
        }
    }

    Maui.FlexSectionItem
    {
        visible: graphicsModeField.currentValue === "standard"
        flat: true
        leftPadding: 0
        rightPadding: 0
        wide: false
        label1.text: qsTr("Display adapter")
        label2.text: qsTr("Choose an adapter supported by the guest operating system.")
        label2.wrapMode: Text.Wrap

        ComboBox
        {
            id: displayDeviceField
            Layout.fillWidth: true
            textRole: "label"
            valueRole: "value"
            model: ListModel
            {
                ListElement { label: qsTr("Virtio"); value: "virtio" }
                ListElement { label: qsTr("QXL"); value: "qxl" }
                ListElement { label: qsTr("VGA"); value: "vga" }
            }
        }
    }

    Maui.FlexSectionItem
    {
        flat: true
        leftPadding: 0
        rightPadding: 0
        label1.text: qsTr("Custom VM configuration")
        label2.text: qsTr("Choose settings manually. Otherwise, VxM assigns them automatically.")
        label2.wrapMode: Text.Wrap

        template.content: Switch
        {
            checked: control.customConfigurationEnabled
            onToggled: control.customConfigurationEnabled = checked
        }
    }

    Maui.FlexSectionItem
    {
        visible: control.customConfigurationEnabled
        flat: true
        leftPadding: 0
        rightPadding: 0
        wide: false
        template.content: Label
        {
            text: cpuCoresSlider.enabled ? qsTr("%1").arg(Math.round(cpuCoresSlider.value)) : "—"
        }
        label1.text: qsTr("CPU cores")
        label2.text: qsTr("Number of CPU cores assigned to the VM.")
        label2.wrapMode: Text.Wrap

        ColumnLayout
        {
            Layout.fillWidth: true
            spacing: Maui.Style.defaultSpacing

            Slider
            {
                id: cpuCoresSlider
                Layout.fillWidth: true
                from: 1
                to: Math.max(from, control.hardwareLimits.cpuCores)
                stepSize: 1
                snapMode: Slider.SnapAlways
                enabled: control.hardwareLimits.cpuCores >= 1
            }

            Item
            {
                Layout.fillWidth: true
                visible: cpuCoresSlider.enabled
                implicitHeight: childrenRect.height

                Rectangle
                {
                    // The strip shows recommendations independently of the current value.
                    readonly property real recommendedMaximum: control.hardwareLimits.recommendedCpuCores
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
                    model: Math.min(5, Math.max(1, control.hardwareLimits.cpuCores - cpuCoresSlider.from + 1))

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
                        text: qsTr("\n%1").arg(capacity)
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
        }
    }

    Maui.FlexSectionItem
    {
        visible: control.customConfigurationEnabled
        flat: true
        leftPadding: 0
        rightPadding: 0
        wide: false
        template.content: Label
        {
            text: memorySlider.enabled ? qsTr("%1 GiB").arg(Math.round(memorySlider.value)) : "—"
        }
        label1.text: qsTr("Memory (GiB)")
        label2.text: qsTr("Amount of memory assigned to the VM.")
        label2.wrapMode: Text.Wrap

        ColumnLayout
        {
            Layout.fillWidth: true
            spacing: Maui.Style.defaultSpacing

            Slider
            {
                id: memorySlider
                Layout.fillWidth: true
                from: 4
                to: Math.max(from, control.hardwareLimits.memoryGiB)
                stepSize: 1
                snapMode: Slider.SnapAlways
                enabled: control.hardwareLimits.memoryGiB >= 4
            }

            Item
            {
                Layout.fillWidth: true
                visible: memorySlider.enabled
                implicitHeight: childrenRect.height

                Rectangle
                {
                    // The strip shows recommendations independently of the current value.
                    readonly property real recommendedMaximum: control.hardwareLimits.recommendedMemoryGiB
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
                    model: Math.min(5, Math.max(1, control.hardwareLimits.memoryGiB - memorySlider.from + 1))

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
                        text: qsTr("\n%1 GiB").arg(capacity)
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
                control.installationImage = urls[0].toString()
                control.installationImageName = FB.FM.getFileInfo(urls[0]).name
            }
            onClosed: destroy()
        }
    }

    onAccepted:
    {
        const configuration = {
            name: machineNameField.text.trim(),
            installationImage: control.installationImage,
            diskSizeGiB: Math.round(storageSizeSlider.value),
            graphicsMode: graphicsModeField.currentValue,
            displayDevice: displayDeviceField.currentValue,
            customConfiguration: control.customConfigurationEnabled
        }

        // Automatic mode must leave CPU and memory allocation to VxM.
        // The backend validates custom values against the host before saving.
        if (control.customConfigurationEnabled)
        {
            configuration.cpuCores = Math.round(cpuCoresSlider.value)
            configuration.memoryGiB = Math.round(memorySlider.value)
        }

        control.creationRequested(configuration)
        close()
    }

    onAboutToShow:
    {
        control.maximumStorageGiB = machineManager.availableStorageGiB()
        control.hardwareLimits = machineManager.hardwareLimits()
        cpuCoresSlider.value = cpuCoresSlider.from
        memorySlider.value = memorySlider.from
        storageSizeSlider.value = storageSizeSlider.from
    }

    onRejected: close()

    onClosed:
    {
        machineNameField.clear()
        control.installationImage = ""
        control.installationImageName = ""
        storageSizeSlider.value = storageSizeSlider.from
        graphicsModeField.currentIndex = 0
        displayDeviceField.currentIndex = 0
        control.customConfigurationEnabled = false
        cpuCoresSlider.value = cpuCoresSlider.from
        memorySlider.value = memorySlider.from
    }
}
