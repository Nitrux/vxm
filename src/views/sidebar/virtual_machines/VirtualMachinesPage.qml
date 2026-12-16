import QtQuick
import QtQuick.Layouts
import QtQuick.Controls

import org.mauikit.controls as Maui

Maui.Page
{
    id: root
    headBar.visible: false
    background: null

    property var machine: null

    signal operationRequested(string action, var options)
    property string loadedMachineId: ""
    property var snapshotRecords: []
    property var extraDisks: []
    property var diskCapacity: ""
    readonly property bool editable: machine !== null && machine.state === "stopped" && !machineManager.busy

    function loadConfiguration()
    {
        if (!machine) return
        const values = machineManager.configuration(machine.id)
        loadedMachineId = machine.id
        nameField.text = values.name || ""
        mediaField.text = values.installationImage || ""
        customField.checked = values.customConfiguration || false
        coresField.text = values.cpuCores ? String(values.cpuCores) : ""
        memoryField.text = values.memoryGiB ? String(values.memoryGiB) : ""
        graphicsField.currentIndex = Math.max(0, graphicsField.model.indexOf(values.graphicsMode))
        displayField.currentIndex = Math.max(0, displayField.model.indexOf(values.displayDevice))
        diskField.currentIndex = Math.max(0, diskField.model.indexOf(values.diskDevice))
        networkField.currentIndex = Math.max(0, networkField.model.indexOf(values.networkDevice))
        networkModeField.currentIndex = Math.max(0, networkModeField.model.indexOf(values.networkMode))
        bridgeField.text = values.bridgeName || ""
        forwardsField.text = values.portForwards || ""
        sharedField.text = values.sharedDirectory || ""
        clipboardField.checked = values.clipboardEnabled || false
        transferField.checked = values.fileTransferEnabled || false
        usbField.checked = values.usbRedirection || false
        accelerationField.checked = values.acceleratedGraphics || false
        renderField.text = values.renderNode || ""
        gpuField.text = values.gpuPci || ""
        extraDisks = values.additionalDisks || []
        diskCapacity = values.diskSizeGiB || ""
        snapshotRecords = machineManager.snapshots(machine.id)
    }
    onMachineChanged:
    {
        if (machine && machine.id !== loadedMachineId) loadConfiguration()
        if (!machine) loadedMachineId = ""
    }
    Connections
    {
        target: machineManager
        function onOperationCompleted(id, createdId, action)
        {
            if (!root.machine || id !== root.machine.id) return
            if (action === "save" || action === "restore") root.loadConfiguration()
            else
            {
                const values = machineManager.configuration(id)
                root.extraDisks = values.additionalDisks || []
                root.diskCapacity = values.diskSizeGiB || ""
                root.snapshotRecords = machineManager.snapshots(id)
                if (action === "media") mediaField.text = values.installationImage || ""
            }
        }
    }
    function saveConfiguration()
    {
        machineManager.performOperation(machine.id, "save", {
            name: nameField.text.trim(), installationImage: mediaField.text.trim(),
            customConfiguration: customField.checked, cpuCores: Number(coresField.text), memoryGiB: Number(memoryField.text),
            graphicsMode: graphicsField.currentText, displayDevice: displayField.currentText,
            diskDevice: diskField.currentText, networkDevice: networkField.currentText,
            networkMode: networkModeField.currentText, bridgeName: bridgeField.text.trim(), portForwards: forwardsField.text,
            sharedDirectory: sharedField.text.trim(), clipboardEnabled: clipboardField.checked,
            fileTransferEnabled: transferField.checked, usbRedirection: usbField.checked,
            acceleratedGraphics: graphicsField.currentText === "standard" && displayField.currentText === "virtio" && accelerationField.checked, renderNode: renderField.text.trim(), gpuPci: gpuField.text.trim()
        })
    }

    Maui.ScrollColumn
    {
        anchors.fill: parent
        visible: root.machine !== null
        spacing: Maui.Style.space.big

        Maui.SectionHeader
        {
            Layout.fillWidth: true
            text1: root.machine ? root.machine.name : ""
            text2: qsTr("Settings for this virtual machine.")
            label2.wrapMode: Text.Wrap
        }

        Maui.SectionGroup
        {
            title: qsTr("General")
            description: root.machine ? qsTr("State: %1 · UUID: %2").arg(root.machine.state).arg(root.machine.id) : ""
            background: Rectangle { color: Maui.Theme.alternateBackgroundColor; radius: Maui.Style.radiusV }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("VM name")
                label2.text: qsTr("Name used in the sidebar.")
                label2.wrapMode: Text.Wrap

                Maui.TextField { id: nameField; Layout.fillWidth: true; enabled: root.editable; placeholderText: qsTr("VM name") }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Installation image")
                label2.text: qsTr("Leave empty to boot without an installer. Media changes are saved for the next start.")
                label2.wrapMode: Text.Wrap

                ColumnLayout
                {
                    Layout.fillWidth: true
                    Maui.TextField { id: mediaField; Layout.fillWidth: true; enabled: !machineManager.busy; placeholderText: qsTr("/path/to/installer.iso") }
                    RowLayout
                    {
                        Button { text: qsTr("Insert or replace"); enabled: !machineManager.busy; onClicked: machineManager.changeMedia(root.machine.id, mediaField.text.trim()) }
                        Button { text: qsTr("Eject"); enabled: !machineManager.busy; onClicked: { mediaField.clear(); machineManager.changeMedia(root.machine.id, "") } }
                    }
                }
            }
        }
        Maui.SectionGroup
        {
            title: qsTr("Hardware")
            description: qsTr("Changes apply on the next start. Shut down the VM before saving.")
            background: Rectangle { color: Maui.Theme.alternateBackgroundColor; radius: Maui.Style.radiusV }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Custom configuration")
                label2.text: qsTr("Choose CPU and memory manually.")
                label2.wrapMode: Text.Wrap

                Switch { id: customField; enabled: root.editable;  }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("CPU cores")
                label2.text: qsTr("VxM reserves resources for every running VM.")
                label2.wrapMode: Text.Wrap
                visible: customField.checked
                Maui.TextField { id: coresField; Layout.fillWidth: true; enabled: root.editable; placeholderText: qsTr("CPU cores"); validator: IntValidator { bottom: 1 } }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Memory (GiB)")
                label2.text: qsTr("Leave enough memory for the host and other VMs.")
                label2.wrapMode: Text.Wrap
                visible: customField.checked
                Maui.TextField { id: memoryField; Layout.fillWidth: true; enabled: root.editable; placeholderText: qsTr("Memory in GiB"); validator: IntValidator { bottom: 4 } }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Graphics mode")
                label2.text: qsTr("Standard virtual graphics or a dedicated GPU.")
                label2.wrapMode: Text.Wrap

                ComboBox { id: graphicsField; Layout.fillWidth: true; enabled: root.editable; model: ["standard", "passthrough"] }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Display adapter")
                label2.text: qsTr("Choose a guest-compatible virtual adapter.")
                label2.wrapMode: Text.Wrap
                visible: graphicsField.currentText === "standard"
                ComboBox { id: displayField; Layout.fillWidth: true; enabled: root.editable; model: ["virtio", "qxl", "vga"]; onActivated: if (currentText !== "virtio") accelerationField.checked = false }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Accelerated 3D")
                label2.text: qsTr("VirGL requires Virtio graphics and a host render node.")
                label2.wrapMode: Text.Wrap
                visible: graphicsField.currentText === "standard"
                Switch { id: accelerationField; enabled: root.editable && displayField.currentText === "virtio";  }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Render node")
                label2.text: qsTr("DRI render device used by VirGL.")
                label2.wrapMode: Text.Wrap
                visible: graphicsField.currentText === "standard" && accelerationField.checked
                Maui.TextField { id: renderField; Layout.fillWidth: true; enabled: root.editable; placeholderText: qsTr("/dev/dri/renderD128") }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("GPU PCI address")
                label2.text: qsTr("Leave empty for automatic GPU selection.")
                label2.wrapMode: Text.Wrap
                visible: graphicsField.currentText === "passthrough"
                Maui.TextField { id: gpuField; Layout.fillWidth: true; enabled: root.editable; placeholderText: qsTr("0000:03:00.0") }
            }
            Maui.FlexSectionItem
            {
                visible: graphicsField.currentText === "standard"
                label1.text: qsTr("Disk controller")
                label2.text: qsTr("Changing this requires compatible drivers inside the guest.")
                label2.wrapMode: Text.Wrap

                ComboBox { id: diskField; Layout.fillWidth: true; enabled: root.editable; model: ["sata", "virtio"] }
            }
        }
        Maui.SectionGroup
        {
            title: qsTr("Networking")
            visible: graphicsField.currentText === "standard"
            description: qsTr("Port forwards bind to localhost. Bridging requires a configured host bridge and QEMU bridge helper.")
            background: Rectangle { color: Maui.Theme.alternateBackgroundColor; radius: Maui.Style.radiusV }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Network adapter")
                label2.text: qsTr("Choose an adapter supported by the guest.")
                label2.wrapMode: Text.Wrap

                ComboBox { id: networkField; Layout.fillWidth: true; enabled: root.editable; model: ["e1000e", "virtio"] }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Network mode")
                label2.text: qsTr("User NAT, a host bridge, or disconnected.")
                label2.wrapMode: Text.Wrap

                ComboBox { id: networkModeField; Layout.fillWidth: true; enabled: root.editable; model: ["user", "bridge", "none"] }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Bridge")
                label2.text: qsTr("Name of an existing host bridge.")
                label2.wrapMode: Text.Wrap
                visible: networkModeField.currentText === "bridge"
                Maui.TextField { id: bridgeField; Layout.fillWidth: true; enabled: root.editable; placeholderText: qsTr("br0") }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Port forwarding")
                label2.text: qsTr("Separate rules with semicolons: tcp:2222:22;udp:5353:53")
                label2.wrapMode: Text.Wrap
                visible: networkModeField.currentText === "user"
                Maui.TextField { id: forwardsField; Layout.fillWidth: true; enabled: root.editable; placeholderText: qsTr("tcp:2222:22") }
            }
        }
        Maui.SectionGroup
        {
            title: qsTr("Host integration")
            visible: graphicsField.currentText === "standard"
            description: qsTr("Clipboard, resizing and file transfer require SPICE guest tools. Shared folders require spice-webdavd in the guest.")
            background: Rectangle { color: Maui.Theme.alternateBackgroundColor; radius: Maui.Style.radiusV }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Shared clipboard")
                label2.text: qsTr("Share clipboard text with the focused console.")
                label2.wrapMode: Text.Wrap

                Switch { id: clipboardField; enabled: root.editable;  }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("File transfer")
                label2.text: qsTr("Allow dropping local files into the console.")
                label2.wrapMode: Text.Wrap

                Switch { id: transferField; enabled: root.editable;  }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("Shared folder")
                label2.text: qsTr("An empty path disables folder sharing.")
                label2.wrapMode: Text.Wrap

                Maui.TextField { id: sharedField; Layout.fillWidth: true; enabled: root.editable; placeholderText: qsTr("/path/to/shared/folder") }
            }
            Maui.FlexSectionItem
            {
                label1.text: qsTr("USB redirection")
                label2.text: qsTr("Select individual devices from the console menu.")
                label2.wrapMode: Text.Wrap

                Switch { id: usbField; enabled: root.editable;  }
            }
        }
        Maui.SectionGroup
        {
            title: qsTr("Storage")
            description: root.machine ? qsTr("System disk: %1 GiB. After growing it, expand its partition and filesystem inside the guest.").arg(root.diskCapacity) : ""
            background: Rectangle { color: Maui.Theme.alternateBackgroundColor; radius: Maui.Style.radiusV }
            RowLayout
            {
                Layout.fillWidth: true
                Button { text: qsTr("Grow system disk"); enabled: root.editable; onClicked: root.operationRequested("grow-disk", {}) }
                Button { text: qsTr("Add disk"); enabled: root.editable; onClicked: root.operationRequested("add-disk", {}) }
            }
            Repeater
            {
                model: root.extraDisks
                delegate: Maui.FlexSectionItem
                {
                    required property string modelData
                    label1.text: modelData
                    label2.text: qsTr("Additional Virtio disk")
                    Button { text: qsTr("Delete disk"); enabled: root.editable; onClicked: root.operationRequested("remove-disk", { filename: modelData }) }
                }
            }
        }
        Maui.SectionGroup
        {
            title: qsTr("Snapshots")
            description: qsTr("Offline snapshots include disks, firmware, TPM and configuration. Restoring replaces the current guest state.")
            background: Rectangle { color: Maui.Theme.alternateBackgroundColor; radius: Maui.Style.radiusV }
            Button { text: qsTr("Create snapshot"); enabled: root.editable; onClicked: root.operationRequested("snapshot", {}) }
            Repeater
            {
                model: root.snapshotRecords
                delegate: Maui.FlexSectionItem
                {
                    required property var modelData
                    label1.text: modelData.name
                    label2.text: modelData.created
                    RowLayout
                    {
                        Button { text: qsTr("Restore"); enabled: root.editable; onClicked: root.operationRequested("restore", { snapshotId: modelData.id }) }
                        Button { text: qsTr("Delete"); enabled: root.editable; onClicked: root.operationRequested("remove-snapshot", { snapshotId: modelData.id }) }
                    }
                }
            }
        }
        RowLayout
        {
            Layout.fillWidth: true
            Button { text: qsTr("Save settings"); enabled: root.editable && nameField.text.trim().length > 0; onClicked: root.saveConfiguration() }
            Button { text: qsTr("Reload settings"); enabled: !machineManager.busy; onClicked: root.loadConfiguration() }
            Maui.ProgressIndicator { Layout.fillWidth: true; visible: machineManager.busy }
        }

    }

    Maui.SectionHeader
    {
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.margins: Maui.Style.contentMargins
        visible: root.machine === null
        text1: qsTr("Virtual Machines")
        text2: qsTr("Create, import, and manage your virtual machines.")
        label2.wrapMode: Text.Wrap
    }

    Maui.Holder
    {
        anchors.fill: parent
        visible: root.machine === null
        emoji: "computer"
        title: qsTr("No VMs yet!")
        body: qsTr("Create or import a virtual machine.")
    }
}
