import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui
import org.mauikit.filebrowsing as FB

Maui.InfoDialog
{
    id: managementDialog
    required property var machines
    signal operationRequested(string action, var options, string machineId)
    property string machineId: ""
    property string mode: "storage"
    property var configuration: ({})
    property var snapshotRecords: []
    property string selectedDisk: ""
    property string selectedSnapshotId: ""
    readonly property var machine: managementDialog.machines.find(item => item.id === machineId) || null
    readonly property bool editable: machine !== null && machine.state === "stopped" && !machineManager.busy
    title: qsTranslate("main", "%1 — %2").arg(machine ? machine.name : "").arg(mode === "storage" ? qsTranslate("main", "Storage") : qsTranslate("main", "Snapshots"))

    function reload()
    {
        if (!machineId.length) return
        configuration = machineManager.configuration(machineId)
        if (mode === "snapshots") snapshotRecords = machineManager.snapshots(machineId)
        if (!(configuration.additionalDisks || []).includes(selectedDisk)) selectedDisk = ""
        if (!snapshotRecords.some(item => item.id === selectedSnapshotId)) selectedSnapshotId = ""
    }
    function request(action, options) { managementDialog.operationRequested(action, options, machineId) }

    function showItemMenu(type, key)
    {
        contextType = type
        if (type === "snapshot") selectedSnapshotId = key
        else selectedDisk = type === "disk" ? key : ""
        itemMenu.show()
    }
    property string contextType: "system"
    standardButtons: Dialog.Apply | Dialog.Close
    padding: 0
    spacing: Maui.Style.space.small
    width: parent ? Math.min(implicitWidth, parent.width - leftMargin - rightMargin) : implicitWidth
    height: parent ? Math.min(implicitHeight, parent.height - topMargin - bottomMargin) : implicitHeight
    Binding
    {
        target: managementDialog.contentItem
        property: "rightPadding"
        value: Maui.Style.contentMargins + managementDialog.contentItem.effectiveScrollBarWidth
    }
    Binding
    {
        target: managementDialog.footer
        property: "padding"
        value: Maui.Style.contentMargins
    }
    Binding
    {
        target: managementDialog.footer.contentItem
        property: "layoutDirection"
        value: Qt.RightToLeft
    }
    Component.onCompleted:
    {
        const button = standardButton(Dialog.Apply)
        button.text = Qt.binding(() => mode === "storage" ? qsTranslate("main", "Add Disk") : qsTranslate("main", "Create Snapshot"))
        button.enabled = Qt.binding(() => managementDialog.editable)
    }
    onApplied: request(mode === "storage" ? "add-disk" : "snapshot", {})
    onRejected: close()

    Maui.ContextualMenu
    {
        id: itemMenu
        MenuItem
        {
            visible: managementDialog.contextType === "system"
            text: qsTranslate("main", "Grow System Disk")
            icon.name: "transform-scale"
            enabled: managementDialog.editable
            onTriggered: managementDialog.request("grow-disk", {})
        }
        MenuItem
        {
            visible: managementDialog.contextType === "media"
            text: qsTranslate("main", "Insert or Replace Image")
            icon.name: "media-optical"
            enabled: managementDialog.machine !== null && !machineManager.busy
            onTriggered: { mediaPicker.machineId = managementDialog.machineId; mediaPicker.open() }
        }
        MenuItem
        {
            visible: managementDialog.contextType === "media"
            text: qsTranslate("main", "Eject Image")
            icon.name: "media-eject"
            enabled: managementDialog.machine !== null && !machineManager.busy && !!managementDialog.configuration.installationImage
            onTriggered: machineManager.changeMedia(managementDialog.machineId, "")
        }
        MenuItem
        {
            visible: managementDialog.contextType === "snapshot"
            text: qsTranslate("main", "Restore Snapshot")
            icon.name: "edit-undo"
            enabled: managementDialog.editable && managementDialog.selectedSnapshotId.length > 0
            onTriggered: managementDialog.request("restore", {snapshotId: managementDialog.selectedSnapshotId})
        }
        MenuSeparator { visible: ["disk", "snapshot"].includes(managementDialog.contextType) }
        MenuItem
        {
            visible: ["disk", "snapshot"].includes(managementDialog.contextType)
            text: managementDialog.mode === "storage" ? qsTranslate("main", "Delete Disk") : qsTranslate("main", "Delete Snapshot")
            icon.name: "edit-delete"
            Maui.Controls.status: Maui.Controls.Negative
            enabled: managementDialog.editable && (managementDialog.mode === "storage"
                ? managementDialog.selectedDisk.length > 0 : managementDialog.selectedSnapshotId.length > 0)
            onTriggered: managementDialog.mode === "storage"
                ? managementDialog.request("remove-disk", {filename: managementDialog.selectedDisk})
                : managementDialog.request("remove-snapshot", {snapshotId: managementDialog.selectedSnapshotId})
        }
    }

    Label
    {
        Layout.fillWidth: true
        wrapMode: Text.Wrap
        text: managementDialog.mode === "storage"
            ? qsTranslate("main", "Stop the VM to change disks. Expand guest partitions after resizing.")
            : qsTranslate("main", "Restore replaces the VM’s disks, firmware, TPM and settings.")
    }
    Maui.ListDelegate
    {
        Layout.fillWidth: true
        visible: managementDialog.mode === "storage"
        iconVisible: true
        iconName: "drive-harddisk"
        label: qsTranslate("main", "System disk")
        label2: qsTranslate("main", "%1 GiB").arg(managementDialog.configuration.diskSizeGiB || "")
        isCurrentItem: managementDialog.selectedDisk === ""
        onClicked: managementDialog.selectedDisk = ""
        onRightClicked: managementDialog.showItemMenu("system", "")
        onPressAndHold: managementDialog.showItemMenu("system", "")
    }
    Repeater
    {
        model: managementDialog.mode === "storage" ? (managementDialog.configuration.additionalDisks || []) : []
        delegate: Maui.ListDelegate
        {
            required property string modelData
            Layout.fillWidth: true
            iconVisible: true
            iconName: "drive-harddisk"
            label: modelData
            label2: qsTranslate("main", "Additional Virtio disk")
            isCurrentItem: managementDialog.selectedDisk === modelData
            onClicked: managementDialog.selectedDisk = modelData
            onRightClicked: managementDialog.showItemMenu("disk", modelData)
            onPressAndHold: managementDialog.showItemMenu("disk", modelData)
        }
    }
    Maui.ListDelegate
    {
        Layout.fillWidth: true
        visible: managementDialog.mode === "storage"
        iconVisible: true
        iconName: "media-optical"
        label: qsTranslate("main", "Installation image")
        label2: managementDialog.configuration.installationImage || qsTranslate("main", "No image attached")
        onRightClicked: managementDialog.showItemMenu("media", "")
        onPressAndHold: managementDialog.showItemMenu("media", "")
    }
    Repeater
    {
        model: managementDialog.mode === "snapshots" ? managementDialog.snapshotRecords : []
        delegate: Maui.ListDelegate
        {
            required property var modelData
            Layout.fillWidth: true
            iconVisible: true
            iconName: "view-history"
            label: modelData.name
            label2: modelData.created
            isCurrentItem: managementDialog.selectedSnapshotId === modelData.id
            onClicked: managementDialog.selectedSnapshotId = modelData.id
            onRightClicked: managementDialog.showItemMenu("snapshot", modelData.id)
            onPressAndHold: managementDialog.showItemMenu("snapshot", modelData.id)
        }
    }
    Label
    {
        Layout.fillWidth: true
        visible: managementDialog.mode === "snapshots" && managementDialog.snapshotRecords.length === 0
        text: qsTranslate("main", "No snapshots yet. Create one to save the current VM state.")
        wrapMode: Text.Wrap
    }
    Maui.ProgressIndicator { Layout.fillWidth: true; visible: machineManager.busy }
    Connections
    {
        target: machineManager
        function onOperationCompleted(id, createdId, action)
        {
            if (managementDialog.visible && id === managementDialog.machineId) managementDialog.reload()
        }
        function onMachinesChanged()
        {
            if (managementDialog.visible && !managementDialog.machine) managementDialog.close()
        }
    }

    FB.FileDialog
    {
        id: mediaPicker
        parent: managementDialog.parent
        property string machineId: ""
        mode: FB.FileDialog.Modes.Open
        singleSelection: true
        browser.settings.filters: ["*.iso", "*.ISO"]
        onUrlsSelected: (urls) =>
        {
            if (urls.length && FB.FM.fileExists(urls[0]) && !FB.FM.isDir(urls[0]))
                machineManager.changeMedia(machineId, urls[0].toString())
            close()
        }
    }

}
