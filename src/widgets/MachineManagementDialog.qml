import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui

Maui.InfoDialog
{
    id: managementDialog
    required property var machines
    signal operationRequested(string action, var options, string machineId)
    property string machineId: ""
    property var snapshotRecords: []
    property string selectedSnapshotId: ""
    readonly property var machine: managementDialog.machines.find(item => item.id === machineId) || null
    readonly property bool editable: machine !== null && machine.state === "stopped" && !machineManager.busy
    title: qsTranslate("main", "%1 — %2").arg(machine ? machine.name : "").arg(qsTranslate("main", "Snapshots"))

    function reload()
    {
        if (!machineId.length) return
        snapshotRecords = machineManager.snapshots(machineId)
        if (!snapshotRecords.some(item => item.id === selectedSnapshotId)) selectedSnapshotId = ""
    }
    function request(action, options) { managementDialog.operationRequested(action, options, machineId) }

    function showItemMenu(type, key)
    {
        selectedSnapshotId = key
        itemMenu.show()
    }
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
        button.text = Qt.binding(() => qsTranslate("main", "Create Snapshot"))
        button.enabled = Qt.binding(() => managementDialog.editable)
    }
    onApplied: request("snapshot", {})
    onRejected: close()

    Maui.ContextualMenu
    {
        id: itemMenu
        MenuItem
        {
            text: qsTranslate("main", "Restore Snapshot")
            icon.name: "edit-undo"
            enabled: managementDialog.editable && managementDialog.selectedSnapshotId.length > 0
            onTriggered: managementDialog.request("restore", {snapshotId: managementDialog.selectedSnapshotId})
        }
        MenuSeparator {}
        MenuItem
        {
            text: qsTranslate("main", "Delete Snapshot")
            icon.name: "edit-delete"
            Maui.Controls.status: Maui.Controls.Negative
            enabled: managementDialog.editable && managementDialog.selectedSnapshotId.length > 0
            onTriggered: managementDialog.request("remove-snapshot", {snapshotId: managementDialog.selectedSnapshotId})
        }
    }

    Label
    {
        Layout.fillWidth: true
        wrapMode: Text.Wrap
        text: qsTranslate("main", "Restore replaces the VM’s disks, firmware, TPM and settings.")
    }
    Repeater
    {
        model: managementDialog.snapshotRecords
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
        visible: managementDialog.snapshotRecords.length === 0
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

}
