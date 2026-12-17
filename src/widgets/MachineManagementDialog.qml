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
        standardButton(Dialog.Close).text = qsTranslate("main", "Close")
        button.text = Qt.binding(() => qsTranslate("main", "Create Snapshot"))
        button.enabled = Qt.binding(() => managementDialog.editable)
    }
    onApplied:
    {
        if (editable) request("snapshot", {})
    }
    onRejected: close()

    Maui.FlexSectionItem
    {
        Layout.fillWidth: true
        flat: false
        iconSource: "emblem-warning"
        label1.text: qsTranslate("main", "Restoring a Snapshot")
        label2.text: qsTranslate("main", "Restore replaces the VM’s disks, firmware, TPM and settings.")
        label2.wrapMode: Text.Wrap
    }

    Rectangle
    {
        Layout.fillWidth: true
        color: Maui.Theme.alternateBackgroundColor
        radius: Maui.Style.radiusV
        border.color: Maui.Theme.backgroundColor
        border.width: 1
        implicitHeight: snapshotsLayout.implicitHeight + Maui.Style.contentMargins * 2

        ColumnLayout
        {
            id: snapshotsLayout
            anchors.fill: parent
            anchors.margins: Maui.Style.contentMargins
            spacing: Maui.Style.space.small

            Maui.SectionHeader
            {
                Layout.fillWidth: true
                text1: qsTranslate("main", "Snapshots")
                text2: qsTranslate("main", "Saved VM states.")
            }

            Repeater
            {
                model: managementDialog.snapshotRecords
                delegate: Maui.SectionItem
                {
                    required property var modelData
                    Layout.fillWidth: true
                    flat: true
                    label1.text: modelData.name
                    label1.elide: Text.ElideRight
                    label1.wrapMode: Text.NoWrap
                    label2.text: modelData.created
                    label2.elide: Text.ElideRight
                    label2.wrapMode: Text.NoWrap

                    template.content: Row
                    {
                        spacing: Maui.Style.space.tiny

                        ToolButton
                        {
                            icon.name: "edit-undo"
                            text: qsTranslate("main", "Restore Snapshot")
                            display: ToolButton.IconOnly
                            enabled: managementDialog.editable
                            ToolTip.visible: hovered
                            ToolTip.text: text
                            onClicked: managementDialog.request("restore", {snapshotId: modelData.id})
                        }
                        ToolButton
                        {
                            icon.name: "edit-delete"
                            text: qsTranslate("main", "Delete Snapshot")
                            display: ToolButton.IconOnly
                            enabled: managementDialog.editable
                            ToolTip.visible: hovered
                            ToolTip.text: text
                            onClicked: managementDialog.request("remove-snapshot", {snapshotId: modelData.id})
                        }
                    }
                }
            }
            Maui.SectionItem
            {
                Layout.fillWidth: true
                visible: managementDialog.snapshotRecords.length === 0
                flat: true
                label1.text: qsTranslate("main", "No snapshots yet")
                label2.text: qsTranslate("main", "Create a snapshot to save the current VM state.")
            }
        }
    }
    Maui.ProgressIndicator { Layout.fillWidth: true; visible: machineManager.busy }
    Connections
    {
        target: machineManager
        function onOperationCompleted(id, createdId, action)
        {
            if (managementDialog.visible && id === managementDialog.machineId)
            {
                managementDialog.reload()
            }
        }
        function onMachinesChanged()
        {
            if (managementDialog.visible && !managementDialog.machine) managementDialog.close()
        }
    }

}
