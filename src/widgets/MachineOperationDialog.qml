import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui
import org.mauikit.filebrowsing as FB

Maui.InfoDialog
{
    id: operationDialog
    property string action: ""
    property string machineId: ""
    property var options: ({})
    property string importPath: ""
    readonly property string selectedPath: action === "import" ? importPath : operationPath.text.trim()
    readonly property bool needsName: ["clone", "import", "snapshot"].includes(action)
    readonly property bool needsPath: ["import", "export"].includes(action)
    readonly property bool destructive: ["delete", "restore", "remove-disk", "remove-snapshot"].includes(action)
    title: ({ "clone": qsTranslate("main", "Clone VM"), "import": qsTranslate("main", "Import VM"), "export": qsTranslate("main", "Export VM"),
        "delete": qsTranslate("main", "Delete VM"), "snapshot": qsTranslate("main", "Create Snapshot"), "restore": qsTranslate("main", "Restore Snapshot"),
        "remove-snapshot": qsTranslate("main", "Delete Snapshot"), "remove-disk": qsTranslate("main", "Delete Virtual Disk") })[action] || ""
    width: Math.min(["delete", "restore", "remove-snapshot"].includes(action) ? Maui.Style.units.gridUnit * 22 : implicitWidth,
                    parent ? parent.width - leftMargin - rightMargin : Infinity)
    height: parent ? Math.min(implicitHeight, parent.height - topMargin - bottomMargin) : implicitHeight
    readonly property int confirmationButton: destructive ? Dialog.Discard : Dialog.Apply
    standardButtons: confirmationButton | Dialog.Cancel
    padding: 0
    spacing: Maui.Style.space.small
    template.iconSource: action === "restore" ? "dialog-warning" : "trash-empty"
    template.iconVisible: destructive
    message: !destructive ? "" : action === "restore"
        ? qsTranslate("main", "Restore this snapshot? The VM's current disks, firmware, TPM and configuration will be replaced.")
        : qsTranslate("main", "Delete the selected VM, disk or snapshot and its stored data? This cannot be undone.")
    Binding
    {
        target: operationDialog.contentItem
        property: "rightPadding"
        value: Maui.Style.contentMargins + operationDialog.contentItem.effectiveScrollBarWidth
    }
    Binding
    {
        target: operationDialog.footer
        property: "padding"
        value: Maui.Style.contentMargins
    }
    Binding
    {
        target: operationDialog.footer.contentItem
        property: "layoutDirection"
        value: Qt.RightToLeft
    }
    onOpened:
    {
        const button = standardButton(confirmationButton)
        standardButton(Dialog.Cancel).text = qsTranslate("main", "Cancel")
        button.text = ({"clone": qsTranslate("main", "Clone"), "import": qsTranslate("main", "Import"), "export": qsTranslate("main", "Export"),
            "delete": qsTranslate("main", "Delete"), "snapshot": qsTranslate("main", "Create"), "restore": qsTranslate("main", "Restore"),
            "remove-snapshot": qsTranslate("main", "Delete"), "remove-disk": qsTranslate("main", "Delete")})[action] || qsTranslate("main", "Confirm")
        button.enabled = Qt.binding(() => !machineManager.busy
            && (!needsName || operationName.text.trim().length > 0)
            && (!needsPath || selectedPath.length > 0))
    }
    Maui.SectionItem
    {
        Layout.fillWidth: true
        flat: true
        leftPadding: 0
        rightPadding: 0
        visible: operationDialog.needsName
        label1.text: operationDialog.action === "snapshot" ? qsTranslate("main", "Snapshot Name") : qsTranslate("main", "VM Name")
        label2.text: operationDialog.action === "snapshot" ? qsTranslate("main", "Identify this saved VM state.") : qsTranslate("main", "Name shown in the library.")
        label2.wrapMode: Text.Wrap
    }
    Maui.TextField
    {
        id: operationName
        Layout.fillWidth: true
        visible: operationDialog.needsName
        enabled: !machineManager.busy
        placeholderText: qsTranslate("main", "Enter a name")
        Maui.Controls.status: text.trim().length > 0 ? Maui.Controls.Normal : Maui.Controls.Negative
    }
    Label
    {
        Layout.fillWidth: true
        visible: operationDialog.needsName && operationName.text.trim().length === 0
        text: qsTranslate("main", "Enter a name to continue.")
        font.pointSize: Maui.Style.fontSizes.small
        color: Maui.Theme.negativeBackgroundColor
        opacity: 0.6
        wrapMode: Text.Wrap
    }
    Maui.SectionItem
    {
        Layout.fillWidth: true
        flat: true
        leftPadding: 0
        rightPadding: 0
        visible: operationDialog.action === "import"
        label1.text: qsTranslate("main", "Import Source")
        label2.text: qsTranslate("main", "Choose a disk image or an exported VM directory.")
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
        id: importType
        onActivated: operationDialog.importPath = ""
        Layout.fillWidth: true
        visible: operationDialog.action === "import"
        enabled: !machineManager.busy
        textRole: "label"
        valueRole: "value"
        model: ListModel
        {
            ListElement { label: qsTranslate("main", "Disk Image (raw or qcow2)"); value: "import-disk" }
            ListElement { label: qsTranslate("main", "VxM Export Directory"); value: "import-bundle" }
        }
    }
    Maui.SectionItem
    {
        Layout.fillWidth: true
        flat: true
        leftPadding: 0
        rightPadding: 0
        visible: operationDialog.needsPath
        label1.text: operationDialog.action === "export" ? qsTranslate("main", "Destination") : qsTranslate("main", "Source Path")
        label2.text: operationDialog.action === "export" ? qsTranslate("main", "New directory; it must not already exist.") : qsTranslate("main", "The original source is kept.")
        label2.wrapMode: Text.Wrap
        template.content: Button
        {
            visible: operationDialog.action === "import"
            enabled: !machineManager.busy
            text: qsTranslate("NewVirtualMachineDialog", "Browse")
            onClicked: importSourcePicker.createObject(operationDialog.parent).open()
        }
    }
    Maui.TextField
    {
        id: operationPath
        Layout.fillWidth: true
        visible: operationDialog.action === "export"
        enabled: !machineManager.busy
        placeholderText: operationDialog.action === "export" ? qsTranslate("main", "/path/to/export") : qsTranslate("main", "/path/to/image-or-directory")
        Maui.Controls.status: text.trim().length > 0 ? Maui.Controls.Normal : Maui.Controls.Negative
    }
    Label
    {
        Layout.fillWidth: true
        visible: operationDialog.action === "import" && operationDialog.importPath.length > 0
        text: operationDialog.importPath
        elide: Text.ElideMiddle
    }
    Label
    {
        Layout.fillWidth: true
        visible: operationDialog.needsPath && selectedPath.length === 0
        text: qsTranslate("main", "Enter a path to continue.")
        font.pointSize: Maui.Style.fontSizes.small
        color: Maui.Theme.negativeBackgroundColor
        opacity: 0.6
        wrapMode: Text.Wrap
    }
    function submitOperation()
    {
        if (machineManager.busy || (needsName && operationName.text.trim().length === 0)
            || (needsPath && selectedPath.length === 0)) return
        const values = Object.assign({}, options)
        if (needsName) values.name = operationName.text.trim()
        if (needsPath) values.path = selectedPath
        const operation = action === "import" ? importType.currentValue : action
        machineManager.performOperation(machineId, operation, values)
        close()
    }
    onApplied: submitOperation()
    onDiscarded: submitOperation()
    onRejected: close()
    onClosed: { operationName.clear(); operationPath.clear(); importPath = "" }
    Component
    {
        id: importSourcePicker
        FB.FileDialog
        {
            readonly property bool directorySelection: importType.currentValue === "import-bundle"
            mode: FB.FileDialog.Modes.Open
            singleSelection: true
            browser.settings.onlyDirs: directorySelection
            browser.settings.filters: directorySelection ? [] : ["*.raw", "*.img", "*.qcow2", "*.RAW", "*.IMG", "*.QCOW2"]
            onUrlsSelected: (urls) =>
            {
                if (!urls.length || !FB.FM.fileExists(urls[0]) || FB.FM.isDir(urls[0]) !== directorySelection) return
                const url = urls[0].toString()
                if (url.startsWith("file://")) operationDialog.importPath = decodeURIComponent(url.slice(7))
            }
            onClosed: destroy()
        }
    }

}

