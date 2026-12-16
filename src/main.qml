import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Window
import org.nitrux.vxm 1.0 as VxM
import org.mauikit.filebrowsing as FB

import org.mauikit.controls as Maui

import "views"
import "widgets"

Maui.ApplicationWindow
{
    id: root
    title: qsTr("Virtual Machines")
    color: "transparent"
    background: null

    readonly property var virtualMachines: machineManager.machines
    property var selectedMachine: null
    property string filterQuery: ""
    property string consoleMachineId: ""
    readonly property var consoleMachine: virtualMachines.find(machine => machine.id === consoleMachineId) || null
    property int previousVisibility: Window.Windowed
    function closeConsole()
    {
        consoleMachineId = ""
        if (visibility === Window.FullScreen) visibility = previousVisibility
    }
    function toggleFullscreen()
    {
        if (visibility === Window.FullScreen) visibility = previousVisibility
        else { previousVisibility = visibility; visibility = Window.FullScreen }
    }
    function requestOperation(action, options)
    {
        operationDialog.action = action
        operationDialog.machineId = root.selectedMachine ? root.selectedMachine.id : ""
        operationDialog.options = options || {}
        operationDialog.open()
    }

    signal createMachineRequested(var configuration)
    onCreateMachineRequested: (configuration) =>
    {
        const id = machineManager.createMachine(configuration)
        if (!id.length)
        {
            root.notify("dialog-error", qsTr("Could not create virtual machine"), machineManager.errorMessage)
            return
        }
        root.selectedMachine = root.virtualMachines.find(machine => machine.id === id) || null
    }

    Component.onCompleted:
    {
        if (root.virtualMachines.length)
            root.selectedMachine = root.virtualMachines[0]
        if (machineManager.errorMessage.length)
            root.notify("dialog-error", qsTr("Could not load virtual machines"), machineManager.errorMessage)
    }

    Connections
    {
        target: machineManager
        function onMachinesChanged()
        {
            if (root.selectedMachine)
            {
                const id = root.selectedMachine.id
                root.selectedMachine = root.virtualMachines.find(machine => machine.id === id) || null
            }
        }
        function onConsoleRequested(id)
        {
            root.consoleMachineId = id
        }
        function onOperationCompleted(id, createdId, action)
        {
            if (createdId.length) root.selectedMachine = root.virtualMachines.find(machine => machine.id === createdId) || null
        }
        function onOperationFailed(message)
        {
            root.notify("dialog-error", qsTr("Virtual machine operation failed"), message)
        }
    }

    NewVirtualMachineDialog
    {
        id: newMachineDialog
        onCreationRequested: (configuration) => root.createMachineRequested(configuration)
    }

    Maui.WindowBlur
    {
        view: root
        geometry: Qt.rect(0, 0, root.width, root.height)
        windowRadius: Maui.Style.radiusV
        enabled: true
    }

    Rectangle
    {
        anchors.fill: parent
        color: Maui.Theme.backgroundColor
        opacity: 0.76
        radius: Maui.Style.radiusV
    }

    Maui.SideBarView
    {
        id: shell
        anchors.fill: parent
        background: null
        Maui.Theme.colorSet: Maui.Theme.Window

        sideBar.preferredWidth: Maui.Style.units.gridUnit * 12
        sideBar.minimumWidth: Maui.Style.units.gridUnit * 12
        sideBar.animationDuration: Maui.Style.units.longDuration
        sideBar.autoHide: true
        sideBar.autoShow: true
        sideBar.floats: sideBar.collapsed

        sideBarContent: Sidebar
        {
            anchors.fill: parent
            anchors.margins: Maui.Style.contentMargins
            anchors.rightMargin: 0
            machines: root.virtualMachines
            selectedMachine: root.selectedMachine
            filterQuery: root.filterQuery
            onFilterEdited: (query) => root.filterQuery = query
            onMachineSelected: (machine) => root.selectedMachine = machine
        }

        Maui.PageLayout
        {
            anchors.fill: parent
            clip: true
            background: null
            split: false
            splitIn: ToolBar.Header
            altHeader: Maui.Handy.isMobile
            Maui.Controls.showCSD: true
            Maui.Theme.colorSet: Maui.Theme.View

            headBar.visible: true
            headBar.forceCenterMiddleContent: false
            headBar.preferredHeight: Maui.Style.rowHeightAlt
            headBar.topPadding: Maui.Style.defaultPadding
            headBar.bottomPadding: Maui.Style.defaultPadding
            headerMargins: Maui.Handy.isMobile ? 0 : Maui.Style.contentMargins
            footerMargins: headerMargins
            footBar.preferredHeight: Maui.Style.rowHeightAlt
            footBar.topPadding: Maui.Style.defaultPadding
            footBar.bottomPadding: Maui.Style.defaultPadding

            headBar.leftContent: [
                Loader
                {
                    id: sidebarToggleLoader
                    asynchronous: true
                    active: !!shell.sideBar
                    visible: active

                    sourceComponent: ToolButton
                    {
                        id: sidebarToggleButton
                        icon.name: shell.sideBar.visible ? "sidebar-collapse" : "sidebar-expand"
                        onPressed:
                        {
                            openingPress = !sidebarOpen
                            if (openingPress)
                                sidebarOpen = true
                        }
                        onCanceled:
                        {
                            if (openingPress)
                                sidebarOpen = false
                            openingPress = false
                        }
                        onClicked:
                        {
                            const nextVisible = openingPress || !sidebarOpen
                            openingPress = false
                            if (nextVisible)
                                shell.sideBar.open()
                            else
                                shell.sideBar.close()
                        }
                        checked: sidebarOpen
                        property bool sidebarOpen: shell.sideBar.visible
                        // Keep the open-state appearance through release, before clicked opens the sidebar.
                        property bool openingPress: false

                        Connections
                        {
                            target: shell.sideBar
                            function onOpened() { sidebarToggleButton.sidebarOpen = true }
                            function onClosed() { sidebarToggleButton.sidebarOpen = false }
                        }

                        ToolTip.delay: 1000
                        ToolTip.timeout: 5000
                        ToolTip.visible: hovered
                        ToolTip.text: qsTr("Toggle sidebar")
                    }
                },

                ToolSeparator
                {
                    bottomPadding: 10
                    topPadding: 10
                },

                ToolButton
                {
                    icon.name: "list-add"
                    display: ToolButton.IconOnly
                    ToolTip.visible: hovered
                    ToolTip.text: qsTr("New virtual machine")
                    onClicked: newMachineDialog.open()
                }
            ]

            headBar.rightContent: Maui.ToolButtonMenu
            {
                icon.name: "overflow-menu"
                menu.spacing: root.selectedMachine !== null ? Maui.Style.defaultSpacing : 0

                MenuItem
                {
                    visible: root.selectedMachine !== null
                    height: visible ? implicitHeight : 0
                    enabled: root.selectedMachine && root.selectedMachine.state === "stopped" && !machineManager.busy
                    text: qsTr("Start")
                    icon.name: "media-playback-start"
                    onTriggered: machineManager.startMachine(root.selectedMachine.id)
                }

                MenuItem
                {
                    visible: root.selectedMachine !== null
                    height: visible ? implicitHeight : 0
                    enabled: root.selectedMachine && root.selectedMachine.graphicsMode === "standard"
                             && (root.selectedMachine.state === "running" || root.selectedMachine.state === "paused")
                    text: qsTr("Open console")
                    icon.name: "video-display"
                    onTriggered: machineManager.openConsole(root.selectedMachine.id)
                }

                MenuItem
                {
                    visible: root.selectedMachine !== null
                    height: visible ? implicitHeight : 0
                    enabled: root.selectedMachine && (root.selectedMachine.state === "running" || root.selectedMachine.state === "paused")
                    text: root.selectedMachine && root.selectedMachine.state === "paused" ? qsTr("Resume") : qsTr("Pause")
                    icon.name: root.selectedMachine && root.selectedMachine.state === "paused" ? "media-playback-start" : "media-playback-pause"
                    onTriggered: machineManager.controlMachine(root.selectedMachine.id,
                        root.selectedMachine.state === "paused" ? "resume" : "pause")
                }

                MenuItem
                {
                    visible: root.selectedMachine !== null
                    height: visible ? implicitHeight : 0
                    enabled: root.selectedMachine && root.selectedMachine.state === "running"
                    text: qsTr("Shut down")
                    icon.name: "system-shutdown"
                    onTriggered: machineManager.controlMachine(root.selectedMachine.id, "shutdown")
                }

                MenuItem
                {
                    visible: root.selectedMachine !== null
                    height: visible ? implicitHeight : 0
                    enabled: root.selectedMachine && (root.selectedMachine.state === "running" || root.selectedMachine.state === "paused")
                    text: qsTr("Reset VM")
                    icon.name: "view-refresh"
                    onTriggered: machineManager.controlMachine(root.selectedMachine.id, "reset")
                }

                MenuItem
                {
                    visible: root.selectedMachine !== null
                    height: visible ? implicitHeight : 0
                    enabled: root.selectedMachine && (root.selectedMachine.state === "running" || root.selectedMachine.state === "paused")
                    text: qsTr("Force off")
                    icon.name: "process-stop"
                    onTriggered: machineManager.controlMachine(root.selectedMachine.id, "force-off")
                }

                MenuItem
                {
                    visible: root.selectedMachine !== null
                    height: visible ? implicitHeight : 0
                    text: qsTr("Open launch log")
                    icon.name: "text-x-log"
                    onTriggered: machineManager.openLog(root.selectedMachine.id)
                }

                MenuSeparator
                {
                    visible: root.selectedMachine !== null
                    height: visible ? implicitHeight : 0
                }

                MenuItem
                {
                    text: qsTr("About")
                    icon.name: "documentinfo"
                    onTriggered: Maui.App.aboutDialog()
                }
            }

            Loader
            {
                anchors.fill: parent
                source: "views/sidebar/virtual_machines/VirtualMachinesPage.qml"
                onLoaded:
                {
                    item.machine = Qt.binding(() => root.selectedMachine)
                    item.operationRequested.connect((action, options) => root.requestOperation(action, options))
                }
            }
        }
    }
    Maui.InfoDialog
    {
        id: operationDialog
        property string action: ""
        property string machineId: ""
        property var options: ({})
        readonly property bool needsName: ["clone", "import", "snapshot"].includes(action)
        readonly property bool needsPath: ["import", "export"].includes(action)
        readonly property bool needsSize: ["grow-disk", "add-disk"].includes(action)
        readonly property bool destructive: ["delete", "restore", "remove-disk", "remove-snapshot"].includes(action)
        title: ({ "clone": qsTr("Clone VM"), "import": qsTr("Import VM"), "export": qsTr("Export VM"),
            "delete": qsTr("Delete VM"), "snapshot": qsTr("Create snapshot"), "restore": qsTr("Restore snapshot"),
            "remove-snapshot": qsTr("Delete snapshot"), "grow-disk": qsTr("Grow system disk"),
            "add-disk": qsTr("Add disk"), "remove-disk": qsTr("Delete disk") })[action] || ""
        width: parent ? Math.min(implicitWidth, parent.width - leftMargin - rightMargin) : implicitWidth
        height: parent ? Math.min(implicitHeight, parent.height - topMargin - bottomMargin) : implicitHeight
        standardButtons: Dialog.Ok | Dialog.Cancel
        onOpened:
        {
            standardButton(Dialog.Ok).enabled = Qt.binding(() => !machineManager.busy
                && (!needsName || operationName.text.trim().length > 0)
                && (!needsPath || operationPath.text.trim().length > 0)
                && (!needsSize || operationSize.acceptableInput))
        }
        Label
        {
            Layout.fillWidth: true
            visible: operationDialog.destructive
            wrapMode: Text.Wrap
            text: operationDialog.action === "restore"
                ? qsTr("Restore this snapshot? The VM's current disks, firmware, TPM and configuration will be replaced.")
                : qsTr("Delete the selected VM, disk or snapshot and its stored data? This cannot be undone.")
        }
        Maui.FlexSectionItem
        {
            visible: operationDialog.needsName
            label1.text: qsTr("Name")
            Maui.TextField { id: operationName; Layout.fillWidth: true; placeholderText: qsTr("Enter a name") }
        }
        Maui.FlexSectionItem
        {
            visible: operationDialog.action === "import"
            label1.text: qsTr("Import source")
            ComboBox { id: importType; Layout.fillWidth: true; model: [qsTr("Disk image (raw or qcow2)"), qsTr("VxM export directory")] }
        }
        Maui.FlexSectionItem
        {
            visible: operationDialog.needsPath
            label1.text: operationDialog.action === "export" ? qsTr("New export directory") : qsTr("Source path")
            label2.text: operationDialog.action === "export" ? qsTr("The destination must not already exist.") : qsTr("The original source is kept.")
            label2.wrapMode: Text.Wrap
            wide: false
            Maui.TextField { id: operationPath; Layout.fillWidth: true; placeholderText: qsTr("/path/to/image-or-directory") }
        }
        Maui.FlexSectionItem
        {
            visible: operationDialog.needsSize
            label1.text: qsTr("Capacity (GiB)")
            Maui.TextField { id: operationSize; Layout.fillWidth: true; placeholderText: qsTr("Capacity in GiB"); validator: IntValidator { bottom: 1 } }
        }
        onAccepted:
        {
            const values = Object.assign({}, options)
            if (needsName) values.name = operationName.text.trim()
            if (needsPath) values.path = operationPath.text.trim()
            if (needsSize) values.diskSizeGiB = Number(operationSize.text)
            const operation = action === "import" ? (importType.currentIndex === 0 ? "import-disk" : "import-bundle") : action
            machineManager.performOperation(machineId, operation, values)
            close()
        }
        onRejected: close()
        onClosed: { operationName.clear(); operationPath.clear(); operationSize.clear() }
    }

    FB.FileDialog
    {
        id: transferPicker
        singleSelection: false
        onUrlsSelected: (urls) => { if (consoleLoader.item) consoleLoader.item.sendFiles(urls); close() }
    }

    Loader
    {
        id: consoleLoader
        anchors.fill: parent
        active: root.consoleMachineId.length > 0
        sourceComponent: Maui.Page
        {
            function sendFiles(urls) { consoleView.sendFiles(urls) }
            headBar.leftContent: ToolButton
            {
                icon.name: "go-previous"
                text: qsTr("Back to settings")
                onClicked: root.closeConsole()
            }
            headBar.middleContent: Label
            {
                text: qsTr("%1 · %2").arg(root.consoleMachine ? root.consoleMachine.name : qsTr("Console"))
                    .arg(!consoleView.connected ? qsTr("Console disconnected") : consoleView.agentConnected ? qsTr("Guest tools connected") : qsTr("Guest tools disconnected"))
                elide: Text.ElideRight
            }
            headBar.rightContent: Maui.ToolButtonMenu
            {
                id: consoleMenu
                icon.name: "overflow-menu"
                MenuItem { text: qsTr("Fullscreen"); onTriggered: root.toggleFullscreen() }
                MenuItem { text: qsTr("Reconnect"); onTriggered: consoleView.reconnect() }
                MenuItem { text: qsTr("Send Ctrl+Alt+Delete"); enabled: consoleView.connected; onTriggered: consoleView.sendCtrlAltDelete() }
                MenuItem { text: qsTr("Send files"); enabled: consoleView.transferAvailable; onTriggered: transferPicker.open() }
                MenuItem
                {
                    text: qsTr("Open shared folder")
                    onTriggered:
                    {
                        const folder = machineManager.configuration(root.consoleMachineId).sharedDirectory
                        if (folder) Qt.openUrlExternally("file://" + folder)
                    }
                }
                MenuSeparator {}
                Instantiator
                {
                    model: consoleView.usbDevices
                    delegate: MenuItem
                    {
                        required property var modelData
                        required property int index
                        text: modelData.name
                        checkable: true
                        checked: modelData.connected
                        onTriggered: consoleView.redirectUsb(index, !modelData.connected)
                    }
                    onObjectAdded: (index, object) => consoleMenu.menu.addItem(object)
                    onObjectRemoved: (index, object) => consoleMenu.menu.removeItem(object)
                }
            }
            VxM.SpiceConsole
            {
                id: consoleView
                anchors.fill: parent
                machineId: root.consoleMachineId
                focus: true
                onErrorOccurred: (message) => root.notify("dialog-error", qsTr("Console"), message)
                onTransferProgress: (fraction) => { transferProgress.value = fraction; transferProgress.visible = fraction < 1 }
                DropArea
                {
                    anchors.fill: parent
                    onEntered: (drag) => { if (!consoleView.transferAvailable || !drag.hasUrls) drag.accepted = false }
                    onDropped: (drop) => { if (drop.hasUrls) { consoleView.sendFiles(drop.urls); drop.acceptProposedAction() } }
                }
                Maui.ProgressIndicator { id: transferProgress; indeterminate: false; anchors.left: parent.left; anchors.right: parent.right; anchors.bottom: parent.bottom; visible: false }
            }
            footBar.visible: true
            footBar.middleContent: Label
            {
                text: qsTr("Ctrl+Alt+F: fullscreen · Ctrl+Alt+F12: release keyboard · Drop files to send them to the guest")
                elide: Text.ElideRight
            }
            Shortcut { sequence: "Ctrl+Alt+F"; onActivated: root.toggleFullscreen() }
        }
    }

}
