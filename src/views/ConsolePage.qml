import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Window

import org.mauikit.controls as Maui
import org.nitrux.vxm 1.0 as VxM

Maui.Page
{
    id: consolePage
    required property string machineId
    required property var machine
    property bool hideToolbarInFullscreen: false
    readonly property bool compactLayout: Maui.Handy.isMobile || width < Maui.Style.units.gridUnit * 42
    readonly property bool paused: machine !== null && machine.state === "paused"
    readonly property bool activeMachine: machine !== null && ["running", "paused"].includes(machine.state)
    readonly property var configuration: machine ? machineManager.configuration(machineId) : ({})
    signal backRequested()
    signal fullscreenRequested()
    signal filesRequested()
    signal notificationRequested(string icon, string title, string message)
    background: null
    showTitle: false
    headerMargins: Maui.Style.contentMargins
    headBar.visible: !(hideToolbarInFullscreen && consolePage.Window.window !== null
                       && consolePage.Window.window.visibility === Window.FullScreen)
    headBar.preferredHeight: Maui.Style.rowHeightAlt
    headBar.topPadding: Maui.Style.defaultPadding
    headBar.bottomPadding: Maui.Style.defaultPadding
    headBar.forceCenterMiddleContent: true
    footBar.visible: false
    function sendFiles(urls) { consoleView.sendFiles(urls) }

    Action
    {
        id: fullscreenAction
        text: qsTr("Fullscreen")
        icon.name: "view-fullscreen"
        checkable: true
        checked: consolePage.Window.window !== null && consolePage.Window.window.visibility === Window.FullScreen
        onTriggered: consolePage.fullscreenRequested()
    }
    Action
    {
        id: pauseAction
        text: consolePage.paused ? qsTr("Resume") : qsTr("Pause")
        icon.name: consolePage.paused ? "media-playback-start" : "media-playback-pause"
        enabled: consolePage.activeMachine && !machineManager.busy
        onTriggered: machineManager.controlMachine(consolePage.machineId, consolePage.paused ? "resume" : "pause")
    }
    Action
    {
        id: shutdownAction
        text: qsTr("Shut Down")
        icon.name: "system-shutdown"
        enabled: consolePage.activeMachine && !machineManager.busy
        onTriggered: machineManager.controlMachine(consolePage.machineId, "shutdown")
    }
    Action
    {
        id: informationAction
        text: qsTr("VM Information")
        icon.name: "documentinfo"
        onTriggered: liveInformation.open()
    }

    headBar.leftContent: [
        ToolButton
        {
            icon.name: "go-previous"
            text: qsTranslate("main", "Back to Library")
            display: ToolButton.IconOnly
            ToolTip.visible: hovered
            ToolTip.text: text
            onClicked: consolePage.backRequested()
        },
        ToolSeparator { topPadding: Maui.Style.space.medium; bottomPadding: Maui.Style.space.medium },
        Maui.ToolButtonMenu
        {
            icon.name: "maui-settings-input"
            text: qsTr("Keyboard")
            ToolTip.visible: hovered
            ToolTip.text: text
            MenuItem
            {
                text: qsTranslate("main", "Send Ctrl+Alt+Delete")
                icon.name: "input-keyboard"
                enabled: consoleView.connected
                onTriggered: consoleView.sendCtrlAltDelete()
            }
            MenuItem
            {
                text: qsTr("Release Keyboard Focus")
                icon.name: "input-keyboard"
                onTriggered: { consoleView.releaseInput(); consoleView.focus = false }
            }
            MenuSeparator {}
            MenuItem { text: qsTr("Keyboard Shortcuts"); icon.name: "help-keyboard-shortcuts"; onTriggered: shortcutsDialog.open() }
        },
        Maui.ToolButtonMenu
        {
            icon.name: "folder"
            text: qsTr("Files")
            ToolTip.visible: hovered
            ToolTip.text: text
            MenuItem
            {
                text: qsTranslate("main", "Send Files")
                icon.name: "document-send"
                enabled: consoleView.transferAvailable
                onTriggered: consolePage.filesRequested()
            }
            MenuItem
            {
                text: qsTranslate("main", "Open Shared Folder")
                icon.name: "folder-open"
                enabled: (consolePage.configuration.sharedDirectory || "").length > 0
                onTriggered:
                {
                    const folder = machineManager.configuration(consolePage.machineId).sharedDirectory
                    if (folder) Qt.openUrlExternally("file://" + folder)
                }
            }
        },
        Maui.ToolButtonMenu
        {
            id: usbMenu
            visible: consolePage.configuration.usbRedirection || consoleView.usbDevices.length > 0
            icon.name: "drive-removable-media-usb"
            text: qsTr("USB Devices")
            ToolTip.visible: hovered
            ToolTip.text: text
            MenuItem { visible: consoleView.usbDevices.length === 0; enabled: false; text: qsTr("No USB devices available") }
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
                onObjectAdded: (index, object) => usbMenu.menu.addItem(object)
                onObjectRemoved: (index, object) => usbMenu.menu.removeItem(object)
            }
        }
    ]
    headBar.middleContent: Label
    {
        visible: !consolePage.compactLayout
        Layout.fillWidth: true
        text: consolePage.machine ? consolePage.machine.name : qsTranslate("main", "Console")
        horizontalAlignment: Text.AlignHCenter
        elide: Text.ElideRight
    }
    headBar.rightContent: [
        ToolButton { action: fullscreenAction; display: ToolButton.IconOnly; ToolTip.visible: hovered; ToolTip.text: text },
        ToolButton { action: informationAction; display: ToolButton.IconOnly; ToolTip.visible: hovered; ToolTip.text: text }
    ]
    headBar.farRightContent: [
        ToolSeparator { topPadding: Maui.Style.space.medium; bottomPadding: Maui.Style.space.medium },
        Maui.ToolButtonMenu
        {
            icon.name: "overflow-menu"
            MenuItem { action: pauseAction }
            MenuItem { action: shutdownAction }
            MenuSeparator {}
            MenuItem { text: qsTranslate("main", "Reconnect"); icon.name: "view-refresh"; onTriggered: consoleView.reconnect() }
            MenuItem { text: qsTr("Open VM Log"); icon.name: "text-x-log"; onTriggered: machineManager.openLog(consolePage.machineId) }
            MenuSeparator {}
            MenuItem
            {
                text: qsTr("Restart")
                icon.name: "system-reboot"
                enabled: consolePage.activeMachine && !machineManager.busy
                onTriggered: { powerConfirmation.operation = "reset"; powerConfirmation.open() }
            }
            MenuItem
            {
                text: qsTr("Force Off")
                icon.name: "process-stop"
                enabled: consolePage.activeMachine && !machineManager.busy
                Maui.Controls.status: Maui.Controls.Negative
                onTriggered: { powerConfirmation.operation = "force-off"; powerConfirmation.open() }
            }
            MenuSeparator {}
            MenuItem { text: qsTranslate("main", "About"); icon.name: "documentinfo"; onTriggered: Maui.App.aboutDialog() }
        }
    ]
    VxM.SpiceConsole
    {
        id: consoleView
        anchors.fill: parent
        machineId: consolePage.machineId
        focus: true
        onDisconnected: Qt.callLater(consolePage.backRequested)
        onErrorOccurred: (message) => consolePage.notificationRequested("dialog-error", qsTranslate("main", "Console"), message)
        onTransferProgress: (fraction) => { transferProgress.value = fraction; transferProgress.visible = fraction < 1 }
        DropArea
        {
            anchors.fill: parent
            onEntered: (drag) => { if (!consoleView.transferAvailable || !drag.hasUrls) drag.accepted = false }
            onDropped: (drop) => { if (drop.hasUrls) { consoleView.sendFiles(drop.urls); drop.acceptProposedAction() } }
        }
        Maui.ProgressIndicator { id: transferProgress; indeterminate: false; anchors.left: parent.left; anchors.right: parent.right; anchors.bottom: parent.bottom; visible: false }
    }
    Maui.InfoDialog
    {
        id: liveInformation
        title: qsTr("VM Information")
        property var statistics: ({})
        property var presentation: ({})
        function bytes(value) { return value === undefined ? "—" : Maui.Handy.formatSize(value) }
        function duration(seconds)
        {
            if (seconds === undefined) return "—"
            const minutes = Math.floor(seconds / 60)
            return minutes >= 60 ? qsTr("%1 h %2 min").arg(Math.floor(minutes / 60)).arg(minutes % 60)
                : minutes > 0 ? qsTr("%1 min").arg(minutes) : qsTr("%1 s").arg(Math.floor(seconds))
        }
        standardButtons: Dialog.Close
        padding: 0
        spacing: Maui.Style.space.small
        width: parent ? Math.min(implicitWidth, parent.width - leftMargin - rightMargin) : implicitWidth
        height: Math.min(implicitHeight, Maui.Style.units.gridUnit * 40,
                         parent ? parent.height - topMargin - bottomMargin : implicitHeight)
        Binding { target: liveInformation.contentItem; property: "rightPadding"; value: Maui.Style.contentMargins + liveInformation.contentItem.effectiveScrollBarWidth }
        Binding { target: liveInformation.footer; property: "padding"; value: Maui.Style.contentMargins }

        onAboutToShow: { statistics = ({}); presentation = consoleView.presentationStatistics(); machineManager.requestStatistics(consolePage.machineId) }
        onRejected: close()
        Timer
        {
            interval: 2000
            repeat: true
            running: liveInformation.visible && consolePage.visible
            onTriggered: { presentation = consoleView.presentationStatistics(); machineManager.requestStatistics(consolePage.machineId) }
        }
        Connections
        {
            target: machineManager
            function onStatisticsUpdated(id, statistics)
            {
                if (id === consolePage.machineId && liveInformation.visible) liveInformation.statistics = statistics
            }
        }
        Maui.FlexSectionItem
        {
            Layout.fillWidth: true
            visible: liveInformation.statistics.available === false
            flat: false
            iconSource: "emblem-warning"
            label1.text: qsTr("Statistics Unavailable")
            label2.text: liveInformation.statistics.error || ""
            label2.wrapMode: Text.Wrap
        }
        Label { visible: liveInformation.statistics.available === undefined; text: qsTr("Reading VM statistics…") }
        Repeater
        {
            model: [
                {label: qsTr("CPU Usage"), description: qsTr("CPU usage across the VM’s virtual processors."), value: liveInformation.statistics.cpuPercent === undefined ? "—" : qsTr("%1%").arg(liveInformation.statistics.cpuPercent.toFixed(1))},
                {label: qsTr("Host Memory"), description: qsTr("Resident memory of the QEMU process."), value: liveInformation.bytes(liveInformation.statistics.residentMemory)},
                {label: qsTr("Assigned Memory"), description: qsTr("Memory presented to the guest."), value: liveInformation.bytes(liveInformation.statistics.assignedMemory)},
                {label: qsTr("Virtual CPUs"), description: qsTr("Processors presented to the guest."), value: liveInformation.statistics.vcpus === undefined ? "—" : String(liveInformation.statistics.vcpus)},
                {label: qsTr("Uptime"), description: qsTr("Time since the QEMU process started."), value: liveInformation.duration(liveInformation.statistics.uptime)},
                {label: qsTr("Disk Read"), description: qsTr("Total bytes read through the VM’s block devices."), value: liveInformation.bytes(liveInformation.statistics.diskRead)},
                {label: qsTr("Disk Written"), description: qsTr("Total bytes written through the VM’s block devices."), value: liveInformation.bytes(liveInformation.statistics.diskWritten)},
                {label: qsTr("Display Resolution"), description: qsTr("Current guest display size."), value: consoleView.guestSize.width > 0 ? qsTr("%1 × %2").arg(consoleView.guestSize.width).arg(consoleView.guestSize.height) : "—"},
                {label: qsTr("Display Transport"), description: qsTr("How VxM presents the guest display."), value: consoleView.displayTransport},
                {label: qsTr("VM Rendering GPU"), description: qsTr("Host GPU selected for the VM’s virtual 3D acceleration."),
                 value: !consolePage.configuration.acceleratedGraphics ? qsTr("Not used")
                     : (machineManager.renderDevices().find(device => device.value === consolePage.configuration.renderNode) || {}).label || qsTr("Unavailable"),
                 stacked: true},
                {label: qsTr("Host CPU Pressure"), description: qsTr("Time tasks waited for CPU during the last ten seconds."), value: liveInformation.statistics.cpuPressure === undefined ? "—" : qsTr("%1%").arg(liveInformation.statistics.cpuPressure.toFixed(1))},
                {label: qsTr("Host Memory Pressure"), description: qsTr("Time tasks stalled on memory during the last ten seconds."), value: liveInformation.statistics.memoryPressure === undefined ? "—" : qsTr("%1%").arg(liveInformation.statistics.memoryPressure.toFixed(1))},
                {label: qsTr("Viewer Frame Rate"), description: qsTr("Updated guest frames presented per second."), value: liveInformation.presentation.framesPerSecond === undefined ? "—" : qsTr("%1 FPS").arg(liveInformation.presentation.framesPerSecond.toFixed(1))},
                {label: qsTr("Framebuffer Copy"), description: qsTr("Average CPU time copying changed guest pixels and preparing texture updates."), value: liveInformation.presentation.copyMilliseconds === undefined ? "—" : qsTr("%1 ms").arg(liveInformation.presentation.copyMilliseconds.toFixed(3))},
                {label: qsTr("Texture Upload Submission"), description: qsTr("Average CPU time submitting texture updates; GPU execution time is excluded."), value: liveInformation.presentation.uploadSubmitMilliseconds === undefined ? "—" : qsTr("%1 ms").arg(liveInformation.presentation.uploadSubmitMilliseconds.toFixed(3))},
                {label: qsTr("VxM CPU Usage"), description: qsTr("VxM process CPU usage across the host’s logical processors."), value: liveInformation.presentation.cpuPercent === undefined ? "—" : qsTr("%1%").arg(liveInformation.presentation.cpuPercent.toFixed(1))},
                {label: qsTr("Guest Integration"), description: qsTr("Connection to the SPICE guest tools."), value: !consoleView.connected ? qsTr("Console disconnected") : consoleView.agentConnected ? qsTr("Connected") : qsTr("Disconnected")}
            ]
            delegate: Maui.FlexSectionItem
            {
                required property var modelData
                Layout.fillWidth: true
                flat: true
                wide: modelData.stacked !== true
                leftPadding: 0
                rightPadding: 0
                label1.text: modelData.label
                label2.text: modelData.description
                label2.wrapMode: Text.Wrap
                Label
                {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    text: modelData.value
                    horizontalAlignment: modelData.stacked === true ? Text.AlignLeft : Text.AlignRight
                    wrapMode: modelData.stacked === true ? Text.Wrap : Text.NoWrap
                    elide: modelData.stacked === true ? Text.ElideNone : Text.ElideRight
                }
            }
        }
    }
    Maui.InfoDialog
    {
        id: shortcutsDialog
        title: qsTr("Keyboard Shortcuts")
        standardButtons: Dialog.Close
        padding: 0
        spacing: Maui.Style.space.small
        width: parent ? Math.min(implicitWidth, parent.width - leftMargin - rightMargin) : implicitWidth
        height: Math.min(implicitHeight, Maui.Style.units.gridUnit * 40,
                         parent ? parent.height - topMargin - bottomMargin : implicitHeight)
        Binding { target: shortcutsDialog.contentItem; property: "rightPadding"; value: Maui.Style.contentMargins + shortcutsDialog.contentItem.effectiveScrollBarWidth }
        Binding { target: shortcutsDialog.footer; property: "padding"; value: Maui.Style.contentMargins }

        onRejected: close()
        Maui.FlexSectionItem
        {
            Layout.fillWidth: true
            flat: true
            leftPadding: 0
            rightPadding: 0
            label1.text: qsTr("Fullscreen")
            Maui.ToolActions
            {
                checkable: false
                autoExclusive: false
                Action { text: "Ctrl" }
                Action { text: "Alt" }
                Action { text: "F" }
            }
        }
        Maui.FlexSectionItem
        {
            Layout.fillWidth: true
            flat: true
            leftPadding: 0
            rightPadding: 0
            label1.text: qsTr("Release Keyboard Focus")
            Maui.ToolActions
            {
                checkable: false
                autoExclusive: false
                Action { text: "Ctrl" }
                Action { text: "Alt" }
                Action { text: "F12" }
            }
        }
        Maui.FlexSectionItem
        {
            Layout.fillWidth: true
            flat: true
            leftPadding: 0
            rightPadding: 0
            label1.text: qsTr("Back to Library")
            Maui.ToolActions
            {
                checkable: false
                autoExclusive: false
                Action { text: "Ctrl" }
                Action { text: "Alt" }
                Action { text: "Left" }
            }
        }
        Maui.FlexSectionItem
        {
            Layout.fillWidth: true
            flat: true
            leftPadding: 0
            rightPadding: 0
            label1.text: qsTr("VM Information")
            Maui.ToolActions
            {
                checkable: false
                autoExclusive: false
                Action { text: "Ctrl" }
                Action { text: "Alt" }
                Action { text: "I" }
            }
        }
    }
    Maui.InfoDialog
    {
        id: powerConfirmation
        property string operation: "reset"
        title: operation === "reset" ? qsTr("Restart Virtual Machine") : qsTr("Force Off Virtual Machine")
        standardButtons: Dialog.Apply | Dialog.Cancel
        padding: 0
        spacing: Maui.Style.space.small
        width: parent ? Math.min(implicitWidth, parent.width - leftMargin - rightMargin) : implicitWidth
        height: Math.min(implicitHeight, Maui.Style.units.gridUnit * 40,
                         parent ? parent.height - topMargin - bottomMargin : implicitHeight)
        Binding { target: powerConfirmation.contentItem; property: "rightPadding"; value: Maui.Style.contentMargins + powerConfirmation.contentItem.effectiveScrollBarWidth }
        Binding { target: powerConfirmation.footer; property: "padding"; value: Maui.Style.contentMargins }

        Component.onCompleted:
        {
            standardButton(Dialog.Apply).text = Qt.binding(() => operation === "reset" ? qsTr("Restart") : qsTr("Force Off"))
            standardButton(Dialog.Apply).Maui.Controls.status = Maui.Controls.Negative
            standardButton(Dialog.Apply).enabled = Qt.binding(() => consolePage.activeMachine && !machineManager.busy)
        }
        Label
        {
            Layout.fillWidth: true
            text: powerConfirmation.operation === "reset" ? qsTr("Restart the VM immediately? Unsaved work will be lost.")
                : qsTr("Force the VM to power off? Unsaved work will be lost.")
            wrapMode: Text.Wrap
        }
        onRejected: close()
        onApplied: { machineManager.controlMachine(consolePage.machineId, operation); close() }
    }
    Shortcut { sequence: "Ctrl+Alt+F"; enabled: consolePage.visible; onActivated: fullscreenAction.trigger() }
    Shortcut { sequence: "Ctrl+Alt+Left"; enabled: consolePage.visible; onActivated: consolePage.backRequested() }
    Shortcut { sequence: "Ctrl+Alt+I"; enabled: consolePage.visible; onActivated: informationAction.trigger() }
}
