import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui
import org.nitrux.vxm 1.0 as VxM

Maui.Page
{
    id: consolePage
    required property string machineId
    required property var machine
    signal backRequested()
    signal fullscreenRequested()
    signal filesRequested()
    signal notificationRequested(string icon, string title, string message)
    background: null
    showTitle: false
    headerMargins: Maui.Style.contentMargins
    headBar.preferredHeight: Maui.Style.rowHeightAlt
    headBar.topPadding: Maui.Style.defaultPadding
    headBar.bottomPadding: Maui.Style.defaultPadding
    footBar.preferredHeight: Maui.Style.rowHeightAlt
    footBar.topPadding: Maui.Style.defaultPadding
    footBar.bottomPadding: Maui.Style.defaultPadding
    function sendFiles(urls) { consoleView.sendFiles(urls) }
    headBar.leftContent: ToolButton
    {
        icon.name: "go-previous"
        text: qsTranslate("main", "Back to Library")
        display: ToolButton.IconOnly
        ToolTip.visible: hovered
        ToolTip.text: text
        onClicked: consolePage.backRequested()
    }
    headBar.middleContent: Label
    {
        text: qsTranslate("main", "%1 · %2").arg(consolePage.machine ? consolePage.machine.name : qsTranslate("main", "Console"))
            .arg(!consoleView.connected ? qsTranslate("main", "Console disconnected") : consoleView.agentConnected ? qsTranslate("main", "Guest tools connected") : qsTranslate("main", "Guest tools disconnected"))
        elide: Text.ElideRight
    }
    headBar.rightContent: Maui.ToolButtonMenu
    {
        id: consoleMenu
        icon.name: "overflow-menu"
        MenuItem { text: qsTranslate("main", "Fullscreen"); icon.name: "view-fullscreen"; onTriggered: consolePage.fullscreenRequested() }
        MenuItem { text: qsTranslate("main", "Reconnect"); icon.name: "view-refresh"; onTriggered: consoleView.reconnect() }
        MenuSeparator {}
        MenuItem { text: qsTranslate("main", "Send Ctrl+Alt+Delete"); icon.name: "input-keyboard"; enabled: consoleView.connected; onTriggered: consoleView.sendCtrlAltDelete() }
        MenuSeparator {}
        MenuItem { text: qsTranslate("main", "Send Files"); icon.name: "document-send"; enabled: consoleView.transferAvailable; onTriggered: consolePage.filesRequested() }
        MenuItem
        {
            text: qsTranslate("main", "Open Shared Folder")
            icon.name: "folder-open"
            onTriggered:
            {
                const folder = machineManager.configuration(consolePage.machineId).sharedDirectory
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
        machineId: consolePage.machineId
        focus: true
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
    footBar.visible: true
    footBar.middleContent: Label
    {
        text: qsTranslate("main", "Ctrl+Alt+F: fullscreen · Ctrl+Alt+F12: release keyboard · Drop files to send them to the guest")
        elide: Text.ElideRight
    }
    Shortcut { sequence: "Ctrl+Alt+F"; onActivated: consolePage.fullscreenRequested() }
}
