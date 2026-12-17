import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui

Maui.PageLayout
{
    id: libraryPage
    required property var machines
    required property var selectedMachine
    signal newMachineRequested()
    signal settingsRequested()
    signal importRequested()
    signal machineSelected(var machine)
    signal machineActivated(var machine)
    signal actionRequested(string action, var machine)
    readonly property bool compactSearch: width < Maui.Style.units.gridUnit * 42
    anchors.fill: parent
    clip: true
    background: null
    showTitle: false
    split: false
    altHeader: Maui.Handy.isMobile
    Maui.Controls.showCSD: true
    headBar.forceCenterMiddleContent: !libraryPage.compactSearch
    headBar.preferredHeight: Maui.Style.rowHeightAlt
    headBar.topPadding: Maui.Style.defaultPadding
    headBar.bottomPadding: Maui.Style.defaultPadding
    headerMargins: Maui.Style.defaultPadding

    leftContent: [
        ToolButton
        {
            icon.name: "list-add"
            text: qsTranslate("main", "New Virtual Machine")
            display: ToolButton.IconOnly
            enabled: !machineManager.busy
            ToolTip.visible: hovered
            ToolTip.text: text
            onClicked: libraryPage.newMachineRequested()
        },
        ToolSeparator
        {
            topPadding: 10
            bottomPadding: 10
        }
    ]
    middleContent: Maui.SearchField
    {
        id: librarySearch
        Layout.fillWidth: libraryPage.compactSearch
        Layout.preferredWidth: Math.min(Maui.Style.units.gridUnit * 18,
                                        Math.max(leftPadding + rightPadding,
                                                 libraryPage.headBar.layout.width
                                                 - libraryPage.headBar.leftLayout.implicitWidth
                                                 - libraryPage.headBar.rightLayout.implicitWidth
                                                 - libraryPage.headBar.layout.spacing * 2))
        Layout.maximumWidth: Maui.Style.units.gridUnit * 26
        Layout.alignment: Qt.AlignCenter
        placeholderText: qsTranslate("main", "Search VMs")
    }
    rightContent: Maui.ToolButtonMenu
    {
        icon.name: "overflow-menu"
        MenuItem
        {
            text: qsTranslate("main", "Import Virtual Machine")
            icon.name: "document-import"
            enabled: !machineManager.busy
            onTriggered: libraryPage.importRequested()
        }
        MenuSeparator {}
        MenuItem
        {
            text: qsTranslate("main", "Settings")
            icon.name: "settings-configure"
            onTriggered: libraryPage.settingsRequested()
        }
        MenuItem
        {
            text: qsTranslate("main", "About")
            icon.name: "documentinfo"
            onTriggered: Maui.App.aboutDialog()
        }
    }

    Library
    {
        anchors.fill: parent
        machines: libraryPage.machines
        selectedMachine: libraryPage.selectedMachine
        searchQuery: librarySearch.text
        onMachineSelected: (machine) => libraryPage.machineSelected(machine)
        onMachineActivated: (machine) => libraryPage.machineActivated(machine)
        onActionRequested: (action, machine) => libraryPage.actionRequested(action, machine)
    }
}
