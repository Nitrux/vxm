import QtQuick
import QtQuick.Window
import org.mauikit.controls as Maui

import "controllers"
import "views"
import "widgets"

Maui.ApplicationWindow
{
    id: root
    title: qsTr("Virtual Machines")
    color: "transparent"
    background: null

    readonly property var virtualMachines: controller.virtualMachines
    property alias selectedMachine: controller.selectedMachine
    property alias consoleMachineId: controller.consoleMachineId
    readonly property var consoleMachine: controller.consoleMachine
    property int previousVisibility: Window.Windowed

    function activateMachine(machine) { controller.activateMachine(machine) }
    function showManagement(action, machine) { controller.showManagement(action, machine) }
    function requestOperation(action, options, machineId) { controller.requestOperation(action, options, machineId) }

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
    signal createMachineRequested(var configuration)
    onCreateMachineRequested: (configuration) => controller.createMachine(configuration)
    Component.onCompleted: controller.reportInitialError()

    ApplicationController
    {
        id: controller
        window: root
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

    LibraryPage
    {
        anchors.fill: parent
        visible: root.consoleMachineId.length === 0
        machines: root.virtualMachines
        selectedMachine: root.selectedMachine
        onNewMachineRequested: controller.openForCreation()
        onImportRequested: root.requestOperation("import", {})
        onMachineSelected: (machine) => root.selectedMachine = machine
        onMachineActivated: (machine) => root.activateMachine(machine)
        onActionRequested: (action, machine) => root.showManagement(action, machine)
    }

    FileTransferDialog
    {
        id: transferPicker
        onFilesSelected: (urls) => { if (consoleLoader.item) consoleLoader.item.sendFiles(urls) }
    }

    Loader
    {
        id: consoleLoader
        anchors.fill: parent
        active: root.consoleMachineId.length > 0
        sourceComponent: ConsolePage
        {
            machineId: root.consoleMachineId
            machine: root.consoleMachine
            onBackRequested: root.closeConsole()
            onFullscreenRequested: root.toggleFullscreen()
            onFilesRequested: transferPicker.open()
            onNotificationRequested: (icon, title, message) => root.notify(icon, title, message)
        }
    }
}
