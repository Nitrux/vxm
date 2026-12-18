import QtQuick
import "../widgets"

QtObject
{
    id: controller
    required property var window

    readonly property var virtualMachines: machineManager.machines
    property var selectedMachine: null
    property string consoleMachineId: ""
    readonly property var consoleMachine: virtualMachines.find(machine => machine.id === consoleMachineId) || null
    function activateMachine(machine)
    {
        if (!machine || machineManager.busy) return
        controller.selectedMachine = machine
        if (machine.state === "stopped") machineManager.startMachine(machine.id)
        else if (machine.graphicsMode === "standard" && ["running", "paused", "suspended", "prelaunch"].includes(machine.state))
            machineManager.openConsole(machine.id)
    }
    function showManagement(action, machine)
    {
        if (!machine) return
        controller.selectedMachine = machine
        if (["pause", "resume", "shutdown", "reset", "force-off"].includes(action)) machineManager.controlMachine(machine.id, action)
        else if (action === "log") machineManager.openLog(machine.id)
        else if (action === "settings") newMachineDialog.openForMachine(machine.id)
        else if (action === "snapshots")
        {
            managementDialog.machineId = machine.id
            managementDialog.selectedSnapshotId = ""
            managementDialog.reload()
            managementDialog.open()
        }
        else controller.requestOperation(action, {})
    }

    function requestOperation(action, options, machineId)
    {
        operationDialog.action = action
        operationDialog.machineId = machineId || (controller.selectedMachine ? controller.selectedMachine.id : "")
        operationDialog.options = options || {}
        operationDialog.open()
    }

    function createMachine(configuration)
    {
        const id = machineManager.createMachine(configuration)
        if (!id.length)
        {
            newMachineDialog.errorMessage = machineManager.errorMessage
            window.notify("dialog-error", qsTranslate("main", "Could not create virtual machine"), machineManager.errorMessage)
            return
        }
        controller.selectedMachine = controller.virtualMachines.find(machine => machine.id === id) || null
        newMachineDialog.close()
        window.notify("dialog-information", qsTranslate("main", "Virtual Machine Created"), controller.selectedMachine ? controller.selectedMachine.name : "")
    }

    function reportInitialError()
    {
        if (machineManager.errorMessage.length)
            window.notify("dialog-error", qsTranslate("main", "Could not load virtual machines"), machineManager.errorMessage)
    }

    property Connections backendConnections: Connections
    {
        target: machineManager
        function onMachinesChanged()
        {
            if (controller.selectedMachine)
            {
                const id = controller.selectedMachine.id
                controller.selectedMachine = controller.virtualMachines.find(machine => machine.id === id) || null
            }
        }
        function onConsoleRequested(id)
        {
            controller.consoleMachineId = id
        }
        function onLaunchLogRequested(id, url)
        {
            const machine = controller.virtualMachines.find(item => item.id === id)
            logDialog.machineName = machine ? machine.name : ""
            logDialog.fileUrl = url
            logDialog.open()
        }
        function onOperationCompleted(id, createdId, action)
        {
            if (createdId.length) controller.selectedMachine = controller.virtualMachines.find(machine => machine.id === createdId) || null
            const messages = {"save": qsTranslate("main", "Settings saved."), "clone": qsTranslate("main", "Virtual machine cloned."),
                "import-disk": qsTranslate("main", "Virtual machine imported."), "import-bundle": qsTranslate("main", "Virtual machine imported."),
                "export": qsTranslate("main", "Virtual machine exported."), "delete": qsTranslate("main", "Virtual machine deleted."),
                "snapshot": qsTranslate("main", "Snapshot created."), "restore": qsTranslate("main", "Snapshot restored."),
                "remove-snapshot": qsTranslate("main", "Snapshot deleted."), "grow-disk": qsTranslate("main", "System disk expanded."),
                "add-disk": qsTranslate("main", "Disk added."), "remove-disk": qsTranslate("main", "Disk deleted."), "media": qsTranslate("main", "Installation image updated.")}
            if (messages[action]) window.notify("dialog-information", qsTranslate("main", "Virtual Machines"), messages[action])
        }
        function onOperationFailed(message)
        {
            window.notify("dialog-error", qsTranslate("main", "Virtual machine operation failed"), message)
        }
    }

    function openForCreation() { newMachineDialog.openForCreation() }

    property NewVirtualMachineDialog creationDialog: NewVirtualMachineDialog
    {
        id: newMachineDialog
        parent: controller.window.contentItem
        onCreationRequested: (configuration) => controller.window.createMachineRequested(configuration)
        onStorageOperationRequested: (action, options) =>
        {
            if (action === "remove-disk") controller.requestOperation(action, options, newMachineDialog.machineId)
            else machineManager.performOperation(newMachineDialog.machineId, action, options)
        }
    }

    property LaunchLogDialog launchLogDialog: LaunchLogDialog
    {
        id: logDialog
        parent: controller.window.contentItem
    }

    property MachineOperationDialog operationDialog: MachineOperationDialog
    {
        id: operationDialog
        parent: controller.window.contentItem
    }

    property MachineManagementDialog managementDialog: MachineManagementDialog
    {
        id: managementDialog
        parent: controller.window.contentItem
        machines: controller.virtualMachines
        onOperationRequested: (action, options, machineId) => controller.requestOperation(action, options, machineId)
    }
}
