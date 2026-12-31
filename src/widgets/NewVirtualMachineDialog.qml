import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui
import "virtualmachine" as VM

Maui.InfoDialog
{
    id: control
    title: editing ? qsTr("Virtual Machine Settings") : qsTr("New Virtual Machine")
    padding: 0
    spacing: Maui.Style.space.small
    width: parent ? Math.min(implicitWidth, parent.width - leftMargin - rightMargin) : implicitWidth
    height: Math.min(implicitHeight, Maui.Style.units.gridUnit * 40,
                     parent ? parent.height - topMargin - bottomMargin : implicitHeight)
    standardButtons: Dialog.Apply | Dialog.Cancel

    property string machineId: ""
    property var savedConfiguration: ({})
    readonly property bool preparingGpu: machineManager.gpuBindingBusy
    readonly property string gpuBindingState: machineManager.gpuBindingState
    property string gpuPreparationMessage: ""
    property string gpuDiscoveryError: ""
    property int dedicatedGpuCount: 0
    property var gpuChoices: []
    property var renderDeviceChoices: []
    readonly property bool renderDeviceAvailable: graphicsSettings.renderField.currentIndex >= 0
        && graphicsSettings.renderField.currentIndex < renderDeviceChoices.length
        && renderDeviceChoices[graphicsSettings.renderField.currentIndex].selectable
    property string initialConfiguration: ""
    readonly property var pendingConfiguration: buildConfiguration()
    readonly property bool hasChanges: editing && initialConfiguration.length > 0
        && JSON.stringify(pendingConfiguration) !== initialConfiguration
    property bool saving: false
    property string errorMessage: ""
    readonly property bool editing: machineId.length > 0
    readonly property var machine: machineManager.machines.find(item => item.id === machineId) || null
    readonly property bool editable: !saving && !machineManager.busy && (!editing || (machine !== null && machine.state === "stopped"))
    readonly property real maximumCpuCores: Math.max(hardwareLimits.cpuCores, editing ? Number(savedConfiguration.cpuCores || 0) : 0)
    readonly property real maximumMemoryGiB: Math.max(hardwareLimits.memoryGiB, editing ? Number(savedConfiguration.memoryGiB || 0) : 0)
    readonly property bool canApply: machineManager.hardwareInventoryReady && control.editable && generalSettings.nameField.text.trim().length > 0
        && (control.editing ? control.hasChanges : (control.installationImage.length > 0 && control.maximumStorageGiB >= 1))
        && (!control.customConfigurationEnabled || (resourceSettings.cpuSlider.enabled && resourceSettings.memorySlider.enabled))
        && (graphicsSettings.modeField.currentValue !== "standard" || !graphicsSettings.accelerationField.checked
            || control.renderDeviceAvailable)
        && (graphicsSettings.modeField.currentValue !== "passthrough"
            || (control.dedicatedGpuCount > 0 && graphicsSettings.gpuField.currentIndex >= 0
                && graphicsSettings.gpuField.currentIndex < control.gpuChoices.length
                && control.gpuChoices[graphicsSettings.gpuField.currentIndex].selectable))
    onArchitectureChanged:
    {
        if (architecture === "aarch64")
        {
            graphicsSettings.modeField.currentIndex = 0
            graphicsSettings.displayDeviceField.currentIndex = 0
            storageSettings.diskDeviceField.currentIndex = 0
        }
    }
    property string architecture: "x86_64"
    readonly property var launchRequirements: visible
        ? machineManager.launchReadiness(architecture, graphicsSettings.modeField.currentValue || "standard") : ({ready: true})
    property bool customConfigurationEnabled: false
    onCustomConfigurationEnabledChanged:
    {
        if (!editing && !customConfigurationEnabled)
        {
            graphicsSettings.modeField.currentIndex = 0
            graphicsSettings.displayDeviceField.currentIndex = 0
        }
    }
    property bool integrationSettingsVisible: false
    property url logo: ""
    property string installationImage: ""
    property string installationImageName: ""
    property string sharedFolderPath: ""
    property real maximumStorageGiB: 0
    property var hardwareLimits: ({cpuCores: 0, memoryGiB: 0, recommendedCpuCores: 0, recommendedMemoryGiB: 0})

    // Creation saves a VM record and disk; booting is a separate operation.
    signal creationRequested(var configuration)
    signal storageOperationRequested(string action, var options)

    Binding
    {
        target: control.contentItem.ScrollBar.vertical
        property: "policy"
        value: ScrollBar.AsNeeded
    }

    Binding
    {
        target: control.contentItem
        property: "rightPadding"
        value: Maui.Style.contentMargins + control.contentItem.effectiveScrollBarWidth
    }

    Binding
    {
        target: control.footer.contentItem
        property: "layoutDirection"
        value: Qt.RightToLeft
    }

    Binding
    {
        target: control.footer
        property: "padding"
        value: Maui.Style.contentMargins
    }

    function openForCreation()
    {
        machineId = ""
        savedConfiguration = ({})
        open()
    }

    function openForMachine(id)
    {
        const configuration = machineManager.configuration(id)
        if (!configuration.name) return
        savedConfiguration = configuration
        machineId = id
        open()
    }

    Component.onCompleted:
    {
        const saveButton = standardButton(Dialog.Apply)
        saveButton.text = Qt.binding(() => control.editing ? qsTr("Save") : qsTr("Create"))
        saveButton.enabled = Qt.binding(() => control.canApply)
        standardButton(Dialog.Cancel).enabled = Qt.binding(() => !control.saving)
    }

    Connections
    {
        target: machineManager
        function onOperationCompleted(id, createdId, action)
        {
            if (control.visible && control.editing && id === control.machineId
                && ["grow-disk", "add-disk", "remove-disk"].includes(action))
            {
                const current = machineManager.configuration(id)
                control.savedConfiguration = Object.assign({}, control.savedConfiguration, {
                    diskSizeGiB: current.diskSizeGiB, additionalDisks: current.additionalDisks
                })
                control.maximumStorageGiB = machineManager.availableStorageGiB()
                if (action === "grow-disk") storageSettings.storageSlider.value = storageSettings.storageSlider.from
            }
            if (control.saving && id === control.machineId && action === "save")
            {
                control.saving = false
                control.close()
            }
        }
        function onHardwareInventoryChanged()
        {
            if (control.visible && machineManager.hardwareInventoryReady && !machineManager.hardwareInventoryLoading)
            {
                const before = control.buildConfiguration()
                control.refreshGpuChoices(true)
                if (control.editing && control.initialConfiguration.length > 0)
                {
                    const initial = JSON.parse(control.initialConfiguration)
                    const after = control.buildConfiguration()
                    for (const key of ["gpuPci", "renderNode"])
                        if (before[key] === initial[key]) initial[key] = after[key]
                    control.initialConfiguration = JSON.stringify(initial)
                }
            }
        }
        function onGpuBindingFinished(success, message)
        {
            if (control.visible) control.gpuPreparationMessage = success ? "" : message
        }
        function onOperationFailed(message)
        {
            if (control.saving) control.errorMessage = message
            control.saving = false
        }
        function onMachinesChanged()
        {
            if (control.visible && control.editing && !control.machine) control.close()
        }
    }

    Label
    {
        Layout.fillWidth: true
        visible: !machineManager.hardwareInventoryReady
        text: qsTr("Detecting graphics devices…")
        wrapMode: Text.Wrap
    }

    Maui.FlexSectionItem
    {
        Layout.fillWidth: true
        visible: control.editing && control.machine !== null && control.machine.state !== "stopped"
        flat: false
        iconSource: "emblem-info"
        label1.text: qsTr("VM Is Running")
        label2.text: qsTr("Shut down this VM to change its settings.")
        label2.wrapMode: Text.Wrap
    }

    Maui.FlexSectionItem
    {
        Layout.fillWidth: true
        visible: control.errorMessage.length > 0
        flat: false
        iconSource: "emblem-error"
        label1.text: control.editing ? qsTr("Could Not Save Settings") : qsTr("Could Not Create VM")
        label2.text: control.errorMessage
        label2.wrapMode: Text.Wrap
    }

    Maui.FlexSectionItem
    {
        Layout.fillWidth: true
        visible: !control.launchRequirements.ready
        flat: false
        iconSource: "emblem-warning"
        label1.text: qsTr("Missing VM Dependencies")
        label2.text: control.launchRequirements.message || ""
        label2.wrapMode: Text.Wrap
    }

    VM.GeneralSettings
    {
        id: generalSettings
        dialog: control
    }

    VM.ResourceSettings
    {
        id: resourceSettings
        dialog: control
    }

    VM.GraphicsSettings
    {
        id: graphicsSettings
        dialog: control
    }

    ColumnLayout
    {
        id: editStorageSlot
        Layout.fillWidth: true
        visible: control.editing

        VM.StorageSettings
        {
            id: storageSettings
            parent: control.editing ? editStorageSlot : generalSettings.storageSlot
            dialog: control
        }
    }

    VM.NetworkSettings
    {
        id: networkSettings
        dialog: control
    }

    VM.IntegrationSettings
    {
        id: integrationSettings
        dialog: control
        networkMode: networkSettings.modeField.currentValue || ""
    }

    function buildConfiguration()
    {
        const configuration = {
            secureBoot: generalSettings.secureBootField.currentValue,
            architecture: control.architecture,
            name: generalSettings.nameField.text.trim(),
            logo: control.logo.toString(),
            installationImage: control.installationImage,
            graphicsMode: graphicsSettings.modeField.currentValue,
            gpuPci: graphicsSettings.gpuField.currentValue || "",
            displayDevice: graphicsSettings.displayDeviceField.currentValue,
            customConfiguration: control.customConfigurationEnabled,
            diskSizeGiB: Math.round(storageSettings.storageSlider.value)
        }
        if (control.customConfigurationEnabled)
        {
            configuration.cpuCores = Math.round(resourceSettings.cpuSlider.value)
            configuration.memoryGiB = Math.round(resourceSettings.memorySlider.value)
        }
        if (!editing) return configuration
        Object.assign(configuration, {
            diskDevice: storageSettings.diskDeviceField.currentValue,
            diskIoMode: storageSettings.ioField.currentValue,
            diskCacheMode: storageSettings.cacheField.currentValue,
            tapName: networkSettings.tapField.text.trim(),
            networkDevice: networkSettings.deviceField.currentValue,
            networkMode: networkSettings.modeField.currentValue,
            bridgeName: networkSettings.bridgeField.text.trim(), portForwards: integrationSettings.forwardsField.text,
            sharedDirectory: control.sharedFolderPath.trim(),
            clipboardEnabled: integrationSettings.clipboardField.checked, fileTransferEnabled: integrationSettings.transferField.checked,
            usbRedirection: integrationSettings.usbField.checked,
            acceleratedGraphics: graphicsSettings.modeField.currentValue === "standard" && graphicsSettings.displayDeviceField.currentValue === "virtio" && graphicsSettings.accelerationField.checked,
            renderNode: graphicsSettings.renderField.currentValue || savedConfiguration.renderNode || ""
        })
        return configuration
    }

    function submitConfiguration()
    {
        if (!canApply) return
        control.errorMessage = ""
        if (!editing) { control.creationRequested(pendingConfiguration); return }
        saving = true
        machineManager.performOperation(machineId, "save", pendingConfiguration)
    }

    function refreshGpuChoices(preserveSelection)
    {
        const renderDevices = machineManager.renderDevices()
        const savedRender = preserveSelection && graphicsSettings.renderField.currentIndex >= 0
            ? graphicsSettings.renderField.currentValue : control.editing ? (savedConfiguration.renderNode || "") : ""
        const savedRenderMissing = savedRender.length > 0 && !renderDevices.some(device => device.value === savedRender)
        // Keep an unavailable active selection explicit, instead of changing its GPU.
        if (savedRenderMissing && savedConfiguration.acceleratedGraphics)
            renderDevices.push({label: qsTr("Unavailable Rendering GPU (%1)").arg(savedRender), value: savedRender, selectable: false})
        control.renderDeviceChoices = renderDevices
        const savedRenderIndex = graphicsSettings.renderField.indexOfValue(savedRender)
        const automaticRenderIndex = renderDevices.findIndex(device => device.selectable)
        graphicsSettings.renderField.currentIndex = savedRenderIndex >= 0
            && (renderDevices[savedRenderIndex].selectable || savedConfiguration.acceleratedGraphics)
            ? savedRenderIndex : automaticRenderIndex
        const inventory = machineManager.gpuInventory()
        control.gpuDiscoveryError = inventory.error || ""
        const devices = inventory.devices || []
        control.dedicatedGpuCount = devices.filter(gpu => !gpu.host).length
        const choices = [{label: qsTr("Automatic GPU selection"), value: "", selectable: true}]
        for (const gpu of devices)
        {
            choices.push({label: gpu.host ? qsTr("%1 — Primary host GPU").arg(gpu.name)
                : gpu.name, value: gpu.pci, selectable: !gpu.host})
        }
        const savedGpu = preserveSelection && graphicsSettings.gpuField.currentIndex >= 0
            ? graphicsSettings.gpuField.currentValue : control.editing ? (savedConfiguration.gpuPci || "") : ""
        if (savedGpu.length > 0 && !choices.some(gpu => gpu.value === savedGpu))
            choices.push({label: qsTr("Unavailable GPU (%1)").arg(savedGpu), value: savedGpu, selectable: false})
        control.gpuChoices = choices
        graphicsSettings.gpuField.currentIndex = Math.max(0, graphicsSettings.gpuField.indexOfValue(savedGpu))
    }

    onOpened:
    {
        generalSettings.nameField.forceActiveFocus()
        machineManager.refreshHardwareInventory()
    }
    onApplied: control.submitConfiguration()

    onAboutToShow:
    {
        control.initialConfiguration = ""
        control.integrationSettingsVisible = false
        control.errorMessage = ""
        generalSettings.secureBootField.currentIndex = 0
        control.maximumStorageGiB = machineManager.availableStorageGiB()
        control.hardwareLimits = machineManager.hardwareLimits()
        machineManager.refreshGpuBinding()
        control.gpuPreparationMessage = ""
        control.refreshGpuChoices(false)
        resourceSettings.cpuSlider.value = resourceSettings.cpuSlider.from
        resourceSettings.memorySlider.value = resourceSettings.memorySlider.from
        storageSettings.storageSlider.value = storageSettings.storageSlider.from
        if (!editing) return
        const values = savedConfiguration
        generalSettings.secureBootField.currentIndex = generalSettings.secureBootField.indexOfValue(values.secureBoot || "preserve")
        control.architecture = values.architecture || "x86_64"
        generalSettings.nameField.text = values.name || ""
        control.logo = values.logo || ""
        control.installationImage = values.installationImage || ""
        control.installationImageName = control.installationImage.split("/").pop()
        control.customConfigurationEnabled = values.customConfiguration || false
        resourceSettings.cpuSlider.value = Math.max(resourceSettings.cpuSlider.from, Number(values.cpuCores || control.hardwareLimits.recommendedCpuCores || 0))
        resourceSettings.memorySlider.value = Math.max(resourceSettings.memorySlider.from, Number(values.memoryGiB || control.hardwareLimits.recommendedMemoryGiB || 0))
        graphicsSettings.modeField.currentIndex = Math.max(0, graphicsSettings.modeField.indexOfValue(values.graphicsMode))
        graphicsSettings.displayDeviceField.currentIndex = Math.max(0, graphicsSettings.displayDeviceField.indexOfValue(values.displayDevice))
        storageSettings.diskDeviceField.currentIndex = Math.max(0, storageSettings.diskDeviceField.indexOfValue(values.diskDevice))
        storageSettings.ioField.currentIndex = Math.max(0, storageSettings.ioField.indexOfValue(values.diskIoMode || "threads"))
        storageSettings.cacheField.currentIndex = Math.max(0, storageSettings.cacheField.indexOfValue(values.diskCacheMode || "writeback"))
        networkSettings.tapField.text = values.tapName || ""
        networkSettings.deviceField.currentIndex = Math.max(0, networkSettings.deviceField.indexOfValue(values.networkDevice))
        networkSettings.modeField.currentIndex = Math.max(0, networkSettings.modeField.indexOfValue(values.networkMode))
        networkSettings.bridgeField.text = values.bridgeName || ""
        integrationSettings.forwardsField.text = values.portForwards || ""
        control.sharedFolderPath = values.sharedDirectory || ""
        integrationSettings.clipboardField.checked = values.clipboardEnabled || false
        integrationSettings.transferField.checked = values.fileTransferEnabled || false
        integrationSettings.usbField.checked = values.usbRedirection || false
        graphicsSettings.accelerationField.checked = values.acceleratedGraphics || false
        control.initialConfiguration = JSON.stringify(control.buildConfiguration())
    }

    onRejected: close()

    onClosed:
    {
        control.errorMessage = ""
        control.initialConfiguration = ""
        control.saving = false
        control.machineId = ""
        control.savedConfiguration = ({})
        generalSettings.nameField.clear()
        control.architecture = "x86_64"
        control.logo = ""
        control.installationImage = ""
        control.installationImageName = ""
        control.sharedFolderPath = ""
        storageSettings.storageSlider.value = storageSettings.storageSlider.from
        graphicsSettings.modeField.currentIndex = 0
        graphicsSettings.displayDeviceField.currentIndex = 0
        control.customConfigurationEnabled = false
        resourceSettings.cpuSlider.value = resourceSettings.cpuSlider.from
        resourceSettings.memorySlider.value = resourceSettings.memorySlider.from
    }
}
