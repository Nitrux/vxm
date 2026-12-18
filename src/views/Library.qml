import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import org.mauikit.controls as Maui
import org.nitrux.vxm 1.0 as VxM

Maui.Page
{
    id: control
    headBar.visible: false
    background: null
    required property var machines
    required property var selectedMachine
    property string searchQuery: ""
    property string contextMachineId: ""
    readonly property var contextMachine: machines.find(item => item.id === contextMachineId) || null
    readonly property string normalizedSearchQuery: searchQuery.trim().toLowerCase()
    readonly property var shownMachines: normalizedSearchQuery.length === 0 ? machines
        : machines.filter(item => item.name.toLowerCase().includes(normalizedSearchQuery))
    signal machineSelected(var machine)
    signal machineActivated(var machine)
    signal actionRequested(string action, var machine)

    function stateText(state)
    {
        return ({running: qsTr("Running"), paused: qsTr("Paused"), suspended: qsTr("Suspended"), prelaunch: qsTr("Paused"), stopped: qsTr("Stopped"),
            starting: qsTr("Starting"), unavailable: qsTr("Unavailable")})[state] || state
    }
    function openMenu(machine)
    {
        if (!machine) return
        machineSelected(machine)
        contextMachineId = machine.id
        machineMenu.show()
    }
    Keys.onReturnPressed: if (selectedMachine) machineActivated(selectedMachine)
    Keys.onMenuPressed: if (selectedMachine) openMenu(selectedMachine)

    Maui.ScrollColumn
    {
        anchors.fill: parent

        spacing: Maui.Style.space.medium

        Flow
        {
            id: cards
            Layout.fillWidth: true
            spacing: Maui.Style.space.medium
            readonly property real cardWidth: Maui.Style.units.gridUnit * 24
            readonly property int columns: Math.max(1, Math.floor((width + spacing) / (cardWidth + spacing)))

            Repeater
            {
                model: control.shownMachines
                delegate: Rectangle
                {
                    id: vmCard
                    required property var modelData
                    readonly property bool running: modelData.state === "running"
                    readonly property bool paused: ["paused", "suspended", "prelaunch"].includes(modelData.state)
                    readonly property bool compactLayout: Maui.Handy.isMobile || (cards.columns === 1 && width < Maui.Style.units.gridUnit * 30)
                    readonly property bool editable: modelData.state === "stopped" && !machineManager.busy
                    width: cards.columns > 1 ? cards.cardWidth : cards.width
                    height: cards.columns > 1 ? Math.max(width, implicitHeight) : implicitHeight
                    color: Maui.Theme.alternateBackgroundColor
                    radius: Maui.Style.radiusV
                    border.color: Maui.Theme.backgroundColor
                    border.width: 1
                    implicitHeight: cardLayout.implicitHeight + Maui.Style.contentMargins * 2

                    Maui.ItemDelegate
                    {
                        anchors.fill: parent
                        background: null
                        isCurrentItem: control.selectedMachine !== null && control.selectedMachine.id === modelData.id
                        Accessible.name: modelData.name
                        Accessible.description: control.stateText(modelData.state)
                        onClicked: { control.machineSelected(modelData); control.machineActivated(modelData) }
                        onRightClicked: control.openMenu(modelData)
                        onPressAndHold: control.openMenu(modelData)
                    }

                    RowLayout
                    {
                        id: cardLayout
                        anchors.fill: parent
                        anchors.margins: Maui.Style.contentMargins
                        spacing: Maui.Style.space.big

                        Maui.IconItem
                        {
                            id: vmIcon
                            Layout.alignment: Qt.AlignTop
                            Layout.preferredWidth: Maui.Style.iconSizes.large
                            Layout.preferredHeight: Maui.Style.iconSizes.large
                            iconSource: "computer"
                            imageSource: modelData.logo || ""
                            imageSizeHint: Maui.Style.iconSizes.large
                            fillMode: Image.PreserveAspectFit
                            iconSizeHint: Maui.Style.iconSizes.large
                        }

                        ColumnLayout
                        {
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            Layout.minimumWidth: 0
                            spacing: Maui.Style.space.medium

                            ColumnLayout
                            {
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                spacing: Maui.Style.space.small

                                RowLayout
                                {
                                    Layout.fillWidth: true
                                    spacing: Maui.Style.space.medium

                                    Label
                                    {
                                        Layout.fillWidth: cards.columns > 1
                                        Layout.minimumWidth: 0
                                        text: modelData.name
                                        font: Maui.Style.h2Font
                                        elide: Text.ElideRight
                                    }

                                    Item { Layout.fillWidth: true }

                                    ToolButton
                                    {
                                        icon.name: "documentinfo"
                                        text: qsTr("VM Information")
                                        display: ToolButton.IconOnly
                                        ToolTip.visible: hovered
                                        ToolTip.text: text
                                        onClicked: { informationDialog.machineId = modelData.id; informationDialog.open() }
                                    }

                                    ToolSeparator
                                    {
                                        Layout.alignment: Qt.AlignVCenter
                                        orientation: Qt.Vertical
                                        topPadding: Maui.Style.space.medium
                                        bottomPadding: Maui.Style.space.medium
                                    }

                                    Maui.Chip
                                    {
                                        id: stateChip
                                        Maui.Theme.colorSet: Maui.Theme.View
                                        text: control.stateText(modelData.state)
                                        hoverEnabled: false
                                        focusPolicy: Qt.NoFocus
                                        padding: Maui.Style.space.small
                                        font.family: "Monospace"
                                        font.pointSize: Maui.Style.fontSizes.tiny
                                        implicitWidth: chipValue.implicitWidth + padding * 2
                                        implicitHeight: chipValue.implicitHeight + padding * 2
                                        color: vmCard.running ? Maui.Theme.positiveBackgroundColor
                                            : vmCard.paused ? Maui.Theme.neutralBackgroundColor : Maui.Theme.negativeBackgroundColor
                                        background: Rectangle
                                        {
                                            color: stateChip.color
                                            opacity: 0.3
                                            radius: Maui.Style.radiusV
                                        }
                                        contentItem: Label
                                        {
                                            id: chipValue
                                            text: stateChip.text
                                            font: stateChip.font
                                            color: Maui.Theme.textColor
                                            horizontalAlignment: Text.AlignLeft
                                            elide: Text.ElideRight
                                        }
                                    }
                                }

                                Label
                                {
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    text: modelData.graphicsMode === "passthrough" ? qsTr("GPU passthrough") : qsTr("Standard display")
                                    font.pointSize: Maui.Style.fontSizes.small
                                    opacity: 0.6
                                    elide: Text.ElideRight
                                }
                            }

                            Item
                            {
                                Layout.fillWidth: true
                                Layout.fillHeight: cards.columns > 1
                                Layout.leftMargin: cards.columns > 1 ? -(vmIcon.width + cardLayout.spacing) : 0
                                visible: cards.columns > 1

                                Rectangle
                                {
                                    anchors.fill: parent
                                    color: Maui.Theme.backgroundColor
                                    radius: Maui.Style.radiusV
                                    border.color: Maui.Theme.alternateBackgroundColor
                                    border.width: 1

                                    VxM.SpiceConsole
                                    {
                                        id: displayPreview
                                        visible: modelData.graphicsMode === "standard"
                                        property string previewError: ""
                                        onMachineIdChanged: previewError = ""
                                        onErrorOccurred: (message) => previewError = message
                                        onGuestSizeChanged: if (guestSize.width > 0 && guestSize.height > 0) previewError = ""
                                        anchors.fill: parent
                                        anchors.margins: Maui.Style.space.small
                                        preview: true
                                        machineId: visible && control.visible && modelData.graphicsMode === "standard"
                                            && (vmCard.running || vmCard.paused) ? modelData.id : ""
                                    }

                                    Maui.Holder
                                    {
                                        anchors.fill: parent
                                        visible: modelData.graphicsMode === "passthrough"
                                            || displayPreview.guestSize.width <= 0 || displayPreview.guestSize.height <= 0
                                        emoji: "video-display"
                                        emojiSize: Maui.Style.iconSizes.large
                                        title: modelData.graphicsMode === "passthrough" ? qsTr("GPU passthrough") : qsTr("Display Preview")
                                        body: modelData.graphicsMode === "passthrough"
                                            ? qsTr("The display appears on the monitor connected to the assigned GPU.")
                                            : displayPreview.previewError.length > 0 ? displayPreview.previewError
                                            : modelData.state === "stopped" ? qsTr("Start the VM to see its display.")
                                            : qsTr("Waiting for the VM display…")
                                    }
                                }
                            }

                            RowLayout
                            {
                                visible: !vmCard.compactLayout
                                Layout.fillWidth: true
                                Layout.leftMargin: -(vmIcon.width + cardLayout.spacing)
                                Layout.topMargin: Maui.Style.space.medium
                                spacing: Maui.Style.space.medium

                                Flow
                                {
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    spacing: Maui.Style.space.medium

                                    Button
                                    {
                                        visible: modelData.state === "stopped"
                                        text: qsTr("Start")
                                        Maui.Controls.status: Maui.Controls.Positive
                                        enabled: vmCard.editable
                                        onClicked: control.machineActivated(modelData)
                                    }
                                    Button
                                    {
                                        visible: vmCard.paused
                                        text: qsTr("Resume")
                                        Maui.Controls.status: Maui.Controls.Positive
                                        enabled: !machineManager.busy
                                        onClicked: control.actionRequested("resume", modelData)
                                    }
                                    Button
                                    {
                                        visible: vmCard.running
                                        text: qsTr("Stop")
                                        Maui.Controls.status: Maui.Controls.Negative
                                        enabled: !machineManager.busy
                                        onClicked: control.actionRequested("shutdown", modelData)
                                    }
                                }

                                Button
                                {
                                    text: qsTr("Clone")
                                    enabled: vmCard.editable
                                    onClicked: control.actionRequested("clone", modelData)
                                }
                                Button
                                {
                                    text: qsTr("Delete")
                                    enabled: vmCard.editable
                                    onClicked: control.actionRequested("delete", modelData)
                                }
                            }

                            Flow
                            {
                                visible: vmCard.compactLayout
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                Layout.topMargin: Maui.Style.space.medium
                                spacing: Maui.Style.space.small

                                Button
                                {
                                    visible: modelData.state === "stopped"
                                    text: qsTr("Start")
                                    Maui.Controls.status: Maui.Controls.Positive
                                    enabled: vmCard.editable
                                    onClicked: control.machineActivated(modelData)
                                }
                                Button
                                {
                                    visible: vmCard.paused
                                    text: qsTr("Resume")
                                    Maui.Controls.status: Maui.Controls.Positive
                                    enabled: !machineManager.busy
                                    onClicked: control.actionRequested("resume", modelData)
                                }
                                Button
                                {
                                    visible: vmCard.running
                                    text: qsTr("Stop")
                                    Maui.Controls.status: Maui.Controls.Negative
                                    enabled: !machineManager.busy
                                    onClicked: control.actionRequested("shutdown", modelData)
                                }
                                Button
                                {
                                    text: qsTr("Clone")
                                    enabled: vmCard.editable
                                    onClicked: control.actionRequested("clone", modelData)
                                }
                                Button
                                {
                                    text: qsTr("Delete")
                                    enabled: vmCard.editable
                                    onClicked: control.actionRequested("delete", modelData)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Maui.Holder
    {
        anchors.fill: parent
        visible: control.shownMachines.length === 0
        emoji: "computer"
        title: control.machines.length ? qsTr("No Matching VMs") : qsTr("No Virtual Machines")
        body: control.machines.length ? qsTr("Try a different search.") : qsTr("Create or import a virtual machine to get started.")
    }

    Maui.InfoDialog
    {
        id: informationDialog
        property string machineId: ""
        readonly property var machine: control.machines.find(item => item.id === machineId) || null
        readonly property var fieldDescriptions: ({
            [qsTranslate("MachineManager", "Architecture")]: qsTr("Guest processor architecture."),
            [qsTranslate("MachineManager", "Name")]: qsTr("Name shown in the virtual machine library."),
            [qsTranslate("MachineManager", "CPU cores")]: qsTr("CPU cores assigned to the guest."),
            [qsTranslate("MachineManager", "Memory")]: qsTr("Memory assigned to the guest."),
            [qsTranslate("MachineManager", "Disk capacity")]: qsTr("Capacity of the system disk."),
            [qsTranslate("MachineManager", "Storage controller")]: qsTr("Storage controller presented to the guest."),
            [qsTranslate("MachineManager", "Network adapter")]: qsTr("Network device presented to the guest."),
            [qsTranslate("MachineManager", "Mode")]: qsTr("Virtual display or dedicated GPU."),
            [qsTranslate("MachineManager", "Display adapter")]: qsTr("Graphics device presented to the guest."),
            [qsTranslate("MachineManager", "GPU")]: qsTr("GPU assigned to the guest.")
        })
        title: qsTr("VM Information")
        standardButtons: Dialog.Close
        padding: 0
        spacing: Maui.Style.space.small
        width: parent ? Math.min(implicitWidth, parent.width - leftMargin - rightMargin) : implicitWidth
        height: Math.min(implicitHeight, Maui.Style.units.gridUnit * 40,
                         parent ? parent.height - topMargin - bottomMargin : implicitHeight)
        Binding
        {
            target: informationDialog.contentItem
            property: "rightPadding"
            value: Maui.Style.contentMargins + informationDialog.contentItem.effectiveScrollBarWidth
        }
        Binding
        {
            target: informationDialog.footer
            property: "padding"
            value: Maui.Style.contentMargins
        }
        Repeater
        {
            model: informationDialog.machine
                ? (informationDialog.machine.settings || []).reduce((items, group) => items.concat(group.items || []), []) : []
            delegate: Maui.FlexSectionItem
            {
                required property var modelData
                leftPadding: 0
                rightPadding: 0
                Layout.fillWidth: true
                flat: true
                wide: true
                label1.text: modelData.label
                label2.text: modelData.description || informationDialog.fieldDescriptions[modelData.label] || ""
                label2.wrapMode: Text.Wrap

                Label
                {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    text: modelData.value
                    horizontalAlignment: Text.AlignRight
                    wrapMode: Text.NoWrap
                    elide: Text.ElideMiddle
                }
            }
        }
        onRejected: close()
        Connections
        {
            target: control
            function onMachinesChanged() { if (informationDialog.visible && !informationDialog.machine) informationDialog.close() }
        }
    }

    Maui.ContextualMenu
    {
        id: machineMenu
        enabled: control.contextMachine !== null
        readonly property bool editable: control.contextMachine !== null && control.contextMachine.state === "stopped" && !machineManager.busy
        readonly property bool active: control.contextMachine !== null && ["running", "paused", "suspended", "prelaunch"].includes(control.contextMachine.state)
        function updatePowerActions()
        {
            const items = [pauseMenuItem, resetMenuItem, forceOffMenuItem, powerSeparator]
            for (const item of items) removeItem(item)
            if (active)
                for (let index = 0; index < items.length; ++index) insertItem(index, items[index])
        }
        Component.onCompleted: updatePowerActions()
        onActiveChanged: updatePowerActions()

        property MenuItem pauseMenuItem: MenuItem
        {
            readonly property bool resumable: control.contextMachine !== null && ["paused", "suspended", "prelaunch"].includes(control.contextMachine.state)
            text: resumable ? qsTr("Resume") : qsTr("Pause")
            icon.name: resumable ? "media-playback-start" : "media-playback-pause"
            enabled: machineMenu.active && !machineManager.busy
            onTriggered: control.actionRequested(resumable ? "resume" : "pause", control.contextMachine)
        }
        property MenuItem resetMenuItem: MenuItem { text: qsTr("Reset"); icon.name: "view-refresh"; enabled: machineMenu.active && !machineManager.busy; onTriggered: control.actionRequested("reset", control.contextMachine) }
        property MenuItem forceOffMenuItem: MenuItem { text: qsTr("Force Off"); icon.name: "process-stop"; enabled: machineMenu.active && !machineManager.busy; Maui.Controls.status: Maui.Controls.Negative; onTriggered: control.actionRequested("force-off", control.contextMachine) }
        property MenuSeparator powerSeparator: MenuSeparator {}
        MenuItem { text: qsTr("Settings"); icon.name: "settings-configure"; onTriggered: control.actionRequested("settings", control.contextMachine) }
        MenuItem { text: qsTr("Snapshots"); icon.name: "view-history"; onTriggered: control.actionRequested("snapshots", control.contextMachine) }
        MenuItem { text: qsTr("Open VM Log"); icon.name: "text-x-log"; onTriggered: control.actionRequested("log", control.contextMachine) }
        MenuSeparator {}
        MenuItem { text: qsTr("Export"); icon.name: "document-export"; enabled: machineMenu.editable; onTriggered: control.actionRequested("export", control.contextMachine) }
    }
}
