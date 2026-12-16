import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui

Maui.Page
{
    id: control
    padding: Maui.Style.contentMargins
    headBar.visible: false
    Maui.Theme.colorSet: Maui.Theme.Window
    Maui.Theme.inherit: false

    required property var machines
    required property var selectedMachine
    required property string filterQuery

    signal machineSelected(var machine)
    signal filterEdited(string query)

    readonly property var filteredMachines: {
        const query = control.filterQuery.trim().toLowerCase()
        return control.machines.filter(machine => machine.name.toLowerCase().indexOf(query) >= 0)
    }

    background: Rectangle
    {
        color: Maui.Theme.alternateBackgroundColor
        radius: Maui.Style.radiusV
    }

    ColumnLayout
    {
        anchors.fill: parent
        spacing: Maui.Style.space.small

        Maui.SearchField
        {
            Layout.fillWidth: true
            placeholderText: qsTr("Search...")
            icon.source: "edit-find"
            text: control.filterQuery
            onTextEdited: control.filterEdited(text)
            onCleared: control.filterEdited("")
        }

        Maui.ScrollColumn
        {
            Layout.fillWidth: true
            Layout.fillHeight: true
            padding: 0
            spacing: Maui.Style.space.medium

            Repeater
            {
                model: control.filteredMachines

                delegate: Maui.ListDelegate
                {
                    required property var modelData
                    Layout.fillWidth: true
                    iconSize: Maui.Style.iconSize
                    iconVisible: true
                    label: modelData.name
                    iconName: "computer"
                    isCurrentItem: control.selectedMachine !== null
                                   && modelData.id === control.selectedMachine.id
                    onClicked: control.machineSelected(modelData)
                }
            }
        }
    }
}
