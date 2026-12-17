import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import org.mauikit.controls as Maui
import org.mauikit.texteditor as TE

Maui.InfoDialog
{
    id: control
    property string machineName: ""
    property url fileUrl: ""
    property string errorMessage: ""
    title: machineName.length > 0 ? qsTr("%1 — Launch Log").arg(machineName) : qsTr("Launch Log")
    standardButtons: Dialog.Close
    padding: 0
    spacing: Maui.Style.space.small
    width: Math.min(Maui.Style.units.gridUnit * 60, parent ? parent.width - leftMargin - rightMargin : implicitWidth)
    height: Math.min(implicitHeight, parent ? parent.height - topMargin - bottomMargin : implicitHeight)
    Binding
    {
        target: control.contentItem
        property: "rightPadding"
        value: Maui.Style.contentMargins + control.contentItem.effectiveScrollBarWidth
    }
    Binding { target: control.footer; property: "padding"; value: Maui.Style.contentMargins }

    onAboutToShow: errorMessage = ""
    onRejected: close()

    Maui.FlexSectionItem
    {
        Layout.fillWidth: true
        visible: control.errorMessage.length > 0
        flat: false
        iconSource: "emblem-error"
        label1.text: qsTr("Could Not Read Log")
        label2.text: control.errorMessage
        label2.wrapMode: Text.Wrap
    }
    Loader
    {
        active: control.visible
        Layout.fillWidth: true
        Layout.preferredHeight: Math.max(Maui.Style.rowHeight,
            Math.min(Maui.Style.units.gridUnit * 32, control.parent
                ? control.parent.height - control.topMargin - control.bottomMargin - Maui.Style.rowHeight * 4
                : Maui.Style.units.gridUnit * 32))
        sourceComponent: TE.TextViewer
        {
            id: logViewer
            fileUrl: control.fileUrl
            body.readOnly: true
            body.font.family: "monospace"
            body.wrapMode: TextEdit.NoWrap
            document.enableSyntaxHighlighting: false
            document.autoSave: false
            Connections
            {
                target: logViewer.document
                function onError(message) { control.errorMessage = message }
            }
        }
    }
}
