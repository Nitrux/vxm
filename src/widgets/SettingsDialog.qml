import QtQuick
import QtQuick.Controls
import org.mauikit.controls as Maui

Maui.SettingsDialog
{
    id: control
    required property var appSettings

    Maui.Controls.title: qsTr("VxM Settings")

    Maui.SectionGroup
    {
        title: qsTr("Viewer")

        Maui.FlexSectionItem
        {
            label1.text: qsTr("Hide toolbar in fullscreen")
            label2.text: qsTr("Hide the viewer toolbar while fullscreen. Press Ctrl+Alt+F to leave fullscreen.")
            label2.wrapMode: Text.WordWrap

            Switch
            {
                checked: control.appSettings.hideViewerToolbarInFullscreen
                onToggled: control.appSettings.hideViewerToolbarInFullscreen = checked
            }
        }
    }
}
