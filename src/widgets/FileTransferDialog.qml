import QtQuick
import org.mauikit.filebrowsing as FB

FB.FileDialog
{
    id: transferPicker
    signal filesSelected(var urls)
    singleSelection: false
    onUrlsSelected: (urls) => { transferPicker.filesSelected(urls); close() }
}

