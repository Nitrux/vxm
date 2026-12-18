// SPDX-License-Identifier: BSD-3-Clause
#include <spice-client.h>
#include "gui/SpiceConsole.h"
#include "backend/machines/ProfileManager.h"
#include "backend/qemu/QemuConfiguration.h"
#include "backend/qemu/QmpClient.h"
#include "backend/qemu/LaunchRequirements.h"
#include <QElapsedTimer>
#include <QFile>
#include <QGuiApplication>
#include <QHoverEvent>
#include <QKeyEvent>
#include <QJsonArray>
#include <QProcess>
#include <QQuickItemGrabResult>
#include <QThreadPool>
#include <gst/gst.h>
#include <QQuickWindow>
#include <QScreen>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QThread>
#include <iostream>
#include <algorithm>
#include <stdexcept>
#include <unistd.h>

static std::filesystem::path testRoot;
namespace VxM {
uid_t invokingUserId() { return getuid(); }
std::string invokingUserName() { return {}; }
std::filesystem::path userHomeDirectory() { return testRoot.empty() ? std::filesystem::temp_directory_path() : testRoot; }
std::filesystem::path runtimeRoot() { return testRoot / "runtime"; }
}
// Observe the real QEMU channels without depending on SpiceConsole's private session.
struct AudioChannels {
    SpiceChannel *playback = nullptr, *record = nullptr, *display = nullptr;
    guint signal;
    gulong hook;
    AudioChannels() {
        auto *type = g_type_class_ref(SPICE_TYPE_SESSION);
        signal = g_signal_lookup("channel-new", SPICE_TYPE_SESSION);
        hook = g_signal_add_emission_hook(signal, 0, +[](GSignalInvocationHint *, guint, const GValue *values, gpointer data) -> gboolean {
            auto *self = static_cast<AudioChannels *>(data);
            auto *channel = SPICE_CHANNEL(g_value_get_object(&values[1]));
            if (SPICE_IS_PLAYBACK_CHANNEL(channel)) g_set_object(&self->playback, channel);
            if (SPICE_IS_RECORD_CHANNEL(channel)) g_set_object(&self->record, channel);
            if (SPICE_IS_DISPLAY_CHANNEL(channel)) g_set_object(&self->display, channel);
            return TRUE;
        }, this, nullptr);
        g_type_class_unref(type);
    }
    ~AudioChannels() {
        g_signal_remove_emission_hook(signal, hook);
        g_clear_object(&playback);
        g_clear_object(&record);
        g_clear_object(&display);
    }
};
static void require(bool value, const char *message) { if (!value) throw std::runtime_error(message); }
template<typename Predicate> static bool until(Predicate predicate) {
    QElapsedTimer deadline; deadline.start();
    while (deadline.elapsed() < 10000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        if (predicate()) return true;
        QThread::msleep(10);
    }
    return false;
}
int main(int argc, char **argv)
{
    QGuiApplication app(argc, argv);
    const auto executable = qEnvironmentVariable("VXM_TEST_QEMU", QStandardPaths::findExecutable("qemu-system-x86_64"));
    auto code = qEnvironmentVariable("VXM_TEST_OVMF_CODE"), variables = qEnvironmentVariable("VXM_TEST_OVMF_VARS");
    if (code.isEmpty() || variables.isEmpty()) {
        const auto requirements = VxM::inspectLaunch(VxM::Profile());
        code = QString::fromStdString(requirements.firmwareCode.string());
        variables = QString::fromStdString(requirements.firmwareVariables.string());
    }
    if (executable.isEmpty() || code.isEmpty() || variables.isEmpty()) return 77;
    QTemporaryDir temporary;
    if (!temporary.isValid()) return 1;
    testRoot = temporary.path().toStdString();
    QProcess process;
    try {
        const auto iso = testRoot / "installer.iso";
        QFile file(QString::fromStdString(iso.string()));
        require(file.open(QIODevice::WriteOnly) && file.resize(1024 * 1024), "Cannot create fixture"); file.close();
        VxM::Profile request; request.name = "Console fixture"; request.installationImage = iso.string(); request.diskSizeGb = 1;
        request.diskDevice = "virtio"; request.networkDevice = "virtio";
        auto profile = VxM::ProfileManager::createMachine(request);
        profile.installationImage.clear(); VxM::ProfileManager(profile.id).saveProfile(profile);
        const auto paths = VxM::MachinePaths::forMachine(profile.id);
        std::filesystem::create_directories(paths.runtime);
        require(QFile::copy(variables, QString::fromStdString(paths.firmwareVariables.string())), "Cannot copy firmware");
        const auto arguments = VxM::standardQemuArguments(profile, paths, {1, 1, false, {}}, 1, code.toStdString(), false);
        QStringList converted;
        for (size_t i = 1; i < arguments.size(); ++i) {
            auto value = QString::fromStdString(arguments[i]);
            if (value == "q35,accel=kvm") value = "q35,accel=tcg";
            if (arguments[i - 1] == "-cpu") value = "max";
            converted << value;
        }
        const auto data = qEnvironmentVariable("VXM_TEST_QEMU_DATA");
        if (!data.isEmpty()) converted << "-L" << data;
        converted << "-S";
        process.setProcessChannelMode(QProcess::MergedChannels);
        process.start(executable, converted);
        require(process.waitForStarted(), "Cannot start QEMU");
        require(until([&] { return std::filesystem::exists(paths.spiceSocket) || process.state() == QProcess::NotRunning; }), "SPICE socket missing");
        require(process.state() != QProcess::NotRunning, "QEMU exited before console connection");
        const auto ioThreads = VxM::QmpClient::execute(paths.qmpSocket, "query-iothreads").toArray();
        require(std::any_of(ioThreads.begin(), ioThreads.end(), [](const QJsonValue &entry) {
            return entry.toObject().value("id").toString() == "storage0";
        }), "Virtio system disk I/O thread did not start");
        QQuickWindow window;
        window.setColor(Qt::transparent);
        window.resize(QGuiApplication::primaryScreen()->availableGeometry().size());
        SpiceConsole console(window.contentItem());
        console.setSize(window.size());
        window.show();
        int disconnections = 0;
        QObject::connect(&console, &SpiceConsole::disconnected, &app, [&] { ++disconnections; });
        QString audioError;
        QObject::connect(&console, &SpiceConsole::errorOccurred, &app, [&](const QString &message) {
            if (message.startsWith("Console audio is unavailable")) audioError = message;
        });
        AudioChannels audioChannels;
        console.setMachineId(QString::fromStdString(profile.id));
        bool audioElementsAvailable = true;
        for (const auto *name : {"appsrc", "appsink", "queue", "audioconvert", "audioresample", "autoaudiosink", "autoaudiosrc"}) {
            auto *factory = gst_element_factory_find(name);
            if (factory) gst_object_unref(factory);
            else audioElementsAvailable = false;
        }
        require(audioElementsAvailable || audioError.contains("Missing GStreamer audio elements"), "Missing audio plugins were not reported clearly");
        std::cout << "Audio plugin set: " << (audioElementsAvailable ? "complete" : "missing") << '\n';
        if (audioElementsAvailable) {
            require(audioError.isEmpty(), "SPICE audio backend initialization failed");
            for (const auto *description : {"appsrc ! queue ! audioconvert ! audioresample ! autoaudiosink",
                "autoaudiosrc ! queue ! audioconvert ! audioresample ! appsink"}) {
                GError *error = nullptr;
                auto *pipeline = gst_parse_launch(description, &error);
                const bool valid = pipeline && !error;
                if (error) g_error_free(error);
                if (pipeline) gst_object_unref(pipeline);
                require(valid, "Default SPICE audio pipeline cannot be constructed");
            }
        }
        require(until([&] { return console.connected() && !console.guestSize().isEmpty(); }), "Console did not receive the guest framebuffer");
        if (audioElementsAvailable) {
            require(until([&] { return audioChannels.playback && audioChannels.record; }), "QEMU audio channels did not arrive");
            require(g_signal_has_handler_pending(audioChannels.playback,
                g_signal_lookup("playback-data", SPICE_TYPE_PLAYBACK_CHANNEL), 0, FALSE),
                "SPICE playback handler was skipped because the channel was connected too early");
            require(g_signal_has_handler_pending(audioChannels.record,
                g_signal_lookup("record-start", SPICE_TYPE_RECORD_CHANNEL), 0, FALSE),
                "SPICE recording handler was skipped because the channel was connected too early");
            std::cout << "SPICE playback and recording handlers attached\n";
        }
        require(console.displayTransport().contains("scene graph"), "Software display did not use the scene-graph fallback");
        require(!console.agentConnected(), "A firmware-only VM incorrectly reports a guest agent");
        require(console.acceptHoverEvents(), "Viewer does not receive pointer movement without clicking");
        const auto pointerPosition = QPointF(console.width() / 2, console.height() / 2);
        QHoverEvent hover(QEvent::HoverMove, pointerPosition, window.mapToGlobal(pointerPosition.toPoint()), QPointF());
        hover.setAccepted(false);
        QCoreApplication::sendEvent(&console, &hover);
        require(hover.isAccepted(), "Pointer movement without a button was not forwarded to SPICE");
        console.setFocus(false);
        QHoverEvent enter(QEvent::HoverEnter, pointerPosition, window.mapToGlobal(pointerPosition.toPoint()), QPointF());
        QCoreApplication::sendEvent(&console, &enter);
        require(console.hasActiveFocus(), "Entering the viewer did not focus the guest keyboard");
        QKeyEvent guestShortcut(QEvent::ShortcutOverride, Qt::Key_L, Qt::MetaModifier);
        guestShortcut.setAccepted(false); QCoreApplication::sendEvent(&console, &guestShortcut);
        require(guestShortcut.isAccepted(), "Guest shortcut was not protected from application shortcuts");
        QKeyEvent fullscreenShortcut(QEvent::ShortcutOverride, Qt::Key_F, Qt::ControlModifier | Qt::AltModifier);
        fullscreenShortcut.setAccepted(false); QCoreApplication::sendEvent(&console, &fullscreenShortcut);
        require(!fullscreenShortcut.isAccepted(), "Viewer fullscreen shortcut was intercepted as a guest shortcut");
        QKeyEvent release(QEvent::KeyPress, Qt::Key_F12, Qt::ControlModifier | Qt::AltModifier);
        QCoreApplication::sendEvent(&console, &release);
        require(!console.hasActiveFocus(), "Release shortcut did not release guest keyboard focus");

        const auto hasVisiblePixels = [](const QImage &image) {
            if (image.isNull()) return false;
            for (int y = 0; y < image.height(); y += std::max(1, image.height() / 64))
                for (int x = 0; x < image.width(); x += std::max(1, image.width() / 64))
                    if (const auto pixel = image.pixelColor(x, y); pixel.alpha() && (pixel.red() || pixel.green() || pixel.blue())) return true;
            return false;
        };
        QImage initial;
        require(until([&] {
            window.update(); initial = window.grabWindow(); return !initial.isNull();
        }), "Qt Quick did not create the paused console image");
        VxM::QmpClient::execute(paths.qmpSocket, "cont");
        QImage image;
        require(until([&] {
            window.update(); image = window.grabWindow();
            return hasVisiblePixels(image) && image != initial;
        }), "Qt Quick did not render QEMU display updates after the guest resumed");
        VxM::QmpClient::execute(paths.qmpSocket, "stop");
        QCoreApplication::processEvents();
        window.update(); image = window.grabWindow();
        const auto displaySize = console.guestSize();
        const QRect displayRect(QPoint((image.width() - displaySize.width()) / 2,
            (image.height() - displaySize.height()) / 2), displaySize);
        const auto visibleRect = displayRect.intersected(image.rect());
        for (int y = visibleRect.top(); y <= visibleRect.bottom(); y += std::max(1, visibleRect.height() / 64))
            for (int x = visibleRect.left(); x <= visibleRect.right(); x += std::max(1, visibleRect.width() / 64))
                require(image.pixelColor(x, y).alpha() == 255, "Guest framebuffer contains transparent pixels");
        const auto previousSize = window.size();
        window.setColor(Qt::magenta);
        window.resize(displaySize * 2);
        console.setSize(window.size());
        QImage nativeImage;
        require(until([&] {
            window.update(); nativeImage = window.grabWindow();
            if (nativeImage.size() != window.size()) return false;
            const QPoint corner(displaySize.width() / 2, displaySize.height() / 2);
            return nativeImage.pixelColor(corner) != QColor(Qt::magenta)
                && nativeImage.pixelColor(corner - QPoint(1, 0)) == QColor(Qt::magenta)
                && nativeImage.pixelColor(corner + QPoint(displaySize.width(), 0)) == QColor(Qt::magenta);
        }), "Viewer scaled the guest framebuffer without SPICE guest tools");
        window.setColor(Qt::transparent);
        window.resize(previousSize);
        console.setSize(previousSize);
        require(until([&] { window.update(); window.grabWindow(); return console.framebufferStatistics().value("frameCopies").toULongLong() > 0; }),
            "Presentation counters did not record frame copies");
        QCoreApplication::processEvents(); window.grabWindow();
        const auto beforeDamage = console.framebufferStatistics();
        const auto guest = console.guestSize();
        require(audioChannels.display != nullptr, "Display channel is missing");
        // Two distant updates must remain disjoint and coalesce before the next Qt frame.
        g_signal_emit_by_name(audioChannels.display, "display-invalidate", 0, 0, 2, 2);
        g_signal_emit_by_name(audioChannels.display, "display-invalidate", guest.width() - 2, guest.height() - 2, 2, 2);
        require(until([&] {
            window.update(); window.grabWindow();
            return console.framebufferStatistics().value("frameCopies").toULongLong() > beforeDamage.value("frameCopies").toULongLong();
        }), "Damage did not schedule presentation without a polling timer");
        const auto afterDamage = console.framebufferStatistics();
        require(afterDamage.value("copiedPixels").toULongLong() - beforeDamage.value("copiedPixels").toULongLong() == 8,
            "Disjoint damage copied the intervening framebuffer");
        require(afterDamage.value("frameCopies").toULongLong() - beforeDamage.value("frameCopies").toULongLong() == 1,
            "A burst of invalidations produced redundant frame copies");
        if (window.rhi()) {
            require(afterDamage.value("textureAllocations") == beforeDamage.value("textureAllocations"), "An update recreated the display texture");
            require(afterDamage.value("uploadedPixels").toULongLong() - beforeDamage.value("uploadedPixels").toULongLong() == 8,
                "Partial texture upload included unchanged pixels");
        }
        VxM::QmpClient::execute(paths.qmpSocket, "cont");
        SpiceConsole preview(window.contentItem());
        preview.setPreview(true);
        preview.setSize(window.size() / 2);
        QString previewError;
        QObject::connect(&preview, &SpiceConsole::errorOccurred, &app, [&](const QString &message) { previewError = message; });
        // A private/unusable /tmp must not break screenshots shared with QEMU.
        const auto previousTemporaryPath = qgetenv("TMPDIR");
        qputenv("TMPDIR", "/not-a-shared-temporary-directory");
        preview.setMachineId(QString::fromStdString(profile.id));
        require(until([&] { return !preview.guestSize().isEmpty(); }), "Preview did not capture the VM display");
        qputenv("TMPDIR", previousTemporaryPath);
        require(previewError.isEmpty(), "Preview capture unexpectedly failed");
        require(!preview.connected() && console.connected(), "Preview replaced the interactive SPICE connection");
        require(preview.acceptedMouseButtons() == Qt::NoButton && !preview.acceptHoverEvents(), "Preview captures pointer input");
        const auto previewPixels = [&] {
            auto grab = preview.grabToImage();
            require(!grab.isNull(), "Preview scene-graph grab could not start");
            bool ready = false;
            QObject::connect(grab.data(), &QQuickItemGrabResult::ready, &app, [&] { ready = true; });
            require(until([&] { return ready; }), "Preview scene-graph grab did not complete");
            return grab->image();
        };
        const auto previewImage = previewPixels();
        require(hasVisiblePixels(previewImage), "Preview did not render the VM display");
        VxM::QmpClient::execute(paths.qmpSocket, "stop");
        preview.reconnect();
        require(until([&] { return !preview.guestSize().isEmpty(); }), "Paused VM preview failed");
        const auto waitPreviewTick = [&] {
            QElapsedTimer idlePreview; idlePreview.start();
            while (idlePreview.elapsed() < 1200) {
                QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
                window.grabWindow(); QThread::msleep(10);
            }
        };
        waitPreviewTick(); // Drain updates already queued before QMP paused the VM.
        const auto settled = preview.framebufferStatistics();
        waitPreviewTick();
        require(preview.framebufferStatistics().value("textureUploads") == settled.value("textureUploads"),
            "Unchanged shared preview uploaded another texture");
        preview.setMachineId({});
        require(preview.guestSize().isEmpty(), "Preview did not clear after disconnect");
        // Preview must work without writing QMP screenshots.
        const auto monitor = paths.qmpSocket;
        const auto hiddenMonitor = paths.runtime / "qmp-hidden.sock";
        std::filesystem::rename(monitor, hiddenMonitor);
        previewError.clear();
        preview.setMachineId(QString::fromStdString(profile.id));
        require(until([&] { return !preview.guestSize().isEmpty(); }), "Shared viewer preview still depends on QMP");
        const auto resolution = console.guestSize();
        console.setMachineId({});
        preview.reconnect();
        require(until([&] { return preview.connected() && !preview.guestSize().isEmpty(); }), "Preview-only SPICE transport failed without QMP");
        require(previewError.isEmpty() && !preview.transferAvailable() && preview.usbDevices().isEmpty(),
            "Read-only preview enabled guest integration or reported an audio/capture error");
        require(preview.guestSize() == resolution, "Preview changed guest display size");
        require(until([&] { return hasVisiblePixels(previewPixels()); }), "Preview-only connection did not render pixels");
        const auto pausedPreview = previewPixels();
        VxM::QmpClient::execute(hiddenMonitor, "cont");
        require(until([&] { return previewPixels() != pausedPreview; }), "Preview did not update as the guest display changed");
        VxM::QmpClient::execute(hiddenMonitor, "stop");
        // Opening the viewer must release the preview transport and then share viewer frames.
        console.setMachineId(QString::fromStdString(profile.id));
        require(until([&] { return console.connected() && !preview.connected() && !preview.guestSize().isEmpty(); }),
            "Viewer/preview connection handoff failed");
        std::filesystem::rename(hiddenMonitor, monitor);
        preview.setMachineId({});
        for (const auto &entry : std::filesystem::directory_iterator(paths.runtime))
            require(entry.path().filename().string().find("preview-") != 0, "Preview wrote temporary screenshots");
        profile.graphicsMode = "passthrough";
        VxM::ProfileManager(profile.id).saveProfile(profile);
        preview.setMachineId(QString::fromStdString(profile.id));
        QThreadPool::globalInstance()->waitForDone();
        QCoreApplication::processEvents();
        require(preview.guestSize().isEmpty(), "Passthrough VM produced a preview");
        preview.setMachineId({});
        profile.graphicsMode = "standard";
        VxM::ProfileManager(profile.id).saveProfile(profile);
        VxM::QmpClient::execute(paths.qmpSocket, "cont");
        if (qEnvironmentVariableIsSet("VXM_TEST_SCREENSHOT")) image.save(qEnvironmentVariable("VXM_TEST_SCREENSHOT"));
        console.setMachineId({});
        require(VxM::QmpClient::execute(paths.qmpSocket, "query-status").toObject().value("running").toBool(), "Closing the console stopped the VM");
        console.setMachineId(QString::fromStdString(profile.id));
        require(until([&] { return console.connected() && !console.guestSize().isEmpty(); }), "Console could not reconnect");
        require(disconnections == 0, "Initial connection or intentional reconnect reported a lost connection");
        VxM::QmpClient::execute(paths.qmpSocket, "quit");
        require(process.waitForFinished(5000) && !process.exitCode(), "QEMU did not quit cleanly");
        require(until([&] { return disconnections == 1; }), "VM shutdown did not report a display disconnection");
        QCoreApplication::processEvents();
        require(disconnections == 1, "Main/display channels reported duplicate disconnections");
        std::cout << "Integrated SPICE framebuffer, passive previews, Qt Quick rendering and reconnect smoke test passed.\n";
        return 0;
    } catch (const std::exception &error) {
        process.kill(); process.waitForFinished();
        std::cerr << error.what() << '\n' << process.readAll().toStdString(); return 1;
    }
}
