// SPDX-License-Identifier: BSD-3-Clause
#include "gui/SpiceConsole.h"
#include "backend/machines/ProfileManager.h"
#include "backend/qemu/QemuConfiguration.h"
#include "backend/qemu/QmpClient.h"
#include "backend/Config.h"
#include <QElapsedTimer>
#include <QFile>
#include <QGuiApplication>
#include <QProcess>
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
    if ((code.isEmpty() || variables.isEmpty()) && VxM::Config::findOvmfPaths()) {
        code = QString::fromStdString(VxM::Config::OvmfCodePath.string());
        variables = QString::fromStdString(VxM::Config::OvmfVarsTemplatePath.string());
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
        QQuickWindow window;
        window.setColor(Qt::transparent);
        window.resize(QGuiApplication::primaryScreen()->availableGeometry().size());
        SpiceConsole console(window.contentItem());
        console.setSize(window.size());
        window.show();
        console.setMachineId(QString::fromStdString(profile.id));
        require(until([&] { return console.connected() && !console.guestSize().isEmpty(); }), "Console did not receive the guest framebuffer");
        require(!console.agentConnected(), "A firmware-only VM incorrectly reports a guest agent");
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
        if (qEnvironmentVariableIsSet("VXM_TEST_SCREENSHOT")) image.save(qEnvironmentVariable("VXM_TEST_SCREENSHOT"));
        console.setMachineId({});
        require(VxM::QmpClient::execute(paths.qmpSocket, "query-status").toObject().value("running").toBool(), "Closing the console stopped the VM");
        console.setMachineId(QString::fromStdString(profile.id));
        require(until([&] { return console.connected() && !console.guestSize().isEmpty(); }), "Console could not reconnect");
        console.setMachineId({});
        VxM::QmpClient::execute(paths.qmpSocket, "quit");
        require(process.waitForFinished(5000) && !process.exitCode(), "QEMU did not quit cleanly");
        std::cout << "Integrated SPICE framebuffer, Qt Quick rendering and reconnect smoke test passed.\n";
        return 0;
    } catch (const std::exception &error) {
        process.kill(); process.waitForFinished();
        std::cerr << error.what() << '\n' << process.readAll().toStdString(); return 1;
    }
}
