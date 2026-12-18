// SPDX-License-Identifier: BSD-3-Clause
#include "backend/Config.h"
#include "backend/qemu/QemuConfiguration.h"
#include "backend/qemu/QmpClient.h"
#include "backend/qemu/LaunchRequirements.h"
#include <QCoreApplication>
#include <QFile>
#include <QProcess>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QThread>
#include <iostream>
#include <stdexcept>

static void require(bool value, const char *message) { if (!value) throw std::runtime_error(message); }
int main(int argc, char **argv)
{
    QCoreApplication application(argc, argv);
    VxM::Profile profile;
    profile.architecture = qEnvironmentVariable("VXM_TEST_ARCHITECTURE", "x86_64").toStdString();
    const auto executable = qEnvironmentVariable("VXM_TEST_QEMU", QStandardPaths::findExecutable(QString::fromStdString(VxM::qemuExecutable(profile))));
    auto code = qEnvironmentVariable("VXM_TEST_OVMF_CODE");
    auto variables = qEnvironmentVariable("VXM_TEST_OVMF_VARS");
    if (code.isEmpty() || variables.isEmpty()) {
        const auto requirements = VxM::inspectLaunch(profile);
        code = QString::fromStdString(requirements.firmwareCode.string());
        variables = QString::fromStdString(requirements.firmwareVariables.string());
    }
    if (executable.isEmpty() || code.isEmpty() || variables.isEmpty()) {
        std::cout << "Skipped: QEMU and matching OVMF files are required.\n";
        return 77;
    }
    QTemporaryDir temporary;
    require(temporary.isValid(), "Cannot create test directory");
    QProcess process;
    try {
        VxM::MachinePaths paths;
        paths.directory = temporary.path().toStdString();
        paths.disk = paths.directory / "guest.img";
        paths.firmwareVariables = paths.directory / "vars.fd";
        paths.qmpSocket = paths.directory / "qmp.sock";
        paths.spiceSocket = paths.directory / "spice.sock";
        paths.installationImage = paths.directory / "installer.iso";
        QFile disk(QString::fromStdString(paths.disk.string()));
        require(disk.open(QIODevice::WriteOnly | QIODevice::NewOnly) && disk.resize(64 * 1024 * 1024), "Cannot create test disk");
        disk.close();
        QFile iso(QString::fromStdString(paths.installationImage.string()));
        require(iso.open(QIODevice::WriteOnly | QIODevice::NewOnly) && iso.resize(1024 * 1024), "Cannot create test media");
        iso.close();
        require(QFile::copy(variables, QString::fromStdString(paths.firmwareVariables.string())), "Cannot copy firmware variables");
        profile.name = "VxM smoke test";
        profile.macAddress = "52:54:00:01:02:03";
        profile.diskDevice = "nvme";
        profile.usbRedirection = true;
        profile.sharedDirectory = temporary.path().toStdString();
        profile.portForwards = {{"tcp", 0, 22}}; // QEMU chooses an ephemeral host port for the fixture.
        const auto arguments = VxM::standardQemuArguments(profile, paths, {1, 1, false, {}}, 1, code.toStdString(), false);
        QStringList converted;
        for (size_t index = 1; index < arguments.size(); ++index) {
            auto value = QString::fromStdString(arguments[index]);
            if (value == "q35,accel=kvm") value = "q35,accel=tcg";
            if (profile.architecture == "x86_64" && arguments[index - 1] == "-cpu") value = "max";
            converted << value;
        }
        const auto data = qEnvironmentVariable("VXM_TEST_QEMU_DATA");
        if (!data.isEmpty()) converted << "-L" << data;
        converted << "-S";
        process.setProcessChannelMode(QProcess::MergedChannels);
        process.start(executable, converted);
        require(process.waitForStarted(), "Cannot start QEMU");
        bool ready = false;
        for (int attempt = 0; attempt < 100; ++attempt) {
            if (process.state() == QProcess::NotRunning) throw std::runtime_error(process.readAll().toStdString());
            if (std::filesystem::exists(paths.qmpSocket)) {
                try { VxM::QmpClient::execute(paths.qmpSocket, "query-status"); ready = true; break; } catch (...) {}
            }
            process.waitForFinished(50);
        }
        require(ready, "QMP did not become available");
        require(VxM::QmpClient::execute(paths.qmpSocket, "query-target").toObject().value("arch").toString().toStdString()
            == profile.architecture, "QEMU launched the wrong architecture");
        require(VxM::QmpClient::execute(paths.qmpSocket, "query-spice").toObject().value("enabled").toBool(), "SPICE is disabled");
        VxM::QmpClient::execute(paths.qmpSocket, "eject", {{"device", "installer"}, {"force", true}});
        VxM::QmpClient::execute(paths.qmpSocket, "blockdev-change-medium", {{"device", "installer"},
            {"filename", QString::fromStdString(paths.installationImage.string())}, {"format", "raw"}});
        VxM::QmpClient::resume(paths.qmpSocket);
        require(VxM::QmpClient::execute(paths.qmpSocket, "query-status").toObject().value("running").toBool(), "VM did not resume");
        VxM::QmpClient::execute(paths.qmpSocket, "stop");
        require(!VxM::QmpClient::execute(paths.qmpSocket, "query-status").toObject().value("running").toBool(), "VM did not pause");
        VxM::QmpClient::execute(paths.qmpSocket, "system_reset");
        require(VxM::QmpClient::execute(paths.qmpSocket, "query-status").toObject().value("status").toString() == "prelaunch",
            "Resetting a stopped guest did not reproduce prelaunch");
        VxM::QmpClient::resume(paths.qmpSocket);
        require(VxM::QmpClient::execute(paths.qmpSocket, "query-status").toObject().value("running").toBool(), "VM did not resume from prelaunch");
        VxM::QmpClient::execute(paths.qmpSocket, "stop");
        VxM::QmpClient::restart(paths.qmpSocket);
        require(VxM::QmpClient::execute(paths.qmpSocket, "query-status").toObject().value("running").toBool(), "Restart left VM stopped");
        VxM::QmpClient::execute(paths.qmpSocket, "quit");
        require(process.waitForFinished(5000) && process.exitStatus() == QProcess::NormalExit && !process.exitCode(), "QEMU did not quit cleanly");
        std::cout << "Real QEMU device, SPICE, media and QMP lifecycle smoke test passed.\n";
        return 0;
    } catch (const std::exception &error) {
        process.kill(); process.waitForFinished();
        std::cerr << error.what() << '\n' << process.readAll().toStdString();
        return 1;
    }
}
