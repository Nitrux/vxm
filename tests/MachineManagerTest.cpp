// SPDX-License-Identifier: BSD-3-Clause
#include "gui/MachineManager.h"
#include "backend/machines/ProfileManager.h"
#include "backend/paths/MachinePaths.h"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QTemporaryDir>
#include <QUrl>
#include <QDir>
#include <QStorageInfo>
#include <QThread>
#include <QThreadPool>
#include <filesystem>
#include <chrono>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <unistd.h>
static std::filesystem::path testRoot;
namespace VxM {
uid_t invokingUserId() { return getuid(); }
std::string invokingUserName() { return {}; }
std::filesystem::path userHomeDirectory() { return testRoot; }
std::filesystem::path runtimeRoot() { return testRoot / "runtime"; }
}
static void require(bool value, const char *message) { if (!value) throw std::runtime_error(message); }
int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QTemporaryDir temporary;
    if (!temporary.isValid()) return 1;
    testRoot = temporary.path().toStdString();
    try {
        const auto iso = testRoot / "installer % café.iso";
        std::ofstream(iso) << "test media";
        const auto logo = testRoot / "VM logo % café.svg";
        std::ofstream(logo) << "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"48\" height=\"48\"><rect width=\"48\" height=\"48\" fill=\"blue\"/></svg>";
        const auto logoUrl = QUrl::fromLocalFile(QString::fromStdString(logo.string()));
        MachineManager manager;
        require(!manager.hardwareLimits().value("hostArchitecture").toString().isEmpty(),
            "Hardware limits do not expose the host architecture for graphics choices");
        const QStorageInfo storage(temporary.path());
        require(manager.availableStorageGiB() == storage.bytesAvailable() / (1LL << 30),
            "Available storage did not use the existing ancestor of the VM directory");
        require(!QDir(temporary.path() + "/VxM/machines").exists(), "Checking storage created the VM directory");
        require(manager.createMachine({{"name", "Too large"}, {"installationImage", QString::fromStdString(iso.string())},
            {"diskSizeGiB", manager.availableStorageGiB() + 1}}).isEmpty(), "A disk larger than the available storage was accepted");
        require(manager.machines().isEmpty(), "An oversized disk request created a VM");
        QString failure, completedAction, createdId;
        QObject::connect(&manager, &MachineManager::operationFailed, &app, [&](const QString &message) { failure = message; });
        QObject::connect(&manager, &MachineManager::operationCompleted, &app,
            [&](const QString &, const QString &created, const QString &action) { createdId = created; completedAction = action; });
        const auto perform = [&](const QString &id, const QString &action, const QVariantMap &values, bool shouldSucceed = true) {
            failure.clear(); completedAction.clear(); createdId.clear();
            require(QMetaObject::invokeMethod(&manager, "performOperation", Qt::DirectConnection,
                Q_ARG(QString, id), Q_ARG(QString, action), Q_ARG(QVariantMap, values)), "Operation is not invokable from QML");
            require(manager.busy(), "Asynchronous operation did not report busy state");
            QElapsedTimer deadline; deadline.start();
            while (manager.busy() && deadline.elapsed() < 10000) {
                QCoreApplication::processEvents(QEventLoop::AllEvents, 20); QThread::msleep(1);
            }
            require(!manager.busy(), "Asynchronous operation did not complete");
            if (shouldSucceed && !failure.isEmpty()) throw std::runtime_error(failure.toStdString());
            require(shouldSucceed ? completedAction == action : !failure.isEmpty(), "Operation completion/error signals were incorrect");
        };
        const auto id = manager.createMachine({{"name", "Initial"}, {"installationImage", QUrl::fromLocalFile(QString::fromStdString(iso.string())).toString(QUrl::FullyEncoded)},
            {"diskSizeGiB", 1}, {"customConfiguration", false}, {"logo", logoUrl.toString(QUrl::FullyEncoded)}});
        require(!id.isEmpty(), "GUI creation failed");
        require(VxM::ProfileManager(id.toStdString()).loadProfile().installationImage == iso.string(), "The picker file URL did not preserve the local ISO path");
        const auto directory = VxM::MachinePaths::forMachine(id.toStdString()).directory;
        const std::filesystem::path savedLogo = VxM::ProfileManager(id.toStdString()).loadProfile().logo;
        require(savedLogo.parent_path() == directory && std::filesystem::file_size(savedLogo) == std::filesystem::file_size(logo),
            "Creation did not copy the logo into the VM directory");
        const auto savedUrl = QUrl::fromLocalFile(QString::fromStdString(savedLogo.string()));
        require(manager.configuration(id).value("logo").toUrl() == savedUrl, "Settings did not load the copied logo");
        require(manager.machines().first().toMap().value("logo").toUrl() == savedUrl, "Library did not receive the copied logo");
        auto values = manager.configuration(id);
        values.insert("name", "Edited");
        values.insert("secureBoot", "enabled");
        values.insert("diskDevice", "nvme");
        values.insert("diskIoMode", "io_uring");
        values.insert("diskCacheMode", "none");
        values.insert("networkDevice", "virtio");
        values.insert("networkMode", "tap");
        values.insert("tapName", "tap0");
        values.insert("installationImage", QUrl::fromLocalFile(QString::fromStdString(iso.string())).toString(QUrl::FullyEncoded));
        values.insert("portForwards", "tcp:2222:22;udp:5353:53");
        values.insert("sharedDirectory", temporary.path());
        values.insert("clipboardEnabled", false);
        perform(id, "save", values);
        require(manager.configuration(id).value("name").toString() == "Edited", "GUI settings were not saved");
        require(manager.configuration(id).value("secureBoot").toString() == "enabled", "Secure Boot policy did not persist");
        require(manager.configuration(id).value("diskDevice").toString() == "nvme", "GUI NVMe selection was not saved");
        require(manager.configuration(id).value("diskIoMode").toString() == "io_uring"
            && manager.configuration(id).value("diskCacheMode").toString() == "none", "Disk I/O configuration did not persist");
        require(manager.configuration(id).value("networkMode").toString() == "tap"
            && manager.configuration(id).value("tapName").toString() == "tap0", "TAP configuration did not persist");
        values.insert("graphicsMode", "passthrough");
        perform(id, "save", values);
        require(manager.configuration(id).value("graphicsMode").toString() == "passthrough",
            "Saving passthrough without activating GPU binding did not persist the mode");
        require(manager.machines().first().toMap().value("graphicsMode").toString() == "passthrough",
            "Library did not receive the saved passthrough mode");
        values.insert("graphicsMode", "standard");
        values.insert("logo", "");
        perform(id, "save", values);
        require(VxM::ProfileManager(id.toStdString()).loadProfile().logo.empty()
            && manager.machines().first().toMap().value("logo").toUrl().isEmpty(), "Reset Logo did not restore the fallback");
        values.insert("logo", logoUrl.toString(QUrl::FullyEncoded));
        perform(id, "save", values);
        const auto editedUrl = manager.configuration(id).value("logo").toUrl();
        const std::filesystem::path editedLogo = editedUrl.toLocalFile().toStdString();
        std::filesystem::remove(logo);
        manager.reloadMachines();
        require(editedLogo.parent_path() == directory && std::filesystem::is_regular_file(editedLogo)
            && manager.machines().first().toMap().value("logo").toUrl() == editedUrl, "Editing left the logo dependent on its source");
        std::filesystem::remove(editedLogo);
        manager.reloadMachines();
        require(manager.machines().first().toMap().value("logo").toUrl().isEmpty(), "Missing logo did not restore the fallback");
        require(VxM::ProfileManager(id.toStdString()).loadProfile().installationImage == iso.string(),
            "Editing settings did not decode the ISO picker URL");
        require(VxM::ProfileManager(id.toStdString()).loadProfile().portForwards.size() == 2, "GUI forwarding rules were not parsed");
        const auto mainDisk = VxM::MachinePaths::forMachine(id.toStdString()).disk;
        values.insert("diskSizeGiB", 2);
        values.insert("portForwards", "tcp:2222:0");
        perform(id, "save", values, false);
        require(std::filesystem::file_size(mainDisk) == (1ULL << 30), "Invalid settings resized the main VM storage");
        values.insert("portForwards", "tcp:2222:22;udp:5353:53");
        perform(id, "save", values);
        require(manager.configuration(id).value("diskSizeGiB").toULongLong() == 2
            && std::filesystem::file_size(mainDisk) == (2ULL << 30), "Save did not grow the main VM storage");
        values.insert("diskSizeGiB", 1);
        perform(id, "save", values, false);
        require(manager.configuration(id).value("diskSizeGiB").toULongLong() == 2
            && std::filesystem::file_size(mainDisk) == (2ULL << 30), "Save shrank the main VM storage");
        values.insert("diskSizeGiB", 2);
        values.insert("portForwards", "tcp:2222:0");
        perform(id, "save", values, false);
        require(VxM::ProfileManager(id.toStdString()).loadProfile().portForwards.size() == 2, "Invalid settings replaced a valid profile");
        perform(id, "media", {{"path", ""}});
        require(manager.configuration(id).value("installationImage").toString().isEmpty(), "GUI media eject did not persist");
        failure.clear(); completedAction.clear();
        manager.changeMedia(id, QUrl::fromLocalFile(QString::fromStdString(iso.string())).toString(QUrl::FullyEncoded));
        QElapsedTimer mediaDeadline; mediaDeadline.start();
        while (manager.busy() && mediaDeadline.elapsed() < 10000) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20); QThread::msleep(1);
        }
        require(!manager.busy() && failure.isEmpty() && completedAction == "media", "Browsing replacement media failed");
        require(VxM::ProfileManager(id.toStdString()).loadProfile().installationImage == iso.string(),
            "Storage media replacement did not decode the ISO picker URL");
        perform(id, "clone", {{"name", "Copy"}});
        const auto cloned = createdId;
        require(!cloned.isEmpty() && cloned != id && manager.machines().size() == 2, "GUI clone did not publish a new VM");
        perform(cloned, "delete", {});
        require(manager.machines().size() == 1, "GUI deletion did not update the inventory");
        const auto arm = manager.createMachine({{"name", "ARM VM"}, {"installationImage", QString::fromStdString(iso.string())},
            {"diskSizeGiB", 1}, {"architecture", "aarch64"}});
        require(!arm.isEmpty() && manager.configuration(arm).value("architecture").toString() == "aarch64"
            && manager.configuration(arm).value("diskDevice").toString() == "virtio", "ARM creation did not persist compatible defaults");
        auto armValues = manager.configuration(arm);
        armValues.insert("architecture", "x86_64");
        perform(arm, "save", armValues, false);
        require(manager.configuration(arm).value("architecture").toString() == "aarch64", "Editing changed the installed VM architecture");
        const auto previousPath = qgetenv("PATH");
        qputenv("PATH", temporary.path().toUtf8());
        const auto readiness = manager.launchReadiness("aarch64");
        require(!readiness.value("ready").toBool() && readiness.value("message").toString().contains("qemu-system-aarch64"), "GUI dependency feedback omitted missing ARM QEMU");
        failure.clear(); manager.startMachine(arm);
        require(failure.contains("qemu-system-aarch64"), "GUI start did not report the missing emulator before launching");
        qputenv("PATH", previousPath);
        perform(arm, "delete", {});
        int statisticsUpdates = 0;
        QVariantMap statistics;
        QObject::connect(&manager, &MachineManager::statisticsUpdated, &app,
            [&](const QString &machineId, const QVariantMap &sample) {
                if (machineId == id) { statistics = sample; ++statisticsUpdates; }
            });
        manager.requestStatistics(id);
        manager.requestStatistics(id);
        QElapsedTimer statisticsDeadline; statisticsDeadline.start();
        while (!statisticsUpdates && statisticsDeadline.elapsed() < 5000) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20); QThread::msleep(1);
        }
        require(statisticsUpdates == 1 && !statistics.value("available").toBool()
            && !statistics.value("error").toString().isEmpty(), "Stopped VM statistics or overlapping requests were not handled");
        QUrl requestedLog;
        QString logMachine;
        QObject::connect(&manager, &MachineManager::launchLogRequested, &app,
            [&](const QString &machineId, const QUrl &url) { logMachine = machineId; requestedLog = url; });
        failure.clear(); manager.openLog(id);
        require(!failure.isEmpty() && requestedLog.isEmpty(), "Missing log did not report an error");
        const auto logPaths = VxM::MachinePaths::forMachine(id.toStdString());
        const auto launcherLog = logPaths.directory / "launcher.log";
        std::ofstream(logPaths.log) << "QEMU test output\n";
        manager.openLog(id);
        require(logMachine == id && requestedLog.toLocalFile().toStdString() == logPaths.log.string(), "QEMU log was not routed to the preview dialog");
        std::ofstream(launcherLog) << "Launcher test output\n";
        const auto modified = std::filesystem::last_write_time(logPaths.log);
        std::filesystem::last_write_time(launcherLog, modified - std::chrono::seconds(1));
        manager.openLog(id);
        require(requestedLog.toLocalFile().toStdString() == logPaths.log.string(), "Older launcher log replaced the QEMU log");
        std::filesystem::last_write_time(launcherLog, modified + std::chrono::seconds(1));
        manager.openLog(id);
        require(requestedLog.toLocalFile().toStdString() == launcherLog.string(), "Newer launcher log was not selected");
        failure.clear(); manager.changeMedia("invalid", "");
        require(!failure.isEmpty(), "Invalid GUI media input was not rejected");
        QThreadPool::globalInstance()->waitForDone();
        std::cout << "GUI configuration, asynchronous operation and error propagation tests passed.\n";
        return 0;
    } catch (const std::exception &error) { std::cerr << error.what() << '\n'; return 1; }
}
