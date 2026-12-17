// SPDX-License-Identifier: BSD-3-Clause
#include "backend/machines/ProfileManager.h"
#include "backend/paths/MachinePaths.h"
#include "backend/machines/VirtualMachine.h"
#include "backend/machines/MachineOperations.h"
#include "backend/storage/ImageTool.h"
#include <QStandardPaths>
#include <QCoreApplication>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <unistd.h>

static std::filesystem::path &testDirectory()
{
    static std::filesystem::path directory = std::filesystem::temp_directory_path();
    return directory;
}

// Link explicit temporary user paths for this test; production uses UserPaths.cpp.
namespace VxM {
uid_t invokingUserId() { return getuid(); }
std::string invokingUserName() { return {}; }
std::filesystem::path userHomeDirectory() { return testDirectory(); }
std::filesystem::path runtimeRoot() { return testDirectory() / "runtime/vxm"; }
}

static void require(bool condition, const char *message)
{
    if (!condition) throw std::runtime_error(message);
}

template<typename Function> static void rejects(Function function, const char *message)
{
    bool rejected = false;
    try { function(); } catch (const std::exception &) { rejected = true; }
    require(rejected, message);
}

static QByteArray read(const std::filesystem::path &path)
{
    QFile file(QString::fromStdString(path.string()));
    require(file.open(QIODevice::ReadOnly), "Cannot read test file");
    return file.readAll();
}

int main(int argc, char **argv)
{
    QCoreApplication application(argc, argv);
    QTemporaryDir temporary;
    if (!temporary.isValid()) return 1;
    testDirectory() = temporary.path().toStdString();
    const auto home = testDirectory();
    const auto runtime = home / "runtime";
    std::filesystem::create_directory(runtime);
    std::filesystem::permissions(runtime, std::filesystem::perms::owner_all);
    try {
        std::filesystem::create_directories(home / ".config/vxm");
        const auto legacy = home / ".config/vxm/vxm.conf";
        std::ofstream(legacy) << "max_ram=8\n";
        const auto legacyBytes = read(legacy);
        const auto iso = home / "installer, test.iso";
        std::ofstream(iso) << "test image";

        VxM::Profile request;
        request.name = "First VM";
        request.installationImage = iso.string();
        request.diskSizeGb = 1;
        auto first = VxM::ProfileManager::createMachine(request);
        request.name = "Second VM";
        request.diskSizeGb = 2;
        auto second = VxM::ProfileManager::createMachine(request);
        require(first.id != second.id, "UUID collision");
        require(VxM::ProfileManager(first.id).loadProfile().graphicsMode == "standard", "New VM does not use standard graphics");
        const auto paths = VxM::MachinePaths::forMachine(first.id, first.installationImage);
        require(std::filesystem::file_size(paths.disk) == (1ULL << 30), "Incorrect disk capacity");
        const auto secondPaths = VxM::MachinePaths::forMachine(second.id, second.installationImage);
        require(std::filesystem::file_size(secondPaths.disk) == (2ULL << 30), "Selected disk capacity was not applied");
        require(VxM::ProfileManager(first.id).loadProfile().diskSizeGb == 1
                && VxM::ProfileManager(second.id).loadProfile().diskSizeGb == 2,
                "Per-VM disk capacities did not persist");
        require(std::filesystem::is_directory(paths.tpmState), "TPM directory missing");
        require(read(legacy) == legacyBytes, "Legacy configuration was modified");
        require(VxM::ProfileManager::listMachines().size() == 2, "Inventory was not persisted");
        const auto json = QJsonDocument::fromJson(read(paths.directory / "config.json")).object();
        require(!json.contains("cpuCores") && !json.contains("memoryGiB"), "Automatic mode saved overrides");

        VxM::ProfileManager manager(first.id);
        auto saved = manager.loadProfile();
        saved.name = "Renamed VM";
        saved.displayDevice = "qxl";
        saved.diskDevice = "virtio";
        saved.networkDevice = "virtio";
        saved.overrideCpu = saved.overrideRam = true;
        saved.cpuCores = 1;
        saved.ramSize = 4;
        manager.saveProfile(saved);
        const auto renamed = manager.loadProfile();
        require(renamed.id == first.id && renamed.name == "Renamed VM", "Rename changed VM identity");
        require(renamed.displayDevice == "qxl" && renamed.diskDevice == "virtio" && renamed.networkDevice == "virtio",
                "Device configuration did not persist");
        require(renamed.overrideCpu && renamed.overrideRam && renamed.cpuCores == 1 && renamed.ramSize == 4,
                "Custom configuration did not round-trip");
        require(VxM::ProfileManager(second.id).loadProfile().name == "Second VM", "Save affected another VM");
        saved.diskDevice = "nvme";
        manager.saveProfile(saved);
        require(manager.loadProfile().diskDevice == "nvme", "NVMe controller did not persist");
        saved = renamed;
        manager.saveProfile(saved);
        saved.architecture = "aarch64";
        saved.graphicsMode = "standard";
        saved.displayDevice = "virtio";
        saved.diskDevice = "nvme";
        manager.saveProfile(saved);
        require(manager.loadProfile().architecture == "aarch64", "ARM architecture did not persist");
        saved.graphicsMode = "passthrough";
        rejects([&] { manager.saveProfile(saved); }, "ARM passthrough configuration accepted");
        saved = renamed;
        manager.saveProfile(saved);
        const auto before = read(paths.directory / "config.json");
        saved.name = " ";
        rejects([&] { manager.saveProfile(saved); }, "Invalid configuration saved");
        require(read(paths.directory / "config.json") == before, "Failed save replaced configuration");
        saved = renamed;
        saved.id = second.id;
        rejects([&] { manager.saveProfile(saved); }, "UUID mutation accepted");
        request.diskSizeGb = 0;
        rejects([&] { VxM::ProfileManager::createMachine(request); }, "Zero disk capacity accepted");
        request.diskSizeGb = 2;
        request.name = " ";
        rejects([&] { VxM::ProfileManager::createMachine(request); }, "Empty name accepted");
        request.name = "Invalid ISO";
        request.installationImage = home.string();
        rejects([&] { VxM::ProfileManager::createMachine(request); }, "Directory accepted as ISO");
        require(VxM::ProfileManager::listMachines().size() == 2, "Failed creation added a VM");
        require(read(legacy) == legacyBytes, "Legacy configuration changed");

        VxM::VirtualMachine active(first.id);
        require(active.prepareStart(), "Cannot acquire first launch lock");
        const auto pid = read(active.paths().lock);
        {
            VxM::VirtualMachine observer(first.id);
            VxM::VirtualMachine blocked(second.id);
            require(!observer.prepareStart(), "The same VM was started twice");
            require(blocked.prepareStart(), "Independent standard VMs could not run concurrently");
            blocked.cleanup();
            auto exclusiveProfile = VxM::ProfileManager(second.id).loadProfile();
            exclusiveProfile.graphicsMode = "passthrough";
            VxM::ProfileManager(second.id).saveProfile(exclusiveProfile);
            VxM::VirtualMachine exclusive(second.id);
            require(!exclusive.prepareStart(), "Passthrough preparation was allowed alongside a standard VM");
            exclusiveProfile.graphicsMode = "standard";
            VxM::ProfileManager(second.id).saveProfile(exclusiveProfile);
            rejects([&] { VxM::MachineOperations::remove(first.id); }, "A running VM was deleted");
            rejects([&] { VxM::MachineOperations::snapshot(first.id, "busy"); }, "A running VM was snapshotted");
        }
        require(read(active.paths().lock) == pid, "Observer or failed launch removed another VM's PID");
        active.cleanup();
        VxM::VirtualMachine next(second.id);
        require(next.prepareStart(), "Launch lock was not released");
        next.cleanup();
        if (!QStandardPaths::findExecutable("qemu-img").isEmpty()) {
            const auto raw = home / "import-source.raw";
            QFile source(QString::fromStdString(raw.string()));
            require(source.open(QIODevice::WriteOnly) && source.resize(1024 * 1024), "Cannot create import fixture");
            source.write("import marker"); source.close();
            const auto qcow = home / "import-source.qcow2";
            VxM::imageTool({"convert", "-f", "raw", "-O", "qcow2", QString::fromStdString(raw.string()), QString::fromStdString(qcow.string())});
            VxM::Profile importRequest; importRequest.name = "Disk import";
            const auto diskImport = VxM::ProfileManager::createMachine(importRequest, qcow);
            require(diskImport.installationImage.empty() && diskImport.diskSizeGb == 1, "Disk import requires an installer or has the wrong capacity");
            require(std::ifstream(VxM::MachinePaths::forMachine(diskImport.id).disk).get() == 'i', "Converted import lost disk data");
            VxM::MachineOperations::remove(diskImport.id);
            const auto linked = home / "linked.qcow2";
            VxM::imageTool({"create", "-f", "qcow2", "-F", "raw", "-b", QString::fromStdString(raw.string()), QString::fromStdString(linked.string())});
            rejects([&] { VxM::ProfileManager::createMachine(importRequest, linked); }, "Disk import accepted an external backing file");
            require(std::filesystem::file_size(raw) == 1024 * 1024 && std::filesystem::exists(qcow), "Import modified its original source");
        } else std::cout << "Skipped raw/qcow2 import subtest: qemu-img is unavailable.\n";

        // Offline operations must preserve disk contents and all firmware/TPM state.
        saved = manager.loadProfile();
        saved.overrideCpu = saved.overrideRam = false;
        saved.installationImage.clear();
        saved.networkMode = "user";
        saved.portForwards = {{"tcp", 2222, 22}};
        saved.usbRedirection = true;
        saved.fileTransferEnabled = false;
        VxM::MachineOperations::save(saved);
        require(manager.loadProfile().installationImage.empty(), "Ejected ISO was not saved");
        require(manager.loadProfile().portForwards.at(0).guestPort == 22 && manager.loadProfile().usbRedirection
            && !manager.loadProfile().fileTransferEnabled, "Integration/network settings did not persist");
        std::ofstream(paths.disk, std::ios::in | std::ios::out) << "A";
        std::ofstream(paths.firmwareVariables) << "firmware A";
        std::ofstream(paths.tpmState / "state") << "TPM A";
        VxM::MachineOperations::addDisk(first.id, 1);
        const auto diskName = manager.loadProfile().additionalDisks.at(0);
        require(std::filesystem::file_size(paths.directory / diskName) == (1ULL << 30), "Additional disk capacity is wrong");
        VxM::MachineOperations::snapshot(first.id, "Before upgrade");
        const auto snapshots = VxM::MachineOperations::snapshots(first.id);
        require(snapshots.size() == 1, "Snapshot was not published");
        const auto snapshotId = snapshots.at(0).toMap().value("id").toString().toStdString();
        std::ofstream(paths.disk, std::ios::in | std::ios::out) << "B";
        std::ofstream(paths.firmwareVariables) << "firmware B";
        std::ofstream(paths.tpmState / "state") << "TPM B";
        VxM::MachineOperations::growDisk(first.id, 2);
        VxM::MachineOperations::restore(first.id, snapshotId);
        require(std::ifstream(paths.disk).get() == 'A' && std::filesystem::file_size(paths.disk) == (1ULL << 30), "Restore lost disk data or capacity");
        require(read(paths.firmwareVariables) == "firmware A" && read(paths.tpmState / "state") == "TPM A", "Restore did not include firmware and TPM state");
        rejects([&] { VxM::MachineOperations::restore(first.id, "../outside"); }, "Snapshot path traversal accepted");
        std::filesystem::resize_file(paths.disk, 3ULL << 30);
        rejects([&] { VxM::MachineOperations::growDisk(first.id, 2); }, "A stale capacity record allowed the disk to shrink");
        require(std::filesystem::file_size(paths.disk) == (3ULL << 30), "Rejected growth truncated the disk");
        VxM::MachineOperations::growDisk(first.id, 3);
        require(manager.loadProfile().diskSizeGb == 3, "Capacity record could not recover after an interrupted grow");
        VxM::MachineOperations::restore(first.id, snapshotId);
        const auto cloned = VxM::MachineOperations::clone(first.id, "Copy");
        require(cloned.id != first.id && cloned.macAddress != first.macAddress, "Clone reused VM identity");
        const auto clonedPaths = VxM::MachinePaths::forMachine(cloned.id);
        require(std::ifstream(clonedPaths.disk).get() == 'A', "Clone did not preserve disk data");
        const auto exported = home / "exported";
        VxM::MachineOperations::exportMachine(first.id, exported);
        rejects([&] { VxM::MachineOperations::exportMachine(first.id, exported); }, "Export overwrote an existing destination");
        const auto imported = VxM::MachineOperations::importBundle(exported, "Imported");
        require(imported.id != first.id && imported.portForwards.empty() && imported.installationImage.empty(), "Import reused identity or host integrations");
        VxM::VirtualMachine staleClone(cloned.id);
        VxM::MachineOperations::remove(cloned.id);
        rejects([&] { staleClone.prepareStart(); }, "A stale launcher resurrected a deleted VM");
        VxM::MachineOperations::remove(imported.id);
        require(std::filesystem::exists(paths.disk) && std::filesystem::exists(exported / "guest.img"), "Deleting a clone affected its source");
        VxM::MachineOperations::removeDisk(first.id, diskName);
        require(!std::filesystem::exists(paths.directory / diskName), "Additional disk was not deleted");
        VxM::MachineOperations::removeSnapshot(first.id, snapshotId);
        require(VxM::MachineOperations::snapshots(first.id).empty(), "Snapshot was not deleted");
        std::cout << "Machine profile, management, snapshot and launch-lock tests passed.\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
