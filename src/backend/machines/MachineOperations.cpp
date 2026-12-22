// SPDX-License-Identifier: BSD-3-Clause
#include "MachineOperations.h"
#include "backend/qemu/FirmwareSettings.h"
#include "backend/paths/MachinePaths.h"
#include "backend/hardware/HardwareDetection.h"
#include <QDateTime>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QSaveFile>
#include <QUuid>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <linux/fs.h>
#include <unistd.h>
#include <limits>
#include <algorithm>
#include <stdexcept>

namespace VxM {
namespace fs = std::filesystem;
namespace {
std::string uuid() { return QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString(); }
QString text(const fs::path &path) { return QString::fromStdString(path.string()); }
void copyData(const fs::path &source, const fs::path &destination)
{
    if (fs::is_symlink(source) || !fs::exists(source)) throw std::runtime_error("VM data is missing or contains a symbolic link.");
    if (fs::is_directory(source)) {
        fs::create_directory(destination);
        fs::permissions(destination, fs::perms::owner_all);
        for (const auto &entry : fs::directory_iterator(source)) copyData(entry.path(), destination / entry.path().filename());
        return;
    }
    if (!fs::is_regular_file(source)) throw std::runtime_error("VM bundles must contain only regular files and directories.");
    QProcess process;
    process.start("cp", {"--reflink=auto", "--sparse=always", "--", text(source), text(destination)});
    if (!process.waitForStarted() || !process.waitForFinished(-1)
        || process.exitStatus() != QProcess::NormalExit || process.exitCode())
        throw std::runtime_error("Could not copy VM data: " + process.readAllStandardError().toStdString());
    fs::permissions(destination, fs::perms::owner_read | fs::perms::owner_write);
}
void copyState(const Profile &profile, const fs::path &source, const fs::path &target)
{
    copyData(source / "guest.img", target / "guest.img");
    for (const auto &disk : profile.additionalDisks) copyData(source / disk, target / disk);
    if (fs::exists(source / "OVMF_VARS.fd")) copyData(source / "OVMF_VARS.fd", target / "OVMF_VARS.fd");
    if (fs::exists(source / "tpm")) copyData(source / "tpm", target / "tpm");
    else fs::create_directory(target / "tpm");
}
void linkSnapshotTree(const fs::path &source, const fs::path &destination)
{
    if (fs::is_symlink(source)) throw std::runtime_error("A snapshot cannot contain symbolic links.");
    if (fs::is_directory(source)) {
        fs::create_directory(destination);
        fs::permissions(destination, fs::perms::owner_all);
        for (const auto &entry : fs::directory_iterator(source)) linkSnapshotTree(entry.path(), destination / entry.path().filename());
    } else if (fs::is_regular_file(source)) {
        // Snapshot files are immutable to VxM; hard links preserve the collection without duplicating disks.
        fs::create_hard_link(source, destination);
    } else throw std::runtime_error("Unexpected file in snapshot storage.");
}
void checkCapacity(uint64_t capacity)
{
    if (!capacity || capacity > static_cast<uint64_t>(std::numeric_limits<qint64>::max()) / (1ULL << 30))
        throw std::runtime_error("Enter a positive disk capacity in GiB.");
}
Profile publish(Profile profile, const fs::path &source, const std::string &name)
{
    if (QString::fromStdString(name).trimmed().isEmpty()) throw std::runtime_error("Enter a VM name.");
    profile.id = uuid();
    profile.name = name;
    const auto sourceMac = profile.macAddress;
    do { profile.macAddress = HardwareDetection().generateMacAddress(); } while (profile.macAddress == sourceMac);
    const auto destination = MachinePaths::forMachine(profile.id).directory;
    const auto staging = destination.parent_path() / (".creating-" + profile.id);
    fs::create_directories(destination.parent_path());
    fs::create_directory(staging);
    fs::permissions(staging, fs::perms::owner_all);
    try {
        copyState(profile, source, staging);
        // Write the validated configuration with a fresh identity before publication.
        ProfileManager::writeRecord(profile, staging / "config.json");
        fs::rename(staging, destination);
    } catch (...) { fs::remove_all(staging); throw; }
    return profile;
}
fs::path snapshotPath(const std::string &id, const std::string &snapshotId)
{
    if (!validMachineId(snapshotId)) throw std::runtime_error("Invalid snapshot UUID.");
    return MachinePaths::forMachine(id).directory / "snapshots" / snapshotId;
}
}

MachineLock::MachineLock(const std::string &id)
{
    if (!validMachineId(id)) throw std::runtime_error("Select a saved virtual machine.");
    const auto paths = MachinePaths::forMachine(id);
    if (!fs::is_directory(paths.directory) || fs::is_symlink(paths.directory)) throw std::runtime_error("VM directory is unavailable.");
    fs::create_directories(paths.runtime);
    fs::permissions(paths.runtime.parent_path(), fs::perms::owner_all);
    fs::permissions(paths.runtime, fs::perms::owner_all);
    // Coordinate with the legacy whole-library reset and exclusive passthrough preparation.
    m_global = open((paths.runtime.parent_path() / "instance.lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (m_global < 0 || flock(m_global, LOCK_SH | LOCK_NB) != 0) {
        if (m_global >= 0) close(m_global);
        throw std::runtime_error("Wait for exclusive GPU passthrough or library maintenance to finish.");
    }
    m_file = open(paths.lock.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (m_file < 0 || flock(m_file, LOCK_EX | LOCK_NB) != 0) {
        if (m_file >= 0) close(m_file);
        close(m_global);
        throw std::runtime_error("Shut down the VM and wait for its current operation to finish.");
    }
}
MachineLock::~MachineLock() { if (m_file >= 0) close(m_file); if (m_global >= 0) close(m_global); }
void MachineOperations::save(const Profile &request, const fs::path &certificate)
{
    auto profile = request;
    MachineLock lock(profile.id);
    const auto current = ProfileManager(profile.id).loadProfile();
    if (profile.additionalDisks != current.additionalDisks)
        throw std::runtime_error("Use the storage operations to add or remove disks.");
    if (profile.diskSizeGb < current.diskSizeGb)
        throw std::runtime_error("Disk capacity can only be increased.");
    if (!profile.installationImage.empty() && (!fs::is_regular_file(profile.installationImage)
        || access(profile.installationImage.c_str(), R_OK))) throw std::runtime_error("Choose a readable installation ISO or eject it.");
    if (!profile.sharedDirectory.empty() && (!fs::is_directory(profile.sharedDirectory)
        || access(profile.sharedDirectory.c_str(), R_OK | W_OK | X_OK)))
        throw std::runtime_error("Choose an accessible shared directory.");
    if (profile.graphicsMode == "passthrough" && !profile.selectedGpuPci.empty()) {
        const auto gpu = HardwareDetection().findGpuByString(profile.selectedGpuPci);
        if (!gpu || gpu->isBootVga)
            throw std::runtime_error("Choose a dedicated non-host GPU, or leave the GPU field empty for automatic selection.");
    }
    ProfileManager::validateResources(profile);
    if (profile.diskSizeGb > current.diskSizeGb) {
        checkCapacity(profile.diskSizeGb);
        const auto disk = MachinePaths::forMachine(profile.id).disk;
        const auto bytes = profile.diskSizeGb * (1ULL << 30);
        if (bytes < fs::file_size(disk))
            throw std::runtime_error("The disk image is already larger than the requested capacity; shrinking is not supported.");
        fs::resize_file(disk, bytes);
        // Keep an enlarged disk intact if saving the profile fails.
    }
    if (profile.logo != current.logo)
        ProfileManager::copyLogo(profile, MachinePaths::forMachine(profile.id).directory);
    const auto variables = MachinePaths::forMachine(profile.id).firmwareVariables;
    if (profile.secureBoot != current.secureBoot || !certificate.empty()) {
        if (!fs::exists(variables) && !certificate.empty())
            throw std::runtime_error("Start this VM once before enrolling a certificate.");
        if (fs::exists(variables)) {
            auto firmwareProfile = profile;
            const auto requirements = inspectSavedLaunch(profile, variables);
            if (requirements.firmwareCode.empty()) throw std::runtime_error(requirements.message());
            firmwareProfile.firmwareCode = requirements.firmwareCode.string();
            firmwareProfile.firmwareTemplate = requirements.firmwareVariables.string();
            FirmwareSettings::apply(firmwareProfile, variables, certificate, [&] { ProfileManager(profile.id).saveProfile(firmwareProfile); });
            return;
        }
    }
    ProfileManager(profile.id).saveProfile(profile);
}
void MachineOperations::remove(const std::string &id)
{
    MachineLock lock(id);
    const auto directory = MachinePaths::forMachine(id).directory;
    // Hide the VM before deleting its data; its lock inode remains in the runtime directory.
    const auto tombstone = directory.parent_path() / (".deleting-" + id);
    fs::rename(directory, tombstone);
    fs::remove_all(tombstone);
}
Profile MachineOperations::clone(const std::string &id, const std::string &name)
{
    MachineLock lock(id);
    return publish(ProfileManager(id).loadProfile(), MachinePaths::forMachine(id).directory, name);
}
void MachineOperations::exportMachine(const std::string &id, const fs::path &destination)
{
    MachineLock lock(id);
    if (!destination.is_absolute() || fs::exists(destination) || !fs::is_directory(destination.parent_path()))
        throw std::runtime_error("Choose a new export directory in an existing parent directory.");
    const auto profile = ProfileManager(id).loadProfile();
    const auto staging = destination.parent_path() / (".exporting-" + uuid());
    fs::create_directory(staging);
    fs::permissions(staging, fs::perms::owner_all);
    try {
        copyState(profile, MachinePaths::forMachine(id).directory, staging);
        copyData(MachinePaths::forMachine(id).directory / "config.json", staging / "config.json");
        fs::rename(staging, destination);
    } catch (...) { fs::remove_all(staging); throw; }
}
Profile MachineOperations::importBundle(const fs::path &source, const std::string &name)
{
    auto profile = ProfileManager::readBundle(source);
    // A portable VM never implicitly grants access to paths on the receiving host.
    profile.installationImage.clear();
    profile.sharedDirectory.clear();
    profile.portForwards.clear();
    profile.networkMode = "user";
    profile.graphicsMode = "standard";
    profile.acceleratedGraphics = false;
    return publish(profile, source, name);
}
void MachineOperations::growDisk(const std::string &id, uint64_t sizeGiB)
{
    MachineLock lock(id);
    checkCapacity(sizeGiB);
    auto profile = ProfileManager(id).loadProfile();
    if (sizeGiB <= profile.diskSizeGb) throw std::runtime_error("Disk capacity can only be increased.");
    const auto disk = MachinePaths::forMachine(id).disk;
    const auto bytes = sizeGiB * (1ULL << 30);
    if (bytes < fs::file_size(disk))
        throw std::runtime_error("The disk image is already larger than the requested capacity; shrinking is not supported.");
    fs::resize_file(disk, bytes);
    profile.diskSizeGb = sizeGiB;
    // Never shrink an enlarged disk if saving fails: guest data must remain intact.
    ProfileManager(id).saveProfile(profile);
}
void MachineOperations::addDisk(const std::string &id, uint64_t sizeGiB)
{
    MachineLock lock(id);
    checkCapacity(sizeGiB);
    auto profile = ProfileManager(id).loadProfile();
    const auto filename = "disk-" + uuid() + ".img";
    const auto path = MachinePaths::forMachine(id).directory / filename;
    QFile file(text(path));
    if (!file.open(QIODevice::WriteOnly | QIODevice::NewOnly)
        || !file.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
        || !file.resize(static_cast<qint64>(sizeGiB * (1ULL << 30)))) {
        file.close(); fs::remove(path); throw std::runtime_error("Could not create the additional disk.");
    }
    file.close();
    profile.additionalDisks.push_back(filename);
    try { ProfileManager(id).saveProfile(profile); } catch (...) { fs::remove(path); throw; }
}
void MachineOperations::removeDisk(const std::string &id, const std::string &filename)
{
    MachineLock lock(id);
    auto profile = ProfileManager(id).loadProfile();
    const auto disk = std::find(profile.additionalDisks.begin(), profile.additionalDisks.end(), filename);
    if (disk == profile.additionalDisks.end()) throw std::runtime_error("Select an additional disk.");
    profile.additionalDisks.erase(disk);
    ProfileManager(id).saveProfile(profile);
    fs::remove(MachinePaths::forMachine(id).directory / filename);
}
QVariantList MachineOperations::snapshots(const std::string &id)
{
    QVariantList result;
    const auto root = MachinePaths::forMachine(id).directory / "snapshots";
    if (!fs::exists(root)) return result;
    for (const auto &entry : fs::directory_iterator(root)) {
        if (entry.is_symlink() || !entry.is_directory() || !validMachineId(entry.path().filename().string())) continue;
        QFile file(text(entry.path() / "snapshot.json"));
        if (!file.open(QIODevice::ReadOnly)) continue;
        const auto data = QJsonDocument::fromJson(file.readAll()).object();
        result.append(QVariantMap {{"id", text(entry.path().filename())}, {"name", data.value("name").toString()},
            {"created", data.value("created").toString()}});
    }
    return result;
}
void MachineOperations::snapshot(const std::string &id, const std::string &name)
{
    MachineLock lock(id);
    if (QString::fromStdString(name).trimmed().isEmpty()) throw std::runtime_error("Enter a snapshot name.");
    const auto paths = MachinePaths::forMachine(id);
    const auto profile = ProfileManager(id).loadProfile();
    fs::create_directories(paths.directory / "snapshots");
    const auto staging = paths.directory / "snapshots" / (".creating-" + uuid());
    fs::create_directory(staging);
    fs::permissions(staging, fs::perms::owner_all);
    try {
        copyState(profile, paths.directory, staging);
        copyData(paths.directory / "config.json", staging / "config.json");
        QSaveFile metadata(text(staging / "snapshot.json"));
        const auto bytes = QJsonDocument(QJsonObject {{"name", QString::fromStdString(name)},
            {"created", QDateTime::currentDateTimeUtc().toString(Qt::ISODate)}}).toJson();
        if (!metadata.open(QIODevice::WriteOnly) || metadata.write(bytes) != bytes.size() || !metadata.commit())
            throw std::runtime_error("Could not save snapshot metadata.");
        fs::rename(staging, snapshotPath(id, uuid()));
    } catch (...) { fs::remove_all(staging); throw; }
}
void MachineOperations::restore(const std::string &id, const std::string &snapshotId)
{
    MachineLock lock(id);
    const auto paths = MachinePaths::forMachine(id);
    const auto source = snapshotPath(id, snapshotId);
    auto profile = ProfileManager::readBundle(source);
    if (profile.id != id) throw std::runtime_error("The snapshot belongs to another virtual machine.");
    const auto staging = paths.directory.parent_path() / (".restoring-" + uuid());
    fs::create_directory(staging);
    fs::permissions(staging, fs::perms::owner_all);
    try {
        copyState(profile, source, staging);
        copyData(source / "config.json", staging / "config.json");
        linkSnapshotTree(paths.directory / "snapshots", staging / "snapshots");
        // Exchange the complete directories in one filesystem transaction. A crash can leave
        // the old directory hidden, but the visible VM always has a complete, matching state.
        if (syscall(SYS_renameat2, AT_FDCWD, staging.c_str(), AT_FDCWD, paths.directory.c_str(), RENAME_EXCHANGE) != 0)
            throw std::runtime_error("The filesystem could not atomically exchange the restored VM state.");
        fs::remove_all(staging);
    } catch (...) { fs::remove_all(staging); throw; }
}
void MachineOperations::removeSnapshot(const std::string &id, const std::string &snapshotId)
{
    MachineLock lock(id);
    fs::remove_all(snapshotPath(id, snapshotId));
}
}
