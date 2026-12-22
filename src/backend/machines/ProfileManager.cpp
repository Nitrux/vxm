// SPDX-License-Identifier: BSD-3-Clause
// Copyright 2026 Nitrux Latinoamericana S.C. <hello@nxos.org>

#include "ProfileManager.h"
#include "backend/hardware/HardwareDetection.h"
#include "backend/paths/MachinePaths.h"
#include "backend/storage/ImageTool.h"
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <set>
#include <QSaveFile>
#include <QUuid>
#include <limits>
#include <stdexcept>
#include <fstream>
#include <iostream>
#include <sstream>
#include <algorithm>
#include <unistd.h>
#include <pwd.h>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <sys/stat.h>

namespace VxM
{

// Helper: Get the effective user's home directory (works with sudo)
static std::string getEffectiveHomeDir()
{
    // If running as root, check if we were invoked via sudo
    if (geteuid() == 0) {
        const char* sudoUser = std::getenv("SUDO_USER");
        if (sudoUser && sudoUser[0] != '\0') {
            // Get the original user's home directory from /etc/passwd
            struct passwd* pw = getpwnam(sudoUser);
            if (pw && pw->pw_dir) {
                return std::string(pw->pw_dir);
            }
        }
    }

    // Try HOME environment variable
    const char* home = std::getenv("HOME");
    if (home && home[0] != '\0') {
        // Validate that HOME is not /root when we have a SUDO_USER
        const char* sudoUser = std::getenv("SUDO_USER");
        if (sudoUser && std::string(home) == "/root") {
            // HOME is /root but we have SUDO_USER - this is wrong
            // Fall through to getpwuid fallback
        } else {
            return std::string(home);
        }
    }

    // Fallback: get home from current UID
    uid_t uid = getuid();
    struct passwd* pw = getpwuid(uid);
    if (pw && pw->pw_dir) {
        return std::string(pw->pw_dir);
    }

    // Last resort
    return "/tmp";
}

// Helper: Trim leading and trailing whitespace
static std::string trim(const std::string& str)
{
    size_t start = str.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) {
        return "";
    }
    size_t end = str.find_last_not_of(" \t\r\n");
    return str.substr(start, end - start + 1);
}

// Helper: Parse boolean from string (accepts: true/false, 1/0, yes/no, on/off)
static bool parseBool(const std::string& value)
{
    std::string lower = value;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    return lower == "true" || lower == "1" || lower == "yes" || lower == "on";
}

namespace {
QJsonObject profileJson(const Profile &p)
{
    QJsonObject object {
        {"schemaVersion", 1},
        {"secureBoot", QString::fromStdString(p.secureBoot)},
        {"firmwareCode", QString::fromStdString(p.firmwareCode)},
        {"firmwareTemplate", QString::fromStdString(p.firmwareTemplate)},
        {"architecture", QString::fromStdString(p.architecture)},
        {"id", QString::fromStdString(p.id)},
        {"name", QString::fromStdString(p.name)},
        {"logo", QString::fromStdString(p.logo)},
        {"installationImage", QString::fromStdString(p.installationImage)},
        {"configurationMode", p.overrideCpu ? "custom" : "automatic"},
        {"graphicsMode", QString::fromStdString(p.graphicsMode)},
        {"displayDevice", QString::fromStdString(p.displayDevice)},
        {"diskDevice", QString::fromStdString(p.diskDevice)},
        {"networkDevice", QString::fromStdString(p.networkDevice)},
        {"diskIoMode", QString::fromStdString(p.diskIoMode)},
        {"diskCacheMode", QString::fromStdString(p.diskCacheMode)},
        {"tapName", QString::fromStdString(p.tapName)},
        {"diskSizeGiB", static_cast<qint64>(p.diskSizeGb)},
        {"maxMemoryGiB", static_cast<qint64>(p.maxRam)},
        {"gpuPci", QString::fromStdString(p.selectedGpuPci)},
        {"macAddress", QString::fromStdString(p.macAddress)},
        {"lookingGlassEnabled", p.lookingGlassEnabled},
        {"ddc", QJsonObject {
            {"enabled", p.ddcEnabled}, {"monitor", QString::fromStdString(p.ddcMonitor)},
            {"hostInput", p.ddcHostInput}, {"guestInput", p.ddcGuestInput}
        }}
    };
    QJsonArray forwards, disks;
    for (const auto &forward : p.portForwards)
        forwards.append(QJsonObject {{"protocol", QString::fromStdString(forward.protocol)},
            {"hostPort", forward.hostPort}, {"guestPort", forward.guestPort}});
    for (const auto &disk : p.additionalDisks) disks.append(QString::fromStdString(disk));
    object.insert("networkMode", QString::fromStdString(p.networkMode));
    object.insert("bridgeName", QString::fromStdString(p.bridgeName));
    object.insert("portForwards", forwards);
    object.insert("sharedDirectory", QString::fromStdString(p.sharedDirectory));
    object.insert("clipboardEnabled", p.clipboardEnabled);
    object.insert("fileTransferEnabled", p.fileTransferEnabled);
    object.insert("usbRedirection", p.usbRedirection);
    object.insert("acceleratedGraphics", p.acceleratedGraphics);
    object.insert("renderNode", QString::fromStdString(p.renderNode));
    object.insert("additionalDisks", disks);
    if (p.overrideCpu) {
        object.insert("cpuCores", p.cpuCores);
        object.insert("memoryGiB", static_cast<qint64>(p.ramSize));
    }
    return object;
}

void validateRecord(const Profile &p)
{
    if (!validMachineId(p.id) || trim(p.name).empty() || p.name.find('\0') != std::string::npos
        || (!p.logo.empty() && !std::filesystem::path(p.logo).is_absolute())
        || (!p.installationImage.empty() && !std::filesystem::path(p.installationImage).is_absolute())
        || p.diskSizeGb == 0 || p.diskSizeGb > static_cast<uint64_t>(std::numeric_limits<qint64>::max()) / (1ULL << 30)
        || (p.secureBoot != "disabled" && p.secureBoot != "enabled" && p.secureBoot != "preserve")
        || (p.firmwareCode.empty() != p.firmwareTemplate.empty())
        || (!p.firmwareCode.empty() && !std::filesystem::path(p.firmwareCode).is_absolute())
        || (!p.firmwareTemplate.empty() && !std::filesystem::path(p.firmwareTemplate).is_absolute())
        || (p.architecture != "x86_64" && p.architecture != "aarch64")
        || (p.architecture != "x86_64" && (p.graphicsMode != "standard" || p.displayDevice != "virtio" || p.diskDevice == "sata"))
        || (p.graphicsMode != "standard" && p.graphicsMode != "passthrough")
        || (p.displayDevice != "virtio" && p.displayDevice != "qxl" && p.displayDevice != "vga")
        || (p.diskDevice != "sata" && p.diskDevice != "virtio" && p.diskDevice != "nvme")
        || (p.networkDevice != "e1000e" && p.networkDevice != "virtio")
        || (p.diskIoMode != "threads" && p.diskIoMode != "io_uring")
        || (p.diskCacheMode != "writeback" && p.diskCacheMode != "none")
        || p.overrideCpu != p.overrideRam
        || (p.overrideCpu && (p.cpuCores < 1 || p.ramSize < 4
            || p.ramSize > static_cast<uint64_t>(std::numeric_limits<qint64>::max()) / (1ULL << 30)))
        || p.maxRam < 4 || p.maxRam > 256)
        throw std::runtime_error("Invalid virtual machine configuration.");
    const auto safe = [](const std::string &value) {
        return !value.empty() && value.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.:") == std::string::npos;
    };
    if ((p.networkMode != "user" && p.networkMode != "bridge" && p.networkMode != "tap" && p.networkMode != "none")
        || (p.networkMode == "bridge" && !safe(p.bridgeName))
        || (p.networkMode == "tap" && (p.networkDevice != "virtio" || !safe(p.tapName) || p.tapName.find(':') != std::string::npos || p.tapName.size() > 15))
        || (!p.sharedDirectory.empty() && !std::filesystem::path(p.sharedDirectory).is_absolute())
        || (p.acceleratedGraphics && (p.displayDevice != "virtio" || p.graphicsMode != "standard"
            || !std::filesystem::path(p.renderNode).is_absolute())))
        throw std::runtime_error("Invalid network, shared folder or graphics configuration.");
    std::set<std::pair<std::string, uint16_t>> ports;
    for (const auto &forward : p.portForwards) {
        if ((forward.protocol != "tcp" && forward.protocol != "udp") || !forward.hostPort || !forward.guestPort
            || !ports.insert({forward.protocol, forward.hostPort}).second)
            throw std::runtime_error("Port forwards require unique TCP/UDP host ports and nonzero guest ports.");
    }
    std::set<std::string> disks;
    for (const auto &disk : p.additionalDisks) {
        if (!safe(disk) || disk == "." || disk == ".." || disk == "guest.img"
            || disk.rfind("disk-", 0) != 0 || !disk.ends_with(".img") || !disks.insert(disk).second)
            throw std::runtime_error("Invalid additional disk filename.");
    }
}

void writeJson(const Profile &p, const std::filesystem::path &path)
{
    validateRecord(p);
    QSaveFile file(QString::fromStdString(path.string()));
    const QByteArray bytes = QJsonDocument(profileJson(p)).toJson();
    if (!file.open(QIODevice::WriteOnly) || !file.setPermissions(QFile::ReadOwner | QFile::WriteOwner))
        throw std::runtime_error("Could not open virtual machine configuration for saving: " + path.string());
    // Privileged startup can save a MAC address; keep the profile readable by its owner.
    struct stat directory {};
    if (geteuid() == 0 && (stat(path.parent_path().c_str(), &directory) != 0
        || fchown(file.handle(), directory.st_uid, directory.st_gid) != 0))
        throw std::runtime_error("Could not preserve virtual machine configuration ownership.");
    if (file.write(bytes) != bytes.size() || !file.commit())
        throw std::runtime_error("Could not save virtual machine configuration: " + path.string());
}
}

ProfileManager::ProfileManager(const std::string &machineId)
    : m_machineId(machineId)
{
    if (machineId.empty()) {
        m_configPath = std::filesystem::path(getEffectiveHomeDir()) / ".config" / "vxm" / "vxm.conf";
    } else {
        m_configPath = MachinePaths::forMachine(machineId).directory / "config.json";
    }
}

void ProfileManager::validateResources(const Profile &p)
{
    if (!p.overrideCpu && !p.overrideRam)
        return;
    HardwareDetection hardware;
    const auto cpu = hardware.detectCpuTopology();
    const long threads = sysconf(_SC_NPROCESSORS_ONLN);
    if (p.cpuCores < 1 || threads < 1 || cpu.threadsPerCore < 1
        || static_cast<uint64_t>(p.cpuCores) * cpu.threadsPerCore > static_cast<uint64_t>(threads))
        throw std::runtime_error("The requested CPU cores exceed the host's available cores.");
    std::ifstream memory("/proc/meminfo");
    std::string key, rest;
    uint64_t totalKiB = 0;
    while (memory >> key) {
        if (key == "MemTotal:") {
            memory >> totalKiB;
            break;
        }
        std::getline(memory, rest);
    }
    const uint64_t totalGiB = totalKiB / (1024 * 1024);
    if (p.ramSize < 4 || totalGiB <= 2 || p.ramSize > totalGiB - 2)
        throw std::runtime_error("Guest memory must be at least 4 GiB and leave at least 2 GiB for the host.");
}

void ProfileManager::copyLogo(Profile &profile, const std::filesystem::path &destination)
{
    const std::filesystem::path source(profile.logo);
    if (source.empty())
        return;
    std::error_code error;
    if (!std::filesystem::is_regular_file(source, error)) {
        profile.logo.clear();
        return;
    }
    if (source.parent_path() == destination)
        return;
    const auto filename = "logo-" + QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString() + source.extension().string();
    std::filesystem::copy_file(source, destination / filename);
    profile.logo = (MachinePaths::forMachine(profile.id).directory / filename).string();
}

Profile ProfileManager::createMachine(const Profile &request, const std::filesystem::path &sourceDisk)
{
    Profile p = request;
    p.id = QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
    p.name = trim(p.name);
    const QFileInfo iso(QString::fromStdString(p.installationImage));
    if (sourceDisk.empty() && (!iso.isFile() || !iso.isReadable()))
        throw std::runtime_error("Select a readable installation image file.");
    p.installationImage = iso.isFile() ? iso.canonicalFilePath().toStdString() : std::string();
    QString sourceFormat;
    if (!sourceDisk.empty()) {
        if (!std::filesystem::is_regular_file(sourceDisk)) throw std::runtime_error("Select a disk image file.");
        const auto info = QJsonDocument::fromJson(imageTool({"info", "--output=json", QString::fromStdString(sourceDisk.string())})).object();
        sourceFormat = info.value("format").toString();
        const auto bytes = info.value("virtual-size").toInteger();
        if ((sourceFormat != "raw" && sourceFormat != "qcow2") || bytes <= 0
            || info.contains("backing-filename") || info.value("encrypted").toBool())
            throw std::runtime_error("Import requires a standalone, unencrypted raw or qcow2 image.");
        p.diskSizeGb = static_cast<uint64_t>((bytes - 1) / (1LL << 30) + 1);
    }
    p.macAddress = HardwareDetection().generateMacAddress();
    validateRecord(p);
    validateResources(p);

    const auto directory = MachinePaths::forMachine(p.id).directory;
    std::filesystem::create_directories(directory.parent_path());
    const auto staging = directory.parent_path() / (".creating-" + p.id);
    if (!std::filesystem::create_directory(staging))
        throw std::runtime_error("Could not create virtual machine directory.");
    try {
        std::filesystem::permissions(staging, std::filesystem::perms::owner_all);
        std::filesystem::create_directory(staging / "tpm");
        QFile disk(QString::fromStdString((staging / "guest.img").string()));
        if (!disk.open(QIODevice::WriteOnly | QIODevice::NewOnly)
            || !disk.setPermissions(QFile::ReadOwner | QFile::WriteOwner)
            || !disk.resize(static_cast<qint64>(p.diskSizeGb * (1ULL << 30))))
            throw std::runtime_error("Could not create virtual machine disk.");
        disk.close();
        if (!sourceDisk.empty()) {
            std::filesystem::remove(staging / "guest.img");
            imageTool({"convert", "-f", sourceFormat, "-O", "raw", QString::fromStdString(sourceDisk.string()),
                QString::fromStdString((staging / "guest.img").string())});
            // Round the disk capacity up to the GiB stored in the profile.
            std::filesystem::resize_file(staging / "guest.img", p.diskSizeGb * (1ULL << 30));
            std::filesystem::permissions(staging / "guest.img", std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
        }
        // UEFI variables are copied from the matching host firmware by init/start.
        copyLogo(p, staging);
        writeJson(p, staging / "config.json");
        std::filesystem::rename(staging, directory);
    } catch (...) {
        std::filesystem::remove_all(staging);
        throw;
    }
    return p;
}

void ProfileManager::writeRecord(const Profile &profile, const std::filesystem::path &path)
{
    writeJson(profile, path);
}

Profile ProfileManager::readBundle(const std::filesystem::path &directory)
{
    QFile file(QString::fromStdString((directory / "config.json").string()));
    if (!file.open(QIODevice::ReadOnly)) throw std::runtime_error("The VM bundle has no readable configuration.");
    const auto id = QJsonDocument::fromJson(file.readAll()).object().value("id").toString().toStdString();
    ProfileManager manager(id);
    if (!validMachineId(id)) throw std::runtime_error("Invalid VM bundle UUID.");
    manager.m_configPath = directory / "config.json";
    return manager.loadProfile();
}

std::vector<Profile> ProfileManager::listMachines()
{
    std::vector<Profile> result;
    const auto directory = userHomeDirectory() / "VxM" / "machines";
    if (!std::filesystem::exists(directory))
        return result;
    for (const auto &entry : std::filesystem::directory_iterator(directory)) {
        const auto id = entry.path().filename().string();
        if (!entry.is_symlink() && entry.is_directory() && validMachineId(id))
            result.push_back(ProfileManager(id).loadProfile());
    }
    std::sort(result.begin(), result.end(), [](const Profile &a, const Profile &b) {
        return a.name == b.name ? a.id < b.id : a.name < b.name;
    });
    return result;
}

Profile ProfileManager::loadProfile() const
{
    Profile p;
    p.secureBoot = "preserve";
    if (!m_machineId.empty()) {
        if (std::filesystem::is_symlink(m_configPath.parent_path()) || std::filesystem::is_symlink(m_configPath))
            throw std::runtime_error("A virtual machine configuration cannot be a symbolic link.");
        QFile file(QString::fromStdString(m_configPath.string()));
        if (!file.open(QIODevice::ReadOnly))
            throw std::runtime_error("Could not load virtual machine: " + m_machineId);
        QJsonParseError error;
        const auto document = QJsonDocument::fromJson(file.readAll(), &error);
        const auto object = document.object();
        if (error.error != QJsonParseError::NoError || !document.isObject()
            || object.value("schemaVersion").toInt() != 1
            || object.value("id").toString().toStdString() != m_machineId)
            throw std::runtime_error("Invalid virtual machine configuration: " + m_machineId);
        p.id = m_machineId;
        p.secureBoot = object.value("secureBoot").toString("preserve").toStdString();
        p.firmwareCode = object.value("firmwareCode").toString().toStdString();
        p.firmwareTemplate = object.value("firmwareTemplate").toString().toStdString();
        p.architecture = object.value("architecture").toString("x86_64").toStdString();
        p.name = object.value("name").toString().toStdString();
        p.logo = object.value("logo").toString().toStdString();
        p.installationImage = object.value("installationImage").toString().toStdString();
        const auto mode = object.value("configurationMode").toString();
        if (mode != "automatic" && mode != "custom")
            throw std::runtime_error("Invalid configuration mode: " + m_machineId);
        p.overrideCpu = p.overrideRam = mode == "custom";
        p.cpuCores = object.value("cpuCores").toInt();
        p.ramSize = object.value("memoryGiB").toInteger();
        p.diskSizeGb = object.value("diskSizeGiB").toInteger();
        p.maxRam = object.value("maxMemoryGiB").toInteger();
        p.graphicsMode = object.value("graphicsMode").toString().toStdString();
        p.displayDevice = object.value("displayDevice").toString("virtio").toStdString();
        p.diskDevice = object.value("diskDevice").toString("sata").toStdString();
        p.networkDevice = object.value("networkDevice").toString("e1000e").toStdString();
        p.diskIoMode = object.value("diskIoMode").toString("threads").toStdString();
        p.diskCacheMode = object.value("diskCacheMode").toString("writeback").toStdString();
        p.tapName = object.value("tapName").toString().toStdString();
        p.networkMode = object.value("networkMode").toString("user").toStdString();
        p.bridgeName = object.value("bridgeName").toString().toStdString();
        for (const auto &entry : object.value("portForwards").toArray()) {
            const auto forward = entry.toObject();
            const int host = forward.value("hostPort").toInt(), guest = forward.value("guestPort").toInt();
            if (host < 1 || host > 65535 || guest < 1 || guest > 65535)
                throw std::runtime_error("Invalid forwarded port.");
            p.portForwards.push_back({forward.value("protocol").toString().toStdString(),
                static_cast<uint16_t>(host), static_cast<uint16_t>(guest)});
        }
        p.sharedDirectory = object.value("sharedDirectory").toString().toStdString();
        p.clipboardEnabled = object.value("clipboardEnabled").toBool(true);
        p.fileTransferEnabled = object.value("fileTransferEnabled").toBool(true);
        p.usbRedirection = object.value("usbRedirection").toBool();
        p.acceleratedGraphics = object.value("acceleratedGraphics").toBool();
        p.renderNode = object.value("renderNode").toString("/dev/dri/renderD128").toStdString();
        for (const auto &entry : object.value("additionalDisks").toArray())
            p.additionalDisks.push_back(entry.toString().toStdString());
        p.selectedGpuPci = object.value("gpuPci").toString().toStdString();
        p.macAddress = object.value("macAddress").toString().toStdString();
        p.lookingGlassEnabled = object.value("lookingGlassEnabled").toBool();
        const auto ddc = object.value("ddc").toObject();
        p.ddcEnabled = ddc.value("enabled").toBool();
        p.ddcMonitor = ddc.value("monitor").toString().toStdString();
        const auto hostInput = ddc.value("hostInput").toInt(-1);
        const auto guestInput = ddc.value("guestInput").toInt(-1);
        if (hostInput < 0 || hostInput > 255 || guestInput < 0 || guestInput > 255)
            throw std::runtime_error("Invalid monitor configuration: " + m_machineId);
        p.ddcHostInput = static_cast<uint8_t>(hostInput);
        p.ddcGuestInput = static_cast<uint8_t>(guestInput);
        validateRecord(p);
        return p;
    }
    p.graphicsMode = "passthrough"; // Preserve the original VM's launch mode.
    if (!std::filesystem::exists(m_configPath)) {
        return p;
    }

    std::ifstream file(m_configPath);
    if (!file) {
        std::cerr << "[Warning] Failed to open profile: " << m_configPath << std::endl;
        return p;
    }

    std::string line;
    while (std::getline(file, line)) {
        // Trim whitespace and \r from line
        line = trim(line);

        // Skip blank lines and comments
        if (line.empty() || line[0] == '#' || line[0] == ';') {
            continue;
        }

        // Parse key=value
        size_t eqPos = line.find('=');
        if (eqPos == std::string::npos) {
            continue;
        }

        std::string key = trim(line.substr(0, eqPos));
        std::string value = trim(line.substr(eqPos + 1));

        // Strip inline comments from value (e.g., "gpu=01:00.0 # my GPU")
        size_t commentPos = value.find('#');
        if (commentPos != std::string::npos) {
            value = trim(value.substr(0, commentPos));
        }

        if (key == "graphics") {
            if (value != "standard" && value != "passthrough")
                throw std::runtime_error("Invalid graphics mode.");
            p.graphicsMode = value;
        } else if (key == "display_device") {
            if (value != "virtio" && value != "qxl" && value != "vga")
                throw std::runtime_error("Invalid display device.");
            p.displayDevice = value;
        } else if (key == "disk_device") {
            if (value != "sata" && value != "virtio" && value != "nvme")
                throw std::runtime_error("Invalid disk device.");
            p.diskDevice = value;
        } else if (key == "network_device") {
            if (value != "e1000e" && value != "virtio")
                throw std::runtime_error("Invalid network device.");
            p.networkDevice = value;
        } else if (key == "gpu") {
            p.selectedGpuPci = value;
        } else if (key == "mac") {
            p.macAddress = value;
        } else if (key == "max_ram") {
            try {
                uint64_t ram = std::stoull(value);
                // Clamp to sane range: 4GB minimum, 256GB maximum
                if (ram < 4) ram = 4;
                if (ram > 256) ram = 256;
                p.maxRam = ram;
            } catch (...) {
                p.maxRam = 16; // Default on parse error
            }
        } else if (key == "looking_glass") {
            p.lookingGlassEnabled = parseBool(value);
        } else if (key == "ddc_enabled") {
            p.ddcEnabled = parseBool(value);
        } else if (key == "ddc_monitor") {
            p.ddcMonitor = value;
        } else if (key == "ddc_host_input") {
            try {
                p.ddcHostInput = static_cast<uint8_t>(std::stoul(value, nullptr, 0));
            } catch (...) {}
        } else if (key == "ddc_guest_input") {
            try {
                p.ddcGuestInput = static_cast<uint8_t>(std::stoul(value, nullptr, 0));
            } catch (...) {}
        }
    }
    return p;
}

void ProfileManager::saveProfile(const Profile &profile)
{
    if (!m_machineId.empty()) {
        if (profile.id != m_machineId)
            throw std::runtime_error("A virtual machine UUID cannot be changed.");
        writeJson(profile, m_configPath);
        return;
    }
    if (m_configPath.empty()) {
        std::cerr << "[Error] Config path is empty. Cannot save profile." << std::endl;
        return;
    }

    // Create parent directory if needed
    if (!std::filesystem::exists(m_configPath.parent_path())) {
        try {
            std::filesystem::create_directories(m_configPath.parent_path());
        } catch (const std::filesystem::filesystem_error& e) {
            std::cerr << "[Error] Failed to create config directory: " << e.what() << std::endl;
            return;
        }
    }

    // Use mkstemp() for secure temporary file creation
    // This prevents TOCTOU race conditions and symlink attacks
    std::string tempTemplate = m_configPath.parent_path().string() + "/vxm.conf.XXXXXX";
    std::vector<char> tempPath(tempTemplate.begin(), tempTemplate.end());
    tempPath.push_back('\0');

    int fd = mkstemp(tempPath.data());
    if (fd < 0) {
        std::cerr << "[Error] Failed to create temporary file: " << strerror(errno) << std::endl;
        return;
    }

    // Convert fd to ofstream - we need to close the fd and reopen with ofstream
    // since there's no standard way to create an ofstream from an fd
    std::string tempPathStr(tempPath.data());
    close(fd);

    std::ofstream file(tempPathStr);
    if (!file) {
        std::cerr << "[Error] Failed to open temp file for writing: " << tempPathStr << std::endl;
        std::filesystem::remove(tempPathStr);
        return;
    }

    // Write profile with comments
    file << "# VxM Configuration File\n";
    file << "# This file is automatically generated by VxM\n";
    file << "\n";

    file << "graphics=" << profile.graphicsMode << "\n";
    file << "display_device=" << profile.displayDevice << "\n";
    file << "disk_device=" << profile.diskDevice << "\n";
    file << "network_device=" << profile.networkDevice << "\n";
    if (!profile.selectedGpuPci.empty()) {
        file << "gpu=" << profile.selectedGpuPci << "\n";
    }
    if (!profile.macAddress.empty()) {
        file << "mac=" << profile.macAddress << "\n";
    }
    if (profile.maxRam != 16) { // Only save if non-default
        file << "max_ram=" << profile.maxRam << "\n";
    }
    if (profile.lookingGlassEnabled) {
        file << "looking_glass=true\n";
    }
    if (profile.ddcEnabled) {
        file << "ddc_enabled=true\n";
        if (!profile.ddcMonitor.empty()) {
            file << "ddc_monitor=" << profile.ddcMonitor << "\n";
        }
        // Write hex values with explicit formatting
        {
            std::ostringstream oss;
            oss << "ddc_host_input=0x" << std::hex << static_cast<int>(profile.ddcHostInput);
            file << oss.str() << "\n";
        }
        {
            std::ostringstream oss;
            oss << "ddc_guest_input=0x" << std::hex << static_cast<int>(profile.ddcGuestInput);
            file << oss.str() << "\n";
        }
    }

    file.flush();
    if (!file.good()) {
        std::cerr << "[Error] Failed to write profile to " << tempPathStr << std::endl;
        file.close();
        std::filesystem::remove(tempPathStr);
        return;
    }
    file.close();

    // Atomic rename to final path
    try {
        std::filesystem::rename(tempPathStr, m_configPath);
    } catch (const std::filesystem::filesystem_error& e) {
        std::cerr << "[Error] Failed to save profile: " << e.what() << std::endl;
        std::filesystem::remove(tempPathStr); // Clean up temp file
        return;
    }

    std::cout << "[VxM] Profile saved to " << m_configPath << std::endl;
}

bool ProfileManager::selectGpu(const std::string &gpuQuery)
{
    HardwareDetection hw;
    auto gpu = hw.findGpuByString(gpuQuery);

    if (!gpu) {
        std::cerr << "[Error] GPU not found matching: " << gpuQuery << std::endl;
        return false;
    }

    if (gpu->isBootVga) {
        std::cout << "[Warning] You are selecting the GPU currently driving the host display.\n"
                  << "          VxM will kill the display session when started." << std::endl;
    }

    Profile p = loadProfile();
    p.selectedGpuPci = gpu->pciAddress; // pciAddress is always canonical BDF from HardwareDetection
    saveProfile(p);

    std::cout << "[VxM] Selected GPU: " << gpu->pciAddress << std::endl;
    return true;
}

} // namespace VxM
