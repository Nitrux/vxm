// SPDX-License-Identifier: BSD-3-Clause
// Copyright 2026 Nitrux Latinoamericana S.C. <hello@nxos.org>

#ifndef PROFILEMANAGER_H
#define PROFILEMANAGER_H

#include <string>
#include <filesystem>
#include <cstdint>
#include <vector>

namespace VxM
{

struct PortForward {
    std::string protocol = "tcp";
    uint16_t hostPort = 0;
    uint16_t guestPort = 0;
};

struct Profile
{
    std::string id;
    std::string name;
    std::string logo;
    std::string architecture = "x86_64";
    std::string installationImage;
    std::string secureBoot = "disabled";
    std::string firmwareCode, firmwareTemplate;
    std::string graphicsMode = "standard";
    std::string displayDevice = "virtio";
    std::string diskDevice = "sata";
    std::string networkDevice = "e1000e";
    std::string diskIoMode = "threads";
    std::string diskCacheMode = "writeback";
    std::string tapName;
    uint64_t diskSizeGb = 64;
    std::string networkMode = "user";
    std::string bridgeName;
    std::vector<PortForward> portForwards;
    std::string sharedDirectory;
    bool clipboardEnabled = true;
    bool fileTransferEnabled = true;
    bool usbRedirection = false;
    bool acceleratedGraphics = false;
    std::string renderNode = "/dev/dri/renderD128";
    std::vector<std::string> additionalDisks;
    std::string selectedGpuPci;   // The manually selected GPU
    std::string macAddress;       // Persistent MAC address for VM
    bool overrideCpu = false;
    int cpuCores = 0;
    bool overrideRam = false;
    uint64_t ramSize = 0;         // Explicit guest memory in GiB
    uint64_t maxRam = 16;         // Maximum RAM cap in GB (default: 16)

    // Looking Glass (IVSHMEM) settings
    bool lookingGlassEnabled = false;  // Enable Looking Glass shared memory

    // DDC/CI monitor switching
    bool ddcEnabled = false;           // Enable DDC/CI monitor switching
    std::string ddcMonitor;            // Monitor identifier (e.g., "DP-1", "HDMI-1")
    uint8_t ddcHostInput = 0x0F;       // Input source for host OS (default: DP-1)
    uint8_t ddcGuestInput = 0x11;      // Input source for guest OS (default: HDMI-1)
};

class ProfileManager
{
public:
    explicit ProfileManager(const std::string &machineId = {});
    static void copyLogo(Profile &profile, const std::filesystem::path &destination);
    static Profile createMachine(const Profile &request, const std::filesystem::path &sourceDisk = {});
    static std::vector<Profile> listMachines();
    static Profile readBundle(const std::filesystem::path &directory);
    static void writeRecord(const Profile &profile, const std::filesystem::path &path);
    static void validateResources(const Profile &profile);

    /**
     * @brief Loads the profile from disk. Returns default if none exists.
     */
    Profile loadProfile() const;

    /**
     * @brief Saves the current profile to disk.
     */
    void saveProfile(const Profile &profile);

    /**
     * @brief Sets the GPU preference by string (PCI ID or Name).
     * Validates against actual hardware before saving.
     */
    bool selectGpu(const std::string &gpuQuery);
private:
    std::filesystem::path m_configPath;
    std::string m_machineId;
};

} // namespace VxM

#endif // PROFILEMANAGER_H
