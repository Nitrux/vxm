// SPDX-License-Identifier: BSD-3-Clause
// Copyright 2026 Nitrux Latinoamericana S.C. <hello@nxos.org>

#ifndef CONFIG_H
#define CONFIG_H

#include "backend/paths/MachinePaths.h"

#include <string>
#include <filesystem>

namespace VxM
{

namespace Config
{
    // Paths
    const std::string HomeDir = userHomeDirectory().string();
    const std::filesystem::path VxmDir = std::filesystem::path(HomeDir) / "VxM";
    const std::filesystem::path ImageDir = VxmDir / "images";
    const std::filesystem::path IsoDir = VxmDir / "iso";
    const std::filesystem::path RomsDir = VxmDir / "roms";

    // Files
    const std::filesystem::path GuestImage = ImageDir / "guest.img";
    const std::filesystem::path GuestIso = IsoDir / "guest_install.iso";
    const std::filesystem::path VirtioIso = IsoDir / "virtio_drivers.iso";

    // Selected by the architecture-aware launch requirements.
    inline std::filesystem::path OvmfCodePath;
    inline std::filesystem::path OvmfVarsTemplatePath;
    const std::filesystem::path OvmfVarsPath = VxmDir / "OVMF_VARS.fd";

    // VM Defaults
    const std::string VmName = "VxM_Guest_Instance";
    const uint64_t DiskSizeGb = 64;

    // Network configuration
    const std::string NetworkBackend = "user"; // SLIRP user networking

    // ISO Download URLs
    const std::string VirtioDriversUrl = "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso";

    // TPM configuration
    const std::filesystem::path TpmStateDir = VxmDir / "tpm";

    // Audio backend
    const std::string AudioBackend = "pa"; // PulseAudio (works with PipeWire)

    // Looking Glass (IVSHMEM) configuration
    const uint64_t LookingGlassShmSizeMb = 128; // 128MB for up to 4K resolution

    // DDC/CI monitor input switching
    // Common VCP code for input source is 0x60
    // Input values vary by monitor, but common ones are:
    // 0x0F = DisplayPort-1, 0x10 = DisplayPort-2, 0x11 = HDMI-1, 0x12 = HDMI-2
    const uint8_t DdcInputSourceVcp = 0x60;


} // namespace Config

} // namespace VxM

#endif // CONFIG_H
