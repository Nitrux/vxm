// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include "backend/machines/ProfileManager.h"
#include <cstdlib>
#include <filesystem>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
#include <sys/utsname.h>
#include <unistd.h>

namespace VxM {
inline std::string hostArchitecture()
{
    struct utsname host {};
    if (uname(&host) != 0) return {};
    const std::string name(host.machine);
    return name == "arm64" ? "aarch64" : name == "amd64" ? "x86_64" : name;
}
inline bool usesKvm(const Profile &profile)
{
    return profile.architecture == hostArchitecture() && access("/dev/kvm", R_OK | W_OK) == 0;
}
inline std::string qemuExecutable(const Profile &profile)
{
    return "qemu-system-" + profile.architecture;
}
inline std::string findExecutable(const std::string &name)
{
    const char *path = std::getenv("PATH");
    std::istringstream directories(path ? path : "");
    std::string directory;
    while (std::getline(directories, directory, ':')) {
        const auto candidate = std::filesystem::path(directory.empty() ? "." : directory) / name;
        std::error_code error;
        if (std::filesystem::is_regular_file(candidate, error) && access(candidate.c_str(), X_OK) == 0)
            return std::filesystem::absolute(candidate).string();
    }
    return {};
}
using FirmwarePair = std::pair<std::filesystem::path, std::filesystem::path>;
inline std::vector<FirmwarePair> firmwareCandidates(const std::string &architecture)
{
    if (architecture == "aarch64") return {
        {"/usr/share/AAVMF/AAVMF_CODE.fd", "/usr/share/AAVMF/AAVMF_VARS.fd"},
        {"/usr/share/edk2/aarch64/QEMU_CODE.fd", "/usr/share/edk2/aarch64/QEMU_VARS.fd"}
    };
    return {
        {"/usr/share/OVMF/OVMF_CODE_4M.secboot.fd", "/usr/share/OVMF/OVMF_VARS_4M.secboot.fd"},
        {"/usr/share/OVMF/OVMF_CODE.secboot.fd", "/usr/share/OVMF/OVMF_VARS.secboot.fd"},
        {"/usr/share/OVMF/OVMF_CODE_4M.ms.fd", "/usr/share/OVMF/OVMF_VARS_4M.ms.fd"},
        {"/usr/share/OVMF/OVMF_CODE.ms.fd", "/usr/share/OVMF/OVMF_VARS.ms.fd"},
        {"/usr/share/ovmf/x64/OVMF_CODE.secboot.fd", "/usr/share/ovmf/x64/OVMF_VARS.secboot.fd"},
        {"/usr/share/ovmf/OVMF_CODE_4M.secboot.fd", "/usr/share/ovmf/OVMF_VARS_4M.secboot.fd"},
        {"/usr/share/ovmf/OVMF_CODE.secboot.fd", "/usr/share/ovmf/OVMF_VARS.secboot.fd"},
        {"/usr/share/ovmf/OVMF_CODE_4M.ms.fd", "/usr/share/ovmf/OVMF_VARS_4M.ms.fd"},
        {"/usr/share/ovmf/OVMF_CODE.ms.fd", "/usr/share/ovmf/OVMF_VARS.ms.fd"},
        {"/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd", "/usr/share/edk2/ovmf/OVMF_VARS.secboot.fd"},
        {"/usr/share/qemu/ovmf-x86_64-smm-ms-code.bin", "/usr/share/qemu/ovmf-x86_64-smm-ms-vars.bin"},
        {"/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"},
        {"/usr/share/ovmf/OVMF_CODE_4M.fd", "/usr/share/ovmf/OVMF_VARS_4M.fd"},
        {"/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"},
        {"/usr/share/ovmf/OVMF_CODE.fd", "/usr/share/ovmf/OVMF_VARS.fd"},
        {"/usr/share/ovmf/OVMF.fd", "/usr/share/ovmf/OVMF_VARS.fd"},
        {"/usr/share/qemu/OVMF.fd", "/usr/share/qemu/OVMF_VARS.fd"},
        {"/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"}
    };
}
struct LaunchRequirements {
    std::string executable;
    std::filesystem::path firmwareCode, firmwareVariables;
    std::vector<std::string> errors;
    std::string message() const {
        std::string result;
        for (const auto &error : errors) { if (!result.empty()) result += '\n'; result += error; }
        return result;
    }
};
inline LaunchRequirements inspectLaunch(const Profile &profile, const std::vector<FirmwarePair> &pairs)
{
    LaunchRequirements result;
    if (profile.architecture != "x86_64" && profile.architecture != "aarch64") {
        result.errors.push_back("Unsupported guest architecture.");
        return result;
    }
    if (profile.graphicsMode == "passthrough" && (profile.architecture != "x86_64" || hostArchitecture() != "x86_64"))
        result.errors.push_back("GPU passthrough requires an x86-64 guest and host.");
    result.executable = findExecutable(qemuExecutable(profile));
    if (result.executable.empty()) result.errors.push_back("QEMU executable not found: " + qemuExecutable(profile) + ". Install QEMU for the selected architecture.");
    for (const auto &[code, variables] : pairs) {
        std::error_code error;
        if (std::filesystem::is_regular_file(code, error) && access(code.c_str(), R_OK) == 0
            && std::filesystem::is_regular_file(variables, error) && access(variables.c_str(), R_OK) == 0) {
            result.firmwareCode = code; result.firmwareVariables = variables; break;
        }
    }
    if (result.firmwareCode.empty()) result.errors.push_back(profile.architecture == "aarch64"
        ? "ARM64 UEFI firmware not found. Install AAVMF (qemu-efi-aarch64)."
        : "x86-64 UEFI firmware not found. Install OVMF.");
    return result;
}
inline LaunchRequirements inspectLaunch(const Profile &profile)
{
    return inspectLaunch(profile, firmwareCandidates(profile.architecture));
}
}
