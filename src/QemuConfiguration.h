// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include "ProfileManager.h"
#include "HardwareDetection.h"
#include "MachinePaths.h"

namespace VxM {
std::string qemuOptionValue(const std::string &value);
std::vector<std::string> qmpArguments(const MachinePaths &paths);
std::vector<std::string> standardQemuArguments(const Profile &profile, const MachinePaths &paths,
    const CpuInfo &cpu, uint64_t memoryGiB, const std::filesystem::path &firmwareCode,
    bool tpm, const std::filesystem::path &driverIso = {});
}
