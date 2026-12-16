// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <filesystem>
#include <string>
#include <sys/types.h>

namespace VxM {
uid_t invokingUserId();
std::string invokingUserName();
std::filesystem::path userHomeDirectory();
std::filesystem::path runtimeRoot();
bool validMachineId(const std::string &id);

struct MachinePaths {
    std::filesystem::path directory;
    std::filesystem::path disk;
    std::filesystem::path installationImage;
    std::filesystem::path firmwareVariables;
    std::filesystem::path tpmState;
    std::filesystem::path runtime;
    std::filesystem::path tpmSocket;
    std::filesystem::path lock;
    std::filesystem::path state;
    std::filesystem::path lookingGlass;
    std::filesystem::path qmpSocket;
    std::filesystem::path spiceSocket;
    std::filesystem::path log;

    static MachinePaths forMachine(const std::string &id, const std::string &iso = {});
};
}
