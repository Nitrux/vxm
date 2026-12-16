// SPDX-License-Identifier: BSD-3-Clause
#include "LaunchLog.h"
#include <fcntl.h>
#include <unistd.h>
#include <ctime>
#include <iostream>
#include <stdexcept>

namespace VxM {
void redirectLaunchLog(const std::filesystem::path &path)
{
    if (std::filesystem::exists(path))
        std::filesystem::rename(path, path.string() + ".old");
    const int file = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (file < 0)
        throw std::runtime_error("Could not create launch log: " + path.string());
    std::cout.flush();
    std::cerr.flush();
    if (dup2(file, STDOUT_FILENO) < 0 || dup2(file, STDERR_FILENO) < 0) {
        close(file);
        throw std::runtime_error("Could not redirect launch output.");
    }
    close(file);
    std::cout << std::unitbuf;
    const auto now = std::time(nullptr);
    char timestamp[64] {};
    std::strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%S%z", std::localtime(&now));
    std::cout << "[VxM] Launch " << timestamp << '\n';
}
}
