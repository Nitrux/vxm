// SPDX-License-Identifier: BSD-3-Clause
#include "MachinePaths.h"
#include <cstdlib>
#include <limits>
#include <pwd.h>
#include <stdexcept>
#include <unistd.h>
#include <sys/stat.h>

namespace VxM {
uid_t invokingUserId()
{
    if (geteuid() == 0) {
        const char *user = std::getenv("SUDO_USER");
        if (user && *user) {
            if (const auto *entry = getpwnam(user))
                return entry->pw_uid;
        }
    }
    if (geteuid() == 0) {
        const char *value = std::getenv("PKEXEC_UID");
        if (value && *value) {
            char *end = nullptr;
            const auto id = std::strtoul(value, &end, 10);
            if (end && *end == '\0' && id <= static_cast<unsigned long>(std::numeric_limits<uid_t>::max())
                && getpwuid(static_cast<uid_t>(id))) return static_cast<uid_t>(id);
        }
    }
    return getuid();
}

std::string invokingUserName()
{
    const auto *entry = getpwuid(invokingUserId());
    return entry ? entry->pw_name : std::string();
}

std::filesystem::path userHomeDirectory()
{
    if (geteuid() == 0 && (std::getenv("SUDO_USER") || std::getenv("PKEXEC_UID"))) {
        if (const auto *entry = getpwuid(invokingUserId()))
            return entry->pw_dir;
    }
    if (const char *home = std::getenv("HOME"); home && *home)
        return home;
    if (const auto *entry = getpwuid(invokingUserId()))
        return entry->pw_dir;
    throw std::runtime_error("Cannot determine the user's home directory.");
}

std::filesystem::path runtimeRoot()
{
    if (const char *runtime = std::getenv("XDG_RUNTIME_DIR"); runtime && *runtime) {
        struct stat info {};
        if (std::filesystem::path(runtime).is_absolute() && stat(runtime, &info) == 0
            && S_ISDIR(info.st_mode) && info.st_uid == invokingUserId()
            && (info.st_mode & 0077) == 0)
            return std::filesystem::path(runtime) / "vxm";
    }
    return std::filesystem::path("/run/user") / std::to_string(invokingUserId()) / "vxm";
}

}
