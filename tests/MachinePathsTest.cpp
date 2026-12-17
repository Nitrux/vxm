// SPDX-License-Identifier: BSD-3-Clause
#include "backend/paths/MachinePaths.h"
#include "backend/Config.h"
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

static void require(bool condition, const char *message)
{
    if (!condition) throw std::runtime_error(message);
}

int main()
{
    char temporary[] = "/tmp/vxm-paths-XXXXXX";
    const char *directory = mkdtemp(temporary);
    if (!directory) return 1;
    try {
        setenv("XDG_RUNTIME_DIR", directory, 1);
        const std::string first = "11111111-1111-4111-8111-111111111111";
        const std::string second = "22222222-2222-4222-8222-222222222222";
        require(VxM::validMachineId(first), "Canonical UUID rejected");
        for (const auto &invalid : {"", "../outside", "00000000-0000-0000-0000-000000000000",
             "11111111-1111-4111-8111-11111111111Z", "{11111111-1111-4111-8111-111111111111}"})
            require(!VxM::validMachineId(invalid), "Invalid UUID accepted");
        const auto a = VxM::MachinePaths::forMachine(first, "/tmp/installer.iso");
        const auto b = VxM::MachinePaths::forMachine(second, "/tmp/installer.iso");
        require(a.directory == VxM::userHomeDirectory() / "VxM/machines" / first, "Incorrect storage path");
        require(a.disk != b.disk && a.firmwareVariables != b.firmwareVariables
                && a.tpmState != b.tpmState, "Persistent paths collide");
        require(a.lock != b.lock && a.state != b.state && a.tpmSocket != b.tpmSocket
                && a.lookingGlass != b.lookingGlass && a.qmpSocket != b.qmpSocket
                && a.spiceSocket != b.spiceSocket && a.log != b.log, "Runtime paths collide");
        require(a.runtime == std::filesystem::path(directory) / "vxm" / first, "Runtime path ignores XDG_RUNTIME_DIR");
        const auto legacy = VxM::MachinePaths::forMachine({});
        require(legacy.disk == VxM::Config::GuestImage && legacy.firmwareVariables == VxM::Config::OvmfVarsPath,
                "Legacy persistent paths changed");
        require(legacy.runtime != a.runtime, "Legacy runtime collides with a named VM");
        bool rejected = false;
        try { VxM::MachinePaths::forMachine("../outside"); } catch (...) { rejected = true; }
        require(rejected, "Path traversal accepted");
        std::filesystem::remove_all(directory);
        std::cout << "Machine path tests passed.\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        std::filesystem::remove_all(directory);
        return 1;
    }
}
