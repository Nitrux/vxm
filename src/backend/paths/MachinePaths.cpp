// SPDX-License-Identifier: BSD-3-Clause
#include "MachinePaths.h"
#include "backend/Config.h"
#include <stdexcept>

namespace VxM {
bool validMachineId(const std::string &id)
{
    if (id.size() != 36 || id == "00000000-0000-0000-0000-000000000000")
        return false;
    for (size_t i = 0; i < id.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (id[i] != '-') return false;
        } else if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f'))) {
            return false;
        }
    }
    return true;
}

MachinePaths MachinePaths::forMachine(const std::string &id, const std::string &iso)
{
    MachinePaths paths;
    if (id.empty()) {
        paths.directory = Config::VxmDir;
        paths.disk = Config::GuestImage;
        paths.installationImage = Config::GuestIso;
        paths.firmwareVariables = Config::OvmfVarsPath;
        paths.tpmState = Config::TpmStateDir;
    } else {
        if (!validMachineId(id))
            throw std::runtime_error("Invalid virtual machine UUID.");
        paths.directory = userHomeDirectory() / "VxM" / "machines" / id;
        paths.disk = paths.directory / "guest.img";
        paths.installationImage = iso;
        paths.firmwareVariables = paths.directory / "OVMF_VARS.fd";
        paths.tpmState = paths.directory / "tpm";
    }
    paths.runtime = runtimeRoot() / (id.empty() ? "legacy" : id);
    paths.tpmSocket = paths.runtime / "swtpm.sock";
    paths.lock = paths.runtime / "instance.lock";
    paths.state = paths.runtime / "state";
    paths.lookingGlass = paths.runtime / "looking-glass";
    paths.qmpSocket = paths.runtime / "qmp.sock";
    paths.spiceSocket = paths.runtime / "spice.sock";
    paths.log = paths.directory / "qemu.log";
    return paths;
}
}
