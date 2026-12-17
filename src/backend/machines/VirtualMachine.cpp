// SPDX-License-Identifier: BSD-3-Clause
// Copyright 2026 Nitrux Latinoamericana S.C. <hello@nxos.org>

#include "VirtualMachine.h"
#include "backend/hardware/ResourceAllocation.h"
#include "backend/hardware/HardwareDetection.h"
#include "ProfileManager.h"
#include "backend/hardware/DeviceManager.h"
#include "backend/input/InputManager.h"
#include "backend/Config.h"
#include "backend/qemu/QemuConfiguration.h"
#include "backend/qemu/LaunchLog.h"

#include <iostream>
#include <iomanip>
#include <filesystem>
#include <sstream>
#include <fstream>
#include <unistd.h> // execvp, fork, chown
#include <fcntl.h>  // open
#include <sys/wait.h>
#include <sys/stat.h> // lchown
#include <sys/resource.h> // setrlimit
#include <sys/file.h>     // flock
#include <grp.h>
#include <pwd.h>    // getpwnam
#include <cstdlib>  // getenv
#include <cctype>   // isdigit
#include <signal.h> // kill
#include <cerrno>   // errno
#include <cstring>  // strerror

namespace fs = std::filesystem;

namespace VxM
{

VirtualMachine::VirtualMachine(const std::string &machineId)
    : m_machineId(machineId)
    , m_profile(ProfileManager(machineId).loadProfile())
    , m_paths(MachinePaths::forMachine(machineId, m_profile.installationImage))
    , m_tpmPid(-1)
    , m_ddcEnabled(false)
    , m_ddcMonitor()
    , m_ddcHostInput(0x0F)
    , m_originalHugepages(0)
    , m_hugepagesModified(false)
    , m_lockFd(-1)
{
}

// Helper to execute a command using fork/exec (secure, no shell injection)
static int execCommandSecure(const std::vector<std::string> &args, bool suppressOutput = false) {
    if (args.empty()) return -1;

    pid_t pid = fork();
    if (pid == -1) {
        return -1;
    } else if (pid == 0) {
        // Child process
        if (suppressOutput) {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, STDOUT_FILENO);
                dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
        }
        std::vector<char*> argv;
        for (const auto &arg : args) {
            argv.push_back(const_cast<char*>(arg.c_str()));
        }
        argv.push_back(nullptr);
        execvp(argv[0], argv.data());
        _exit(127); // execvp failed
    }

    // Parent process
    int status;
    while (waitpid(pid, &status, 0) == -1) {
        if (errno != EINTR) {
            return -1;
        }
    }

    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return -1;
}

static std::string qemuPath(const fs::path &path)
{
    std::string escaped;
    for (const char ch : path.string()) {
        escaped += ch;
        if (ch == ',') escaped += ',';
    }
    return escaped;
}

VirtualMachine::~VirtualMachine()
{
    cleanup();
}

// Helper to fix file ownership when running as root via sudo
void VirtualMachine::fixFileOwnership(const std::filesystem::path& path) const
{
    const auto invokingName = invokingUserName();
    const char *sudoUser = geteuid() == 0 && invokingUserId() != 0 ? invokingName.c_str() : nullptr;
    if (!sudoUser || !fs::exists(path)) {
        return;
    }

    // Convert username to UID/GID
    struct passwd* pwd = getpwnam(sudoUser);
    if (!pwd) {
        std::cerr << "[Warning] Failed to lookup user " << sudoUser << std::endl;
        return;
    }

    uid_t uid = pwd->pw_uid;
    gid_t gid = pwd->pw_gid;

    // Recursively chown if directory, single chown if file
    if (fs::is_directory(path)) {
        for (const auto& entry : fs::recursive_directory_iterator(path, fs::directory_options::skip_permission_denied)) {
            // Use lchown to not follow symlinks (security best practice)
            if (lchown(entry.path().c_str(), uid, gid) != 0) {
                std::cerr << "[Warning] Failed to chown " << entry.path() << ": " << strerror(errno) << std::endl;
            }
        }
    }

    // Always chown the path itself (whether file or directory)
    if (lchown(path.c_str(), uid, gid) != 0) {
        std::cerr << "[Warning] Failed to chown " << path << ": " << strerror(errno) << std::endl;
    }
}

void VirtualMachine::cleanup()
{
    // Only the launcher that holds the lock may recover and clean up this VM.
    if (!m_cleanupOwner)
        return;
    // Switch monitor back to host input if DDC/CI was enabled
    if (m_ddcEnabled && !m_ddcMonitor.empty()) {
        std::cout << "[VxM] Switching monitor back to host input..." << std::endl;
        switchMonitorInput(m_ddcMonitor, m_ddcHostInput);
    }

    // STATE RECOVERY:
    // If we are the Parent process cleaning up after the Child (QEMU) exited,
    // our in-memory state (m_tpmPid, etc.) is empty because setup happened in the Child.
    // We try to recover state from this VM's runtime state file.
    std::string savedGpuBdf, savedAudioBdf;
    if (m_tpmPid == -1 && !m_hugepagesModified) {
        fs::path statePath = m_paths.state;
        if (fs::exists(statePath)) {
            std::ifstream stateFile(statePath);
            uint64_t savedHugepages = 0;
            std::string dummyLine;
            std::getline(stateFile, dummyLine); // Read TPM PID (first line)
            stateFile.seekg(0); // Reset to beginning
            if (stateFile >> m_tpmPid >> savedHugepages) {
                std::getline(stateFile, savedGpuBdf); // Consume newline
                std::getline(stateFile, savedGpuBdf); // GPU BDF
                std::getline(stateFile, savedAudioBdf); // Audio BDF

                if (savedHugepages > 0) {
                    m_originalHugepages = savedHugepages;
                    m_hugepagesModified = true;
                }
            }
            stateFile.close();
            // Remove the file now that we've claimed the state
            fs::remove(statePath);
        }
    }

    if (m_boundDevices.empty() && m_tpmPid == -1 && !m_hugepagesModified) {
        std::error_code ignored;
        fs::remove(m_paths.qmpSocket, ignored);
        fs::remove(m_paths.spiceSocket, ignored);
        releaseInstanceLock();
        m_cleanupOwner = false;
        return;
    }

    // Note: GPU cleanup is primarily handled by main.cpp's bestEffortReleaseVfioDevices()
    // but we keep this here for completeness if running in-process.
    if (!m_boundDevices.empty()) {
        std::cout << "[VxM] Cleaning up bound devices..." << std::endl;
        for (const auto &pciAddress : m_boundDevices) {
            try {
                DeviceManager dm(pciAddress);
                if (dm.isBoundToVfio()) {
                    dm.rebindToHost();
                    std::cout << "[VxM] Released " << pciAddress << std::endl;
                }
            } catch (const std::exception &e) {
                std::cerr << "[Warning] Failed to release " << pciAddress << ": " << e.what() << std::endl;
            }
        }
        m_boundDevices.clear();
    }

    // Kill TPM emulator if running
    if (m_tpmPid > 0) {
        std::cout << "[VxM] Stopping TPM emulator (PID " << m_tpmPid << ")..." << std::endl;
        if (kill(m_tpmPid, SIGTERM) == 0) {
            waitpid(m_tpmPid, nullptr, 0);
        } else {
             std::cerr << "[Warning] Failed to stop TPM emulator: " << strerror(errno) << std::endl;
        }
        m_tpmPid = -1;
    }

    // Restore hugepages to original value if we modified them
    if (m_hugepagesModified && m_originalHugepages > 0) {
        std::cout << "[VxM] Restoring hugepages to original value (" << m_originalHugepages << ")..." << std::endl;
        std::ofstream hugepagesFile("/proc/sys/vm/nr_hugepages");
        if (hugepagesFile) {
            hugepagesFile << m_originalHugepages;
            hugepagesFile.close();
            std::cout << "[VxM] Hugepages restored." << std::endl;

            // Unmount /dev/hugepages if it's mounted
            if (std::filesystem::exists("/dev/hugepages")) {
                std::ifstream mounts("/proc/mounts");
                std::string line;
                bool isMounted = false;
                while (std::getline(mounts, line)) {
                    if (line.find("/dev/hugepages") != std::string::npos &&
                        line.find("hugetlbfs") != std::string::npos) {
                        isMounted = true;
                        break;
                    }
                }
                mounts.close();

                if (isMounted) {
                    // Use fork/exec instead of std::system()
                    int ret = execCommandSecure({"umount", "/dev/hugepages"}, true);
                    if (ret != 0) {
                        std::cerr << "[Warning] Failed to unmount /dev/hugepages" << std::endl;
                    }
                }
            }

            m_hugepagesModified = false;
            m_originalHugepages = 0; // Mark as already restored
        } else {
            std::cerr << "[Warning] Failed to restore hugepages. They will remain at current allocation." << std::endl;
            m_hugepagesModified = false;
        }
    }
    std::error_code ignored;
    fs::remove(m_paths.qmpSocket, ignored);
    fs::remove(m_paths.spiceSocket, ignored);
    fs::remove(m_paths.tpmSocket, ignored);
    fs::remove(m_paths.lookingGlass, ignored);
    releaseInstanceLock();
    m_cleanupOwner = false;
}

bool VirtualMachine::checkRequirements() const
{
    // 1. Find and validate OVMF firmware paths
    std::cout << "[VxM] Searching for OVMF firmware files..." << std::endl;
    if (!Config::findOvmfPaths()) {
        std::cerr << "[Error] OVMF firmware files not found." << std::endl;
        std::cerr << "        Searched paths:" << std::endl;
        std::cerr << "        CODE: ";
        for (const auto &path : Config::OvmfCodeSearchPaths) {
            std::cerr << path << " ";
        }
        std::cerr << std::endl;
        std::cerr << "        VARS: ";
        for (const auto &path : Config::OvmfVarsSearchPaths) {
            std::cerr << path << " ";
        }
        std::cerr << std::endl;
        std::cerr << std::endl;
        std::cerr << "        NOTE: Some distributions use different paths:" << std::endl;
        std::cerr << "              - /usr/share/OVMF/ (all caps directory)" << std::endl;
        std::cerr << "              - /usr/share/ovmf/ (lowercase directory)" << std::endl;
        std::cerr << "              - /usr/share/edk2/ovmf/ (EDK2 structure)" << std::endl;
        std::cerr << "              This is the #1 reason QEMU fails to start." << std::endl;
        return false;
    }
    std::cout << "[VxM] Found OVMF CODE: " << Config::OvmfCodePath << std::endl;
    std::cout << "[VxM] Found OVMF VARS: " << Config::OvmfVarsTemplatePath << std::endl;

    // 2. Check Guest OS ISO
    if (!m_paths.installationImage.empty() && !fs::exists(m_paths.installationImage)) {
        std::cerr << "[Error] Guest OS ISO not found at: " << m_paths.installationImage << std::endl;
        return false;
    }

    if (!usesPassthrough()) {
        if (access("/dev/kvm", R_OK | W_OK) != 0) {
            std::cerr << "[Error] The current user cannot access /dev/kvm." << std::endl;
            return false;
        }
        if (m_profile.acceleratedGraphics && access(m_profile.renderNode.c_str(), R_OK | W_OK) != 0) {
            std::cerr << "[Error] The selected graphics render node is unavailable: " << m_profile.renderNode << std::endl;
            return false;
        }
        return fs::is_regular_file(m_paths.disk) && fs::is_regular_file(m_paths.firmwareVariables);
    }

    // 3. Check VirtIO ISO
    if (!fs::exists(Config::VirtioIso)) {
        std::cerr << "[Error] VirtIO ISO not found at: " << Config::VirtioIso << std::endl;
        return false;
    }

    // 4. Check IOMMU groups
    if (!fs::exists("/sys/kernel/iommu_groups")) {
        std::cerr << "[Error] IOMMU not enabled in kernel." << std::endl;
        std::cerr << "        Enable VT-d (Intel) or AMD-Vi (AMD) in BIOS." << std::endl;
        return false;
    }

    // 5. Validate IOMMU group isolation for GPU
    std::cout << "[VxM] Validating GPU IOMMU isolation..." << std::endl;
    HardwareDetection hw;
    ProfileManager pm(m_machineId);
    Profile profile = m_profile;
    GpuInfo gpu;

    try {
        if (!profile.selectedGpuPci.empty()) {
            auto manualGpu = hw.findGpuByString(profile.selectedGpuPci);
            if (manualGpu) {
                gpu = *manualGpu;
            } else {
                gpu = hw.findPassthroughGpu();
            }
        } else {
            gpu = hw.findPassthroughGpu();
        }

        if (!validateIommuGroup(gpu.pciAddress)) {
            std::cerr << "[Error] GPU is not in an isolated IOMMU group." << std::endl;
            std::cerr << "        Passthrough may fail or require additional devices to be passed through." << std::endl;
            return false;
        }
    } catch (const std::exception &e) {
        std::cerr << "[Error] Failed to validate GPU: " << e.what() << std::endl;
        return false;
    }

    return true;
}

bool VirtualMachine::validateIommuGroup(const std::string &pciAddress) const
{
    try {
        // Find the IOMMU group for this device
        std::string fullAddress = pciAddress;
        if (fullAddress.find(':') != std::string::npos && fullAddress.length() < 10) {
            fullAddress = "0000:" + fullAddress;
        }

        fs::path devicePath = fs::path("/sys/bus/pci/devices") / fullAddress;
        fs::path iommuGroupLink = devicePath / "iommu_group";

        if (!fs::exists(iommuGroupLink)) {
            std::cerr << "[Error] Device " << pciAddress << " has no IOMMU group." << std::endl;
            return false;
        }

        // read_symlink returns a relative path, resolve it to absolute path
        fs::path iommuGroupPath = fs::canonical(iommuGroupLink);
        fs::path devicesInGroup = iommuGroupPath / "devices";

        // Count devices in the IOMMU group
        int deviceCount = 0;
        for (const auto &entry : fs::directory_iterator(devicesInGroup)) {
            deviceCount++;
        }

        // Allow up to 4 devices (VGA + Audio + USB-C + Serial on modern cards)
        if (deviceCount > 4) {
            std::cerr << "[Error] IOMMU group contains " << deviceCount << " devices (expected 1-4)." << std::endl;
            std::cerr << "        Devices in group:" << std::endl;
            for (const auto &entry : fs::directory_iterator(devicesInGroup)) {
                std::cerr << "        - " << entry.path().filename().string() << std::endl;
            }
            std::cerr << std::endl;
            std::cerr << "        This GPU is NOT properly isolated for passthrough." << std::endl;
            std::cerr << "        You may need to enable ACS override patches in the kernel." << std::endl;
            return false;
        }

        return true;
    } catch (const fs::filesystem_error &e) {
        std::cerr << "[Error] Failed to resolve IOMMU group path: " << e.what() << std::endl;
        return false;
    } catch (const std::exception &e) {
        std::cerr << "[Error] IOMMU validation failed: " << e.what() << std::endl;
        return false;
    }
}

bool VirtualMachine::prepareStart()
{
    return acquireInstanceLock();
}

bool VirtualMachine::acquireInstanceLock()
{
    if (m_lockFd < 0) {
        const auto base = runtimeRoot();
        if (!fs::is_directory(base.parent_path()))
            throw std::runtime_error("A user runtime directory is required. Set XDG_RUNTIME_DIR before starting VxM.");
        fs::create_directories(m_paths.runtime);
        fs::permissions(base, fs::perms::owner_all);
        fs::permissions(m_paths.runtime, fs::perms::owner_all);
        fixFileOwnership(base);

        // Standard VMs coexist. Passthrough retains exclusive access to host-wide GPU/input/hugepage operations.
        m_globalLockFd = open((base / "instance.lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (m_globalLockFd < 0 || flock(m_globalLockFd, (usesPassthrough() ? LOCK_EX : LOCK_SH) | LOCK_NB) != 0) {
            if (m_globalLockFd >= 0) close(m_globalLockFd);
            m_globalLockFd = -1;
            std::cerr << "[Error] Another VxM instance is already running or its lock is unavailable." << std::endl;
            return false;
        }
        m_lockFd = open(m_paths.lock.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (m_lockFd < 0 || flock(m_lockFd, LOCK_EX | LOCK_NB) != 0) {
            if (m_lockFd >= 0) close(m_lockFd);
            m_lockFd = -1;
            releaseInstanceLock();
            std::cerr << "[Error] Could not lock this virtual machine." << std::endl;
            return false;
        }
        // Configuration may have changed while this launcher was waiting for the lock.
        // Reload under the VM lock so deletion cannot resurrect a cached VM record.
        try {
            if (!m_machineId.empty()) {
                auto current = ProfileManager(m_machineId).loadProfile();
                if (current.graphicsMode != m_profile.graphicsMode) {
                    releaseInstanceLock();
                    m_profile = current;
                    m_paths = MachinePaths::forMachine(m_machineId, current.installationImage);
                    return acquireInstanceLock();
                }
                m_profile = current;
                m_paths = MachinePaths::forMachine(m_machineId, current.installationImage);
            }
            fixFileOwnership(base / "instance.lock");
            fixFileOwnership(m_paths.lock);
            m_cleanupOwner = true;
        } catch (...) { releaseInstanceLock(); throw; }
    }
    // The child updates this PID just before it becomes QEMU; the parent retains the locks.
    const std::string pid = std::to_string(getpid());
    if (ftruncate(m_lockFd, 0) != 0 || lseek(m_lockFd, 0, SEEK_SET) < 0
        || write(m_lockFd, pid.data(), pid.size()) != static_cast<ssize_t>(pid.size()))
        throw std::runtime_error("Could not write the virtual machine PID.");
    return true;
}

void VirtualMachine::reserveResources()
{
    const auto allocationPath = runtimeRoot() / "allocation.lock";
    const int guard = open(allocationPath.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (guard < 0) throw std::runtime_error("Could not open the resource allocation lock.");
    if (flock(guard, LOCK_EX) != 0) { close(guard); throw std::runtime_error("Could not lock resource allocation."); }
    try {
        fixFileOwnership(allocationPath);
        ResourceBudget budget {};
        const auto threads = sysconf(_SC_NPROCESSORS_ONLN);
        if (threads < 1) throw std::runtime_error("Could not determine host CPU availability.");
        budget.hostThreads = static_cast<uint64_t>(threads);
        std::ifstream memory("/proc/meminfo");
        std::string key, line;
        while (memory >> key) {
            uint64_t value;
            if (key == "MemTotal:" || key == "MemAvailable:") {
                memory >> value;
                if (key == "MemTotal:") budget.totalMemoryGiB = value / (1024 * 1024);
                else budget.availableMemoryGiB = value / (1024 * 1024);
            }
            std::getline(memory, line);
        }
        for (const auto &entry : fs::directory_iterator(runtimeRoot())) {
            if (!entry.is_directory() || entry.path() == m_paths.runtime) continue;
            const int lock = open((entry.path() / "instance.lock").c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            if (lock < 0) continue;
            if (flock(lock, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK) {
                uint64_t reservedThreads = 0, reservedMemory = 0;
                std::ifstream reservation(entry.path() / "resources");
                if (reservation >> reservedThreads >> reservedMemory) {
                    budget.reservedThreads += reservedThreads;
                    budget.reservedMemoryGiB += reservedMemory;
                }
            }
            close(lock);
        }
        HardwareDetection hardware;
        const auto cpu = hardware.detectCpuTopology();
        const auto allocation = allocateResources({m_profile.overrideCpu ? static_cast<uint64_t>(m_profile.cpuCores) : cpu.allocatedCores,
            cpu.threadsPerCore, m_profile.overrideRam ? m_profile.ramSize : hardware.getSafeRamAmount(m_profile.maxRam),
            !m_profile.overrideCpu}, budget);
        m_allocatedCores = allocation.cores;
        m_allocatedMemory = allocation.memoryGiB;
        std::ofstream reservation(m_paths.runtime / "resources");
        if (!(reservation << allocation.cores * allocation.threadsPerCore << ' ' << allocation.memoryGiB << '\n'))
            throw std::runtime_error("Could not save the resource reservation.");
        reservation.close();
        fixFileOwnership(m_paths.runtime / "resources");
        close(guard);
    } catch (...) { close(guard); throw; }
}

void VirtualMachine::releaseInstanceLock()
{
    if (m_lockFd >= 0) {
        std::error_code ignored;
        fs::remove(m_paths.runtime / "resources", ignored);
        ftruncate(m_lockFd, 0);
        flock(m_lockFd, LOCK_UN);
        close(m_lockFd);
        m_lockFd = -1;
    }
    if (m_globalLockFd >= 0) {
        flock(m_globalLockFd, LOCK_UN);
        close(m_globalLockFd);
        m_globalLockFd = -1;
    }
    // Keep lock files in place so a waiter cannot lock a replaced inode.
}

pid_t VirtualMachine::startTpmEmulator()
{
    // Create TPM state directory
    fs::create_directories(m_paths.tpmState);
    fixFileOwnership(m_paths.tpmState);

    // Remove old socket if it exists
    if (fs::exists(m_paths.tpmSocket)) {
        fs::remove(m_paths.tpmSocket);
    }

    std::cout << "[VxM] Starting TPM 2.0 emulator..." << std::endl;

    pid_t pid = fork();
    if (pid == -1) {
        std::cerr << "[Error] Failed to fork for TPM emulator." << std::endl;
        return -1;
    } else if (pid == 0) {
        // Child process - start swtpm
        // Redirect stdout and stderr to /dev/null to suppress swtpm output
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }

        execlp("swtpm", "swtpm", "socket",
               "--tpmstate", ("dir=" + m_paths.tpmState.string()).c_str(),
               "--ctrl", ("type=unixio,path=" + m_paths.tpmSocket.string()).c_str(),
               "--tpm2",
               "--log", "level=20",
               nullptr);
        // If execlp returns, it failed (but stderr is redirected, so this won't show)
        exit(1);
    }

    // Parent process - wait a moment for socket to be created
    for (int i = 0; i < 20; i++) {
        if (fs::exists(m_paths.tpmSocket)) {
            std::cout << "[VxM] TPM emulator started (PID: " << pid << ")." << std::endl;

            // Fix ownership of files created by swtpm (socket, etc)
            usleep(100000); // give it a moment
            fixFileOwnership(m_paths.tpmState);
            fixFileOwnership(m_paths.tpmSocket);

            return pid;
        }
        usleep(100000); // 100ms
    }

    std::cerr << "[Warning] TPM socket not created after 2 seconds." << std::endl;
    return pid;
}

bool VirtualMachine::reserveHugepages(uint64_t ramGb)
{
    // Calculate required 2MB hugepages
    // RAM in GB -> MB -> number of 2MB pages
    uint64_t ramMb = ramGb * 1024;
    uint64_t requiredPages = ramMb / 2;

    std::cout << "[VxM] Reserving " << requiredPages << " hugepages (2MB each)..." << std::endl;

    // Check current hugepages
    std::ifstream meminfoFile("/proc/meminfo");
    std::string line;
    uint64_t currentPages = 0;
    bool foundHugepages = false;

    while (std::getline(meminfoFile, line)) {
        if (line.find("HugePages_Total:") == 0) {
            std::stringstream ss(line);
            std::string label;
            ss >> label >> currentPages;
            foundHugepages = true;
            break;
        }
    }
    meminfoFile.close();

    if (!foundHugepages) {
        std::cerr << "[Warning] Could not detect hugepages in /proc/meminfo." << std::endl;
        std::cerr << "          Falling back to standard memory allocation." << std::endl;
        return false;
    }

    // Save original hugepage count for cleanup
    m_originalHugepages = currentPages;

    if (currentPages >= requiredPages) {
        std::cout << "[VxM] Sufficient hugepages already allocated (" << currentPages << ")." << std::endl;
        return true;
    }

    // Need to allocate more hugepages
    std::cout << "[VxM] Allocating additional hugepages..." << std::endl;

    std::ofstream hugepagesFile("/proc/sys/vm/nr_hugepages");
    if (!hugepagesFile) {
        std::cerr << "[Warning] Failed to write to /proc/sys/vm/nr_hugepages." << std::endl;
        std::cerr << "          Falling back to standard memory allocation." << std::endl;
        return false;
    }

    hugepagesFile << requiredPages;
    hugepagesFile.close();

    // Verify allocation
    std::ifstream verifyFile("/proc/meminfo");
    uint64_t allocatedPages = 0;
    while (std::getline(verifyFile, line)) {
        if (line.find("HugePages_Total:") == 0) {
            std::stringstream ss(line);
            std::string label;
            ss >> label >> allocatedPages;
            break;
        }
    }

    if (allocatedPages >= requiredPages) {
        std::cout << "[VxM] Successfully allocated " << allocatedPages << " hugepages." << std::endl;
        m_hugepagesModified = true;

        // FIX: Ensure /dev/hugepages is mounted and accessible
        // After we drop privileges, QEMU needs to be able to open files in /dev/hugepages
        const auto invokingName = invokingUserName();
    const char *sudoUser = geteuid() == 0 && invokingUserId() != 0 ? invokingName.c_str() : nullptr;
        if (sudoUser && sudoUser[0] != '\0') {
            struct passwd* pwd = getpwnam(sudoUser);
            if (pwd) {
                // Use fork/exec instead of std::system() to prevent command injection
                // Build mount options string safely (uid/gid are integers, no injection risk)
                std::string mountOpts = "uid=" + std::to_string(pwd->pw_uid) +
                                        ",gid=" + std::to_string(pwd->pw_gid) +
                                        ",mode=1770";

                // First, ensure /dev/hugepages exists and is mounted
                if (!std::filesystem::exists("/dev/hugepages")) {
                    // Create the directory if it doesn't exist
                    if (std::filesystem::create_directories("/dev/hugepages")) {
                        // Mount hugetlbfs on /dev/hugepages using fork/exec
                        int mountResult = execCommandSecure({
                            "mount", "-t", "hugetlbfs", "-o", mountOpts,
                            "hugetlbfs", "/dev/hugepages"
                        }, true);
                        if (mountResult != 0) {
                            std::cerr << "[Warning] Failed to mount hugetlbfs at /dev/hugepages" << std::endl;
                            std::cerr << "          Falling back to standard memory allocation." << std::endl;
                            m_hugepagesModified = false;
                            return false;
                        }
                    } else {
                        std::cerr << "[Warning] Failed to create /dev/hugepages directory" << std::endl;
                        std::cerr << "          Falling back to standard memory allocation." << std::endl;
                        m_hugepagesModified = false;
                        return false;
                    }
                } else {
                    // Directory exists, just change ownership
                    // Check if it's already mounted
                    std::ifstream mounts("/proc/mounts");
                    std::string line;
                    bool isMounted = false;
                    while (std::getline(mounts, line)) {
                        if (line.find("/dev/hugepages") != std::string::npos &&
                            line.find("hugetlbfs") != std::string::npos) {
                            isMounted = true;
                            break;
                        }
                    }

                    if (!isMounted) {
                        // Mount with user ownership using fork/exec
                        int mountResult = execCommandSecure({
                            "mount", "-t", "hugetlbfs", "-o", mountOpts,
                            "hugetlbfs", "/dev/hugepages"
                        }, true);
                        if (mountResult != 0) {
                            std::cerr << "[Warning] Failed to mount hugetlbfs at /dev/hugepages" << std::endl;
                            std::cerr << "          Falling back to standard memory allocation." << std::endl;
                            m_hugepagesModified = false;
                            return false;
                        }
                    } else {
                        // Already mounted, just change ownership
                        if (chown("/dev/hugepages", pwd->pw_uid, pwd->pw_gid) != 0) {
                            std::cerr << "[Warning] Failed to change ownership of /dev/hugepages: "
                                      << strerror(errno) << std::endl;
                            std::cerr << "          Trying to remount with correct ownership..." << std::endl;

                            // Try to unmount and remount with correct ownership using fork/exec
                            execCommandSecure({"umount", "/dev/hugepages"}, true);
                            int mountResult = execCommandSecure({
                                "mount", "-t", "hugetlbfs", "-o", mountOpts,
                                "hugetlbfs", "/dev/hugepages"
                            }, true);
                            if (mountResult != 0) {
                                std::cerr << "[Warning] Failed to remount hugetlbfs" << std::endl;
                                std::cerr << "          Falling back to standard memory allocation." << std::endl;
                                m_hugepagesModified = false;
                                return false;
                            }
                        }
                    }
                }
            }
        }

        return true;
    } else {
        // CRITICAL FIX: If we can't allocate enough hugepages, fail gracefully
        // instead of passing -mem-prealloc/-mem-path which would crash QEMU
        std::cerr << "[Warning] Could only allocate " << allocatedPages << " hugepages (requested " << requiredPages << ")." << std::endl;
        std::cerr << "          This is likely due to memory fragmentation." << std::endl;
        std::cerr << "          Falling back to standard memory allocation (slower but functional)." << std::endl;

        // Still mark as modified if we changed anything (for cleanup)
        if (allocatedPages > currentPages) {
            m_hugepagesModified = true;
        }

        return false;
    }
}

void VirtualMachine::initializeCrate()
{
    const auto diskSizeGb = m_machineId.empty() ? Config::DiskSizeGb
        : ProfileManager(m_machineId).loadProfile().diskSizeGb;
    // Create directories
    fs::create_directories(m_paths.disk.parent_path());
    fs::create_directories(Config::IsoDir);
    fs::create_directories(Config::RomsDir);
    fs::create_directories(m_paths.tpmState);

    // Create C: Drive using fork/exec to avoid command injection
    if (!fs::exists(m_paths.disk)) {
        std::cout << "[VxM] Creating C: Drive (" << diskSizeGb << "GB)..." << std::endl;

        pid_t pid = fork();
        if (pid == -1) {
            throw std::runtime_error("Failed to fork process.");
        } else if (pid == 0) {
            // Child process
            std::string sizeArg = std::to_string(diskSizeGb) + "G";
            execlp("qemu-img", "qemu-img", "create", "-f", "raw",
                   "-o", "preallocation=full",
                   m_paths.disk.string().c_str(),
                   sizeArg.c_str(), nullptr);
            // If execlp returns, it failed
            std::cerr << "[Error] Failed to execute qemu-img" << std::endl;
            exit(1);
        } else {
            // Parent process
            int status;
            waitpid(pid, &status, 0);
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                throw std::runtime_error("Failed to create disk image.");
            }
            fixFileOwnership(m_paths.disk);
        }
    }

    // Download VirtIO drivers ISO if not present
    if (usesPassthrough() && !fs::exists(Config::VirtioIso)) {
        std::cout << "[VxM] VirtIO drivers ISO not found. Downloading..." << std::endl;
        std::cout << "[VxM] Source: " << Config::VirtioDriversUrl << std::endl;

        // Check for curl or wget before forking using fork/exec
        bool hasCurl = (execCommandSecure({"which", "curl"}, true) == 0);
        bool hasWget = (execCommandSecure({"which", "wget"}, true) == 0);

        if (!hasCurl && !hasWget) {
            std::cerr << "[Error] Neither 'curl' nor 'wget' found. Please install one of them:" << std::endl;
            throw std::runtime_error("No download tool available (curl/wget).");
        }

        pid_t pid = fork();
        if (pid == -1) {
            throw std::runtime_error("Failed to fork process for download.");
        } else if (pid == 0) {
            // Child process - prefer curl, fallback to wget
            if (hasCurl) {
                execlp("curl", "curl", "-L", "-o",
                       Config::VirtioIso.string().c_str(),
                       Config::VirtioDriversUrl.c_str(),
                       "--progress-bar", nullptr);
            }
            if (hasWget) {
                execlp("wget", "wget", "-O",
                       Config::VirtioIso.string().c_str(),
                       Config::VirtioDriversUrl.c_str(), nullptr);
            }
            exit(1);
        } else {
            // Parent process
            int status;
            waitpid(pid, &status, 0);
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                std::cerr << "[Warning] Failed to download VirtIO drivers automatically." << std::endl;
                std::cerr << "          Please download manually from:" << std::endl;
                std::cerr << "          " << Config::VirtioDriversUrl << std::endl;
                std::cerr << "          And place it at: " << Config::VirtioIso << std::endl;
            } else {
                std::cout << "[VxM] VirtIO drivers downloaded successfully." << std::endl;
            }
        }
    }

    // Check for Guest OS ISO and provide guidance
    if (!m_paths.installationImage.empty() && !fs::exists(m_paths.installationImage)) {
        std::cout << "\n[VxM] Guest OS ISO not found." << std::endl;
        std::cout << "      Please obtain an installation ISO and place it at:" << std::endl;
        std::cout << "      " << m_paths.installationImage << std::endl;
        std::cout << "\n      For a guest OS, you can use:" << std::endl;
        std::cout << "      - Windows 11: https://www.microsoft.com/software-download/windows11" << std::endl;
        std::cout << "      - Windows 10: https://www.microsoft.com/software-download/windows10ISO" << std::endl;
        std::cout << "      - Or any other OS (Linux, BSD, etc.) that supports UEFI boot" << std::endl;

        std::cout << "\n      [Tip] For better Windows VM performance, consider optimized OS variants:" << std::endl;
        std::cout << "            - AtlasOS: https://atlasos.net (Windows-based)" << std::endl;
        std::cout << "            - ReviOS:  https://revi.cc (Windows-based)" << std::endl;
    }

    if (usesPassthrough()) {
        // Provide guidance about GPU ROM files for reset bug
        std::cout << "\n[VxM] Note: If you have an AMD Polaris or Vega GPU, you may need a patched ROM file." << std::endl;
        std::cout << "      ROM files should be placed in: " << Config::RomsDir << std::endl;
        std::cout << "      Named as: <device_id>.rom (e.g., 0x67df.rom for RX 580)" << std::endl;
        std::cout << "      VxM will automatically detect and warn if your GPU requires a ROM file.\n" << std::endl;

    }

    // Initialize OVMF variables file if it doesn't exist
    if (!fs::exists(m_paths.firmwareVariables)) {
        std::cout << "[VxM] Initializing UEFI variables..." << std::endl;

        // Need to find OVMF paths first
        if (!Config::findOvmfPaths()) {
            throw std::runtime_error("Cannot initialize OVMF variables: firmware files not found.");
        }

        fs::copy_file(Config::OvmfVarsTemplatePath, m_paths.firmwareVariables);
        fs::permissions(m_paths.firmwareVariables, fs::perms::owner_read | fs::perms::owner_write,
            fs::perm_options::add);
        std::cout << "[VxM] UEFI variables initialized from: " << Config::OvmfVarsTemplatePath.filename() << std::endl;
        fixFileOwnership(m_paths.firmwareVariables);
    }

    // Fix ownership of all VxM directories if running as root
    std::vector<fs::path> dirsToFix = {
        m_paths.directory,
        Config::IsoDir,
        Config::RomsDir,
        m_paths.tpmState
    };

    for (const auto& dir : dirsToFix) {
        fixFileOwnership(dir);
    }

    std::cout << "\n[VxM] Storage initialization complete!" << std::endl;
}

void VirtualMachine::start()
{
    if (!usesPassthrough()) {
        startStandard();
        return;
    }
    // 1. Acquire instance lock to prevent concurrent VMs
    if (!acquireInstanceLock()) {
        throw std::runtime_error("Failed to acquire instance lock. Another VM may be running.");
    }

    // Detect Hardware Profile
    HardwareDetection hw;
    ProfileManager pm(m_machineId);
    Profile profile = m_profile;
    GpuInfo gpu;

    if (!profile.selectedGpuPci.empty()) {
        // User has a specific profile preference
        auto manualGpu = hw.findGpuByString(profile.selectedGpuPci);
        if (manualGpu) {
            gpu = *manualGpu;
            std::cout << "[VxM] Using configured GPU: " << gpu.pciAddress << std::endl;
        } else {
            std::cerr << "[Error] Configured GPU (" << profile.selectedGpuPci << ") not found! Falling back to detection." << std::endl;
            gpu = hw.findPassthroughGpu(); // Fallback
        }
    } else {
        // No profile, use auto-detection
        gpu = hw.findPassthroughGpu();
    }
    CpuInfo cpu = hw.detectCpuTopology();
    uint64_t ram = m_allocatedMemory;
    cpu.allocatedCores = static_cast<uint32_t>(m_allocatedCores);
    if (profile.overrideCpu || profile.overrideRam) {
        ProfileManager::validateResources(profile);

    }

    // 2. Reserve hugepages for better performance
    bool useHugepages = reserveHugepages(ram);

    // CRITICAL: Write initial state file NOW to ensure cleanup can happen even if we fail later.
    // This protects against hugepage leaks if GPU binding or TPM startup fails.
    fs::path statePath = m_paths.state;
    {
        std::ofstream stateFile(statePath);
        if (stateFile) {
            stateFile << "-1\n"; // TPM PID (not started yet)
            stateFile << (m_hugepagesModified ? m_originalHugepages : 0) << "\n";
            stateFile << "\n"; // GPU BDF (not bound yet)
            stateFile << "\n"; // Audio BDF (not bound yet)
            stateFile.close();
        }
    }

    // Get or generate MAC address
    std::string mac;
    if (!profile.macAddress.empty()) {
        mac = profile.macAddress;
    } else {
        mac = hw.generateMacAddress();
        profile.macAddress = mac;
        pm.saveProfile(profile);
        fixFileOwnership(m_machineId.empty()
            ? fs::path(Config::HomeDir) / ".config" / "vxm" / "vxm.conf"
            : m_paths.directory / "config.json");
    }

    std::cout << "[VxM] Hardware Profile:" << std::endl;
    std::cout << "      GPU Bus: " << gpu.pciAddress << std::endl;
    std::cout << "      GPU ID: " << gpu.vendorId << ":" << gpu.deviceId << std::endl;
    std::cout << "      CPU: " << cpu.allocatedCores << " Cores" << std::endl;
    std::cout << "      RAM: " << ram << " GB" << std::endl;

    // 3. Check for GPU ROM requirements (reset bug)
    if (gpu.needsRom) {
        if (gpu.romPath.empty()) {
            std::cout << "      GPU ROM: NOT LOADED (AMD reset bug detected)" << std::endl;
            std::cerr << "\n[Warning] Your GPU (" << gpu.vendorId << ":" << gpu.deviceId << ") may require a patched ROM file." << std::endl;
            std::cerr << "          AMD Polaris/Vega cards often suffer from the 'reset bug'." << std::endl;
            std::cerr << "          If the VM fails to start or the host hangs, you need to:" << std::endl;
            std::cerr << "          1. Extract your GPU's ROM: sudo cat /sys/bus/pci/devices/0000:" << gpu.pciAddress << "/rom > ~/VxM/roms/" << gpu.deviceId << ".rom" << std::endl;
            std::cerr << "          2. Patch the ROM using rom-parser or similar tools" << std::endl;
            std::cerr << "          3. Place the patched ROM at: ~/VxM/roms/" << gpu.deviceId << ".rom" << std::endl;
            std::cerr << "\n          Proceeding without ROM file (may cause instability)...\n" << std::endl;
        } else {
            std::cout << "      GPU ROM: " << gpu.romPath << " (LOADED)" << std::endl;
        }
    } else {
        std::cout << "      GPU ROM: Not required for this GPU" << std::endl;
    }

    DeviceManager gpuManager(gpu.pciAddress);
    DeviceManager audioManager(gpu.audioPciAddress);

    // STATIC BINDING STRATEGY:
    // VxM prefers static binding (boot-time GPU isolation) over dynamic binding because:
    // 1. More reliable - no runtime unbinding complications
    // 2. Simpler - fewer failure modes and edge cases
    // 3. Safer - GPU is isolated before any driver claims it
    // 4. Works on all systems - laptops, hybrids, desktops

    // Check if GPU is already bound to vfio-pci (static binding is working)
    if (!gpuManager.isBoundToVfio()) {
        // GPU is not bound to vfio-pci - we need static binding

        // Check if static binding is configured in GRUB
        bool staticBindConfigured = false;
        std::ifstream grubFile("/etc/default/grub");
        if (grubFile.is_open()) {
            std::string line;
            while (std::getline(grubFile, line)) {
                if (line.find("vxm.static_bind=1") != std::string::npos) {
                    staticBindConfigured = true;
                    break;
                }
            }
            grubFile.close();
        }

        if (staticBindConfigured) {
            // Static binding is configured but GPU is not bound - user needs to reboot
            std::cerr << "\n[Error] Static Binding is configured but not active." << std::endl;
            std::cerr << "        The GPU (" << gpu.pciAddress << ") is not bound to vfio-pci." << std::endl;
            std::cerr << std::endl;
            std::cerr << "        This means you have not rebooted since enabling static binding." << std::endl;
            std::cerr << std::endl;
            std::cerr << "        Please REBOOT your system for static binding to take effect." << std::endl;
            std::cerr << std::endl;
            cleanup();
            throw std::runtime_error("Static binding configured but not active - reboot required.");
        }

        // Static binding is not configured - guide user to enable it
        std::cerr << "\n[Error] GPU is not bound to vfio-pci. Static binding is required." << std::endl;
        std::cerr << std::endl;
        std::cerr << "        VxM uses Static Binding to isolate the GPU at boot time." << std::endl;
        std::cerr << "        This is more reliable than runtime unbinding and works on all systems." << std::endl;
        std::cerr << std::endl;
        std::cerr << "        To enable Static Binding:" << std::endl;
        std::cerr << "        1. Run: sudo vxm config --enable-binding" << std::endl;
        std::cerr << "        2. Reboot your system" << std::endl;
        std::cerr << "        3. Run: sudo vxm start" << std::endl;
        std::cerr << std::endl;
        std::cerr << "        Note: This will disable the GPU (" << gpu.pciAddress << ") for the host OS." << std::endl;
        std::cerr << "              The GPU will only be available to the VM." << std::endl;
        std::cerr << std::endl;

        cleanup();
        throw std::runtime_error("Static binding required - GPU not isolated.");
    }

    // GPU is bound to vfio-pci - static binding is working!
    std::cout << "[VxM] GPU " << gpu.pciAddress << " is bound to vfio-pci (static binding active)." << std::endl;
    m_boundDevices.push_back(gpu.pciAddress);

    // Check audio device
    if (!audioManager.isBoundToVfio()) {
        std::cerr << "\n[Error] GPU Audio device is not bound to vfio-pci." << std::endl;
        std::cerr << "        Audio: " << gpu.audioPciAddress << std::endl;
        std::cerr << std::endl;
        std::cerr << "        The audio device shares the IOMMU group with the GPU." << std::endl;
        std::cerr << "        Both must be bound to vfio-pci for passthrough to work." << std::endl;
        std::cerr << std::endl;
        std::cerr << "        This should have been handled automatically by static binding." << std::endl;
        std::cerr << "        Please check your initramfs configuration." << std::endl;
        std::cerr << std::endl;
        cleanup();
        throw std::runtime_error("GPU Audio not bound to vfio-pci.");
    }

    std::cout << "[VxM] GPU Audio " << gpu.audioPciAddress << " is bound to vfio-pci." << std::endl;
    m_boundDevices.push_back(gpu.audioPciAddress);

    // FIX: Set permissions on VFIO devices so unprivileged QEMU can access them
    // After binding devices to vfio-pci, we need to make /dev/vfio/* accessible
    const auto invokingName = invokingUserName();
    const char *sudoUser = geteuid() == 0 && invokingUserId() != 0 ? invokingName.c_str() : nullptr;
    if (sudoUser && sudoUser[0] != '\0') {
        struct passwd* pwd = getpwnam(sudoUser);
        if (pwd) {
            // Change ownership of /dev/vfio/vfio (the VFIO container)
            if (chown("/dev/vfio/vfio", pwd->pw_uid, pwd->pw_gid) != 0) {
                std::cerr << "[Warning] Failed to change ownership of /dev/vfio/vfio: "
                          << strerror(errno) << std::endl;
            }

            // Change ownership of all VFIO group devices
            // These are created when devices are bound to vfio-pci
            for (const auto& entry : std::filesystem::directory_iterator("/dev/vfio")) {
                if (entry.path().filename() != "vfio") {
                    if (chown(entry.path().c_str(), pwd->pw_uid, pwd->pw_gid) != 0) {
                        std::cerr << "[Warning] Failed to change ownership of " << entry.path()
                                  << ": " << strerror(errno) << std::endl;
                    }
                }
            }
        }
    }

    InputManager inputMgr;
    auto inputDevices = inputMgr.detectDevices();

    std::cout << "[VxM] Input Devices Detected:" << std::endl;
    for (const auto &dev : inputDevices) {
        std::cout << "      " << (dev.type == InputType::Keyboard ? "[KBD]" : "[MSE]") << " " << dev.path << std::endl;
    }

    // FIX: Set permissions on input devices so unprivileged QEMU can access them
    if (sudoUser && sudoUser[0] != '\0') {
        struct passwd* pwd = getpwnam(sudoUser);
        if (pwd) {
            for (const auto &dev : inputDevices) {
                if (chown(dev.path.c_str(), pwd->pw_uid, pwd->pw_gid) != 0) {
                    std::cerr << "[Warning] Failed to change ownership of " << dev.path
                              << ": " << strerror(errno) << std::endl;
                }
            }
        }
    }

    if (inputDevices.empty()) {
        std::cerr << "[Warning] No input devices found. You will have no control over the VM!" << std::endl;
    }

    // 4. Start TPM 2.0 emulator for guest OS compatibility
    m_tpmPid = startTpmEmulator();
    if (m_tpmPid < 0) {
        std::cerr << "[Warning] Failed to start TPM emulator. Some guest OSes may require TPM support." << std::endl;
    }

    // STATE PERSISTENCE:
    // We are about to exec() into QEMU, which will wipe this process memory.
    // We must save critical cleanup state (TPM PID, Hugepages, GPU BDF) to disk so the Parent
    // process can read it when QEMU exits.
    {
        std::ofstream stateFile(statePath);
        if (stateFile) {
            stateFile << m_tpmPid << "\n";
            stateFile << (m_hugepagesModified ? m_originalHugepages : 0) << "\n";
            stateFile << gpu.pciAddress << "\n";
            stateFile << gpu.audioPciAddress << "\n";
            stateFile.close();
        } else {
            std::cerr << "[Warning] Failed to save runtime state. Cleanup might be incomplete." << std::endl;
        }
    }

    // Construct QEMU arguments
    std::vector<std::string> args;
    args.push_back("qemu-system-x86_64");

    // Machine Type with hypervisor hiding
    args.push_back("-name");
    args.push_back(m_machineId.empty() ? Config::VmName : m_machineId);
    args.push_back("-enable-kvm");
    // vmport=off: Disables VMware I/O port (helps hide virtualization)
    args.push_back("-machine"); args.push_back("q35,accel=kvm,kernel_irqchip=on,vmport=off");

    // CPU configuration with Hyper-V enlightenments for Windows 11 compatibility
    // Modern NVIDIA drivers (465+) and Windows 11 work BETTER when they know they're virtualized
    // Rather than hiding the hypervisor, we present as Hyper-V which Windows trusts
    //
    // IMPORTANT: Old guides recommend kvm=off,-hypervisor but this causes Error 43 on modern systems
    // because it creates an inconsistent CPU state (Hyper-V features enabled but hypervisor bit hidden)
    //
    // hv_vendor_id: Identifies as Hyper-V (Windows trusts this)
    // hv_relaxed: Relaxed timing for timer interrupts (reduces CPU usage)
    // hv_vapic: Virtual APIC (performance optimization)
    // hv_time: Hyper-V time source (better time sync)
    // hv_spinlocks: Spinlock optimization for Windows SMP
    // +kvm_pv_unhalt: Prevents busy-waiting on halted vCPUs
    std::string cpuArg = "host,hv_vendor_id=1234567890ab,hv_relaxed,hv_vapic,hv_time,hv_spinlocks=0x1fff,+kvm_pv_unhalt";

    // CPU vendor-specific optimizations and security features
    if (cpu.isRyzen) {
        // AMD Ryzen flags:
        // +topoext: Extended topology enumeration (required for proper core/thread detection)
        // +ibpb: Indirect Branch Prediction Barrier (Spectre v2 mitigation)
        // +virt-ssbd: Virtualized Speculative Store Bypass Disable (Spectre v4 mitigation)
        // +pdpe1gb: 1GB page support (performance optimization)
        cpuArg += ",+topoext,+ibpb,+virt-ssbd,+pdpe1gb";
    } else {
        // Intel flags:
        // +pcid: Process-Context Identifiers (performance optimization for page tables)
        // +spec-ctrl: Speculation Control (Spectre/Meltdown mitigations)
        // +ssbd: Speculative Store Bypass Disable (Spectre v4 mitigation)
        // +pdpe1gb: 1GB page support (performance optimization)
        cpuArg += ",+pcid,+spec-ctrl,+ssbd,+pdpe1gb";
    }
    args.push_back("-cpu"); args.push_back(cpuArg);

    // SMP
    std::string smpArg = std::to_string(cpu.allocatedCores * cpu.threadsPerCore) + 
                         ",sockets=1,cores=" + std::to_string(cpu.allocatedCores) + 
                         ",threads=" + std::to_string(cpu.threadsPerCore);
    args.push_back("-smp"); args.push_back(smpArg);

    // Memory (with hugepages if available, standard otherwise)
    args.push_back("-m"); args.push_back(std::to_string(ram) + "G");
    if (useHugepages) {
        args.push_back("-mem-prealloc");
        args.push_back("-mem-path"); args.push_back("/dev/hugepages");
    }

    // Firmware (OVMF)
    args.push_back("-drive");
    args.push_back("if=pflash,format=raw,readonly=on,file=" + qemuPath(Config::OvmfCodePath));
    args.push_back("-drive");
    args.push_back("if=pflash,format=raw,file=" + qemuPath(m_paths.firmwareVariables));

    // VFIO Passthrough (The "Metal" part)
    args.push_back("-device");
    args.push_back("ioh3420,id=root_port1,chassis=0,slot=0,bus=pcie.0");

    // GPU
    args.push_back("-device");
    std::string gpuDeviceArg = "vfio-pci,host=" + gpu.pciAddress + ",id=hostdev1,bus=root_port1,addr=0x00,multifunction=on";
    if (gpu.needsRom && !gpu.romPath.empty()) {
        gpuDeviceArg += ",romfile=" + gpu.romPath;
        std::cout << "[VxM] Using GPU ROM file: " << gpu.romPath << std::endl;
    }
    args.push_back(gpuDeviceArg);

    args.push_back("-device");
    args.push_back("vfio-pci,host=" + gpu.audioPciAddress + ",id=hostdev2,bus=root_port1,addr=0x00.1");

    // System disk
    args.push_back("-drive");
    args.push_back("if=none,id=disk0,cache=none,format=raw,aio=native,file=" + qemuPath(m_paths.disk));
    args.push_back("-device");
    args.push_back(profile.diskDevice == "nvme" ? "nvme,drive=disk0,serial=vxm-systemdisk,bootindex=1"
        : "virtio-blk-pci,drive=disk0");

    for (size_t index = 0; index < profile.additionalDisks.size(); ++index) {
        const auto id = "extra" + std::to_string(index);
        args.insert(args.end(), {"-drive", "if=none,id=" + id + ",format=raw,file="
            + qemuPath(m_paths.directory / profile.additionalDisks[index]), "-device", "virtio-blk-pci,drive=" + id});
    }

    // ISOs
    args.push_back("-drive");
    args.push_back("if=none,id=installer,media=cdrom"
        + (m_paths.installationImage.empty() ? std::string() : ",format=raw") + ",readonly=on"
        + (m_paths.installationImage.empty() ? std::string() : ",file=" + qemuPath(m_paths.installationImage)));
    args.push_back("-device"); args.push_back("ide-cd,bus=ide.1,drive=installer");
    args.push_back("-drive");
    args.push_back("if=none,id=drivers,media=cdrom,format=raw,readonly=on,file=" + qemuPath(Config::VirtioIso));
    args.push_back("-device"); args.push_back("ide-cd,bus=ide.2,drive=drivers");

    // Network
    args.push_back("-netdev");
    args.push_back(Config::NetworkBackend + ",id=network0");
    args.push_back("-device");
    args.push_back("virtio-net,netdev=network0,mac=" + mac);

    // TPM 2.0
    if (m_tpmPid > 0 && fs::exists(m_paths.tpmSocket)) {
        args.push_back("-chardev");
        args.push_back("socket,id=chrtpm,path=" + qemuPath(m_paths.tpmSocket));
        args.push_back("-tpmdev");
        args.push_back("emulator,id=tpm0,chardev=chrtpm");
        args.push_back("-device");
        args.push_back("tpm-tis,tpmdev=tpm0");
    }

    // Audio
    args.push_back("-audiodev");
    args.push_back(Config::AudioBackend + ",id=snd0");
    args.push_back("-device");
    args.push_back("ich9-intel-hda");
    args.push_back("-device");
    args.push_back("hda-duplex,audiodev=snd0");

    // USB Controller (Always present)
    args.push_back("-device"); args.push_back("nec-usb-xhci,id=xhci");

    // Input passthrough
    if (!inputDevices.empty()) {
        auto inputArgs = inputMgr.generateQemuArgs(inputDevices);
        args.insert(args.end(), inputArgs.begin(), inputArgs.end());
    } else {
        // Fallback to USB tablet
        args.push_back("-device"); args.push_back("usb-tablet,bus=xhci.0");
    }

    // Looking Glass
    if (profile.lookingGlassEnabled) {
        if (detectLookingGlass()) {
            if (fs::exists("/dev/kvmfr0")) {
                std::cout << "[VxM] Looking Glass: Using kvmfr kernel module" << std::endl;
                fixFileOwnership("/dev/kvmfr0");

                args.push_back("-object");
                args.push_back("memory-backend-file,id=ivshmem,share=on,mem-path=/dev/kvmfr0,size=" +
                               std::to_string(Config::LookingGlassShmSizeMb) + "M");
                args.push_back("-device");
                args.push_back("ivshmem-plain,memdev=ivshmem,bus=pcie.0");
            } else if (createLookingGlassShm(Config::LookingGlassShmSizeMb)) {
                std::cout << "[VxM] Looking Glass: Using shared memory file" << std::endl;
                args.push_back("-object");
                args.push_back("memory-backend-file,id=ivshmem,share=on,mem-path=" +
                               qemuPath(m_paths.lookingGlass) + ",size=" +
                               std::to_string(Config::LookingGlassShmSizeMb) + "M");
                args.push_back("-device");
                args.push_back("ivshmem-plain,memdev=ivshmem,bus=pcie.0");
            }
        } else {
            std::cerr << "[Warning] Looking Glass enabled but no IVSHMEM support available." << std::endl;
        }
    }

    // Display: Use the passed-through GPU directly
    // -vga none disables QEMU's emulated VGA
    // -nographic is REQUIRED for GPU passthrough to display on physical monitors
    args.push_back("-vga"); args.push_back("none");
    args.push_back("-nographic");

    // DDC/CI
    if (profile.ddcEnabled && !profile.ddcMonitor.empty()) {
        std::cout << "[VxM] DDC/CI: Switching monitor to guest input..." << std::endl;
        if (switchMonitorInput(profile.ddcMonitor, profile.ddcGuestInput)) {
            m_ddcEnabled = true;
            m_ddcMonitor = profile.ddcMonitor;
            m_ddcHostInput = profile.ddcHostInput;
        }
    }

    const auto monitor = qmpArguments(m_paths);
    args.insert(args.end(), monitor.begin(), monitor.end());
    executeQemu(args);
}

void VirtualMachine::startLogging()
{
    std::cout << "[VxM] Launch log: " << m_paths.log << std::endl;
    redirectLaunchLog(m_paths.log);
    fixFileOwnership(m_paths.log);
}

void VirtualMachine::startStandard()
{
    if (!acquireInstanceLock())
        throw std::runtime_error("Another VxM instance is already running.");
    HardwareDetection hardware;
    auto cpu = hardware.detectCpuTopology();
    auto profile = m_profile;
    const auto memory = m_allocatedMemory;
    ProfileManager::validateResources(profile);
    cpu.allocatedCores = static_cast<uint32_t>(m_allocatedCores);
    if (profile.macAddress.empty()) {
        profile.macAddress = hardware.generateMacAddress();
        ProfileManager(m_machineId).saveProfile(profile);
    }
    // Persist cleanup state before spawning TPM or QEMU.
    {
        std::ofstream state(m_paths.state);
        if (!(state << "-1\n0\n\n\n"))
            throw std::runtime_error("Could not write virtual machine runtime state.");
    }
    m_tpmPid = startTpmEmulator();
    {
        std::ofstream state(m_paths.state);
        if (!(state << m_tpmPid << "\n0\n\n\n"))
            throw std::runtime_error("Could not save virtual machine runtime state.");
    }
    const auto driverIso = fs::is_regular_file(Config::VirtioIso) ? Config::VirtioIso : fs::path();
    executeQemu(standardQemuArguments(profile, m_paths, cpu, memory,
        Config::OvmfCodePath, m_tpmPid > 0, driverIso));
}

void VirtualMachine::executeQemu(const std::vector<std::string> &args)
{
    std::cout << "[VxM] QEMU PID: " << getpid() << "\n[VxM] Command:";
    for (const auto &argument : args) std::cout << ' ' << std::quoted(argument);
    std::cout << std::endl;
    std::vector<char *> argv;
    for (const auto &argument : args) argv.push_back(const_cast<char *>(argument.c_str()));
    argv.push_back(nullptr);

    // Drop root privileges before executing QEMU
    // Running QEMU as root is a severe security risk. If a VM escape occurs,
    // the attacker immediately gains root access to the host.
    const auto invokingName = invokingUserName();
    const char *sudoUser = geteuid() == 0 && invokingUserId() != 0 ? invokingName.c_str() : nullptr;
    if (geteuid() == 0 && sudoUser && sudoUser[0] != '\0') {
        // Get the original user's UID and GID
        struct passwd* pwd = getpwnam(sudoUser);
        if (!pwd) {
            std::cerr << "[Error] Failed to lookup user " << sudoUser << " for privilege drop." << std::endl;
            throw std::runtime_error("Cannot drop privileges - user lookup failed");
        }

        uid_t targetUid = pwd->pw_uid;
        gid_t targetGid = pwd->pw_gid;

        // Set up PulseAudio environment before dropping privileges
        // This ensures QEMU can connect to the user's PulseAudio server
        std::string runtimeDir = std::string("/run/user/") + std::to_string(targetUid);
        std::string pulseSocket = runtimeDir + "/pulse/native";

        setenv("XDG_RUNTIME_DIR", runtimeDir.c_str(), 1);
        setenv("PULSE_SERVER", ("unix:" + pulseSocket).c_str(), 1);

        // Increase locked memory limit before dropping privileges
        // VFIO needs to lock GPU MMIO regions in memory, which can be large (several GB)
        // Set to unlimited while we're still root, this persists after dropping privileges
        if (usesPassthrough()) {
            struct rlimit memlock_limit;
            memlock_limit.rlim_cur = RLIM_INFINITY;
            memlock_limit.rlim_max = RLIM_INFINITY;
            if (setrlimit(RLIMIT_MEMLOCK, &memlock_limit) != 0) {
                std::cerr << "[Warning] Failed to set RLIMIT_MEMLOCK: " << strerror(errno) << std::endl;
                std::cerr << "          VFIO may fail to allocate memory for GPU MMIO regions." << std::endl;
            }
        }

        // Restore the invoking user's groups before dropping root privileges.
        if (initgroups(sudoUser, targetGid) != 0)
            throw std::runtime_error("Failed to initialize the invoking user's groups.");
        if (setgid(targetGid) != 0) {
            std::cerr << "[Error] Failed to drop GID: " << strerror(errno) << std::endl;
            throw std::runtime_error("Failed to drop group privileges");
        }
        if (setuid(targetUid) != 0) {
            std::cerr << "[Error] Failed to drop UID: " << strerror(errno) << std::endl;
            throw std::runtime_error("Failed to drop user privileges");
        }

        std::cout << "[VxM] Dropped privileges: QEMU will run as user " << sudoUser
                  << " (UID=" << targetUid << ", GID=" << targetGid << ")" << std::endl;

        // Verify we can't regain root
        if (setuid(0) == 0) {
            std::cerr << "[Error] Privilege drop failed - still able to become root!" << std::endl;
            throw std::runtime_error("Incomplete privilege drop detected");
        }
    } else if (geteuid() == 0) {
        std::cerr << "[Warning] Running as root without SUDO_USER set - QEMU will run with root privileges!" << std::endl;
        std::cerr << "          This is a SEVERE SECURITY RISK. Please run with: sudo -E vxm start" << std::endl;
    }

    execvp(argv[0], argv.data());

    std::cerr << "[Error] Failed to execute QEMU: " << strerror(errno) << std::endl;
    throw std::runtime_error("Failed to execute QEMU");
}

bool VirtualMachine::detectLookingGlass() const
{
    if (fs::exists("/dev/kvmfr0")) return true;
    // Use fork/exec instead of std::system()
    int ret = execCommandSecure({"modprobe", "kvmfr"}, true);
    if (ret == 0 && fs::exists("/dev/kvmfr0")) return true;
    if (fs::exists("/dev/shm")) return true;
    return false;
}

bool VirtualMachine::createLookingGlassShm(uint64_t sizeMb) const
{
    uint64_t sizeBytes = sizeMb * 1024 * 1024;

    if (fs::exists(m_paths.lookingGlass)) {
        fs::remove(m_paths.lookingGlass);
    }

    std::ofstream shmFile(m_paths.lookingGlass, std::ios::binary);
    if (!shmFile) {
        std::cerr << "[Error] Failed to create Looking Glass shared memory file." << std::endl;
        return false;
    }
    shmFile.close();

    if (truncate(m_paths.lookingGlass.c_str(), sizeBytes) != 0) {
        std::cerr << "[Error] Failed to resize Looking Glass shared memory." << std::endl;
        return false;
    }

    fs::permissions(m_paths.lookingGlass,
                    fs::perms::owner_read | fs::perms::owner_write |
                    fs::perms::group_read | fs::perms::group_write);

    fixFileOwnership(m_paths.lookingGlass);

    std::cout << "[VxM] Looking Glass shared memory created: " << m_paths.lookingGlass
              << " (" << sizeMb << " MB)" << std::endl;
    return true;
}

bool VirtualMachine::switchMonitorInput(const std::string &monitor, uint8_t inputValue) const
{
    // Use fork/exec instead of std::system()
    if (execCommandSecure({"which", "ddcutil"}, true) != 0) {
        std::cerr << "[Warning] ddcutil not found. Cannot switch monitor input." << std::endl;
        return false;
    }

    // Build ddcutil command arguments safely
    std::vector<std::string> args = {"ddcutil"};

    if (!monitor.empty() && std::isdigit(static_cast<unsigned char>(monitor[0]))) {
        args.push_back("--bus");
        args.push_back(monitor);
    } else if (!monitor.empty()) {
        args.push_back("--display");
        args.push_back(monitor);
    }

    args.push_back("setvcp");

    // Format VCP code and input value as hex strings
    std::ostringstream vcpCode, inputVal;
    vcpCode << "0x" << std::hex << static_cast<int>(Config::DdcInputSourceVcp);
    inputVal << "0x" << std::hex << static_cast<int>(inputValue);

    args.push_back(vcpCode.str());
    args.push_back(inputVal.str());

    int ret = execCommandSecure(args, true);
    if (ret != 0) {
        std::cerr << "[Warning] Failed to switch monitor input via DDC/CI." << std::endl;
        return false;
    }

    return true;
}

void VirtualMachine::reset()
{
    std::cout << "[VxM] Resetting VxM..." << std::endl;

    std::vector<fs::path> pathsToRemove = {
        Config::VxmDir,
        fs::path(Config::HomeDir) / ".config" / "vxm"
    };

    bool anyErrors = false;
    bool permissionError = false;

    for (const auto &path : pathsToRemove) {
        if (fs::exists(path)) {
            try {
                if (fs::is_directory(path)) {
                    std::cout << "[VxM] Removing directory: " << path << std::endl;
                    fs::remove_all(path);
                } else {
                    std::cout << "[VxM] Removing file: " << path << std::endl;
                    fs::remove(path);
                }
            } catch (const std::exception &e) {
                std::string errorMsg = e.what();
                std::cerr << "[Error] Failed to remove " << path << ": " << errorMsg << std::endl;
                if (errorMsg.find("Permission denied") != std::string::npos ||
                    errorMsg.find("permission") != std::string::npos) {
                    permissionError = true;
                }
                anyErrors = true;
            }
        }
    }

    if (!anyErrors) {
        std::cout << "[VxM] Reset complete. All VxM files have been removed." << std::endl;
    } else {
        if (permissionError) {
            std::cerr << "[VxM] Reset failed due to permission errors.\n"
                      << "      Some files may have been created by root during 'vxm start'.\n"
                      << "      Please run: sudo vxm reset" << std::endl;
        } else {
            std::cerr << "[VxM] Reset completed with errors. Some files may not have been removed." << std::endl;
        }
    }
}

} // namespace VxM
