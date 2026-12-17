// SPDX-License-Identifier: BSD-3-Clause
#include "backend/qemu/QemuConfiguration.h"
#include "backend/qemu/LaunchRequirements.h"
#include "backend/qemu/LaunchLog.h"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <sys/wait.h>
#include <unistd.h>

static void require(bool condition, const char *message)
{ if (!condition) throw std::runtime_error(message); }
static bool has(const std::vector<std::string> &args, const std::string &value)
{ return std::find(args.begin(), args.end(), value) != args.end(); }
static std::string read(const std::filesystem::path &path)
{ std::ifstream file(path); return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()}; }

int main()
{
    char temporary[] = "/tmp/vxm-standard-XXXXXX";
    const char *directory = mkdtemp(temporary);
    if (!directory) return 1;
    try {
        VxM::Profile profile;
        profile.name = "Guest, one";
        profile.macAddress = "52:54:00:12:34:56";
        VxM::MachinePaths paths;
        paths.disk = "/tmp/guest, disk.img";
        paths.installationImage = "/tmp/installer, image.iso";
        paths.firmwareVariables = "/tmp/vars.fd";
        paths.tpmSocket = "/tmp/tpm.sock";
        paths.qmpSocket = "/tmp/qmp.sock";
        paths.spiceSocket = "/tmp/spice.sock";
        VxM::CpuInfo cpu;
        cpu.allocatedCores = 2;
        cpu.threadsPerCore = 2;
        auto args = VxM::standardQemuArguments(profile, paths, cpu, 8, "/tmp/code.fd", true);
        require(has(args, "Guest,, one"), "Guest name is not escaped");
        require(has(args, "4,sockets=1,cores=2,threads=2"), "CPU topology is wrong");
        require(has(args, "8G"), "Memory was not applied");
        require(has(args, "ide-hd,bus=ide.0,drive=systemdisk,bootindex=1"), "Default SATA disk missing");
        require(has(args, "if=none,id=systemdisk,format=raw,file=/tmp/guest,, disk.img,cache=writeback,aio=threads"), "Disk path was not escaped");
        require(has(args, "if=none,id=installer,media=cdrom,format=raw,readonly=on,file=/tmp/installer,, image.iso"), "Installation media incorrect");
        require(has(args, "e1000e,netdev=network0,mac=52:54:00:12:34:56"), "Default network device missing");
        require(has(args, "unix=on,addr=/tmp/spice.sock,disable-ticketing=on"), "Private SPICE endpoint missing");
        require(has(args, "virtserialport,bus=serial0.0,chardev=vdagent,name=com.redhat.spice.0"), "SPICE agent channel missing");
        require(has(args, "unix:/tmp/qmp.sock,server=on,wait=off"), "QMP endpoint missing");
        require(has(args, "usb-kbd,bus=xhci.0") && has(args, "usb-tablet,bus=xhci.0"), "Virtual input missing");
        require(has(args, "tpm-tis,tpmdev=tpm0"), "TPM missing");
        for (const auto &argument : args)
            require(argument.find("vfio") == std::string::npos && argument.find("input-linux") == std::string::npos
                && argument.find("hugepages") == std::string::npos, "Standard mode uses host passthrough resources");
        cpu.vendor = "AuthenticAMD";
        args = VxM::standardQemuArguments(profile, paths, cpu, 8, "/tmp/code.fd", false);
        require(has(args, VxM::usesKvm(profile) ? "host,topoext=on" : "max"), "AMD SMT topology feature missing");
        cpu.vendor.clear();
        profile.displayDevice = "qxl";
        profile.diskDevice = "virtio";
        profile.networkDevice = "virtio";
        args = VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/code.fd", false, "/tmp/drivers.iso");
        require(has(args, "qxl") && has(args, "virtio-blk-pci,drive=systemdisk,bootindex=1,iothread=storage0,num-queues=4"), "Device choices ignored");
        require(has(args, "virtio-net-pci,netdev=network0,mac=52:54:00:12:34:56"), "Virtio network ignored");
        require(!has(args, "tpm-tis,tpmdev=tpm0") && has(args, "ide-cd,bus=ide.2,drive=drivers"), "Optional devices incorrect");
        require(has(args, "iothread,id=storage0"), "Virtio system disk has no I/O thread");
        profile.diskIoMode = "io_uring"; profile.diskCacheMode = "none";
        args = VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/code.fd", false);
        require(has(args, "if=none,id=systemdisk,format=raw,file=/tmp/guest,, disk.img,cache=none,aio=io_uring"), "Disk I/O settings ignored");
        profile.diskIoMode = "invalid";
        bool invalidIoRejected = false;
        try { VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/code.fd", false); }
        catch (...) { invalidIoRejected = true; }
        require(invalidIoRejected, "Invalid disk I/O mode accepted");
        profile.diskIoMode = "threads"; profile.diskCacheMode = "writeback";
        profile.diskDevice = "nvme";
        args = VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/code.fd", false);
        require(has(args, "nvme,drive=systemdisk,serial=vxm-systemdisk,bootindex=1"), "NVMe system disk missing");
        require(!has(args, "virtio-blk-pci,drive=systemdisk,bootindex=1,iothread=storage0,num-queues=4")
            && !has(args, "ide-hd,bus=ide.0,drive=systemdisk,bootindex=1"), "NVMe selection retained another system disk device");
        profile.diskDevice = "invalid";
        bool invalidStorageRejected = false;
        try { VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/code.fd", false); }
        catch (...) { invalidStorageRejected = true; }
        require(invalidStorageRejected, "Invalid storage controller accepted");
        profile.diskDevice = "virtio";
        paths.installationImage.clear();
        profile.displayDevice = "virtio";
        profile.acceleratedGraphics = true;
        profile.clipboardEnabled = false;
        profile.fileTransferEnabled = false;
        profile.sharedDirectory = "/tmp/shared";
        profile.usbRedirection = true;
        profile.portForwards = {{"tcp", 2222, 22}};
        profile.additionalDisks = {"disk-extra.img"};
        args = VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/code.fd", false);
        require(has(args, "if=none,id=installer,media=cdrom,readonly=on"), "Ejected optical drive still requires an ISO");
        require(has(args, "user,id=network0,hostfwd=tcp:127.0.0.1:2222-:22"), "Forwarding is missing or exposed on all host interfaces");
        const auto display = std::find(args.begin(), args.end(), "-display");
        require(has(args, "virtio-vga-gl") && display != args.end() && std::next(display) != args.end()
            && *std::next(display) == "egl-headless,rendernode=/dev/dri/renderD128", "VirGL rendering GPU was not applied");
        require(std::none_of(args.begin(), args.end(), [](const auto &value) { return value.find(",gl=on") != std::string::npos; }),
            "Framebuffer SPICE was combined with a second OpenGL display backend");
        require(has(args, "virtserialport,bus=serial0.0,chardev=webdav,name=org.spice-space.webdav.0"), "Shared-folder channel missing");
        require(has(args, "usb-redir,chardev=usbredir0,bus=xhci.0") && has(args, "usb-redir,chardev=usbredir1,bus=xhci.0"), "USB redirection missing");
        require(has(args, "virtio-blk-pci,drive=extra0,iothread=storage1,num-queues=4"), "Additional disk missing");
        require(has(args, "unix=on,addr=/tmp/spice.sock,disable-ticketing=on,disable-copy-paste=on,disable-agent-file-xfer=on"), "Disabled guest integration was ignored");
        profile.networkMode = "none";
        args = VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/code.fd", false);
        require(!has(args, "-netdev"), "Disconnected VM has a network backend");
        profile.networkMode = "bridge"; profile.bridgeName = "br0";
        args = VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/code.fd", false);
        require(has(args, "bridge,id=network0,br=br0"), "Bridge selection ignored");
        profile.networkMode = "tap"; profile.tapName = "tap0";
        args = VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/code.fd", false);
        require(has(args, "tap,id=network0,ifname=tap0,script=no,downscript=no,vhost=on"), "TAP/vhost backend missing");
        profile.networkDevice = "e1000e";
        bool invalidTapRejected = false;
        try { VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/code.fd", false); }
        catch (...) { invalidTapRejected = true; }
        require(invalidTapRejected, "TAP/vhost accepted a non-Virtio adapter");
        profile.networkMode = "user"; profile.networkDevice = "virtio";
        profile.displayDevice = "invalid";
        bool rejected = false;
        try { VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/code.fd", false); }
        catch (...) { rejected = true; }
        require(rejected, "Invalid display device accepted");

        profile = VxM::Profile();
        profile.secureBoot = "enabled";
        args = VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/code.secboot.fd", false);
        require(has(args, VxM::usesKvm(profile) ? "q35,accel=kvm,smm=on" : "q35,accel=tcg,smm=on")
            && has(args, "driver=cfi.pflash01,property=secure,value=on"), "Secure Boot firmware protection missing");
        profile = VxM::Profile();
        profile.architecture = "aarch64";
        profile.diskDevice = "virtio";
        args = VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/arm-code.fd", false);
        require(args.front() == "qemu-system-aarch64", "Wrong ARM emulator");
        require(has(args, VxM::usesKvm(profile) ? "virt,accel=kvm" : "virt,accel=tcg"), "Wrong ARM acceleration mode");
        require(has(args, "virtio-gpu-pci") && has(args, "scsi-cd,bus=scsi0.0,drive=installer,bootindex=2"), "ARM display/installation media missing");
        require(!has(args, "ide-cd,bus=ide.1,drive=installer,bootindex=2") && has(args, "host") == VxM::usesKvm(profile), "ARM inherited x86 devices or CPU");
        profile.diskDevice = "nvme";
        args = VxM::standardQemuArguments(profile, paths, cpu, 4, "/tmp/arm-code.fd", false);
        require(has(args, "nvme,drive=systemdisk,serial=vxm-systemdisk,bootindex=1"), "ARM NVMe disk missing");
        profile.architecture = "invalid";
        require(!VxM::inspectLaunch(profile, {}).errors.empty(), "Unsupported architecture passed preflight");
        profile.architecture = "aarch64";
        const auto fixture = std::filesystem::path(directory);
        const auto *environmentPath = std::getenv("PATH");
        const std::string previousPath = environmentPath ? environmentPath : "";
        setenv("PATH", directory, 1);
        auto readiness = VxM::inspectLaunch(profile, {});
        require(readiness.errors.size() == 2 && readiness.message().find("qemu-system-aarch64") != std::string::npos
            && readiness.message().find("AAVMF") != std::string::npos, "Missing QEMU/firmware feedback is incomplete");
        std::ofstream(fixture / "qemu-system-aarch64") << "fixture";
        std::filesystem::permissions(fixture / "qemu-system-aarch64", std::filesystem::perms::owner_exec | std::filesystem::perms::owner_read);
        std::ofstream(fixture / "code.fd") << "firmware";
        std::ofstream(fixture / "vars.fd") << "variables";
        readiness = VxM::inspectLaunch(profile, {{fixture / "code.fd", fixture / "vars.fd"}});
        require(readiness.errors.empty() && !readiness.executable.empty(), "Readable firmware and executable not detected");
        profile.firmwareCode = (fixture / "code.fd").string();
        profile.firmwareTemplate = (fixture / "vars.fd").string();
        require(VxM::inspectLaunch(profile, {}).firmwareCode == fixture / "code.fd", "Saved firmware selection was discarded");
        std::ofstream(fixture / "saved.fd") << "different-size";
        require(VxM::inspectLaunch(profile, {{fixture / "code.fd", fixture / "vars.fd"}}, fixture / "saved.fd").firmwareCode.empty(),
            "An incompatible firmware variable-store size was accepted");
        profile.firmwareCode.clear(); profile.firmwareTemplate.clear();
        profile.graphicsMode = "passthrough";
        require(!VxM::inspectLaunch(profile, {{fixture / "code.fd", fixture / "vars.fd"}}).errors.empty(), "ARM GPU passthrough passed preflight");
        setenv("PATH", previousPath.c_str(), 1);

        const auto log = std::filesystem::path(directory) / "qemu.log";
        std::ofstream(log) << "previous launch";
        const auto child = fork();
        require(child >= 0, "Could not fork log test");
        if (child == 0) {
            try {
                VxM::redirectLaunchLog(log);
                std::cout << "stdout marker\n";
                std::cerr << "stderr marker\n";
                _exit(0);
            } catch (...) { _exit(1); }
        }
        int status = 0;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0, "Logging failed");
        require(read(log.string() + ".old") == "previous launch", "Previous log was not retained");
        const auto contents = read(log);
        require(contents.find("[VxM] Launch ") != std::string::npos
            && contents.find("stdout marker") != std::string::npos && contents.find("stderr marker") != std::string::npos,
            "Launch output was not captured");
        std::filesystem::remove_all(directory);
        std::cout << "Standard device and launch log tests passed.\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        std::filesystem::remove_all(directory);
        return 1;
    }
}
