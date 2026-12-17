// SPDX-License-Identifier: BSD-3-Clause
#include "QemuConfiguration.h"
#include "LaunchRequirements.h"
#include <stdexcept>
#include <algorithm>

namespace VxM {
std::string qemuOptionValue(const std::string &value)
{
    std::string result;
    for (char character : value) {
        result += character;
        if (character == ',') result += ',';
    }
    return result;
}

std::vector<std::string> qmpArguments(const MachinePaths &paths)
{
    return {"-qmp", "unix:" + qemuOptionValue(paths.qmpSocket.string()) + ",server=on,wait=off"};
}

std::vector<std::string> standardQemuArguments(const Profile &profile, const MachinePaths &paths,
    const CpuInfo &cpu, uint64_t memoryGiB, const std::filesystem::path &firmwareCode,
    bool tpm, const std::filesystem::path &driverIso)
{
    const bool arm = profile.architecture == "aarch64";
    const bool kvm = usesKvm(profile);
    if ((profile.architecture != "x86_64" && !arm)
        || (arm && (profile.displayDevice != "virtio" || profile.diskDevice == "sata"))
        || (profile.displayDevice != "virtio" && profile.displayDevice != "qxl" && profile.displayDevice != "vga")
        || (profile.diskDevice != "sata" && profile.diskDevice != "virtio" && profile.diskDevice != "nvme")
        || (profile.networkDevice != "e1000e" && profile.networkDevice != "virtio")
        || (profile.diskIoMode != "threads" && profile.diskIoMode != "io_uring")
        || (profile.diskCacheMode != "writeback" && profile.diskCacheMode != "none")
        || (profile.networkMode == "tap" && (profile.networkDevice != "virtio" || profile.tapName.empty()))
        || cpu.allocatedCores == 0 || cpu.threadsPerCore == 0 || memoryGiB == 0)
        throw std::runtime_error("Invalid standard virtual machine device configuration.");
    const auto option = [](const auto &path) { return qemuOptionValue(path.string()); };
    const auto diskOptions = ",cache=" + profile.diskCacheMode + ",aio=" + profile.diskIoMode;
    const auto queues = std::to_string(std::min<uint64_t>(4, uint64_t(cpu.allocatedCores) * cpu.threadsPerCore));
    std::vector<std::string> args {
        qemuExecutable(profile), "-name", qemuOptionValue(profile.name.empty() ? "VxM" : profile.name),
        "-machine", std::string(arm ? "virt" : "q35") + (kvm ? ",accel=kvm" : ",accel=tcg") + (!arm && profile.secureBoot == "enabled" ? ",smm=on" : ""),
        "-cpu", kvm ? (!arm && (cpu.isRyzen || cpu.vendor == "AuthenticAMD") && cpu.threadsPerCore > 1
            ? "host,topoext=on" : "host") : arm ? "cortex-a72" : "max",
        "-smp", std::to_string(cpu.allocatedCores * cpu.threadsPerCore) + ",sockets=1,cores="
            + std::to_string(arm ? cpu.allocatedCores * cpu.threadsPerCore : cpu.allocatedCores)
            + ",threads=" + std::to_string(arm ? 1 : cpu.threadsPerCore),
        "-m", std::to_string(memoryGiB) + "G",
        "-drive", "if=pflash,format=raw,readonly=on,file=" + option(firmwareCode),
        "-drive", "if=pflash,format=raw,file=" + option(paths.firmwareVariables),
        "-drive", "if=none,id=systemdisk,format=raw,file=" + option(paths.disk) + diskOptions,
        "-device", profile.diskDevice == "nvme" ? "nvme,drive=systemdisk,serial=vxm-systemdisk,bootindex=1"
            : profile.diskDevice == "virtio" ? "virtio-blk-pci,drive=systemdisk,bootindex=1,iothread=storage0,num-queues=" + queues
            : "ide-hd,bus=ide.0,drive=systemdisk,bootindex=1",
        "-drive", "if=none,id=installer,media=cdrom"
            + (paths.installationImage.empty() ? std::string() : ",format=raw") + ",readonly=on"
            + (paths.installationImage.empty() ? std::string() : ",file=" + option(paths.installationImage)),
        "-device", arm ? "virtio-scsi-pci,id=scsi0" : "ide-cd,bus=ide.1,drive=installer,bootindex=2",
        "-boot", "menu=on",
        "-device", "qemu-xhci,id=xhci", "-device", "usb-kbd,bus=xhci.0",
        "-device", "usb-tablet,bus=xhci.0",
        "-vga", arm || profile.acceleratedGraphics ? "none" : profile.displayDevice == "vga" ? "std" : profile.displayDevice,
        "-display", profile.acceleratedGraphics ? "egl-headless,rendernode=" + qemuOptionValue(profile.renderNode) : "none",
        "-spice", "unix=on,addr=" + option(paths.spiceSocket) + ",disable-ticketing=on"
            + (profile.clipboardEnabled ? "" : ",disable-copy-paste=on")
            + (profile.fileTransferEnabled ? "" : ",disable-agent-file-xfer=on"),
        "-device", "virtio-serial-pci,id=serial0",
        "-chardev", "spicevmc,id=vdagent,name=vdagent",
        "-device", "virtserialport,bus=serial0.0,chardev=vdagent,name=com.redhat.spice.0",
        "-audiodev", "spice,id=audio0", "-device", "ich9-intel-hda",
        "-device", "hda-duplex,audiodev=audio0"
    };
    if (!arm && profile.secureBoot == "enabled") args.insert(args.end(), {"-global", "driver=cfi.pflash01,property=secure,value=on"});
    if (profile.diskDevice == "virtio") args.insert(args.end(), {"-object", "iothread,id=storage0"});
    if (arm) args.insert(args.end(), {"-device", "scsi-cd,bus=scsi0.0,drive=installer,bootindex=2", "-device",
        profile.acceleratedGraphics ? "virtio-gpu-gl-pci" : "virtio-gpu-pci"});
    else if (profile.acceleratedGraphics) args.insert(args.end(), {"-device", "virtio-vga-gl"});
    if (profile.networkMode != "none") {
        std::string network;
        if (profile.networkMode == "tap") network = "tap,id=network0,ifname=" + qemuOptionValue(profile.tapName)
            + ",script=no,downscript=no,vhost=on";
        else if (profile.networkMode == "bridge") network = "bridge,id=network0,br=" + qemuOptionValue(profile.bridgeName);
        else if (profile.networkMode == "user") {
            network = "user,id=network0";
            for (const auto &forward : profile.portForwards)
                network += ",hostfwd=" + forward.protocol + ":127.0.0.1:" + std::to_string(forward.hostPort)
                    + "-:" + std::to_string(forward.guestPort);
        } else throw std::runtime_error("Unknown network mode.");
        args.insert(args.end(), {"-netdev", network, "-device",
            (profile.networkDevice == "virtio" ? "virtio-net-pci" : "e1000e")
                + std::string(",netdev=network0,mac=") + profile.macAddress});
    }
    for (size_t index = 0; index < profile.additionalDisks.size(); ++index) {
        const auto id = "extra" + std::to_string(index);
        args.insert(args.end(), {"-drive", "if=none,id=" + id + ",format=raw,file="
            + option(paths.directory / profile.additionalDisks[index]) + diskOptions,
            "-object", "iothread,id=storage" + std::to_string(index + 1),
            "-device", "virtio-blk-pci,drive=" + id + ",iothread=storage" + std::to_string(index + 1) + ",num-queues=" + queues});
    }
    if (!profile.sharedDirectory.empty()) {
        args.insert(args.end(), {"-chardev", "spiceport,id=webdav,name=org.spice-space.webdav.0",
            "-device", "virtserialport,bus=serial0.0,chardev=webdav,name=org.spice-space.webdav.0"});
    }
    if (profile.usbRedirection) {
        for (int index = 0; index < 2; ++index) {
            const auto id = "usbredir" + std::to_string(index);
            args.insert(args.end(), {"-chardev", "spicevmc,id=" + id + ",name=usbredir",
                "-device", "usb-redir,chardev=" + id + ",bus=xhci.0"});
        }
    }
    if (!arm && !driverIso.empty()) {
        args.insert(args.end(), {"-drive", "if=none,id=drivers,media=cdrom,readonly=on,format=raw,file=" + option(driverIso),
            "-device", "ide-cd,bus=ide.2,drive=drivers"});
    }
    if (tpm) {
        args.insert(args.end(), {"-chardev", "socket,id=chrtpm,path=" + option(paths.tpmSocket),
            "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", arm ? "tpm-tis-device,tpmdev=tpm0" : "tpm-tis,tpmdev=tpm0"});
    }
    const auto monitor = qmpArguments(paths);
    args.insert(args.end(), monitor.begin(), monitor.end());
    return args;
}
}
