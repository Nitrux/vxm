# VxM — Nitrux Hypervisor Orchestrator | ![License](https://img.shields.io/badge/License-BSD--3--Clause-blue)

# Introduction

VxM is a virtual machine manager for Nitrux, with a graphical library and command-line interface for creating and running virtual machines. Guests can use a standard virtual display on single-GPU systems or dedicate a secondary GPU through VFIO PCI passthrough for direct hardware access.

The manager provides VM lifecycle and storage operations, an integrated SPICE console, and configurable host integration. GPU passthrough uses IOMMU isolation and privileged hardware preparation while QEMU runs unprivileged.

## Features

- **Virtual Machine Library**: Create and configure virtual machines, search the library, and inspect VM information.
- **Standard Display and GPU Passthrough**: Run guests with virtual graphics or assign an isolated secondary GPU bound to vfio-pci, with host-driver restoration after VM shutdown.
- **VM Management**: Import disk images or VxM exports, clone and export machines, manage virtual disks and installation media, and create, restore, or delete snapshots.
- **SPICE Console**: View standard-display guests with display previews, fullscreen controls, keyboard capture, and guest power controls.
- **Host Integration**: Configure shared clipboard, file transfer, shared folders, USB redirection, and network port forwarding.
- **Guest Architectures**: Create x86-64 and ARM64 virtual machines.
- **GPU Binding Controls**: Configure persistent GPU binding from the GUI or CLI; the GUI shows binding state and provides progress and reboot controls.
- **DDC/CI Automation**: Switch monitor inputs on VM state changes when configured.
- **Latency Optimization**: Reserve hugepages when available and initialize IVSHMEM when Looking Glass is enabled.
- **Firmware and TPM**: Configure guest firmware and Secure Boot, with managed swtpm support.
- **Evdev Input Arbitration**: Supports direct input passthrough with grab_all=on and ctrl-ctrl interrupt handling.

## GPU passthrough requirements

> [!IMPORTANT]
> GPU passthrough requires the following hardware. Standard VMs use virtual graphics and can run on a single-GPU host.

* **GPU Architecture:**
    * **Required:** Two separate GPUs (e.g., Integrated AMD/Intel + Discrete Radeon/Nvidia).

> [!WARNING]
> GPU passthrough requires a secondary GPU; standard mode keeps the host GPU available.

* **Motherboard:**
    * IOMMU (VT-d / AMD-Vi) enabled in BIOS.
    * UEFI Boot enabled.

* **Display:**
    * A monitor with two inputs (e.g., DP for host OS, HDMI for guest OS) OR two separate monitors.

## Usage

Launch the graphical manager with `vxm-gui`, or use the `vxm` command-line interface:

```
Usage:
  vxm [COMMAND] <options>

Commands:
  init                     Initialize storage, directory structure, and download required drivers.
  list [--json]            List saved virtual machines and their UUIDs.
  start                    Boot the virtual machine. (root required for passthrough)
  console                  Open the VM's SPICE console.
  shutdown                 Request guest shutdown through ACPI.
  pause / resume           Pause or resume guest execution.
  reset-vm / force-off     Reset the guest or terminate QEMU.
  status                   Show current VM status and hardware binding state.
  log                      Print the selected VM's launch log.
  import <disk|bundle> <path> <name>   Import a disk image or VxM export.
  clone --vm <uuid> <name>             Clone a stopped VM.
  export --vm <uuid> <directory>       Export a portable directory.
  delete --vm <uuid> --yes             Delete a stopped VM and its data.
  disk / media                         Manage VM disks and installation media.
  snapshot --vm <uuid> <operation>     List, create, restore or delete snapshots.
  list-gpus                Scan system for available GPUs and display PCI addresses.
  fingerprint              Display the system fingerprint (DMI UUID). (requires root)
  config                   Update configuration and hardware profiles.
  reset                    Remove all VxM files and configuration.

Config options:
  vxm config --graphics <standard|passthrough>
  vxm config --display-device <virtio|qxl|vga>
  vxm config --disk-device <sata|virtio>
  vxm config --network-device <e1000e|virtio>
  vxm config --set-gpu <PCI_ADDRESS|NAME>   Set specific GPU for passthrough
  vxm config --enable-binding               Enable Static Binding (requires root + reboot)
  vxm config --disable-binding              Disable Static Binding (requires root + reboot)

Other options:
  vxm list-gpus [--json]
  vxm fingerprint [--json]
  vxm status [--json]
  vxm {init|start|status|config} --vm <UUID> [options]

Notes:
  - Root is required for passthrough start, fingerprint and config --enable/disable-binding
  - Use 'sudo -E vxm <command>' to preserve the user environment.
  - Static Binding is required for GPU passthrough only.
```

# Licensing

The license for this repository and its contents is **BSD-3-Clause**.

# Issues

If you find problems with the contents of this repository, please create an issue and use the **🐞 Bug report** template.

## Submitting a bug report

Before submitting a bug, you should look at the [existing bug reports](https://github.com/Nitrux/vxm/issues) to verify that no one has reported the bug already.

©2026 Nitrux Latinoamericana S.C.
