# VxM — Nitrux Hypervisor Orchestrator | ![License](https://img.shields.io/badge/License-BSD--3--Clause-blue)

# Introduction

VxM is a hypervisor orchestration utility for Nitrux, engineered to enable concurrent, hardware-accelerated guest execution on multi-GPU workstations. Leveraging VFIO PCI passthrough, it enforces IOMMU isolation to dedicate discrete graphics resources to guest domains.

This architecture circumvents virtualization overhead and emulation layers, granting the guest OS direct hardware control for bare-metal performance characteristics within Nitrux's immutable infrastructure.

## Features

- **Evdev Input Arbitration**: Implements zero-latency input-linux passthrough with grab_all=on and ctrl-ctrl interrupt handling.
- **VFIO GPU Passthrough**: Uses an isolated secondary GPU bound to vfio-pci, with host-driver restoration after VM shutdown.
- **DDC/CI Automation**: Writes VCP commands to the monitor bus to trigger input source switching on VM state changes.
- **Latency Optimization**: Auto-provisions hugepages and initializes IVSHMEM for low-latency frame relay.
- **Firmware/TPM Lifecycle**: Heuristic detection for matching OVMF CODE/VARS pairs and managed swtpm socket execution for guest OS compatibility.
- **Rootless Model**: Unprivileged QEMU execution with privileged pre-flight hardware preparation.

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

```
Usage:
  vxm [COMMAND] <options>

Commands:
  init                     Initialize storage, directory structure, and download required drivers.
  start                    Boot the virtual machine. (GPU passthrough requires root)
  status                   Show current VM status and hardware binding state.
  list-gpus                Scan system for available GPUs and display PCI addresses.
  fingerprint              Display the system fingerprint (DMI UUID). (requires root)
  config                   Update configuration and hardware profiles.
  reset                    Remove all VxM files and configuration.

Config options:
  vxm config --set-gpu <PCI_ADDRESS|NAME>   Set specific GPU for passthrough
  vxm config --enable-binding               Enable Static Binding (requires root + reboot)
  vxm config --disable-binding              Disable Static Binding (requires root + reboot)

Other options:
  vxm list-gpus [--json]
  vxm fingerprint [--json]
  vxm status [--json]

Notes:
  - Commands requiring root: start in passthrough mode, fingerprint, config --enable/disable-binding
  - Use 'sudo -E vxm <command>' to preserve the user environment.
  - Static Binding is required for GPU passthrough. Enable it before using that mode.
```

# Licensing

The license for this repository and its contents is **BSD-3-Clause**.

# Issues

If you find problems with the contents of this repository, please create an issue and use the **🐞 Bug report** template.

## Submitting a bug report

Before submitting a bug, you should look at the [existing bug reports](https://github.com/Nitrux/vxm/issues) to verify that no one has reported the bug already.

©2026 Nitrux Latinoamericana S.C.

## Virtual machine library

Run `vxm-gui` to create a VM and view saved VMs in the sidebar. Creation requires a name and a readable installation ISO. Choose the virtual storage capacity in GiB, independently of automatic CPU and memory allocation. Creation saves a UUID-based configuration and creates a sparse raw disk with the selected capacity; it does not boot the VM. The ISO remains at its selected location.

Each VM uses its own directory:

```text
~/VxM/machines/<uuid>/
├── config.json
├── guest.img
├── OVMF_VARS.fd
└── tpm/
```

The UEFI variables file is initialized from the matching host OVMF template during `init` or the first `start`. Driver ISOs and GPU ROMs continue to use the shared `~/VxM/iso` and `~/VxM/roms` directories.

`config.json` stores the VM UUID, display name, installation image path, allocation policy, graphics mode, disk capacity, MAC address and VM-specific hardware preferences. Configuration saves are atomic. Renaming a VM in its profile does not change its UUID or move its disk. The settings cards edit and save the selected VM’s configuration while it is stopped. Renaming preserves its UUID and disk paths. Installer media can also be replaced or ejected while running; the selected path is saved for the next boot.

Automatic mode stores the allocation policy and calculates CPU and memory at startup. Custom mode stores explicit CPU cores and memory in GiB, validates them against the host and applies them at startup. Custom memory must be at least 4 GiB and leave at least 2 GiB for the host. New VMs default to standard virtual graphics; existing profiles retain their saved graphics mode. GPU passthrough remains optional and retains its hardware requirements.

List the saved UUIDs and select a VM explicitly:

```sh
vxm list
vxm list --json
vxm init --vm <uuid>
vxm start --vm <uuid>
vxm status --vm <uuid> --json
vxm config --vm <uuid> --set-gpu <PCI_ADDRESS>
```

Without `--vm`, existing commands continue to address the legacy VM and its configuration at `~/.config/vxm/vxm.conf`. Existing disks and profiles are not automatically moved or imported into the library. `reset` still removes the entire VxM installation and library; it does not accept `--vm`.

Runtime state, PID locks, TPM sockets and file-backed Looking Glass memory use `$XDG_RUNTIME_DIR/vxm/<uuid>/` (or `legacy/` for the original VM). If the environment does not supply a usable runtime directory, VxM uses `/run/user/<uid>`. Standard VMs hold shared launch locks and can run concurrently. Launch allocation is serialized and reserves CPU threads and RAM for each active VM, leaving at least one logical CPU and 2 GiB for the host. GPU passthrough holds an exclusive launch lock because its input, monitor and hugepage preparation changes host-wide state. Status checks and cleanup use the selected VM's runtime directory.

Regression tests are available through CTest when `BUILD_TESTING` is enabled: `vxm-machine-paths` checks path isolation and `vxm-machine-profiles` checks persistence, renaming, rejected input, failed saves and launch locking. They use temporary test data and do not start QEMU or change GPU bindings.

## Standard display and device configuration

Standard mode runs QEMU as the logged-in user and requires access to `/dev/kvm`, QEMU with SPICE support, OVMF, `swtpm`, and SPICE client libraries for the integrated console (`virt-viewer` remains available for the CLI console). It uses a virtual display, USB keyboard and tablet, SATA disk controller, e1000e networking and SPICE audio. It does not bind GPUs, grab host input devices, reserve hugepages or switch monitor inputs.

Choose Standard display or GPU passthrough when creating a VM. Standard display adapters are Virtio, QXL and VGA. The GUI's VM menu provides Start, Open console, Pause/Resume, Shut down, Reset VM, Force off and Open launch log. Closing the manager leaves a running VM alive. Standard VMs can run concurrently within the available CPU and memory budget; GPU passthrough retains exclusive host preparation.

The GUI opens an integrated Qt Quick SPICE console using a private Unix socket at `$XDG_RUNTIME_DIR/vxm/<uuid>/spice.sock`. It supports fullscreen (`Ctrl+Alt+F`), keyboard release (`Ctrl+Alt+F12`), Ctrl+Alt+Delete, reconnect, audio, clipboard text sharing and guest resolution updates. Clipboard sharing follows the focused console so multiple guests do not compete for the host clipboard. Closing the console or manager leaves QEMU running. The CLI `console` command continues to open `remote-viewer`.

The guest's `com.redhat.spice.0` virtio-serial channel carries SPICE agent communication. Install SPICE guest tools inside the guest for clipboard sharing, automatic resolution changes and host-to-guest file sending. Drop local files onto the console or use its Send files action. The header reports the guest agent connection. Clipboard and file transfer can be disabled per VM.

A shared directory uses the `org.spice-space.webdav.0` SPICE port and requires `spice-webdavd` inside the guest. This provides a shared location for files in both directions; arbitrary guest-to-host drag-out is not implemented by the SPICE file-transfer channel. Shared folders are exposed by the connected console, so that console must remain open. USB redirection is optional and requires selecting each device from the console menu; automatic USB capture is disabled.

Enable Accelerated 3D with the Virtio display adapter to use VirGL through QEMU’s EGL headless display and the configured DRI render node. The host needs the QEMU OpenGL modules, virglrenderer and permission to access the render node; the guest needs a compatible graphics driver. This is a standard shared-rendering path. The separate virtio-nvgpu and accel-virt stacks are not integrated by this change.

Display, disk and network device choices are saved in `config.json`. Change them while the VM is stopped:

```sh
vxm config --vm <uuid> --graphics standard
vxm config --vm <uuid> --display-device virtio
vxm config --vm <uuid> --disk-device sata
vxm config --vm <uuid> --network-device e1000e
```

Display choices are `virtio`, `qxl` and `vga`; standard disk controllers are `sata` and `virtio`; standard network adapters are `e1000e` and `virtio`. The guest needs compatible drivers for the selected devices. A previously downloaded `~/VxM/iso/virtio_drivers.iso` is attached when available. Standard startup does not require or download that ISO.

GPU passthrough still requires static VFIO binding and privileged preparation. Use `--graphics passthrough` to select it. The GUI requests privilege elevation through polkit for that mode, while standard starts remain unprivileged.

## VM lifecycle and logs

Each launch exposes a private QMP socket at `$XDG_RUNTIME_DIR/vxm/<uuid>/qmp.sock`. VxM negotiates QMP capabilities, matches response IDs, handles asynchronous events separately and bounds command waits. The GUI polls VM state and executes control operations outside its UI thread. CLI control is also available:

```sh
vxm console --vm <uuid>
vxm pause --vm <uuid>
vxm resume --vm <uuid>
vxm shutdown --vm <uuid>
vxm reset-vm --vm <uuid>
vxm force-off --vm <uuid>
vxm log --vm <uuid>
```

`shutdown` requests ACPI power-off; the guest must handle it. `reset-vm` performs a machine reset and `force-off` terminates QEMU through QMP. These commands do not delete the VM's disk or configuration. The existing `reset` command continues to remove the entire VxM installation after confirmation.

`~/VxM/machines/<uuid>/qemu.log` records initialization, the complete QEMU argument list, stdout/stderr, exit status and cleanup output. The previous launch is retained as `qemu.log.old`. GUI launcher and authorization errors are captured in `launcher.log`; Open launch log opens the newest relevant log. Runtime sockets are removed after VM shutdown.

The original device builder and log implementation are covered by `vxm-standard-execution`; `vxm-qmp-protocol` exercises protocol framing, interleaved events, command errors and timeouts against a local test server. These tests do not boot guests or modify host hardware.


## VM management and storage

The VM menu imports standalone raw/qcow2 disks or VxM export directories, clones and exports stopped VMs, and deletes individual VMs after confirmation. Imported disks are converted into owned sparse raw images; the original input is retained. Images with external backing files or encryption are rejected. Exports are directories containing configuration, disks, UEFI variables and TPM state. Importing an export assigns a new UUID and MAC address, ejects installation media and clears host folder/port-forward settings. Cloning also assigns a new UUID and MAC address while retaining the source’s configuration.

Storage controls grow the system disk and add or delete additional Virtio disks. Shrinking is rejected. Growing the virtual image does not expand partitions or filesystems inside the guest; do that with the guest’s disk tools. Device and disk changes require a stopped VM and share the launch lock, so another VxM process cannot start the VM during an operation.

Offline snapshots include all disks, configuration, UEFI variables and TPM state. Snapshot creation completes in a staging directory before publication. Restore stages a complete state and atomically exchanges the VM directory, preserving the snapshot collection. It requires a filesystem supporting Linux `renameat2(RENAME_EXCHANGE)`. Copying uses reflinks when available and preserves sparse files otherwise. Snapshots are disk/firmware checkpoints; they do not capture running RAM.

```sh
vxm import disk /path/to/guest.qcow2 'Imported VM'
vxm import bundle /path/to/exported-vm 'Imported VM'
vxm clone --vm <uuid> 'Cloned VM'
vxm export --vm <uuid> /path/to/new-export-directory
vxm media --vm <uuid> --eject
vxm media --vm <uuid> /path/to/installer.iso
vxm disk --vm <uuid> grow 128
vxm disk --vm <uuid> add 64
vxm disk --vm <uuid> remove <additional-disk-filename> --yes
vxm snapshot --vm <uuid> create 'Before update'
vxm snapshot --vm <uuid> list
vxm snapshot --vm <uuid> restore <snapshot-uuid> --yes
vxm snapshot --vm <uuid> delete <snapshot-uuid> --yes
vxm delete --vm <uuid> --yes
```

## Network configuration

Standard VMs support user-mode NAT, an existing host bridge, or no network adapter. Port forwards use `protocol:host-port:guest-port`, separated with semicolons, for example `tcp:2222:22;udp:5353:53`. Forwarded host ports bind to `127.0.0.1`. Bridge mode requires a configured bridge and permission through QEMU’s bridge helper; VxM does not create or reconfigure host bridges.

## Verification

`vxm-machine-profiles` covers persistence, required inputs, offline operation locking, clone/import/export identity, source preservation, additional disks, snapshot restoration of disk/firmware/TPM state, and stale launchers after deletion. Its raw/qcow2 conversion checks require `qemu-img`. `vxm-gui-manager` checks the QML-facing asynchronous operations, configuration validation, error propagation, media changes and inventory notifications. `vxm-resource-allocation` checks concurrent reservations and rejects CPU/RAM overcommit. `vxm-standard-execution` checks media, virtual devices, networking, SPICE integration policies, USB channels, VirGL arguments and log rotation. `vxm-qmp-protocol` checks fragmented replies, events, errors and timeouts.

`vxm-qemu-smoke` launches a temporary QEMU instance with TCG, matching OVMF files and no host GPU/input passthrough. It checks the actual standard device arguments, SPICE enablement, ISO eject/insert and QMP resume/pause/reset/quit. It reports a CTest skip if QEMU or firmware is unavailable. Alternate validation installations can supply `VXM_TEST_QEMU`, `VXM_TEST_OVMF_CODE`, `VXM_TEST_OVMF_VARS` and `VXM_TEST_QEMU_DATA`.

`vxm-console-smoke` connects the actual Qt Quick SPICE renderer to that temporary QEMU guest, checks visible display updates after resuming the guest, and checks reconnection while the guest keeps running. It uses an offscreen window and software rendering.

Live guest acceptance still requires Linux and Windows installations: verify booting after installer removal, guest-tool detection, clipboard in both directions, console resizing and fullscreen, file sending and shared-folder access, USB connect/disconnect, guest shutdown, disk growth inside the guest, clone independence, snapshot rollback, reconnect after closing the GUI, and simultaneous standard VMs. VirGL additionally needs a suitable host render node and guest graphics driver. Protocol tests and a firmware smoke test do not prove those guest workflows.
