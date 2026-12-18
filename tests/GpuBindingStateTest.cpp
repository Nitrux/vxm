// SPDX-License-Identifier: BSD-3-Clause
#include "backend/hardware/GpuBindingState.h"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <iostream>
#include <stdexcept>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QTemporaryDir directory;
    if (!directory.isValid()) return 1;
    const auto commandLine = directory.filePath("cmdline"), record = directory.filePath("record"),
        bootId = directory.filePath("boot-id"), grub = directory.filePath("grub");
    const auto write = [](const QString &path, const QByteArray &value) {
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly) || file.write(value) != value.size())
            throw std::runtime_error("Could not write fixture");
    };
    const auto expect = [&](const QString &state) {
        if (VxM::gpuBindingState(commandLine, record, bootId, grub) != state)
            throw std::runtime_error(("Wrong GPU binding state; expected " + state).toStdString());
    };
    try {
        write(bootId, "first-boot"); write(commandLine, "quiet");
        write(grub, "# vxm.static_bind=1\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\n");
        expect("disabled");
        write(record, "enabled first-boot\n"); expect("pending-enable");
        expect("pending-enable"); // Reopening the application reads the same record.
        write(bootId, "second-boot"); expect("failed-enable");
        for (const auto &value : {"1", "yes", "true", "on"}) {
            write(commandLine, QByteArray("quiet vxm.static_bind=") + value + " splash");
            expect("active");
        }
        write(record, "disabled second-boot\n"); expect("pending-disable");
        write(bootId, "third-boot"); expect("failed-disable");
        write(commandLine, "quiet"); expect("disabled");
        QFile::remove(record);
        write(grub, "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet vxm.static_bind=1\"\n"); expect("pending-enable");
        write(commandLine, "quiet vxm.static_bind=10"); expect("pending-enable");
        write(grub, "# vxm.static_bind=1\n"); expect("disabled");
        std::cout << "GPU binding pending, active, disable, reboot and legacy-state tests passed.\n";
        return 0;
    } catch (const std::exception &error) { std::cerr << error.what() << '\n'; return 1; }
}
