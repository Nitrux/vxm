// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <QFile>
#include <QRegularExpression>
#include <QStringList>

namespace VxM {
inline QString gpuBindingState(const QString &commandLine = QStringLiteral("/proc/cmdline"),
    const QString &record = QStringLiteral("/var/lib/vxm/static-binding"),
    const QString &bootIdPath = QStringLiteral("/proc/sys/kernel/random/boot_id"),
    const QString &grubPath = QStringLiteral("/etc/default/grub"))
{
    const auto read = [](const QString &path) {
        QFile file(path);
        return file.open(QIODevice::ReadOnly) ? QString::fromUtf8(file.readAll()).trimmed() : QString();
    };
    const QRegularExpression flag(QStringLiteral(R"((?:^|[\s"'])vxm\.static_bind=(?:1|yes|true|on)(?=$|[\s"']))"));
    const bool active = flag.match(read(commandLine)).hasMatch();
    const auto fields = read(record).split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts);
    if (fields.size() == 2 && (fields[0] == "enabled" || fields[0] == "disabled")) {
        const bool wanted = fields[0] == "enabled";
        if (wanted != active) {
            const auto bootId = read(bootIdPath);
            if (bootId.isEmpty() || fields[1] == bootId)
                return wanted ? QStringLiteral("pending-enable") : QStringLiteral("pending-disable");
            return wanted ? QStringLiteral("failed-enable") : QStringLiteral("failed-disable");
        }
    } else {
        // Existing installations may predate the persistent operation record.
        for (const auto &line : read(grubPath).split('\n')) {
            if (!line.trimmed().startsWith('#') && flag.match(line.section('#', 0, 0)).hasMatch() && !active)
                return QStringLiteral("pending-enable");
        }
    }
    return active ? QStringLiteral("active") : QStringLiteral("disabled");
}
}
