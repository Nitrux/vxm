// SPDX-License-Identifier: BSD-3-Clause
#include "ImageTool.h"
#include <QProcess>
#include <stdexcept>
namespace VxM {
QByteArray imageTool(const QStringList &arguments, int timeoutMs)
{
    QProcess process;
    process.setProgram(QStringLiteral("qemu-img"));
    process.setArguments(arguments);
    process.start();
    if (!process.waitForStarted()) throw std::runtime_error("qemu-img could not be started.");
    if (!process.waitForFinished(timeoutMs)) {
        process.kill();
        process.waitForFinished();
        throw std::runtime_error("qemu-img timed out; the operation was cancelled.");
    }
    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0)
        throw std::runtime_error((QStringLiteral("qemu-img: ") + QString::fromUtf8(process.readAllStandardError())).toStdString());
    return process.readAllStandardOutput();
}
}
