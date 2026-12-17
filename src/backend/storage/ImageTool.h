// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <QByteArray>
#include <QStringList>
namespace VxM {
// Commands are passed as argv; paths and names are never interpreted by a shell.
QByteArray imageTool(const QStringList &arguments, int timeoutMs = 3600000);
}
