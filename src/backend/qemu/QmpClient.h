// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include "backend/paths/MachinePaths.h"
#include <QJsonObject>
#include <QJsonValue>
#include <QString>

namespace VxM {
class QmpClient {
public:
    static QJsonValue execute(const std::filesystem::path &socket, const QString &command,
        const QJsonObject &arguments = {}, int timeoutMs = 3000);
    static void resume(const std::filesystem::path &socket, int timeoutMs = 3000);
    static void restart(const std::filesystem::path &socket, int timeoutMs = 3000);
    static QString state(const MachinePaths &paths, int timeoutMs = 1000);
    static bool launchLocked(const MachinePaths &paths);
    static QString spiceUri(const MachinePaths &paths);
};
}
