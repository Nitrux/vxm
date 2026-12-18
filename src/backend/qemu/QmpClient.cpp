// SPDX-License-Identifier: BSD-3-Clause
#include "QmpClient.h"
#include <QDeadlineTimer>
#include <QJsonDocument>
#include <QLocalSocket>
#include <QUrl>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#include <cerrno>
#include <stdexcept>

namespace VxM {
namespace {
[[noreturn]] void fail(const QString &message) { throw std::runtime_error(message.toStdString()); }

QJsonObject packet(QLocalSocket &socket, QByteArray &buffer, QDeadlineTimer &deadline)
{
    for (;;) {
        if (deadline.hasExpired()) fail(QStringLiteral("Timed out waiting for QMP."));
        if (buffer.size() > 1024 * 1024) fail(QStringLiteral("QMP response exceeded the size limit."));
        const auto newline = buffer.indexOf('\n');
        if (newline >= 0) {
            const auto line = buffer.left(newline).trimmed();
            buffer.remove(0, newline + 1);
            if (line.isEmpty()) continue;
            QJsonParseError error;
            const auto document = QJsonDocument::fromJson(line, &error);
            if (error.error != QJsonParseError::NoError || !document.isObject())
                fail(QStringLiteral("Invalid JSON received from QMP."));
            return document.object();
        }
        if (buffer.size() > 1024 * 1024) fail(QStringLiteral("QMP response exceeded the size limit."));
        if (deadline.hasExpired()) fail(QStringLiteral("Timed out waiting for QMP."));
        if (socket.bytesAvailable() == 0 && !socket.waitForReadyRead(static_cast<int>(deadline.remainingTime())))
            fail(QStringLiteral("QMP connection ended or timed out: ") + socket.errorString());
        buffer += socket.readAll();
    }
}

QJsonValue request(QLocalSocket &socket, QByteArray &buffer, QDeadlineTimer &deadline,
    const QString &command, const QJsonObject &arguments, const QString &id)
{
    const auto bytes = QJsonDocument(QJsonObject {{"execute", command}, {"arguments", arguments}, {"id", id}})
        .toJson(QJsonDocument::Compact) + '\n';
    if (deadline.hasExpired() || socket.write(bytes) != bytes.size()) fail(QStringLiteral("Could not send QMP command."));
    while (socket.bytesToWrite() > 0) {
        if (deadline.hasExpired() || !socket.waitForBytesWritten(static_cast<int>(deadline.remainingTime())))
            fail(QStringLiteral("Timed out sending QMP command."));
    }
    for (;;) {
        const auto reply = packet(socket, buffer, deadline);
        if (reply.contains("event")) continue;
        if (reply.value("id").toString() != id) continue;
        if (reply.contains("error")) {
            const auto error = reply.value("error").toObject();
            fail(QStringLiteral("QMP %1: %2").arg(command, error.value("desc").toString()));
        }
        if (!reply.contains("return")) fail(QStringLiteral("QMP response has no result."));
        return reply.value("return");
    }
}
}

QJsonValue QmpClient::execute(const std::filesystem::path &path, const QString &command,
    const QJsonObject &arguments, int timeoutMs)
{
    if (timeoutMs <= 0) fail(QStringLiteral("QMP timeout must be positive."));
    QDeadlineTimer deadline(timeoutMs);
    QLocalSocket socket;
    socket.connectToServer(QString::fromStdString(path.string()));
    if (!socket.waitForConnected(static_cast<int>(deadline.remainingTime())))
        fail(QStringLiteral("Could not connect to QMP: ") + socket.errorString());
    QByteArray buffer;
    const auto greeting = packet(socket, buffer, deadline);
    if (!greeting.value("QMP").isObject()) fail(QStringLiteral("Missing QMP greeting."));
    request(socket, buffer, deadline, QStringLiteral("qmp_capabilities"), {}, QStringLiteral("capabilities"));
    return request(socket, buffer, deadline, command, arguments, QStringLiteral("command"));
}

void QmpClient::resume(const std::filesystem::path &socket, int timeoutMs)
{
    const auto status = execute(socket, QStringLiteral("query-status"), {}, timeoutMs).toObject().value("status").toString();
    execute(socket, status == QStringLiteral("suspended") ? QStringLiteral("system_wakeup") : QStringLiteral("cont"), {}, timeoutMs);
}

void QmpClient::restart(const std::filesystem::path &socket, int timeoutMs)
{
    execute(socket, QStringLiteral("system_reset"), {}, timeoutMs);
    execute(socket, QStringLiteral("cont"), {}, timeoutMs);
}

bool QmpClient::launchLocked(const MachinePaths &paths)
{
    const int file = open(paths.lock.c_str(), O_RDONLY | O_CLOEXEC);
    if (file < 0) return false;
    const bool locked = flock(file, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK;
    close(file);
    return locked;
}

QString QmpClient::state(const MachinePaths &paths, int timeoutMs)
{
    if (!launchLocked(paths)) return QStringLiteral("stopped");
    if (!std::filesystem::exists(paths.qmpSocket)) return QStringLiteral("starting");
    try {
        const auto result = execute(paths.qmpSocket, QStringLiteral("query-status"), {}, timeoutMs).toObject();
        const auto status = result.value("status").toString();
        return status.isEmpty() ? QStringLiteral("unavailable") : status;
    } catch (...) {
        return launchLocked(paths) ? QStringLiteral("unavailable") : QStringLiteral("stopped");
    }
}

QString QmpClient::spiceUri(const MachinePaths &paths)
{
    return QStringLiteral("spice+unix://") + QString::fromLatin1(
        QUrl::toPercentEncoding(QString::fromStdString(paths.spiceSocket.string()), "/"));
}
}
