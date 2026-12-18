// SPDX-License-Identifier: BSD-3-Clause
#include "backend/qemu/QmpClient.h"
#include <QCoreApplication>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <chrono>
#include <cstring>
#include <exception>
#include <functional>
#include <iostream>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

static void require(bool condition, const char *message)
{ if (!condition) throw std::runtime_error(message); }
static void sendAll(int socket, const QByteArray &bytes)
{
    qsizetype offset = 0;
    while (offset < bytes.size()) {
        const auto written = send(socket, bytes.constData() + offset, bytes.size() - offset, MSG_NOSIGNAL);
        require(written > 0, "Server write failed");
        offset += written;
    }
}
static QJsonObject receive(int socket)
{
    QByteArray bytes;
    char character;
    while (recv(socket, &character, 1, 0) == 1) {
        if (character == '\n') return QJsonDocument::fromJson(bytes).object();
        bytes += character;
        require(bytes.size() < 4096, "Unexpected request size");
    }
    throw std::runtime_error("Client disconnected");
}
static void reply(int socket, const QJsonObject &object)
{ sendAll(socket, QJsonDocument(object).toJson(QJsonDocument::Compact) + "\r\n"); }

class Server {
public:
    Server(const std::string &path, std::function<void(int)> handler, int connections = 1)
    {
        file = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        require(file >= 0, "Cannot create server");
        sockaddr_un address {};
        address.sun_family = AF_UNIX;
        require(path.size() < sizeof(address.sun_path), "Test socket path too long");
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
        require(bind(file, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0 && listen(file, 1) == 0,
            "Cannot listen on test socket");
        worker = std::thread([this, handler, connections] {
            int client = -1;
            try {
                for (int connection = 0; connection < connections; ++connection) {
                    pollfd ready {file, POLLIN, 0};
                    require(poll(&ready, 1, 2000) > 0, "Client did not connect");
                    client = accept4(file, nullptr, nullptr, SOCK_CLOEXEC);
                    require(client >= 0, "Cannot accept client");
                    timeval timeout {2, 0};
                    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
                    handler(client);
                    close(client); client = -1;
                }
            } catch (...) { error = std::current_exception(); }
            if (client >= 0) close(client);
        });
    }
    ~Server() { if (worker.joinable()) worker.join(); if (file >= 0) close(file); }
    void finish() { worker.join(); if (error) std::rethrow_exception(error); }
private:
    int file = -1;
    std::thread worker;
    std::exception_ptr error;
};

static QJsonObject negotiate(int socket)
{
    // Fragment the greeting and interleave an event before the capabilities reply.
    sendAll(socket, "{\"QMP\":{");
    sendAll(socket, "}}\r\n");
    const auto capabilities = receive(socket);
    require(capabilities.value("execute").toString() == "qmp_capabilities", "Capabilities were not negotiated");
    reply(socket, {{"event", "RESET"}});
    reply(socket, {{"return", QJsonObject()}, {"id", capabilities.value("id")}});
    return receive(socket);
}

int main(int argc, char **argv)
{
    QCoreApplication application(argc, argv);
    QTemporaryDir directory;
    if (!directory.isValid()) return 1;
    try {
        const auto first = directory.filePath("reply.sock").toStdString();
        Server success(first, [](int socket) {
            const auto request = negotiate(socket);
            require(request.value("execute").toString() == "query-status", "Wrong command");
            reply(socket, {{"id", "unrelated"}, {"return", QJsonObject {{"status", "wrong"}}}});
            reply(socket, {{"event", "STOP"}});
            reply(socket, {{"return", QJsonObject {{"status", "paused"}}}, {"id", request.value("id")}});
        });
        require(VxM::QmpClient::execute(first, "query-status").toObject().value("status").toString() == "paused",
            "Events or unrelated replies were mistaken for the response");
        success.finish();

        const auto second = directory.filePath("error.sock").toStdString();
        Server failure(second, [](int socket) {
            const auto request = negotiate(socket);
            reply(socket, {{"error", QJsonObject {{"class", "GenericError"}, {"desc", "test rejection"}}},
                {"id", request.value("id")}});
        });
        bool rejected = false;
        try { VxM::QmpClient::execute(second, "stop"); }
        catch (const std::exception &error) { rejected = std::string(error.what()).find("test rejection") != std::string::npos; }
        require(rejected, "QMP command error was not surfaced");
        failure.finish();

        const auto third = directory.filePath("timeout.sock").toStdString();
        Server silent(third, [](int) { std::this_thread::sleep_for(std::chrono::milliseconds(400)); });
        rejected = false;
        try { VxM::QmpClient::execute(third, "query-status", {}, 100); }
        catch (...) { rejected = true; }
        require(rejected, "Silent server did not time out");
        silent.finish();
        for (const auto &state : {QStringLiteral("paused"), QStringLiteral("suspended"), QStringLiteral("prelaunch")}) {
            const auto path = directory.filePath(state + ".sock").toStdString();
            int connection = 0;
            Server resuming(path, [&](int socket) {
                const auto request = negotiate(socket);
                if (connection++ == 0) {
                    require(request.value("execute").toString() == "query-status", "Resume did not query guest state");
                    reply(socket, {{"return", QJsonObject {{"status", state}}}, {"id", request.value("id")}});
                } else {
                    const auto expected = state == "suspended" ? "system_wakeup" : "cont";
                    require(request.value("execute").toString() == expected, "Wrong resume command for guest state");
                    reply(socket, {{"return", QJsonObject()}, {"id", request.value("id")}});
                }
            }, 2);
            VxM::QmpClient::resume(path);
            resuming.finish();
        }
        const auto resetPath = directory.filePath("reset.sock").toStdString();
        int resetConnection = 0;
        Server restarting(resetPath, [&](int socket) {
            const auto request = negotiate(socket);
            const auto expected = resetConnection++ == 0 ? "system_reset" : "cont";
            require(request.value("execute").toString() == expected, "Restart did not reset then start guest execution");
            reply(socket, {{"return", QJsonObject()}, {"id", request.value("id")}});
        }, 2);
        VxM::QmpClient::restart(resetPath);
        restarting.finish();
        std::cout << "QMP framing, event, error, timeout, resume and restart tests passed.\n";
        return 0;
    } catch (const std::exception &error) { std::cerr << error.what() << '\n'; return 1; }
}
