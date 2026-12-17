// SPDX-License-Identifier: BSD-3-Clause
#include "gui/GlibEventBridge.h"
#include <QElapsedTimer>
#include <ctime>
#include <iostream>
#include <unistd.h>
int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    GlibEventBridge::ensure();
    int descriptors[2];
    if (pipe(descriptors)) return 1;
    bool read = false, timedOut = false;
    auto *channel = g_io_channel_unix_new(descriptors[0]);
    g_io_channel_set_encoding(channel, nullptr, nullptr);
    g_io_channel_set_buffered(channel, false);
    const auto watch = g_io_add_watch(channel, G_IO_IN, +[](GIOChannel *channel, GIOCondition, gpointer data) -> gboolean {
        char byte;
        if (::read(g_io_channel_unix_get_fd(channel), &byte, 1) == 1) *static_cast<bool *>(data) = true;
        return G_SOURCE_REMOVE;
    }, &read);
    g_timeout_add(30, +[](gpointer data) -> gboolean {
        const char byte = 'x';
        ::write(*static_cast<int *>(data), &byte, 1);
        return G_SOURCE_REMOVE;
    }, &descriptors[1]);
    QElapsedTimer elapsed; elapsed.start();
    const auto cpu = std::clock();
    QTimer finish; finish.setSingleShot(true);
    QObject::connect(&finish, &QTimer::timeout, &app, [&] { timedOut = !read; app.quit(); });
    finish.start(150);
    app.exec();
    if (!read) g_source_remove(watch);
    g_io_channel_unref(channel);
    close(descriptors[0]); close(descriptors[1]);
    std::cout << "GLib timer/socket delivery: " << (timedOut ? "failed" : "passed")
              << "; CPU " << 1000.0 * (std::clock() - cpu) / CLOCKS_PER_SEC << " ms in " << elapsed.elapsed() << " ms\n";
    return timedOut ? 1 : 0;
}
