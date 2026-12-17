// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <glib.h>
#include <QAbstractEventDispatcher>
#include <QCoreApplication>
#include <QSocketNotifier>
#include <QTimer>
#include <QPointer>
#include <vector>

// A single bridge for GLib's default context. Qt's native GLib dispatcher already
// integrates it; other dispatchers use GLib's descriptors and real source deadlines.
class GlibEventBridge final : public QObject {
    QTimer deadline_;
    std::vector<QSocketNotifier *> notifiers_;
    bool dispatching_ = false;
    void arm() {
        deadline_.stop();
        auto *context = g_main_context_default();
        if (!g_main_context_acquire(context)) return;
        int priority = 0, timeout = -1;
        const bool ready = g_main_context_prepare(context, &priority);
        std::vector<GPollFD> descriptors;
        int required = g_main_context_query(context, priority, &timeout, nullptr, 0);
        do {
            descriptors.resize(required);
            required = g_main_context_query(context, priority, &timeout, descriptors.data(), descriptors.size());
        } while (required > int(descriptors.size()));
        descriptors.resize(required);
        g_main_context_release(context);
        std::vector<std::pair<int, QSocketNotifier::Type>> watches;
        for (const auto &fd : descriptors) {
            for (const auto type : {QSocketNotifier::Read, QSocketNotifier::Write, QSocketNotifier::Exception}) {
                const auto mask = type == QSocketNotifier::Read ? G_IO_IN : type == QSocketNotifier::Write ? G_IO_OUT : G_IO_PRI;
                if (!(fd.events & mask)) continue;
                watches.emplace_back(fd.fd, type);
            }
        }
        bool same = watches.size() == notifiers_.size();
        for (size_t i = 0; same && i < watches.size(); ++i)
            same = notifiers_[i]->socket() == watches[i].first && notifiers_[i]->type() == watches[i].second;
        if (!same) {
            for (auto *notifier : notifiers_) { notifier->setEnabled(false); notifier->deleteLater(); }
            notifiers_.clear();
            for (const auto &[fd, type] : watches) {
                auto *notifier = new QSocketNotifier(fd, type, this);
                connect(notifier, &QSocketNotifier::activated, this, [this] { dispatch(); });
                notifiers_.push_back(notifier);
            }
        }
        for (auto *notifier : notifiers_) notifier->setEnabled(true);
        if (ready || timeout >= 0) deadline_.start(ready ? 0 : timeout);
    }
    void dispatch() {
        if (dispatching_) return;
        dispatching_ = true;
        for (auto *notifier : notifiers_) notifier->setEnabled(false);
        // Limit each dispatch so guest traffic cannot monopolize the GUI thread.
        for (int count = 0; count < 64 && g_main_context_pending(nullptr); ++count)
            g_main_context_iteration(nullptr, false);
        dispatching_ = false;
        arm();
    }
    explicit GlibEventBridge(QObject *parent) : QObject(parent) {
        auto *dispatcher = QAbstractEventDispatcher::instance();
        if (dispatcher && dispatcher->inherits("QEventDispatcherGlib")) return;
        deadline_.setSingleShot(true);
        connect(&deadline_, &QTimer::timeout, this, [this] { dispatch(); });
        if (dispatcher) {
            connect(dispatcher, &QAbstractEventDispatcher::awake, this, [this] { dispatch(); });
            connect(dispatcher, &QAbstractEventDispatcher::aboutToBlock, this, [this] { if (!dispatching_) arm(); });
        }
        arm();
    }
public:
    static void ensure() {
        static QPointer<GlibEventBridge> bridge;
        if (!bridge) bridge = new GlibEventBridge(QCoreApplication::instance());
    }
};
