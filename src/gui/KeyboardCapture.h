// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <QGuiApplication>
#include <QPointer>
#include <QWindow>
#include <QtGui/qguiapplication_platform.h>
#include <qpa/qplatformnativeinterface.h>
#include <wayland-client.h>
#include "vxm-shortcuts-inhibit-client.h"
#include <cstring>

// A compositor shortcut inhibitor on Wayland, or a native keyboard grab on X11.
// It is scoped to the active console, never to the whole application lifetime.
class KeyboardCapture {
    QPointer<QWindow> window_;
    zwp_keyboard_shortcuts_inhibit_manager_v1 *manager_ = nullptr;
    zwp_keyboard_shortcuts_inhibitor_v1 *inhibitor_ = nullptr;
    bool nativeGrab_ = false;
    void discover(wl_display *display) {
        auto *queue = wl_display_create_queue(display);
        if (!queue) return;
        auto *registry = wl_display_get_registry(display);
        wl_proxy_set_queue(reinterpret_cast<wl_proxy *>(registry), queue);
        static const wl_registry_listener listener {
            +[](void *data, wl_registry *registry, uint32_t name, const char *interface, uint32_t) {
                auto *self = static_cast<KeyboardCapture *>(data);
                if (!self->manager_ && std::strcmp(interface, zwp_keyboard_shortcuts_inhibit_manager_v1_interface.name) == 0)
                    self->manager_ = static_cast<zwp_keyboard_shortcuts_inhibit_manager_v1 *>(
                        wl_registry_bind(registry, name, &zwp_keyboard_shortcuts_inhibit_manager_v1_interface, 1));
            },
            +[](void *, wl_registry *, uint32_t) {}
        };
        wl_registry_add_listener(registry, &listener, this);
        wl_display_roundtrip_queue(display, queue);
        if (manager_) wl_proxy_set_queue(reinterpret_cast<wl_proxy *>(manager_), nullptr);
        wl_registry_destroy(registry);
        wl_event_queue_destroy(queue);
    }
public:
    ~KeyboardCapture() {
        release();
        if (manager_) zwp_keyboard_shortcuts_inhibit_manager_v1_destroy(manager_);
    }
    bool acquire(QWindow *window) {
        if (window_ == window && (inhibitor_ || nativeGrab_)) return true;
        release();
        if (!window || !window->isActive()) return false;
        if (QGuiApplication::platformName().startsWith(QStringLiteral("wayland"))) {
            auto *native = QGuiApplication::platformNativeInterface();
            if (!native) return false;
#if QT_CONFIG(wayland)
            auto *application = qGuiApp->nativeInterface<QNativeInterface::QWaylandApplication>();
            if (!application) return false;
            auto *display = application->display();
            auto *surface = static_cast<wl_surface *>(native->nativeResourceForWindow("surface", window));
            if (!display || !surface) return false;
            if (!manager_) discover(display);
            if (!manager_) return false;
            auto *seat = application->lastInputSeat();
            if (!seat) seat = application->seat();
            if (!seat) return false;
            inhibitor_ = zwp_keyboard_shortcuts_inhibit_manager_v1_inhibit_shortcuts(manager_, surface, seat);
            static const zwp_keyboard_shortcuts_inhibitor_v1_listener listener {
                +[](void *, zwp_keyboard_shortcuts_inhibitor_v1 *) {},
                +[](void *, zwp_keyboard_shortcuts_inhibitor_v1 *) {}
            };
            zwp_keyboard_shortcuts_inhibitor_v1_add_listener(inhibitor_, &listener, nullptr);
            wl_display_flush(display);
#else
            return false;
#endif
        } else if (QGuiApplication::platformName() == QStringLiteral("xcb")) {
            nativeGrab_ = window->setKeyboardGrabEnabled(true);
        }
        if (inhibitor_ || nativeGrab_) { window_ = window; return true; }
        return false;
    }
    void release() {
        if (inhibitor_) { zwp_keyboard_shortcuts_inhibitor_v1_destroy(inhibitor_); inhibitor_ = nullptr; }
        if (nativeGrab_ && window_) window_->setKeyboardGrabEnabled(false);
        nativeGrab_ = false; window_.clear();
    }
};
