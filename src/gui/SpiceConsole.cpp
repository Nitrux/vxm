// SPDX-License-Identifier: BSD-3-Clause
// This uses the SPICE protocol library only; it creates no GTK or QtWidgets controls.
#include <spice-client.h>
#include <spice/vd_agent.h>
#include <gst/gst.h>
#include "SpiceConsole.h"
#include "FramebufferTexture.h"
#include "GlibEventBridge.h"
#include "KeyboardCapture.h"
#include <QRegion>
#include "backend/machines/ProfileManager.h"
#include "backend/qemu/QmpClient.h"
#include <QClipboard>
#include <QCursor>
#include <QPixmap>
#include <optional>
#include <QElapsedTimer>
#include <QHash>
#include <QGuiApplication>
#include <QImage>
#include <QKeyEvent>
#include <QQuickWindow>
#include <QSGSimpleTextureNode>
#include <QSGTexture>
#include <QMouseEvent>
#include <QHoverEvent>
#include <QWheelEvent>
#include <QPointer>
#include <QSet>
#include <QTimer>
#include <QUrl>
#include <algorithm>

namespace {
QHash<QString, QPointer<SpiceConsole>> interactiveConsoles;
QHash<QString, QPointer<SpiceConsole>> previewConsoles;

struct FrameNode : QSGSimpleTextureNode {
    quint64 serial = 0;
    QSGTexture *ownedTexture = nullptr;
    FramebufferTexture *framebufferTexture = nullptr;
    ~FrameNode() override { clear(); }
    void clear() {
        delete ownedTexture;
        ownedTexture = nullptr; framebufferTexture = nullptr;
    }
};

QString audioRequirements()
{
    GError *error = nullptr;
    if (!gst_init_check(nullptr, nullptr, &error)) {
        const auto message = error ? QString::fromUtf8(error->message) : QStringLiteral("GStreamer initialization failed.");
        if (error) g_error_free(error);
        return message;
    }
    QStringList missing;
    for (const auto *name : {"appsrc", "appsink", "queue", "audioconvert", "audioresample", "autoaudiosink", "autoaudiosrc"}) {
        auto *factory = gst_element_factory_find(name);
        if (factory) gst_object_unref(factory);
        else missing.append(QString::fromLatin1(name));
    }
    return missing.isEmpty() ? QString() : SpiceConsole::tr("Missing GStreamer audio elements: %1. Install gstreamer1.0-plugins-base, gstreamer1.0-plugins-good and gstreamer1.0-pulseaudio.").arg(missing.join(QStringLiteral(", ")));
}
}

struct SpiceConsole::Session {
    SpiceConsole *view;
    QString id;
    SpiceSession *session = nullptr;
    SpiceMainChannel *main = nullptr;
    SpiceDisplayChannel *display = nullptr;
    SpiceInputsChannel *inputs = nullptr;
    SpiceChannel *cursorChannel = nullptr;
    std::optional<QCursor> guestCursor;
    QPointF pointerPosition;
    bool cursorHidden = false;
    bool cursorInside = false;

    void updateCursor() {
        if (!cursorInside || (!cursorHidden && !guestCursor)) view->unsetCursor();
        else if (cursorHidden) view->setCursor(Qt::BlankCursor);
        else view->setCursor(*guestCursor);
    }
    void resetCursor() {
        guestCursor.reset();
        cursorHidden = false;
        updateCursor();
    }
    void trackCursor(const QPointF &position) {
        pointerPosition = position;
        const bool inside = !preview && target().contains(position);
        if (inside == cursorInside) return;
        cursorInside = inside;
        updateCursor();
    }
    SpiceUsbDeviceManager *usb = nullptr;
    GPtrArray *devices = nullptr;
    QImage surface, frame;
    QRegion dirty, uploadDamage;
    std::shared_ptr<PresentationCounters> counters = std::make_shared<PresentationCounters>();
    quint64 previewSourceSerial = 0;
    QSize previewSize;
    quint64 frameSerial = 0;
    KeyboardCapture keyboardCapture;
    QPointer<QQuickWindow> inputWindow;
    QSet<unsigned> keys;
    int buttons = 0;
    bool audio = false, disconnectNotified = false;
    bool connected = false, agent = false, clipboard = true, files = true, sharingClipboard = false;
    QString lastGuestClipboard;
    GCancellable *transfers = nullptr;
    bool preview = false;
    QElapsedTimer frameRefresh;
    QTimer resize, previewTimer;
    explicit Session(SpiceConsole *owner) : view(owner) {
        previewTimer.setInterval(1000);
        QObject::connect(&previewTimer, &QTimer::timeout, view, [this] { refreshPreview(); });
        resize.setSingleShot(true);
        resize.setInterval(250);
        QObject::connect(&resize, &QTimer::timeout, view, [this] {
            if (preview || !main || !agent || view->width() <= 0 || view->height() <= 0) return;
            spice_main_channel_update_display(main, 0, 0, 0, qRound(view->width()), qRound(view->height()), TRUE);
            spice_main_channel_update_display_enabled(main, 0, TRUE, TRUE);
            spice_main_channel_send_monitor_config(main);
        });
    }
    ~Session() { close(); }
    void close() {
        resize.stop(); previewTimer.stop();
        cursorChannel = nullptr;
        resetCursor();
        if (interactiveConsoles.value(id) == view) interactiveConsoles.remove(id);
        if (previewConsoles.value(id) == view) previewConsoles.remove(id);
        frameRefresh.invalidate();
        ++frameSerial;
        previewSourceSerial = 0; previewSize = {};
        disconnectNotified = false;
        view->releaseInput();
        if (transfers) { g_cancellable_cancel(transfers); g_object_unref(transfers); transfers = nullptr; }
        if (devices) { g_ptr_array_unref(devices); devices = nullptr; }
        if (usb) g_signal_handlers_disconnect_by_data(usb, this);
        if (session) {
            GList *channels = spice_session_get_channels(session);
            for (GList *item = channels; item; item = item->next) g_signal_handlers_disconnect_by_data(item->data, this);
            g_list_free(channels);
            g_signal_handlers_disconnect_by_data(session, this);
            spice_session_disconnect(session);
            g_object_unref(session);
        }
        session = nullptr; main = nullptr; display = nullptr; inputs = nullptr; usb = nullptr;
        surface = {}; frame = {}; dirty = {}; uploadDamage = {}; connected = agent = false;
        emit view->integrationChanged(); emit view->guestSizeChanged(); view->update();
    }
    void refreshPreview() {
        if (id.isEmpty() || !view->isVisible()) return;
        const auto source = interactiveConsoles.value(id);
        if (source && source != view) {
            source->d->refreshFrame(); // Keep passive previews current while the viewer is hidden.
            if (source->d->frame.isNull()) return;
            const auto size = view->size().toSize();
            if (previewSourceSerial == source->d->frameSerial && previewSize == size && !frame.isNull()) return;
            previewSourceSerial = source->d->frameSerial; previewSize = size;
            frame = size.isEmpty() ? source->d->frame.copy()
                : source->d->frame.scaled(size, Qt::KeepAspectRatio, Qt::SmoothTransformation);
            uploadDamage = frame.rect();
            ++frameSerial;
            emit view->guestSizeChanged();
            view->update();
        } else if (!session) view->reconnect();
        else refreshFrame();
    }
    QRectF target() const {
        const auto guest = view->guestSize();
        if (guest.isEmpty()) return {};
        const QSizeF size = preview || agent
            ? QSizeF(guest).scaled(QSizeF(view->width(), view->height()), Qt::KeepAspectRatio)
            : QSizeF(guest);
        return QRectF((view->width() - size.width()) / 2, (view->height() - size.height()) / 2, size.width(), size.height());
    }
    void refreshFrame() {
        if (surface.isNull() || dirty.isEmpty()) return;
        if (preview && !frame.isNull() && frameRefresh.isValid() && frameRefresh.elapsed() < previewTimer.interval()) return;
        if (frame.size() != surface.size()) {
            frame = QImage(surface.size(), QImage::Format_RGB32);
            uploadDamage = {};
            dirty = surface.rect();
        }
        const auto region = dirty.intersected(surface.rect());
        dirty = {};
        if (region.isEmpty()) return;
        // Preserve disjoint damage and normalize xRGB's unused high byte to opaque.
        for (const auto &rect : region) {
            const auto converted = surface.format() == QImage::Format_RGB32 ? QImage()
                : surface.copy(rect).convertToFormat(QImage::Format_RGB32);
            for (int row = rect.top(); row <= rect.bottom(); ++row) {
                const auto *source = converted.isNull()
                    ? reinterpret_cast<const QRgb *>(surface.constScanLine(row)) + rect.x()
                    : reinterpret_cast<const QRgb *>(converted.constScanLine(row - rect.y()));
                auto *target = reinterpret_cast<QRgb *>(frame.scanLine(row)) + rect.x();
                std::transform(source, source + rect.width(), target, [](QRgb pixel) { return pixel | 0xff000000u; });
            }
            counters->copiedPixels += quint64(rect.width()) * rect.height();
        }
        ++counters->copies;
        uploadDamage |= region;
        ++frameSerial;
        if (preview) frameRefresh.start();
        view->update();
    }
    void agentUpdate() {
        gboolean available = FALSE;
        if (main) g_object_get(main, "agent-connected", &available, nullptr);
        agent = available;
        emit view->integrationChanged(); resize.start();
        view->update();
        publishClipboard();
    }
    void publishClipboard() {
        if (!main || !agent || !clipboard || sharingClipboard || !view->hasActiveFocus()) return;
        const auto text = QGuiApplication::clipboard()->text();
        if (text == lastGuestClipboard) return;
        guint32 type = VD_AGENT_CLIPBOARD_UTF8_TEXT;
        spice_main_channel_clipboard_selection_grab(main, VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD, &type, 1);
    }
    void refreshUsb() {
        if (devices) g_ptr_array_unref(devices);
        devices = usb ? spice_usb_device_manager_get_devices(usb) : nullptr;
        emit view->usbDevicesChanged();
    }
    void notifyDisconnected() {
        if (disconnectNotified) return;
        disconnectNotified = true;
        resetCursor();
        emit view->disconnected();
    }
    static void connectionEvent(SpiceChannel *, SpiceChannelEvent event, gpointer data) {
        if (event == SPICE_CHANNEL_CLOSED || event >= SPICE_CHANNEL_ERROR_CONNECT)
            static_cast<Session *>(data)->notifyDisconnected();
    }
    static void channelNew(SpiceSession *, SpiceChannel *channel, gpointer user) {
        auto *self = static_cast<Session *>(user);
        // SpiceAudio attaches its handlers in a G_CONNECT_AFTER callback and then connects
        // these channels itself. Connecting here makes it skip the already-connected channel.
        if (SPICE_IS_PLAYBACK_CHANNEL(channel) || SPICE_IS_RECORD_CHANNEL(channel)) return;
        if (self->preview && SPICE_IS_INPUTS_CHANNEL(channel)) return;
        if (SPICE_IS_MAIN_CHANNEL(channel)) {
            self->main = SPICE_MAIN_CHANNEL(channel);
            g_signal_connect(channel, "channel-event", G_CALLBACK(connectionEvent), self);
            g_signal_connect(channel, "channel-event", G_CALLBACK(+[](SpiceChannel *, SpiceChannelEvent event, gpointer data) {
                auto *s = static_cast<Session *>(data);
                s->connected = event == SPICE_CHANNEL_OPENED;
                if (!s->connected) { s->agent = false; s->view->releaseInput(); }
                emit s->view->integrationChanged();
                if (event == SPICE_CHANNEL_ERROR_CONNECT || event == SPICE_CHANNEL_ERROR_IO || event == SPICE_CHANNEL_ERROR_AUTH)
                    emit s->view->errorOccurred(QStringLiteral("The SPICE connection failed. Reconnect or inspect the VM log."));
            }), self);
            g_signal_connect(channel, "main-mouse-update", G_CALLBACK(+[](SpiceMainChannel *main, gpointer data) {
                if (static_cast<Session *>(data)->preview) return;
                gint mode = 0; g_object_get(main, "mouse-mode", &mode, nullptr);
                if (mode != SPICE_MOUSE_MODE_CLIENT) spice_main_channel_request_mouse_mode(main, SPICE_MOUSE_MODE_CLIENT);
            }), self);
            g_signal_connect(channel, "main-agent-update", G_CALLBACK(+[](SpiceMainChannel *, gpointer data) {
                static_cast<Session *>(data)->agentUpdate();
            }), self);
            g_signal_connect(channel, "main-clipboard-selection-grab", G_CALLBACK(+[](SpiceMainChannel *main, guint selection,
                gpointer types, guint count, gpointer data) -> gboolean {
                auto *s = static_cast<Session *>(data);
                if (!s->clipboard || !s->view->hasActiveFocus() || selection != VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD) return FALSE;
                auto *values = static_cast<guint32 *>(types);
                for (guint i = 0; i < count; ++i) if (values[i] == VD_AGENT_CLIPBOARD_UTF8_TEXT) {
                    spice_main_channel_clipboard_selection_request(main, selection, VD_AGENT_CLIPBOARD_UTF8_TEXT); return TRUE;
                }
                return FALSE;
            }), self);
            g_signal_connect(channel, "main-clipboard-selection", G_CALLBACK(+[](SpiceMainChannel *, guint selection, guint type,
                gpointer bytes, guint size, gpointer data) {
                auto *s = static_cast<Session *>(data);
                if (!s->clipboard || !s->view->hasActiveFocus() || selection != VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD
                    || type != VD_AGENT_CLIPBOARD_UTF8_TEXT || size > 16 * 1024 * 1024) return;
                s->sharingClipboard = true;
                s->lastGuestClipboard = QString::fromUtf8(static_cast<const char *>(bytes), size);
                QGuiApplication::clipboard()->setText(s->lastGuestClipboard);
                s->sharingClipboard = false;
            }), self);
            g_signal_connect(channel, "main-clipboard-selection-request", G_CALLBACK(+[](SpiceMainChannel *main, guint selection,
                guint type, gpointer data) -> gboolean {
                auto *s = static_cast<Session *>(data);
                if (!s->clipboard || !s->view->hasActiveFocus() || selection != VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD
                    || type != VD_AGENT_CLIPBOARD_UTF8_TEXT) return FALSE;
                const auto bytes = QGuiApplication::clipboard()->text().toUtf8();
                spice_main_channel_clipboard_selection_notify(main, selection, type,
                    reinterpret_cast<const guchar *>(bytes.constData()), bytes.size());
                return TRUE;
            }), self);
        } else if (SPICE_IS_CURSOR_CHANNEL(channel)) {
            int id = -1; g_object_get(channel, "channel-id", &id, nullptr);
            if (self->preview || id != 0) return;
            self->cursorChannel = channel;
            g_signal_connect(channel, "cursor-set", G_CALLBACK(+[](SpiceCursorChannel *, gint width, gint height,
                    gint hotX, gint hotY, gpointer rgba, gpointer data) {
                auto *s = static_cast<Session *>(data);
                if (!rgba) { s->resetCursor(); return; }
                const QImage image(static_cast<const uchar *>(rgba), width, height, QImage::Format_RGBA8888);
                if (image.isNull()) { s->resetCursor(); return; }
                s->guestCursor.emplace(QPixmap::fromImage(image.copy()), hotX, hotY);
                s->cursorHidden = false;
                s->updateCursor();
            }), self);
            g_signal_connect(channel, "cursor-hide", G_CALLBACK(+[](SpiceCursorChannel *, gpointer data) {
                auto *s = static_cast<Session *>(data);
                s->cursorHidden = true;
                s->updateCursor();
            }), self);
            g_signal_connect(channel, "cursor-move", G_CALLBACK(+[](SpiceCursorChannel *, gint, gint, gpointer data) {
                auto *s = static_cast<Session *>(data);
                if (!s->cursorHidden) return;
                s->cursorHidden = false;
                s->updateCursor();
            }), self);
            g_signal_connect(channel, "cursor-reset", G_CALLBACK(+[](SpiceCursorChannel *, gpointer data) {
                static_cast<Session *>(data)->resetCursor();
            }), self);
        } else if (SPICE_IS_DISPLAY_CHANNEL(channel)) {
            int id = -1; g_object_get(channel, "channel-id", &id, nullptr);
            if (id != 0) return;
            self->display = SPICE_DISPLAY_CHANNEL(channel);
            g_signal_connect(channel, "channel-event", G_CALLBACK(connectionEvent), self);
            g_signal_connect(channel, "display-primary-create", G_CALLBACK(+[](SpiceDisplayChannel *, gint format, gint width,
                gint height, gint stride, gint, gpointer bytes, gpointer data) {
                auto *s = static_cast<Session *>(data);
                if (width < 1 || height < 1 || width > 16384 || height > 16384 || !bytes) return;
                const auto imageFormat = format == SPICE_SURFACE_FMT_32_xRGB ? QImage::Format_RGB32
                    : format == SPICE_SURFACE_FMT_16_555 ? QImage::Format_RGB555 : QImage::Format_Invalid;
                if (imageFormat == QImage::Format_Invalid) return;
                s->surface = QImage(static_cast<uchar *>(bytes), width, height, stride, imageFormat);
                s->dirty = s->surface.rect();
                s->refreshFrame(); emit s->view->guestSizeChanged(); s->resize.start();
            }), self);
            g_signal_connect(channel, "display-primary-destroy", G_CALLBACK(+[](SpiceDisplayChannel *, gpointer data) {
                auto *s = static_cast<Session *>(data); s->surface = {}; s->frame = {}; s->dirty = {}; s->uploadDamage = {}; emit s->view->guestSizeChanged(); s->view->update();
            }), self);
            g_signal_connect(channel, "display-invalidate", G_CALLBACK(+[](SpiceDisplayChannel *, gint x, gint y, gint width, gint height, gpointer data) {
                auto *s = static_cast<Session *>(data);
                s->dirty |= QRect(x, y, width, height).intersected(s->surface.rect());
                s->view->polish(); s->view->update();
            }), self);
        } else if (SPICE_IS_INPUTS_CHANNEL(channel)) self->inputs = SPICE_INPUTS_CHANNEL(channel);
        spice_channel_connect(channel);
    }
};

SpiceConsole::SpiceConsole(QQuickItem *parent) : QQuickItem(parent), d(std::make_unique<Session>(this))
{
    GlibEventBridge::ensure();
    setFlag(ItemHasContents, true);
    setAcceptHoverEvents(true);
    setAcceptedMouseButtons(Qt::LeftButton | Qt::RightButton | Qt::MiddleButton);
    setFlag(ItemIsFocusScope, true);
    connect(QGuiApplication::clipboard(), &QClipboard::dataChanged, this, [this] { d->publishClipboard(); });
    connect(this, &QQuickItem::activeFocusChanged, this, [this] {
        if (hasActiveFocus()) d->publishClipboard();
        updateKeyboardCapture();
    });
    connect(this, &SpiceConsole::integrationChanged, this, &SpiceConsole::updateKeyboardCapture);
    const auto refreshCursor = [this] { d->trackCursor(d->pointerPosition); };
    connect(this, &SpiceConsole::guestSizeChanged, this, refreshCursor);
    connect(this, &SpiceConsole::integrationChanged, this, refreshCursor);
    connect(this, &QQuickItem::widthChanged, this, refreshCursor);
    connect(this, &QQuickItem::heightChanged, this, refreshCursor);
    connect(this, &QQuickItem::visibleChanged, this, &SpiceConsole::updateKeyboardCapture);
    const auto attachWindow = [this](QQuickWindow *current) {
        if (d->inputWindow) disconnect(d->inputWindow, nullptr, this, nullptr);
        releaseInput();
        d->inputWindow = current;
        if (current) connect(current, &QWindow::activeChanged, this, &SpiceConsole::updateKeyboardCapture);
        updateKeyboardCapture();
    };
    connect(this, &QQuickItem::windowChanged, this, attachWindow);
    attachWindow(window());
}
SpiceConsole::~SpiceConsole() {
    disconnect(this, &QQuickItem::windowChanged, this, nullptr);
    if (d->inputWindow) disconnect(d->inputWindow, nullptr, this, nullptr);
    releaseInput();
}
QString SpiceConsole::machineId() const { return d->id; }
bool SpiceConsole::preview() const { return d->preview; }
void SpiceConsole::setPreview(bool preview) {
    if (d->preview == preview) return;
    d->preview = preview;
    setAcceptHoverEvents(!preview);
    setAcceptedMouseButtons(preview ? Qt::NoButton : Qt::LeftButton | Qt::RightButton | Qt::MiddleButton);
    emit previewChanged();
    reconnect();
}
QSize SpiceConsole::guestSize() const { return d->frame.size(); }
QString SpiceConsole::displayTransport() const { return tr("SPICE framebuffer / scene graph"); }
bool SpiceConsole::connected() const { return d->connected; }
bool SpiceConsole::agentConnected() const { return d->agent; }
bool SpiceConsole::transferAvailable() const {
    return d->main && d->agent && d->files
        && spice_main_channel_agent_test_capability(d->main, VD_AGENT_CAP_FILE_XFER_DISABLED) == FALSE;
}
void SpiceConsole::setMachineId(const QString &id) {
    if (d->id == id) return;
    if (interactiveConsoles.value(d->id) == this) interactiveConsoles.remove(d->id);
    if (previewConsoles.value(d->id) == this) previewConsoles.remove(d->id);
    d->id = id; emit machineIdChanged(); reconnect();
}
void SpiceConsole::reconnect()
{
    d->close();
    if (d->id.isEmpty()) return;
    try {
        const auto profile = VxM::ProfileManager(d->id.toStdString()).loadProfile();
        if (profile.graphicsMode != "standard") return;
        if (d->preview) {
            previewConsoles.insert(d->id, this);
            d->previewTimer.start();
            if (interactiveConsoles.value(d->id)) { d->refreshPreview(); return; }
        } else {
            interactiveConsoles.insert(d->id, this);
            const auto preview = previewConsoles.value(d->id);
            if (preview && preview != this) {
                // SPICE permits one client: release the preview transport before opening the viewer.
                preview->d->close();
                previewConsoles.insert(d->id, preview);
                preview->d->previewTimer.start();
            }
        }
        d->clipboard = !d->preview && profile.clipboardEnabled;
        d->files = !d->preview && profile.fileTransferEnabled;
        d->lastGuestClipboard.clear();
        d->session = spice_session_new();
        const auto uri = VxM::QmpClient::spiceUri(VxM::MachinePaths::forMachine(profile.id)).toUtf8();
        const auto audioError = d->preview ? QString() : audioRequirements();
        d->audio = !d->preview && audioError.isEmpty();
        // SpiceGlScanout has no DRM modifier/plane offsets: importing a tiled buffer can
        // succeed but display corrupted pixels. Request framebuffer transport instead.
        g_object_set(d->session, "gl-scanout", FALSE,
            "uri", uri.constData(), "enable-audio", d->audio ? TRUE : FALSE,
            "shared-dir", d->preview || profile.sharedDirectory.empty() ? nullptr : profile.sharedDirectory.c_str(), nullptr);
        if (d->audio && !spice_audio_get(d->session, nullptr)) {
            d->audio = false;
            g_object_set(d->session, "enable-audio", FALSE, nullptr);
            emit errorOccurred(tr("Console audio is unavailable: SPICE could not initialize its audio backend."));
        } else if (!d->preview && !d->audio) emit errorOccurred(tr("Console audio is unavailable. %1").arg(audioError));
        g_signal_connect(d->session, "channel-new", G_CALLBACK(Session::channelNew), d.get());
        g_signal_connect(d->session, "channel-destroy", G_CALLBACK(+[](SpiceSession *, SpiceChannel *channel, gpointer data) {
            auto *s = static_cast<Session *>(data);
            if (channel == reinterpret_cast<SpiceChannel *>(s->main)) { s->notifyDisconnected(); s->main = nullptr; s->agent = s->connected = false; }
            if (channel == reinterpret_cast<SpiceChannel *>(s->display)) { s->notifyDisconnected(); s->display = nullptr; s->surface = {}; s->frame = {}; s->dirty = {}; s->uploadDamage = {}; emit s->view->guestSizeChanged(); s->view->update(); }
            if (channel == s->cursorChannel) { s->cursorChannel = nullptr; s->resetCursor(); }
            if (channel == reinterpret_cast<SpiceChannel *>(s->inputs)) { s->inputs = nullptr; s->keys.clear(); s->buttons = 0; }
            emit s->view->integrationChanged();
        }), d.get());
        if (!d->preview && profile.usbRedirection) {
            GError *error = nullptr;
            d->usb = spice_usb_device_manager_get(d->session, &error);
            if (error) { emit errorOccurred(QString::fromUtf8(error->message)); g_error_free(error); }
            if (d->usb) {
                g_object_set(d->usb, "auto-connect", FALSE, nullptr);
                for (const auto *signal : {"device-added", "device-removed"})
                    g_signal_connect(d->usb, signal, G_CALLBACK(+[](SpiceUsbDeviceManager *, SpiceUsbDevice *, gpointer data) {
                        static_cast<Session *>(data)->refreshUsb();
                    }), d.get());
                d->refreshUsb();
            }
        }
        d->transfers = g_cancellable_new();
        if (!spice_session_connect(d->session)) {
            emit errorOccurred(tr("Could not start the SPICE connection."));
            d->notifyDisconnected();
        }
    } catch (const std::exception &error) { emit errorOccurred(QString::fromUtf8(error.what())); }
}
QSGNode *SpiceConsole::updatePaintNode(QSGNode *old, UpdatePaintNodeData *)
{
    auto *node = static_cast<FrameNode *>(old);
    if (!window() || guestSize().isEmpty()) { delete node; return nullptr; }
    if (!node) node = new FrameNode;
    if (node->serial != d->frameSerial || !node->texture()) {
        if (auto *rhi = window()->rhi()) {
            bool allocated = false;
            if (!node->framebufferTexture || node->framebufferTexture->textureSize() != d->frame.size()) {
                node->clear();
                node->framebufferTexture = new FramebufferTexture(rhi, d->frame.size(), d->counters);
                node->ownedTexture = node->framebufferTexture;
                if (!node->framebufferTexture->valid()) { delete node; return nullptr; }
                node->setTexture(node->ownedTexture);
                allocated = true;
            }
            node->framebufferTexture->updateImage(d->frame, allocated ? QRegion(d->frame.rect()) : d->uploadDamage);
        } else {
            // The software scene graph exposes no mutable public texture API.
            node->clear();
            node->ownedTexture = window()->createTextureFromImage(d->frame, QQuickWindow::TextureIsOpaque);
            if (!node->ownedTexture) { delete node; return nullptr; }
            node->setTexture(node->ownedTexture);
            ++d->counters->allocations; ++d->counters->uploads;
            d->counters->uploadedPixels += quint64(d->frame.width()) * d->frame.height();
        }
        d->uploadDamage = {};
        node->markDirty(QSGNode::DirtyMaterial);
        node->setTextureCoordinatesTransform(QSGSimpleTextureNode::NoTransform);
    }
    node->serial = d->frameSerial;
    node->setFiltering(QSGTexture::Linear);
    node->setRect(d->target());
    return node;
}
void SpiceConsole::updatePolish() { d->refreshFrame(); }
QVariantMap SpiceConsole::framebufferStatistics() const
{
    const auto &c = *d->counters;
    return {{"frameCopies", QVariant::fromValue<qulonglong>(c.copies)},
        {"textureUploads", QVariant::fromValue<qulonglong>(c.uploads)},
        {"textureAllocations", QVariant::fromValue<qulonglong>(c.allocations)},
        {"copiedPixels", QVariant::fromValue<qulonglong>(c.copiedPixels)},
        {"uploadedPixels", QVariant::fromValue<qulonglong>(c.uploadedPixels)}};
}
void SpiceConsole::geometryChange(const QRectF &now, const QRectF &previous) {
    QQuickItem::geometryChange(now, previous); if (d) d->resize.start();
}
bool SpiceConsole::sendPointerPosition(const QPointF &position) {
    d->trackCursor(position);
    if (d->preview || !d->inputs || guestSize().isEmpty()) return false;
    const auto rect = d->target();
    if (rect.isEmpty()) return false;
    const auto point = position - rect.topLeft();
    spice_inputs_channel_position(d->inputs, std::clamp(qRound(point.x() * guestSize().width() / rect.width()), 0, guestSize().width() - 1),
        std::clamp(qRound(point.y() * guestSize().height() / rect.height()), 0, guestSize().height() - 1), 0, d->buttons);
    return true;
}
void SpiceConsole::hoverEnterEvent(QHoverEvent *event) {
    if (!d->preview && d->connected) forceActiveFocus(Qt::MouseFocusReason);
    updateKeyboardCapture();
    event->setAccepted(sendPointerPosition(event->position()));
}
void SpiceConsole::updateKeyboardCapture() {
    if (!d->preview && d->connected && hasActiveFocus() && isVisible() && window() && window()->isActive())
        d->keyboardCapture.acquire(window());
    else releaseInput();
}
bool SpiceConsole::event(QEvent *event) {
    if (event->type() == QEvent::ShortcutOverride && !d->preview && d->inputs && hasActiveFocus()) {
        auto *key = static_cast<QKeyEvent *>(event);
        const bool viewerShortcut = key->modifiers().testFlag(Qt::ControlModifier)
            && key->modifiers().testFlag(Qt::AltModifier)
            && (key->key() == Qt::Key_F || key->key() == Qt::Key_Left || key->key() == Qt::Key_I);
        if (!viewerShortcut) { event->accept(); return true; }
    }
    return QQuickItem::event(event);
}
void SpiceConsole::hoverMoveEvent(QHoverEvent *event) {
    event->setAccepted(sendPointerPosition(event->position()));
}
void SpiceConsole::mouseMoveEvent(QMouseEvent *event) {
    event->setAccepted(sendPointerPosition(event->position()));
}
static int button(Qt::MouseButton button) {
    return button == Qt::LeftButton ? SPICE_MOUSE_BUTTON_LEFT : button == Qt::RightButton ? SPICE_MOUSE_BUTTON_RIGHT : SPICE_MOUSE_BUTTON_MIDDLE;
}
void SpiceConsole::mousePressEvent(QMouseEvent *event) {
    forceActiveFocus(); updateKeyboardCapture(); mouseMoveEvent(event);
    if (d->inputs) { const auto b = button(event->button()); d->buttons |= 1 << (b - 1); spice_inputs_channel_button_press(d->inputs, b, d->buttons); }
    event->accept();
}
void SpiceConsole::mouseReleaseEvent(QMouseEvent *event) {
    if (d->inputs) { const auto b = button(event->button()); d->buttons &= ~(1 << (b - 1)); spice_inputs_channel_button_release(d->inputs, b, d->buttons); }
    event->accept();
}
void SpiceConsole::wheelEvent(QWheelEvent *event) {
    if (d->inputs) {
        const auto b = event->angleDelta().y() > 0 ? SPICE_MOUSE_BUTTON_UP : SPICE_MOUSE_BUTTON_DOWN;
        for (int i = 0; i < std::abs(event->angleDelta().y()) / 120; ++i) {
            spice_inputs_channel_button_press(d->inputs, b, d->buttons); spice_inputs_channel_button_release(d->inputs, b, d->buttons);
        }
    }
    event->accept();
}
// Linux Qt platform plugins expose XKB keycodes. Extended evdev codes need XT translation.
static unsigned scanCode(QKeyEvent *event) {
    const auto code = event->nativeScanCode();
    if (code < 8) return 0;
    const auto key = code - 8;
    if (key < 96) return key;
    switch (key) {
    case 96: return 0x11c; case 97: return 0x11d; case 98: return 0x135;
    case 99: return 0x137; case 100: return 0x138; case 102: return 0x147;
    case 103: return 0x148; case 104: return 0x149; case 105: return 0x14b;
    case 106: return 0x14d; case 107: return 0x14f; case 108: return 0x150;
    case 109: return 0x151; case 110: return 0x152; case 111: return 0x153;
    case 125: return 0x15b; case 126: return 0x15c; case 127: return 0x15d;
    default: return 0;
    }
}
void SpiceConsole::keyPressEvent(QKeyEvent *event) {
    if (event->key() == Qt::Key_F12 && event->modifiers().testFlag(Qt::ControlModifier)
        && event->modifiers().testFlag(Qt::AltModifier)) { releaseInput(); setFocus(false); event->accept(); return; }
    const auto scan = scanCode(event);
    if (d->inputs && scan) { d->keys.insert(scan); spice_inputs_channel_key_press(d->inputs, scan); }
    event->accept();
}
void SpiceConsole::keyReleaseEvent(QKeyEvent *event) {
    const auto scan = scanCode(event);
    if (d->inputs && scan && !event->isAutoRepeat() && d->keys.remove(scan)) spice_inputs_channel_key_release(d->inputs, scan);
    event->accept();
}
void SpiceConsole::releaseInput() {
    d->keyboardCapture.release();
    if (d->inputs) {
        for (const auto scan : d->keys) spice_inputs_channel_key_release(d->inputs, scan);
        for (int b = 1; b <= 3; ++b) if (d->buttons & (1 << (b - 1))) spice_inputs_channel_button_release(d->inputs, b, 0);
    }
    d->keys.clear(); d->buttons = 0;
}
void SpiceConsole::focusOutEvent(QFocusEvent *event) { releaseInput(); QQuickItem::focusOutEvent(event); }
void SpiceConsole::sendCtrlAltDelete() {
    if (!d->inputs) return;
    for (const auto key : {0x1d, 0x38, 0x153}) spice_inputs_channel_key_press(d->inputs, key);
    for (const auto key : {0x153, 0x38, 0x1d}) spice_inputs_channel_key_release(d->inputs, key);
}
void SpiceConsole::sendFiles(const QList<QUrl> &urls) {
    if (!transferAvailable()) { emit errorOccurred(tr("File transfer requires enabled SPICE guest tools.")); return; }
    std::vector<GFile *> files;
    for (const auto &url : urls) {
        if (!url.isLocalFile()) { emit errorOccurred(tr("Only local files can be sent.")); continue; }
        files.push_back(g_file_new_for_path(url.toLocalFile().toUtf8().constData()));
    }
    if (files.empty()) return;
    files.push_back(nullptr);
    auto *weak = new QPointer<SpiceConsole>(this);
    spice_main_channel_file_copy_async(d->main, files.data(), G_FILE_COPY_NONE, d->transfers,
        +[](goffset current, goffset total, gpointer data) {
            const auto &view = *static_cast<QPointer<SpiceConsole> *>(data);
            if (view) emit view->transferProgress(total ? qreal(current) / total : 0);
        }, weak,
        +[](GObject *object, GAsyncResult *result, gpointer data) {
            std::unique_ptr<QPointer<SpiceConsole>> view(static_cast<QPointer<SpiceConsole> *>(data));
            GError *error = nullptr;
            if (!spice_main_channel_file_copy_finish(SPICE_MAIN_CHANNEL(object), result, &error)) {
                if (*view) emit (*view)->errorOccurred(QString::fromUtf8(error->message));
                g_clear_error(&error);
            }
        }, weak);
    for (auto *file : files) if (file) g_object_unref(file);
}
QVariantList SpiceConsole::usbDevices() const {
    QVariantList result;
    if (!d->devices) return result;
    for (guint i = 0; i < d->devices->len; ++i) {
        auto *device = static_cast<SpiceUsbDevice *>(g_ptr_array_index(d->devices, i));
        gchar *name = spice_usb_device_get_description(device, nullptr);
        result.append(QVariantMap {{"name", QString::fromUtf8(name)},
            {"connected", bool(spice_usb_device_manager_is_device_connected(d->usb, device))}});
        g_free(name);
    }
    return result;
}
void SpiceConsole::redirectUsb(int index, bool connect) {
    if (!d->usb || !d->devices || index < 0 || static_cast<guint>(index) >= d->devices->len) return;
    auto *device = static_cast<SpiceUsbDevice *>(g_ptr_array_index(d->devices, index));
    if (!connect) {
        auto *weak = new QPointer<SpiceConsole>(this);
        spice_usb_device_manager_disconnect_device_async(d->usb, device, d->transfers,
            +[](GObject *object, GAsyncResult *result, gpointer data) {
                std::unique_ptr<QPointer<SpiceConsole>> view(static_cast<QPointer<SpiceConsole> *>(data));
                GError *error = nullptr;
                if (!spice_usb_device_manager_disconnect_device_finish(SPICE_USB_DEVICE_MANAGER(object), result, &error)) {
                    if (*view) emit (*view)->errorOccurred(QString::fromUtf8(error->message));
                    g_clear_error(&error);
                }
                if (*view) emit (*view)->usbDevicesChanged();
            }, weak);
        return;
    }
    auto *weak = new QPointer<SpiceConsole>(this);
    spice_usb_device_manager_connect_device_async(d->usb, device, d->transfers,
        +[](GObject *object, GAsyncResult *result, gpointer data) {
            std::unique_ptr<QPointer<SpiceConsole>> view(static_cast<QPointer<SpiceConsole> *>(data));
            GError *error = nullptr;
            if (!spice_usb_device_manager_connect_device_finish(SPICE_USB_DEVICE_MANAGER(object), result, &error)) {
                if (*view) emit (*view)->errorOccurred(QString::fromUtf8(error->message));
                g_clear_error(&error);
            }
            if (*view) emit (*view)->usbDevicesChanged();
        }, weak);
}
