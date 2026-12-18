// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <QQuickItem>
#include <QVariantList>
#include <memory>
class SpiceConsole : public QQuickItem {
    Q_OBJECT
    Q_PROPERTY(QString machineId READ machineId WRITE setMachineId NOTIFY machineIdChanged)
    Q_PROPERTY(bool preview READ preview WRITE setPreview NOTIFY previewChanged)
    Q_PROPERTY(QSize guestSize READ guestSize NOTIFY guestSizeChanged)
    Q_PROPERTY(QString displayTransport READ displayTransport CONSTANT)
    Q_PROPERTY(bool connected READ connected NOTIFY integrationChanged)
    Q_PROPERTY(bool agentConnected READ agentConnected NOTIFY integrationChanged)
    Q_PROPERTY(bool transferAvailable READ transferAvailable NOTIFY integrationChanged)
    Q_PROPERTY(QVariantList usbDevices READ usbDevices NOTIFY usbDevicesChanged)
public:
    explicit SpiceConsole(QQuickItem *parent = nullptr);
    ~SpiceConsole() override;
    QString machineId() const;
    void setMachineId(const QString &id);
    bool preview() const;
    void setPreview(bool preview);
    QSize guestSize() const;
    bool connected() const;
    bool agentConnected() const;
    bool transferAvailable() const;
    QVariantList usbDevices() const;
    QString displayTransport() const;
    QVariantMap framebufferStatistics() const;
    Q_INVOKABLE void reconnect();
    Q_INVOKABLE void sendFiles(const QList<QUrl> &files);
    Q_INVOKABLE void sendCtrlAltDelete();
    Q_INVOKABLE void releaseInput();
    Q_INVOKABLE void redirectUsb(int index, bool connect);
signals:
    void machineIdChanged();
    void previewChanged();
    void guestSizeChanged();
    void integrationChanged();
    void disconnected();
    void usbDevicesChanged();
    void errorOccurred(const QString &message);
    void transferProgress(qreal fraction);
protected:
    void updatePolish() override;
    QSGNode *updatePaintNode(QSGNode *node, UpdatePaintNodeData *) override;
    bool event(QEvent *event) override;
    void hoverEnterEvent(QHoverEvent *event) override;
    void hoverMoveEvent(QHoverEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void wheelEvent(QWheelEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    void keyReleaseEvent(QKeyEvent *event) override;
    void focusOutEvent(QFocusEvent *event) override;
    void geometryChange(const QRectF &now, const QRectF &previous) override;
private:
    void updateKeyboardCapture();
    bool sendPointerPosition(const QPointF &position);
    struct Session;
    std::unique_ptr<Session> d;
};
