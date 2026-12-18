// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <QObject>
#include <QVariantList>
#include <QVariantMap>
#include <QHash>
#include <QSet>
#include <QUrl>
#include <QStringList>

class MachineManager : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QVariantList machines READ machines NOTIFY machinesChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(bool hardwareInventoryReady READ hardwareInventoryReady NOTIFY hardwareInventoryChanged)
    Q_PROPERTY(bool hardwareInventoryLoading READ hardwareInventoryLoading NOTIFY hardwareInventoryChanged)
    Q_PROPERTY(QString gpuBindingState READ gpuBindingState NOTIFY gpuBindingChanged)
    Q_PROPERTY(bool gpuBindingBusy READ gpuBindingBusy NOTIFY gpuBindingChanged)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY errorMessageChanged)
public:
    explicit MachineManager(QObject *parent = nullptr);
    bool busy() const { return m_busy; }
    Q_INVOKABLE QVariantMap launchReadiness(const QString &architecture, const QString &graphicsMode = QStringLiteral("standard")) const;
    Q_INVOKABLE QVariantMap configuration(const QString &id);
    Q_INVOKABLE void requestStatistics(const QString &id);
    Q_INVOKABLE QVariantList snapshots(const QString &id);
    Q_INVOKABLE void performOperation(const QString &id, const QString &action, const QVariantMap &options = {});
    Q_INVOKABLE void changeMedia(const QString &id, const QString &path);
    QVariantList machines() const { return m_machines; }
    QString errorMessage() const { return m_errorMessage; }
    Q_INVOKABLE qint64 availableStorageGiB() const;
    Q_INVOKABLE QVariantMap hardwareLimits() const;
    bool hardwareInventoryReady() const { return m_hardwareInventoryReady; }
    bool hardwareInventoryLoading() const { return m_hardwareInventoryLoading; }
    Q_INVOKABLE void refreshHardwareInventory();
    Q_INVOKABLE QVariantMap gpuInventory() const { return m_gpuInventory; }
    Q_INVOKABLE QVariantList renderDevices() const { return m_renderDevices; }
    QString gpuBindingState() const { return m_gpuBindingState; }
    bool gpuBindingBusy() const { return m_gpuBindingBusy; }
    Q_INVOKABLE void refreshGpuBinding();
    Q_INVOKABLE void enableGpuBinding();
    Q_INVOKABLE void disableGpuBinding();
    Q_INVOKABLE void rebootHost();
    Q_INVOKABLE QString createMachine(const QVariantMap &configuration);
    Q_INVOKABLE void reloadMachines();
    Q_INVOKABLE void startMachine(const QString &id);
    Q_INVOKABLE void controlMachine(const QString &id, const QString &action);
    Q_INVOKABLE void openConsole(const QString &id);
    Q_INVOKABLE void openLog(const QString &id);
signals:
    void machinesChanged();
    void statisticsUpdated(const QString &id, const QVariantMap &statistics);
    void hardwareInventoryChanged();
    void busyChanged();
    void gpuBindingChanged();
    void gpuBindingFinished(bool success, const QString &message);
    void operationCompleted(const QString &id, const QString &createdId, const QString &action);
    void consoleRequested(const QString &id);
    void launchLogRequested(const QString &id, const QUrl &url);
    void operationFailed(const QString &message);
    void errorMessageChanged();
private:
    void setGpuBinding(bool enabled);
    void runGpuHostOperation(const QString &program, const QStringList &arguments);
    QString m_gpuBindingState;
    bool m_gpuBindingBusy = false;
    static QVariantMap discoverGpuInventory();
    static QVariantList discoverRenderDevices(const QVariantMap &inventory);
    void setError(const QString &message);
    void pollStates();
    QSet<QString> m_statisticsPending;
    QHash<QString, QVariantMap> m_statisticsSamples;
    QHash<QString, QString> m_states;
    QHash<QString, qint64> m_launches;
    QSet<QString> m_openConsoleOnStart;
    QVariantMap m_gpuInventory;
    QVariantList m_renderDevices;
    bool m_hardwareInventoryReady = false;
    bool m_hardwareInventoryLoading = false;
    bool m_polling = false;
    bool m_busy = false;
    QVariantList m_machines;
    QString m_errorMessage;
};
