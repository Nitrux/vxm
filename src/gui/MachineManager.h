// SPDX-License-Identifier: BSD-3-Clause
#pragma once

#include <QObject>
#include <QVariantList>
#include <QVariantMap>
#include <QHash>
#include <QSet>

class MachineManager : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QVariantList machines READ machines NOTIFY machinesChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY errorMessageChanged)
public:
    explicit MachineManager(QObject *parent = nullptr);
    bool busy() const { return m_busy; }
    Q_INVOKABLE QVariantMap configuration(const QString &id);
    Q_INVOKABLE QVariantList snapshots(const QString &id);
    Q_INVOKABLE void performOperation(const QString &id, const QString &action, const QVariantMap &options = {});
    Q_INVOKABLE void changeMedia(const QString &id, const QString &path);
    QVariantList machines() const { return m_machines; }
    QString errorMessage() const { return m_errorMessage; }
    Q_INVOKABLE qint64 availableStorageGiB() const;
    Q_INVOKABLE QVariantMap hardwareLimits() const;
    Q_INVOKABLE QString createMachine(const QVariantMap &configuration);
    Q_INVOKABLE void reloadMachines();
    Q_INVOKABLE void startMachine(const QString &id);
    Q_INVOKABLE void controlMachine(const QString &id, const QString &action);
    Q_INVOKABLE void openConsole(const QString &id);
    Q_INVOKABLE void openLog(const QString &id);
signals:
    void machinesChanged();
    void busyChanged();
    void operationCompleted(const QString &id, const QString &createdId, const QString &action);
    void consoleRequested(const QString &id);
    void operationFailed(const QString &message);
    void errorMessageChanged();
private:
    void setError(const QString &message);
    void pollStates();
    QHash<QString, QString> m_states;
    QHash<QString, qint64> m_launches;
    QSet<QString> m_openConsoleOnStart;
    bool m_polling = false;
    bool m_busy = false;
    QVariantList m_machines;
    QString m_errorMessage;
};
