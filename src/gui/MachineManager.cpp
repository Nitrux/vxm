// SPDX-License-Identifier: BSD-3-Clause
#include "MachineManager.h"
#include "ProfileManager.h"
#include "MachinePaths.h"
#include "QmpClient.h"
#include "MachineOperations.h"
#include "HardwareDetection.h"
#include <QRegularExpression>
#include <QtConcurrent/QtConcurrentRun>
#include <QFutureWatcher>
#include <QTimer>
#include <QProcess>
#include <QDir>
#include <QFileInfo>
#include <QCoreApplication>
#include <QStandardPaths>
#include <QStorageInfo>
#include <QDesktopServices>
#include <QUrl>
#include <signal.h>
#include <unistd.h>
#include <fstream>
#include <cerrno>
#include <limits>
#include <stdexcept>

namespace {
QVariant row(const QString &label, const QString &value)
{
    return QVariantMap {{"label", label}, {"value", value}};
}
QVariant card(const QString &title, const QVariantList &items)
{
    return QVariantMap {{"title", title}, {"items", items}};
}
}

MachineManager::MachineManager(QObject *parent) : QObject(parent)
{
    reloadMachines();
    auto *timer = new QTimer(this);
    timer->setInterval(2000);
    connect(timer, &QTimer::timeout, this, &MachineManager::pollStates);
    timer->start();
    pollStates();
}

void MachineManager::setError(const QString &message)
{
    if (m_errorMessage != message) {
        m_errorMessage = message;
        emit errorMessageChanged();
    }
}

void MachineManager::reloadMachines()
{
    try {
        QVariantList machines;
        for (const auto &profile : VxM::ProfileManager::listMachines()) {
            const auto paths = VxM::MachinePaths::forMachine(profile.id, profile.installationImage);
            const QVariantList settings {
                card(tr("General"), {
                    row(tr("Name"), QString::fromStdString(profile.name)),
                    row(tr("State"), m_states.value(QString::fromStdString(profile.id), tr("stopped"))),
                    row(tr("UUID"), QString::fromStdString(profile.id)),
                    row(tr("Installation image"), QString::fromStdString(profile.installationImage))
                }),
                card(tr("Hardware"), {
                    row(tr("Configuration"), profile.overrideCpu ? tr("Custom") : tr("Automatic")),
                    row(tr("CPU cores"), profile.overrideCpu ? QString::number(profile.cpuCores) : tr("Assigned at startup")),
                    row(tr("Memory"), profile.overrideRam ? tr("%1 GiB").arg(profile.ramSize)
                        : tr("Assigned at startup, up to %1 GiB").arg(profile.maxRam)),
                    row(tr("Disk capacity"), tr("%1 GiB").arg(profile.diskSizeGb)),
                    row(tr("Disk image"), QString::fromStdString(paths.disk.string())),
                    row(tr("Disk controller"), profile.graphicsMode == "standard" ? QString::fromStdString(profile.diskDevice) : QStringLiteral("virtio")),
                    row(tr("Network adapter"), profile.graphicsMode == "standard" ? QString::fromStdString(profile.networkDevice) : QStringLiteral("virtio"))
                }),
                card(tr("Graphics"), {
                    row(tr("Mode"), profile.graphicsMode == "standard" ? tr("Standard display") : tr("GPU passthrough")),
                    row(tr("Display adapter"), profile.graphicsMode == "standard" ? QString::fromStdString(profile.displayDevice) : tr("Assigned GPU")),
                    row(tr("GPU"), profile.graphicsMode == "standard" ? tr("Virtual graphics")
                        : profile.selectedGpuPci.empty() ? tr("Detected at startup") : QString::fromStdString(profile.selectedGpuPci))
                })
            };
            machines.append(QVariantMap {
                {"id", QString::fromStdString(profile.id)},
                {"name", QString::fromStdString(profile.name)}, {"settings", settings},
                {"state", m_states.value(QString::fromStdString(profile.id), QStringLiteral("stopped"))},
                {"graphicsMode", QString::fromStdString(profile.graphicsMode)}
            });
        }
        m_machines = machines;
        setError({});
        emit machinesChanged();
    } catch (const std::exception &error) {
        setError(QString::fromUtf8(error.what()));
    }
}

qint64 MachineManager::availableStorageGiB() const
{
    auto directory = QString::fromStdString((VxM::userHomeDirectory() / "VxM" / "machines").string());
    while (!QFileInfo::exists(directory)) {
        const auto parent = QFileInfo(directory).dir().absolutePath();
        if (parent == directory)
            return 0;
        directory = parent;
    }
    const QStorageInfo storage(directory);
    return storage.isValid() && storage.isReady() && !storage.isReadOnly()
        ? qMax<qint64>(0, storage.bytesAvailable()) / (1LL << 30) : 0;
}

QVariantMap MachineManager::hardwareLimits() const
{
    qint64 cores = 0, recommendedCores = 0;
    try {
        const auto cpu = VxM::HardwareDetection().detectCpuTopology();
        const auto threads = sysconf(_SC_NPROCESSORS_ONLN);
        if (threads > 1 && cpu.threadsPerCore > 0)
            cores = (threads - 1) / cpu.threadsPerCore;
        recommendedCores = qMin<qint64>(cores, cpu.allocatedCores);
    } catch (const std::exception &) {
        // Leave custom CPU assignment disabled when topology cannot be detected.
    }
    std::ifstream memory("/proc/meminfo");
    std::string key, rest;
    qint64 totalKiB = 0, availableKiB = 0;
    while (memory >> key) {
        if (key == "MemTotal:") memory >> totalKiB;
        else if (key == "MemAvailable:") memory >> availableKiB;
        std::getline(memory, rest);
    }
    const auto memoryGiB = qMax<qint64>(0, qMin(totalKiB, availableKiB) / (1024 * 1024) - 2);
    qint64 recommendedMemoryGiB = 0;
    try {
        recommendedMemoryGiB = qMin<qint64>(memoryGiB, VxM::HardwareDetection().getSafeRamAmount());
    } catch (const std::exception &) {
        // No recommended range when automatic memory allocation is unavailable.
    }
    return {{"cpuCores", cores}, {"memoryGiB", memoryGiB},
            {"recommendedCpuCores", recommendedCores}, {"recommendedMemoryGiB", recommendedMemoryGiB}};
}

QString MachineManager::createMachine(const QVariantMap &configuration)
{
    try {
        VxM::Profile profile;
        profile.name = configuration.value("name").toString().trimmed().toStdString();
        const auto image = configuration.value("installationImage").toString().trimmed();
        const QUrl imageUrl(image);
        profile.installationImage = (imageUrl.isLocalFile() ? imageUrl.toLocalFile() : image).toStdString();
        profile.graphicsMode = configuration.value("graphicsMode", QStringLiteral("standard")).toString().toStdString();
        profile.displayDevice = configuration.value("displayDevice", QStringLiteral("virtio")).toString().toStdString();
        profile.diskDevice = configuration.value("diskDevice", QStringLiteral("sata")).toString().toStdString();
        profile.networkDevice = configuration.value("networkDevice", QStringLiteral("e1000e")).toString().toStdString();
        bool diskSizeOk = false;
        const auto diskSize = configuration.value("diskSizeGiB", 64).toLongLong(&diskSizeOk);
        if (!diskSizeOk || diskSize < 1
            || static_cast<uint64_t>(diskSize) > static_cast<uint64_t>(std::numeric_limits<qint64>::max()) / (1ULL << 30))
            throw std::runtime_error("Enter a valid virtual disk capacity in GiB.");
        if (diskSize > availableStorageGiB())
            throw std::runtime_error("The virtual disk capacity exceeds the available storage space.");
        profile.diskSizeGb = static_cast<uint64_t>(diskSize);
        profile.overrideCpu = profile.overrideRam = configuration.value("customConfiguration").toBool();
        if (profile.overrideCpu) {
            bool coresOk = false, memoryOk = false;
            const auto cores = configuration.value("cpuCores").toLongLong(&coresOk);
            const auto memory = configuration.value("memoryGiB").toLongLong(&memoryOk);
            if (!coresOk || !memoryOk || cores < 1 || cores > std::numeric_limits<int>::max() || memory < 4)
                throw std::runtime_error("Enter valid CPU cores and at least 4 GiB of memory.");
            profile.cpuCores = static_cast<int>(cores);
            profile.ramSize = static_cast<uint64_t>(memory);
        }
        const auto created = VxM::ProfileManager::createMachine(profile);
        reloadMachines();
        return QString::fromStdString(created.id);
    } catch (const std::exception &error) {
        setError(QString::fromUtf8(error.what()));
        return {};
    }
}

void MachineManager::pollStates()
{
    if (m_polling) return;
    m_polling = true;
    const auto machines = m_machines;
    const auto launches = m_launches;
    auto *watcher = new QFutureWatcher<QVariantMap>(this);
    connect(watcher, &QFutureWatcher<QVariantMap>::finished, this, [this, watcher, launches] {
        m_polling = false;
        const auto states = watcher->result();
        watcher->deleteLater();
        bool changed = false;
        for (auto iterator = states.cbegin(); iterator != states.cend(); ++iterator) {
            const auto id = iterator.key(), state = iterator.value().toString();
            if (m_launches.contains(id) && !launches.contains(id)) continue;
            if (m_states.value(id) != state) { m_states.insert(id, state); changed = true; }
            if (m_launches.contains(id) && state == "stopped") {
                m_launches.remove(id);
                m_openConsoleOnStart.remove(id);
                emit operationFailed(tr("The virtual machine stopped or failed to start. Open its launch log for details."));
            } else if (m_launches.contains(id) && (state == "running" || state == "paused")) {
                m_launches.remove(id);
                if (m_openConsoleOnStart.remove(id)) openConsole(id);
            }
        }
        if (changed) reloadMachines();
    });
    watcher->setFuture(QtConcurrent::run([machines, launches] {
        QVariantMap result;
        for (const auto &entry : machines) {
            const auto id = entry.toMap().value("id").toString();
            try {
                const auto paths = VxM::MachinePaths::forMachine(id.toStdString());
                auto state = VxM::QmpClient::state(paths);
                const auto pid = launches.value(id, 0);
                if (state == "stopped" && pid > 0 && (kill(static_cast<pid_t>(pid), 0) == 0 || errno == EPERM))
                    state = QStringLiteral("starting");
                result.insert(id, state);
            } catch (...) {
                result.insert(id, QStringLiteral("unavailable"));
            }
        }
        return result;
    }));
}

void MachineManager::startMachine(const QString &id)
{
    try {
        const auto profile = VxM::ProfileManager(id.toStdString()).loadProfile();
        if (m_launches.contains(id) || VxM::QmpClient::launchLocked(VxM::MachinePaths::forMachine(profile.id)))
            throw std::runtime_error("This virtual machine is already running or starting.");
        QString executable = QDir(QCoreApplication::applicationDirPath()).filePath("vxm");
        if (!QFileInfo(executable).isExecutable()) executable = QStandardPaths::findExecutable("vxm");
        if (executable.isEmpty()) throw std::runtime_error("The vxm executable was not found.");
        QString program = executable;
        QStringList arguments {"start", "--vm", id};
        if (profile.graphicsMode == "passthrough") {
            program = QStandardPaths::findExecutable("pkexec");
            if (program.isEmpty()) throw std::runtime_error("polkit is required to start a GPU passthrough VM from the GUI.");
            arguments.prepend(executable);
        }
        QProcess launcher;
        launcher.setProgram(program);
        launcher.setArguments(arguments);
        const auto paths = VxM::MachinePaths::forMachine(profile.id);
        launcher.setStandardOutputFile(QString::fromStdString((paths.directory / "launcher.log").string()), QIODevice::Append);
        launcher.setProcessChannelMode(QProcess::MergedChannels);
        qint64 pid = 0;
        if (!launcher.startDetached(&pid)) throw std::runtime_error("Could not start the virtual machine launcher.");
        m_launches.insert(id, pid);
        if (profile.graphicsMode == "standard") m_openConsoleOnStart.insert(id);
        m_states.insert(id, QStringLiteral("starting"));
        reloadMachines();
    } catch (const std::exception &error) {
        emit operationFailed(QString::fromUtf8(error.what()));
    }
}

void MachineManager::controlMachine(const QString &id, const QString &action)
{
    const QHash<QString, QString> commands {{"shutdown", "system_powerdown"}, {"pause", "stop"},
        {"resume", "cont"}, {"reset", "system_reset"}, {"force-off", "quit"}};
    if (!commands.contains(action) || !VxM::validMachineId(id.toStdString())) {
        emit operationFailed(tr("Invalid virtual machine operation."));
        return;
    }
    const auto socket = VxM::MachinePaths::forMachine(id.toStdString()).qmpSocket;
    const auto command = commands.value(action);
    auto *watcher = new QFutureWatcher<QString>(this);
    connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher] {
        const auto error = watcher->result();
        watcher->deleteLater();
        if (!error.isEmpty()) emit operationFailed(error);
        pollStates();
    });
    watcher->setFuture(QtConcurrent::run([socket, command] {
        try { VxM::QmpClient::execute(socket, command); return QString(); }
        catch (const std::exception &error) { return QString::fromUtf8(error.what()); }
    }));
}

void MachineManager::openConsole(const QString &id)
{
    try {
        const auto profile = VxM::ProfileManager(id.toStdString()).loadProfile();
        const auto paths = VxM::MachinePaths::forMachine(profile.id);
        if (profile.graphicsMode != "standard" || !std::filesystem::exists(paths.spiceSocket))
            throw std::runtime_error("The SPICE console is not available for this virtual machine.");
        emit consoleRequested(id);
    } catch (const std::exception &error) { emit operationFailed(QString::fromUtf8(error.what())); }
}

void MachineManager::openLog(const QString &id)
{
    try {
        const auto paths = VxM::MachinePaths::forMachine(id.toStdString());
        auto file = paths.log;
        const auto launcher = paths.directory / "launcher.log";
        if (!std::filesystem::exists(file) || (std::filesystem::exists(launcher)
            && std::filesystem::last_write_time(launcher) > std::filesystem::last_write_time(file)))
            file = launcher;
        if (!std::filesystem::exists(file) || !QDesktopServices::openUrl(QUrl::fromLocalFile(QString::fromStdString(file.string()))))
            throw std::runtime_error("No readable launch log is available for this virtual machine.");
    } catch (const std::exception &error) { emit operationFailed(QString::fromUtf8(error.what())); }
}

namespace {
uint64_t capacity(const QVariantMap &options) {
    bool valid = false;
    const auto value = options.value("diskSizeGiB").toLongLong(&valid);
    if (!valid || value < 1) throw std::runtime_error("Enter a positive disk capacity in GiB.");
    return static_cast<uint64_t>(value);
}
void applyConfiguration(VxM::Profile &profile, const QVariantMap &options)
{
    profile.name = options.value("name").toString().trimmed().toStdString();
    profile.installationImage = options.value("installationImage").toString().trimmed().toStdString();
    profile.overrideCpu = profile.overrideRam = options.value("customConfiguration").toBool();
    if (profile.overrideCpu) {
        bool coresOk = false, memoryOk = false;
        const auto cores = options.value("cpuCores").toLongLong(&coresOk);
        const auto memory = options.value("memoryGiB").toLongLong(&memoryOk);
        if (!coresOk || !memoryOk || cores < 1 || cores > std::numeric_limits<int>::max() || memory < 4)
            throw std::runtime_error("Enter CPU cores and at least 4 GiB of memory.");
        profile.cpuCores = static_cast<int>(cores);
        profile.ramSize = static_cast<uint64_t>(memory);
    }
    profile.graphicsMode = options.value("graphicsMode").toString().toStdString();
    profile.displayDevice = options.value("displayDevice").toString().toStdString();
    profile.diskDevice = options.value("diskDevice").toString().toStdString();
    profile.networkDevice = options.value("networkDevice").toString().toStdString();
    profile.networkMode = options.value("networkMode").toString().toStdString();
    profile.bridgeName = options.value("bridgeName").toString().trimmed().toStdString();
    profile.sharedDirectory = options.value("sharedDirectory").toString().trimmed().toStdString();
    profile.clipboardEnabled = options.value("clipboardEnabled").toBool();
    profile.fileTransferEnabled = options.value("fileTransferEnabled").toBool();
    profile.usbRedirection = options.value("usbRedirection").toBool();
    profile.acceleratedGraphics = options.value("acceleratedGraphics").toBool();
    profile.renderNode = options.value("renderNode").toString().trimmed().toStdString();
    profile.selectedGpuPci = options.value("gpuPci").toString().trimmed().toStdString();
    profile.portForwards.clear();
    const QRegularExpression expression(QStringLiteral("^(tcp|udp):([0-9]+):([0-9]+)$"));
    for (const auto &entry : options.value("portForwards").toString().split(';', Qt::SkipEmptyParts)) {
        const auto match = expression.match(entry.trimmed());
        const auto host = match.captured(2).toUInt(), guest = match.captured(3).toUInt();
        if (!match.hasMatch() || !host || host > 65535 || !guest || guest > 65535)
            throw std::runtime_error("Use protocol:host-port:guest-port, separated by semicolons.");
        profile.portForwards.push_back({match.captured(1).toStdString(), static_cast<uint16_t>(host), static_cast<uint16_t>(guest)});
    }
}
}
QVariantMap MachineManager::configuration(const QString &id)
{
    try {
        const auto p = VxM::ProfileManager(id.toStdString()).loadProfile();
        QStringList forwards;
        for (const auto &f : p.portForwards)
            forwards << QStringLiteral("%1:%2:%3").arg(QString::fromStdString(f.protocol)).arg(f.hostPort).arg(f.guestPort);
        QStringList disks;
        for (const auto &disk : p.additionalDisks) disks << QString::fromStdString(disk);
        return {{"name", QString::fromStdString(p.name)}, {"installationImage", QString::fromStdString(p.installationImage)},
            {"customConfiguration", p.overrideCpu}, {"cpuCores", p.cpuCores}, {"memoryGiB", QVariant::fromValue<qulonglong>(p.ramSize)},
            {"graphicsMode", QString::fromStdString(p.graphicsMode)}, {"displayDevice", QString::fromStdString(p.displayDevice)},
            {"diskDevice", QString::fromStdString(p.diskDevice)}, {"networkDevice", QString::fromStdString(p.networkDevice)},
            {"diskSizeGiB", QVariant::fromValue<qulonglong>(p.diskSizeGb)}, {"networkMode", QString::fromStdString(p.networkMode)},
            {"bridgeName", QString::fromStdString(p.bridgeName)}, {"portForwards", forwards.join(';')},
            {"sharedDirectory", QString::fromStdString(p.sharedDirectory)}, {"clipboardEnabled", p.clipboardEnabled},
            {"fileTransferEnabled", p.fileTransferEnabled}, {"usbRedirection", p.usbRedirection},
            {"acceleratedGraphics", p.acceleratedGraphics}, {"renderNode", QString::fromStdString(p.renderNode)},
            {"additionalDisks", disks}, {"gpuPci", QString::fromStdString(p.selectedGpuPci)}};
    } catch (const std::exception &error) { emit operationFailed(QString::fromUtf8(error.what())); return {}; }
}
QVariantList MachineManager::snapshots(const QString &id)
{
    try { return VxM::MachineOperations::snapshots(id.toStdString()); }
    catch (const std::exception &error) { emit operationFailed(QString::fromUtf8(error.what())); return {}; }
}
void MachineManager::performOperation(const QString &id, const QString &action, const QVariantMap &options)
{
    if (m_busy) { emit operationFailed(tr("Wait for the current VM operation to finish.")); return; }
    m_busy = true; emit busyChanged();
    auto *watcher = new QFutureWatcher<QVariantMap>(this);
    connect(watcher, &QFutureWatcher<QVariantMap>::finished, this, [this, watcher, id, action] {
        const auto result = watcher->result();
        watcher->deleteLater();
        m_busy = false; emit busyChanged();
        reloadMachines();
        if (!result.value("error").toString().isEmpty()) emit operationFailed(result.value("error").toString());
        else emit operationCompleted(id, result.value("createdId").toString(), action);
        pollStates();
    });
    watcher->setFuture(QtConcurrent::run([id, action, options] {
        try {
            const auto machine = id.toStdString();
            const auto name = options.value("name").toString().trimmed().toStdString();
            const auto path = options.value("path").toString().trimmed().toStdString();
            std::string created;
            if (action == "save") {
                auto profile = VxM::ProfileManager(machine).loadProfile();
                applyConfiguration(profile, options);
                VxM::MachineOperations::save(profile);
            } else if (action == "media") {
                auto profile = VxM::ProfileManager(machine).loadProfile();
                profile.installationImage = path;
                VxM::MachineOperations::save(profile);
            } else if (action == "delete") VxM::MachineOperations::remove(machine);
            else if (action == "clone") created = VxM::MachineOperations::clone(machine, name).id;
            else if (action == "export") VxM::MachineOperations::exportMachine(machine, path);
            else if (action == "import-bundle") created = VxM::MachineOperations::importBundle(path, name).id;
            else if (action == "import-disk") {
                VxM::Profile profile; profile.name = name;
                created = VxM::ProfileManager::createMachine(profile, path).id;
            } else if (action == "grow-disk") VxM::MachineOperations::growDisk(machine, capacity(options));
            else if (action == "add-disk") VxM::MachineOperations::addDisk(machine, capacity(options));
            else if (action == "remove-disk") VxM::MachineOperations::removeDisk(machine, options.value("filename").toString().toStdString());
            else if (action == "snapshot") VxM::MachineOperations::snapshot(machine, name);
            else if (action == "restore") VxM::MachineOperations::restore(machine, options.value("snapshotId").toString().toStdString());
            else if (action == "remove-snapshot") VxM::MachineOperations::removeSnapshot(machine, options.value("snapshotId").toString().toStdString());
            else throw std::runtime_error("Unknown VM operation.");
            return QVariantMap {{"createdId", QString::fromStdString(created)}};
        } catch (const std::exception &error) { return QVariantMap {{"error", QString::fromUtf8(error.what())}}; }
    }));
}
void MachineManager::changeMedia(const QString &id, const QString &path)
{
    if (!VxM::validMachineId(id.toStdString())) { emit operationFailed(tr("Select a saved virtual machine.")); return; }
    if (m_busy) { emit operationFailed(tr("Wait for the current VM operation to finish.")); return; }
    const auto paths = VxM::MachinePaths::forMachine(id.toStdString());
    if (!VxM::QmpClient::launchLocked(paths)) {
        performOperation(id, "media", {{"path", path}}); return;
    }
    if (!path.isEmpty() && (!QFileInfo(path).isFile() || !QFileInfo(path).isReadable())) {
        emit operationFailed(tr("Choose a readable installation ISO.")); return;
    }
    m_busy = true; emit busyChanged();
    auto *watcher = new QFutureWatcher<QString>(this);
    connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher, id] {
        m_busy = false; emit busyChanged();
        const auto error = watcher->result(); watcher->deleteLater();
        if (!error.isEmpty()) emit operationFailed(error);
        else { reloadMachines(); emit operationCompleted(id, {}, QStringLiteral("media")); }
    });
    const auto media = path.isEmpty() ? QString() : QFileInfo(path).canonicalFilePath();
    watcher->setFuture(QtConcurrent::run([paths, media, id] {
        try {
            if (media.isEmpty()) VxM::QmpClient::execute(paths.qmpSocket, "eject", {{"device", "installer"}, {"force", false}});
            else VxM::QmpClient::execute(paths.qmpSocket, "blockdev-change-medium", {{"device", "installer"}, {"filename", media}, {"format", "raw"}});
            // Only the media path may change online. Other configuration operations hold the launch lock.
            VxM::ProfileManager manager(id.toStdString());
            auto profile = manager.loadProfile();
            profile.installationImage = media.toStdString();
            manager.saveProfile(profile);
            return QString();
        } catch (const std::exception &error) { return QString::fromUtf8(error.what()); }
    }));
}
