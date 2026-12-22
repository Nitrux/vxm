// SPDX-License-Identifier: BSD-3-Clause
#include "MachineManager.h"
#include "backend/machines/ProfileManager.h"
#include "backend/paths/MachinePaths.h"
#include "backend/qemu/QmpClient.h"
#include "backend/qemu/LaunchRequirements.h"
#include "backend/qemu/FirmwareSettings.h"
#include "backend/machines/MachineOperations.h"
#include "backend/hardware/HardwareDetection.h"
#include "backend/hardware/GpuBindingState.h"
#include <QRegularExpression>
#include <QJsonArray>
#include <chrono>
#include <QtConcurrent/QtConcurrentRun>
#include <QFutureWatcher>
#include <QTimer>
#include <QProcess>
#include <QDir>
#include <QFileInfo>
#include <QFile>
#include <QCoreApplication>
#include <QStandardPaths>
#include <QStorageInfo>
#include <QUrl>
#include <signal.h>
#include <unistd.h>
#include <fstream>
#include <cerrno>
#include <limits>
#include <stdexcept>

namespace {
QString cleanGpuModel(const QString &description)
{
    QString model = description.trimmed();
    model.remove(QRegularExpression(QStringLiteral(R"(\s+\(rev [^)]+\)$)")));
    model.remove(QRegularExpression(QStringLiteral(R"(\s+\[(?:0x)?[0-9a-fA-F]{4}:(?:0x)?[0-9a-fA-F]{4}\]$)")));

    const QRegularExpression bracketedName(QStringLiteral(R"(\[([^\]]+)\])"));
    QRegularExpressionMatchIterator matches = bracketedName.globalMatch(model);
    QString productName;
    while (matches.hasNext())
    {
        const QString candidate = matches.next().captured(1).trimmed();
        if (candidate.contains(QRegularExpression(QStringLiteral(R"(^(?:0x)?[0-9a-fA-F]{4}:(?:0x)?[0-9a-fA-F]{4}$)"))))
            continue;
        if (candidate.compare(QStringLiteral("AMD/ATI"), Qt::CaseInsensitive) == 0)
            continue;
        productName = candidate;
    }

    if (!productName.isEmpty())
        return productName.simplified();

    model.remove(QRegularExpression(QStringLiteral(R"(^[^:]+:\s*)")));
    return model.simplified();
}

QHash<QString, QString> gpuProductNames()
{
    // Match Maui Settings' named PCI inventory, independently of backend fallbacks.
    QProcess process;
    auto executable = QStandardPaths::findExecutable(QStringLiteral("lspci"));
    if (executable.isEmpty()) executable = QStandardPaths::findExecutable(QStringLiteral("lspci"),
        {QStringLiteral("/usr/bin"), QStringLiteral("/usr/sbin"), QStringLiteral("/bin"), QStringLiteral("/sbin")});
    if (executable.isEmpty()) return {};
    process.start(executable, {QStringLiteral("-Dnnk")});
    if (!process.waitForFinished(3000) || process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0)
        return {};
    const QRegularExpression device(QStringLiteral(R"(^([0-9a-fA-F:.]+)\s+([^:]+):\s*(.*)$)"));
    QHash<QString, QString> names;
    for (const auto &line : QString::fromUtf8(process.readAllStandardOutput()).split(QLatin1Char('\n'))) {
        const auto match = device.match(line);
        const auto type = match.captured(2).toLower();
        if (!match.hasMatch() || (!type.contains(QStringLiteral("vga compatible controller"))
            && !type.contains(QStringLiteral("3d controller")) && !type.contains(QStringLiteral("display controller"))))
            continue;
        const auto description = match.captured(3);
        if (description.contains(QRegularExpression(QStringLiteral(R"(\bDevice\s+[0-9a-fA-F]{4}\b)"))))
            continue;
        const auto name = cleanGpuModel(description);
        if (!name.isEmpty()) names.insert(match.captured(1).toLower(), name);
    }
    return names;
}

QHash<QString, QString> gpuDatabaseNames()
{
    const QStringList databaseNames {QStringLiteral("hwdata/pci.ids"),
        QStringLiteral("misc/pci.ids"), QStringLiteral("pci.ids")};
    QHash<QString, QString> names;
    const QRegularExpression vendorLine(QStringLiteral(R"(^([0-9a-fA-F]{4})\s+(.+)$)"));
    const QRegularExpression deviceLine(QStringLiteral(R"(^\t([0-9a-fA-F]{4})\s+(.+)$)"));
    for (const auto &databaseName : databaseNames) {
        const auto path = QStandardPaths::locate(QStandardPaths::GenericDataLocation, databaseName);
        QFile database(path);
        if (path.isEmpty() || !database.open(QIODevice::ReadOnly | QIODevice::Text))
            continue;
        QString vendor;
        while (!database.atEnd()) {
            const auto line = QString::fromUtf8(database.readLine());
            if (line.trimmed().isEmpty() || line.startsWith(QLatin1Char('#')))
                continue;
            const auto vendorMatch = vendorLine.match(line);
            if (vendorMatch.hasMatch()) {
                vendor = vendorMatch.captured(1).toLower();
                continue;
            }
            if (!line.startsWith(QLatin1Char('\t'))) {
                vendor.clear();
                continue;
            }
            const auto deviceMatch = deviceLine.match(line);
            if (!vendor.isEmpty() && deviceMatch.hasMatch()) {
                const auto key = vendor + QLatin1Char(':') + deviceMatch.captured(1).toLower();
                const auto name = cleanGpuModel(deviceMatch.captured(2));
                if (!name.isEmpty() && !names.contains(key)) names.insert(key, name);
            }
        }
    }
    return names;
}

QString gpuFallbackName(const std::string &vendor)
{
    if (vendor == "0x1002") return QStringLiteral("AMD GPU");
    if (vendor == "0x10de") return QStringLiteral("NVIDIA GPU");
    if (vendor == "0x8086") return QStringLiteral("Intel GPU");
    return QStringLiteral("Graphics device");
}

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
    refreshGpuBinding();
    reloadMachines();
    refreshHardwareInventory();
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
            const QVariantList settings {
                card(tr("General"), {
                    row(tr("Name"), QString::fromStdString(profile.name)),
                    row(tr("Architecture"), profile.architecture == "aarch64" ? tr("ARM64") : tr("x86-64"))
                }),
                card(tr("Hardware"), {
                    row(tr("CPU cores"), profile.overrideCpu ? QString::number(profile.cpuCores) : tr("Assigned at startup")),
                    row(tr("Memory"), profile.overrideRam ? tr("%1 GiB").arg(profile.ramSize)
                        : tr("Assigned at startup, up to %1 GiB").arg(profile.maxRam)),
                    row(tr("Disk capacity"), tr("%1 GiB").arg(profile.diskSizeGb)),
                    row(tr("Storage controller"), QCoreApplication::translate("NewVirtualMachineDialog",
                        profile.diskDevice == "nvme" ? "NVMe"
                        : profile.graphicsMode == "standard" && profile.diskDevice == "sata" ? "SATA" : "Virtio")),
                    row(tr("Network adapter"), QCoreApplication::translate("NewVirtualMachineDialog",
                        profile.graphicsMode == "standard" && profile.networkDevice == "e1000e" ? "Intel E1000e" : "Virtio"))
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
                {"logo", profile.logo.empty() || !QFileInfo(QString::fromStdString(profile.logo)).isFile() ? QUrl() : QUrl::fromLocalFile(QString::fromStdString(profile.logo))},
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
    return {{"hostArchitecture", QString::fromStdString(VxM::hostArchitecture())},
            {"cpuCores", cores}, {"memoryGiB", memoryGiB},
            {"recommendedCpuCores", recommendedCores}, {"recommendedMemoryGiB", recommendedMemoryGiB}};
}

void MachineManager::refreshHardwareInventory()
{
    if (m_hardwareInventoryLoading) return;
    m_hardwareInventoryLoading = true;
    emit hardwareInventoryChanged();
    auto *watcher = new QFutureWatcher<QVariantMap>(this);
    connect(watcher, &QFutureWatcher<QVariantMap>::finished, this, [this, watcher] {
        const auto result = watcher->result();
        watcher->deleteLater();
        m_gpuInventory = result.value("inventory").toMap();
        m_renderDevices = result.value("renderDevices").toList();
        m_hardwareInventoryReady = true;
        m_hardwareInventoryLoading = false;
        emit hardwareInventoryChanged();
    });
    watcher->setFuture(QtConcurrent::run([] {
        const auto inventory = discoverGpuInventory();
        return QVariantMap {{"inventory", inventory}, {"renderDevices", discoverRenderDevices(inventory)}};
    }));
}

QVariantMap MachineManager::discoverGpuInventory()
{
    try {
        QVariantList devices;
        const auto names = gpuProductNames();
        const auto databaseNames = gpuDatabaseNames();
        for (const auto &gpu : VxM::HardwareDetection().listGpus()) {
            const auto address = QString::fromStdString(gpu.pciAddress);
            auto vendor = QString::fromStdString(gpu.vendorId).toLower();
            auto device = QString::fromStdString(gpu.deviceId).toLower();
            if (vendor.startsWith(QStringLiteral("0x"))) vendor.remove(0, 2);
            if (device.startsWith(QStringLiteral("0x"))) device.remove(0, 2);
            const auto name = names.value(address.toLower(), databaseNames.value(
                vendor + QLatin1Char(':') + device, gpuFallbackName(gpu.vendorId)));
            devices.append(QVariantMap {{"name", name},
                {"pci", address}, {"host", gpu.isBootVga}});
        }
        return {{"devices", devices}};
    } catch (const std::exception &error) {
        return {{"error", QString::fromUtf8(error.what())}};
    }
}

QVariantList MachineManager::discoverRenderDevices(const QVariantMap &gpuInventory)
{
    // Render-node numbers are not stable GPU identities; match them to PCI names.
    const auto inventory = gpuInventory.value("devices").toList();
    QVariantList devices;
    for (const auto &node : QDir(QStringLiteral("/dev/dri")).entryInfoList(
             {QStringLiteral("renderD*")}, QDir::System | QDir::Files, QDir::Name)) {
        std::error_code error;
        if (!std::filesystem::is_character_file(node.absoluteFilePath().toStdString(), error))
            continue;
        const auto device = QFileInfo(QStringLiteral("/sys/class/drm/%1/device").arg(node.fileName())).canonicalFilePath();
        const auto pci = QFileInfo(device).fileName();
        QString name;
        bool host = false;
        for (const auto &entry : inventory) {
            const auto gpu = entry.toMap();
            if (gpu.value("pci").toString() == pci) {
                name = gpu.value("name").toString();
                host = gpu.value("host").toBool();
                break;
            }
        }
        if (name.isEmpty()) {
            const auto driver = QFileInfo(device + QStringLiteral("/driver")).canonicalFilePath();
            const auto driverName = QFileInfo(driver).fileName();
            name = driverName.isEmpty() ? tr("Graphics device (%1)").arg(pci)
                                        : tr("%1 graphics (%2)").arg(driverName, pci);
        }
        const bool usable = access(node.absoluteFilePath().toLocal8Bit().constData(), R_OK | W_OK) == 0;
        auto label = host ? tr("%1 — Primary host GPU").arg(name) : name;
        if (!usable) label = tr("%1 — Access unavailable").arg(label);
        const QVariantMap choice {{"label", label}, {"value", node.absoluteFilePath()}, {"selectable", usable}};
        if (host && usable) devices.prepend(choice);
        else devices.append(choice);
    }
    return devices;
}

void MachineManager::refreshGpuBinding()
{
    const auto state = VxM::gpuBindingState();
    if (m_gpuBindingState == state) return;
    m_gpuBindingState = state;
    emit gpuBindingChanged();
}

void MachineManager::enableGpuBinding() { setGpuBinding(true); }
void MachineManager::disableGpuBinding() { setGpuBinding(false); }

void MachineManager::setGpuBinding(bool enabled)
{
    if (m_busy) {
        emit gpuBindingFinished(false, tr("Wait for the current VM operation to finish."));
        return;
    }
    QString executable = QDir(QCoreApplication::applicationDirPath()).filePath("vxm");
    if (!QFileInfo(executable).isExecutable()) executable = QStandardPaths::findExecutable("vxm");
    const auto pkexec = QStandardPaths::findExecutable("pkexec");
    if (executable.isEmpty() || pkexec.isEmpty()) {
        emit gpuBindingFinished(false, tr("VxM and PolicyKit are required to change static binding."));
        return;
    }
    runGpuHostOperation(pkexec, {executable, "config", enabled ? "--enable-binding" : "--disable-binding"});
}

void MachineManager::rebootHost()
{
    if (m_busy) return;
    const auto loginctl = QStandardPaths::findExecutable(QStringLiteral("loginctl"));
    if (!loginctl.isEmpty()) {
        runGpuHostOperation(loginctl, {QStringLiteral("reboot")});
        return;
    }
    const auto reboot = QStandardPaths::findExecutable(QStringLiteral("reboot"),
        {QStringLiteral("/usr/sbin"), QStringLiteral("/sbin")});
    const auto pkexec = QStandardPaths::findExecutable(QStringLiteral("pkexec"));
    if (reboot.isEmpty() || pkexec.isEmpty()) {
        emit gpuBindingFinished(false, tr("No supported host reboot command was found."));
        return;
    }
    runGpuHostOperation(pkexec, {reboot});
}

void MachineManager::runGpuHostOperation(const QString &program, const QStringList &arguments)
{
    m_busy = m_gpuBindingBusy = true;
    emit busyChanged();
    emit gpuBindingChanged();
    auto *watcher = new QFutureWatcher<QString>(this);
    connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher] {
        const auto error = watcher->result();
        watcher->deleteLater();
        m_busy = m_gpuBindingBusy = false;
        refreshGpuBinding();
        emit busyChanged();
        emit gpuBindingChanged();
        emit gpuBindingFinished(error.isEmpty(), error);
    });
    watcher->setFuture(QtConcurrent::run([program, arguments] {
        QProcess process;
        process.start(program, arguments);
        if (!process.waitForStarted()) return tr("Could not start the host operation: %1").arg(process.errorString());
        if (!process.waitForFinished(-1)) return tr("The host operation failed: %1").arg(process.errorString());
        if (process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0) return QString();
        if (process.exitStatus() == QProcess::NormalExit && (process.exitCode() == 126 || process.exitCode() == 127))
            return tr("The host operation was canceled or authorization was denied.");
        const auto detail = QString::fromLocal8Bit(process.readAllStandardError()).trimmed();
        return detail.isEmpty() ? tr("The host operation failed. Check the host configuration.") : detail;
    }));
}

QVariantMap MachineManager::launchReadiness(const QString &architecture, const QString &graphicsMode) const
{
    VxM::Profile profile;
    profile.architecture = architecture.toStdString();
    profile.graphicsMode = graphicsMode.toStdString();
    const auto requirements = VxM::inspectLaunch(profile);
    return {{"ready", requirements.errors.empty()}, {"message", QString::fromStdString(requirements.message())},
        {"hostArchitecture", QString::fromStdString(VxM::hostArchitecture())},
        {"acceleration", VxM::usesKvm(profile) ? "KVM" : "TCG"}};
}

QString MachineManager::createMachine(const QVariantMap &configuration)
{
    try {
        VxM::Profile profile;
        profile.secureBoot = configuration.value("secureBoot", QStringLiteral("disabled")).toString().toStdString();
        profile.architecture = configuration.value("architecture", QStringLiteral("x86_64")).toString().toStdString();
        profile.name = configuration.value("name").toString().trimmed().toStdString();
        const QUrl logoUrl(configuration.value("logo").toString());
        profile.logo = (logoUrl.isLocalFile() ? logoUrl.toLocalFile() : logoUrl.toString()).toStdString();
        const auto image = configuration.value("installationImage").toString().trimmed();
        const QUrl imageUrl(image);
        profile.installationImage = (imageUrl.isLocalFile() ? imageUrl.toLocalFile() : image).toStdString();
        profile.graphicsMode = configuration.value("graphicsMode", QStringLiteral("standard")).toString().toStdString();
        profile.displayDevice = configuration.value("displayDevice", QStringLiteral("virtio")).toString().toStdString();
        profile.selectedGpuPci = configuration.value("gpuPci").toString().toStdString();
        profile.diskDevice = configuration.value("diskDevice", profile.architecture == "aarch64" ? QStringLiteral("virtio") : QStringLiteral("sata")).toString().toStdString();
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
            } else if (m_launches.contains(id) && (state == "running" || state == "paused" || state == "suspended" || state == "prelaunch")) {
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
        const auto requirements = VxM::inspectLaunch(profile);
        if (!requirements.errors.empty()) throw std::runtime_error(requirements.message());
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
    watcher->setFuture(QtConcurrent::run([socket, command, action] {
        try {
            if (action == "resume") VxM::QmpClient::resume(socket);
            else if (action == "reset") VxM::QmpClient::restart(socket);
            else VxM::QmpClient::execute(socket, command);
            return QString();
        }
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
        QFile log(QString::fromStdString(file.string()));
        if (!QFileInfo(log).isFile() || !log.open(QIODevice::ReadOnly))
            throw std::runtime_error("No readable launch log is available for this virtual machine.");
        emit launchLogRequested(id, QUrl::fromLocalFile(log.fileName()));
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
    if (options.contains("architecture") && options.value("architecture").toString().toStdString() != profile.architecture)
        throw std::runtime_error("The architecture of an existing VM cannot be changed. Create a new VM instead.");
    profile.name = options.value("name").toString().trimmed().toStdString();
    if (options.contains("logo")) {
        const QUrl logoUrl(options.value("logo").toString());
        profile.logo = (logoUrl.isLocalFile() ? logoUrl.toLocalFile() : logoUrl.toString()).toStdString();
    }
    const auto image = options.value("installationImage").toString().trimmed();
    const QUrl imageUrl(image);
    profile.installationImage = (imageUrl.isLocalFile() ? imageUrl.toLocalFile() : image).toStdString();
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
    if (options.contains("secureBoot")) profile.secureBoot = options.value("secureBoot").toString().toStdString();
    profile.graphicsMode = options.value("graphicsMode").toString().toStdString();
    profile.displayDevice = options.value("displayDevice").toString().toStdString();
    profile.diskDevice = options.value("diskDevice").toString().toStdString();
    profile.networkDevice = options.value("networkDevice").toString().toStdString();
    profile.networkMode = options.value("networkMode").toString().toStdString();
    if (options.contains("diskIoMode")) profile.diskIoMode = options.value("diskIoMode").toString().toStdString();
    if (options.contains("diskCacheMode")) profile.diskCacheMode = options.value("diskCacheMode").toString().toStdString();
    if (options.contains("tapName")) profile.tapName = options.value("tapName").toString().trimmed().toStdString();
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
        QString secureBootState = QStringLiteral("unavailable");
        if (!VxM::QmpClient::launchLocked(VxM::MachinePaths::forMachine(p.id))) {
            try { secureBootState = VxM::FirmwareSettings::status(VxM::MachinePaths::forMachine(p.id).firmwareVariables); } catch (...) {}
        }
        return {{"secureBootState", secureBootState}, {"secureBoot", QString::fromStdString(p.secureBoot)}, {"architecture", QString::fromStdString(p.architecture)}, {"name", QString::fromStdString(p.name)},
            {"logo", p.logo.empty() ? QUrl() : QUrl::fromLocalFile(QString::fromStdString(p.logo))}, {"installationImage", QString::fromStdString(p.installationImage)},
            {"customConfiguration", p.overrideCpu}, {"cpuCores", p.cpuCores}, {"memoryGiB", QVariant::fromValue<qulonglong>(p.ramSize)},
            {"graphicsMode", QString::fromStdString(p.graphicsMode)}, {"displayDevice", QString::fromStdString(p.displayDevice)},
            {"diskDevice", QString::fromStdString(p.diskDevice)}, {"networkDevice", QString::fromStdString(p.networkDevice)},
            {"diskIoMode", QString::fromStdString(p.diskIoMode)}, {"diskCacheMode", QString::fromStdString(p.diskCacheMode)},
            {"tapName", QString::fromStdString(p.tapName)},
            {"diskSizeGiB", QVariant::fromValue<qulonglong>(p.diskSizeGb)}, {"networkMode", QString::fromStdString(p.networkMode)},
            {"bridgeName", QString::fromStdString(p.bridgeName)}, {"portForwards", forwards.join(';')},
            {"sharedDirectory", QString::fromStdString(p.sharedDirectory)}, {"clipboardEnabled", p.clipboardEnabled},
            {"fileTransferEnabled", p.fileTransferEnabled}, {"usbRedirection", p.usbRedirection},
            {"acceleratedGraphics", p.acceleratedGraphics}, {"renderNode", QString::fromStdString(p.renderNode)},
            {"additionalDisks", disks}, {"gpuPci", QString::fromStdString(p.selectedGpuPci)}};
    } catch (const std::exception &error) { emit operationFailed(QString::fromUtf8(error.what())); return {}; }
}
void MachineManager::requestStatistics(const QString &id)
{
    if (m_statisticsPending.contains(id)) return;
    m_statisticsPending.insert(id);
    auto *watcher = new QFutureWatcher<QVariantMap>(this);
    connect(watcher, &QFutureWatcher<QVariantMap>::finished, this, [this, watcher, id] {
        m_statisticsPending.remove(id);
        auto result = watcher->result();
        watcher->deleteLater();
        if (result.value("available").toBool()) {
            const auto sample = result.take("_sample").toMap();
            const auto previous = m_statisticsSamples.value(id);
            const auto elapsed = sample.value("time").toDouble() - previous.value("time").toDouble();
            const auto ticks = sample.value("ticks").toULongLong();
            const auto before = previous.value("ticks").toULongLong();
            const auto frequency = sysconf(_SC_CLK_TCK);
            const auto vcpus = result.value("vcpus").toInt();
            if (!sample.isEmpty() && sample.value("identity") == previous.value("identity")
                && elapsed > 0 && ticks >= before && frequency > 0 && vcpus > 0)
                result.insert("cpuPercent", qBound(0.0, 100.0 * (ticks - before) / (frequency * elapsed * vcpus), 100.0));
            if (sample.isEmpty()) m_statisticsSamples.remove(id);
            else m_statisticsSamples.insert(id, sample);
        } else m_statisticsSamples.remove(id);
        emit statisticsUpdated(id, result);
    });
    watcher->setFuture(QtConcurrent::run([id] {
        QVariantMap result;
        try {
            if (!VxM::validMachineId(id.toStdString())) throw std::runtime_error("Select a saved virtual machine.");
            const auto paths = VxM::MachinePaths::forMachine(id.toStdString());
            VxM::QmpClient::execute(paths.qmpSocket, "query-status", {}, 1000);
            const auto cpus = VxM::QmpClient::execute(paths.qmpSocket, "query-cpus-fast", {}, 1000).toArray();
            const auto memory = VxM::QmpClient::execute(paths.qmpSocket, "query-memory-size-summary", {}, 1000).toObject();
            const auto disks = VxM::QmpClient::execute(paths.qmpSocket, "query-blockstats", {}, 1000).toArray();
            result.insert("available", true);
            for (const auto &resource : {QStringLiteral("cpu"), QStringLiteral("memory")}) {
                QFile pressure(QStringLiteral("/proc/pressure/%1").arg(resource));
                if (!pressure.open(QIODevice::ReadOnly)) continue;
                const auto line = pressure.readLine().simplified().split(' ');
                for (const auto &field : line) if (field.startsWith("avg10="))
                    result.insert(resource + QStringLiteral("Pressure"), field.mid(6).toDouble());
            }
            result.insert("vcpus", cpus.size());
            result.insert("assignedMemory", memory.value("base-memory").toVariant().toULongLong()
                + memory.value("plugged-memory").toVariant().toULongLong());
            qulonglong read = 0, written = 0;
            for (const auto &disk : disks) {
                const auto stats = disk.toObject().value("stats").toObject();
                read += stats.value("rd_bytes").toVariant().toULongLong();
                written += stats.value("wr_bytes").toVariant().toULongLong();
            }
            result.insert("diskRead", read);
            result.insert("diskWritten", written);
            // QMP identifies a vCPU thread. Resolve its process rather than measuring the launcher PID.
            const auto thread = cpus.isEmpty() ? 0 : cpus.first().toObject().value("thread-id").toInteger();
            QFile threadStatus(QStringLiteral("/proc/%1/status").arg(thread));
            qint64 pid = 0;
            if (thread > 0 && threadStatus.open(QIODevice::ReadOnly)) {
                for (const auto &line : threadStatus.readAll().split('\n'))
                    if (line.startsWith("Tgid:")) { pid = line.mid(5).trimmed().toLongLong(); break; }
            }
            QFile process(QStringLiteral("/proc/%1/stat").arg(pid));
            if (pid > 0 && process.open(QIODevice::ReadOnly)) {
                const auto bytes = process.readAll();
                const auto fields = bytes.mid(bytes.lastIndexOf(')') + 2).simplified().split(' ');
                const auto frequency = sysconf(_SC_CLK_TCK), page = sysconf(_SC_PAGESIZE);
                if (fields.size() > 21 && frequency > 0 && page > 0) {
                    const auto ticks = fields[11].toULongLong() + fields[12].toULongLong();
                    const auto start = fields[19].toULongLong();
                    result.insert("residentMemory", qMax<qint64>(0, fields[21].toLongLong()) * page);
                    QFile uptime(QStringLiteral("/proc/uptime"));
                    if (uptime.open(QIODevice::ReadOnly))
                        result.insert("uptime", qMax(0.0, uptime.readAll().split(' ').first().toDouble() - double(start) / frequency));
                    const auto time = std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
                    result.insert("_sample", QVariantMap {{"identity", QStringLiteral("%1:%2").arg(pid).arg(start)},
                        {"ticks", ticks}, {"time", time}});
                }
            }
        } catch (const std::exception &error) {
            result = {{"available", false}, {"error", QString::fromUtf8(error.what())}};
        }
        return result;
    }));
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
                if (options.contains("diskSizeGiB")) profile.diskSizeGb = capacity(options);
                const QUrl certificate(options.value("secureBootCertificate").toString());
                VxM::MachineOperations::save(profile, certificate.isLocalFile() ? certificate.toLocalFile().toStdString() : certificate.toString().toStdString());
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
void MachineManager::changeMedia(const QString &id, const QString &source)
{
    const QUrl url(source);
    const auto path = url.isLocalFile() ? url.toLocalFile() : source;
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
