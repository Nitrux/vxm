// SPDX-License-Identifier: BSD-3-Clause
#include "backend/qemu/FirmwareSettings.h"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <QStandardPaths>
#include <iostream>

static void require(bool condition, const char *message) {
    if (!condition) throw std::runtime_error(message);
}
static QByteArray bytes(const QString &path) {
    QFile file(path); require(file.open(QIODevice::ReadOnly), "Cannot read fixture"); return file.readAll();
}
static QJsonObject variables(const QString &path, const QString &json) {
    QProcess process;
    process.start("virt-fw-vars", {"--input", path, "--output-json", json});
    require(process.waitForFinished() && !process.exitCode(), "Cannot inspect fixture");
    QJsonObject result;
    for (const auto &item : QJsonDocument::fromJson(bytes(json)).object().value("variables").toArray()) {
        const auto variable = item.toObject(); result.insert(variable.value("name").toString(), variable);
    }
    return result;
}
int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const auto source = qEnvironmentVariable("VXM_TEST_OVMF_VARS");
    if (source.isEmpty() || QStandardPaths::findExecutable("virt-fw-vars").isEmpty()
        || QStandardPaths::findExecutable("openssl").isEmpty()) return 77;
    try {
        QTemporaryDir temporary;
        require(temporary.isValid(), "Cannot create fixture directory");
        const auto path = temporary.filePath("vars.fd"), json = temporary.filePath("vars.json");
        require(QFile::copy(source, path), "Cannot copy OVMF fixture");
        VxM::Profile profile;
        profile.secureBoot = "preserve";
        const auto initial = bytes(path);
        VxM::FirmwareSettings::apply(profile, path.toStdString());
        require(bytes(path) == initial, "Legacy policy changed firmware variables");
        const auto before = variables(path, json);
        profile.secureBoot = "disabled";
        VxM::FirmwareSettings::apply(profile, path.toStdString());
        auto after = variables(path, json);
        require(after.value("SecureBootEnable").toObject().value("data") == "00", "Disable was not explicit");
        for (const auto &name : before.keys())
            if (name != "SecureBootEnable") require(after.value(name) == before.value(name), "Disabling changed an unrelated variable");
        if (before.contains("PK")) {
            profile.secureBoot = "enabled";
            VxM::FirmwareSettings::apply(profile, path.toStdString());
            require(VxM::FirmwareSettings::status(path.toStdString()) == "enabled", "Enable did not take effect");
        }
        const auto certificate = temporary.filePath("certificate.pem");
        QProcess openssl;
        openssl.start("openssl", {"req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", temporary.filePath("key.pem"),
            "-out", certificate, "-subj", "/CN=VxM test/", "-days", "1"});
        require(openssl.waitForFinished() && !openssl.exitCode(), "Cannot create test certificate");
        const auto trusted = variables(path, json);
        profile.secureBoot = "preserve";
        VxM::FirmwareSettings::apply(profile, path.toStdString(), certificate.toStdString());
        after = variables(path, json);
        require(after.value("PK") == trusted.value("PK") && after.value("KEK") == trusted.value("KEK"), "Enrollment replaced platform keys");
        require(after.contains("MokList"), "Certificate was not enrolled for shim");
        const auto saved = bytes(path);
        bool rejected = false;
        try { VxM::FirmwareSettings::apply(profile, path.toStdString(), json.toStdString()); }
        catch (...) { rejected = true; }
        require(rejected && bytes(path) == saved, "Invalid certificate changed the variable store");
        profile.secureBoot = "disabled";
        rejected = false;
        try { VxM::FirmwareSettings::apply(profile, path.toStdString(), certificate.toStdString(), [] { throw std::runtime_error("Save failed"); }); }
        catch (...) { rejected = true; }
        require(rejected && bytes(path) == saved, "Profile save failure did not roll back variables");
        std::cout << "Secure Boot policy, certificate enrollment and rollback tests passed.\n";
    } catch (const std::exception &error) { std::cerr << error.what() << '\n'; return 1; }
}
