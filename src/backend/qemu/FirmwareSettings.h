// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include "LaunchRequirements.h"
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QSaveFile>
#include <QTemporaryDir>
#include <QUuid>
#include <functional>
#include <stdexcept>

namespace VxM {
class FirmwareSettings {
    static void run(const QString &program, const QStringList &arguments) {
        QProcess process;
        process.start(program, arguments);
        if (!process.waitForStarted()) throw std::runtime_error("Install python3-virt-firmware and openssl to manage Secure Boot.");
        if (!process.waitForFinished(10000)) {
            process.kill(); process.waitForFinished();
            throw std::runtime_error("Secure Boot operation timed out; firmware variables were kept.");
        }
        if (process.exitStatus() != QProcess::NormalExit || process.exitCode())
            throw std::runtime_error("Secure Boot operation failed: " + process.readAllStandardError().toStdString());
    }
    static void write(const QString &path, const QByteArray &bytes) {
        QSaveFile file(path);
        if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size() || !file.commit())
            throw std::runtime_error("Could not save UEFI variables.");
    }
public:
    static QString status(const std::filesystem::path &variables) {
        if (!std::filesystem::exists(variables)) return QStringLiteral("uninitialized");
        QTemporaryDir temporary;
        if (!temporary.isValid()) return QStringLiteral("unavailable");
        const auto json = temporary.filePath("variables.json");
        run("virt-fw-vars", {"--input", QString::fromStdString(variables.string()), "--output-json", json});
        QFile data(json);
        if (!data.open(QIODevice::ReadOnly)) return QStringLiteral("unavailable");
        const auto object = QJsonDocument::fromJson(data.readAll()).object();
        if (!object.value("variables").isArray()) return QStringLiteral("unavailable");
        bool key = false, enabled = true;
        for (const auto &item : object.value("variables").toArray()) {
            const auto variable = item.toObject();
            if (variable.value("name") == "PK") key = !variable.value("data").toString().isEmpty();
            if (variable.value("name") == "SecureBootEnable") enabled = variable.value("data").toString().startsWith("01");
        }
        return !key ? QStringLiteral("setup") : enabled ? QStringLiteral("enabled") : QStringLiteral("disabled");
    }
    // Called with the VM's exclusive offline/launch lock held. Never reset its store to a template.
    static void apply(const Profile &profile, const std::filesystem::path &variables,
                      const std::filesystem::path &certificate = {}, const std::function<void()> &save = {}) {
        if (profile.secureBoot == "preserve" && certificate.empty()) { if (save) save(); return; }
        const auto path = QString::fromStdString(variables.string());
        QTemporaryDir temporary(QString::fromStdString(variables.parent_path().string()) + "/.firmware-XXXXXX");
        if (!temporary.isValid()) throw std::runtime_error("Could not stage UEFI variables.");
        const auto json = temporary.filePath("variables.json"), output = temporary.filePath("variables.fd");
        run("virt-fw-vars", {"--input", path, "--output-json", json});
        QFile data(json);
        if (!data.open(QIODevice::ReadOnly)) throw std::runtime_error("Could not inspect UEFI variables.");
        QJsonParseError error;
        const auto document = QJsonDocument::fromJson(data.readAll(), &error);
        if (error.error != QJsonParseError::NoError || !document.object().value("variables").isArray())
            throw std::runtime_error("Unsupported UEFI variable-store report.");
        bool platformKey = false, enabled = false, hasSetting = false;
        for (const auto &item : document.object().value("variables").toArray()) {
            const auto variable = item.toObject();
            const auto name = variable.value("name").toString();
            if (name == "PK" && !variable.value("data").toString().isEmpty()) platformKey = true;
            if (name == "SecureBootEnable") { hasSetting = true; enabled = variable.value("data").toString().startsWith("01"); }
        }
        if (profile.secureBoot == "enabled" && !platformKey)
            throw std::runtime_error("No UEFI platform key is enrolled. Enroll platform keys in the VM firmware before enabling Secure Boot.");
        const bool change = profile.secureBoot != "preserve" && (!hasSetting || enabled != (profile.secureBoot == "enabled"));
        if (!change && certificate.empty()) { if (save) save(); return; }
        QStringList arguments {"--input", path, "--output", output};
        if (change) arguments << (profile.secureBoot == "enabled" ? "--set-true" : "--set-false") << "SecureBootEnable";
        if (!certificate.empty()) {
            const auto source = QString::fromStdString(certificate.string()), pem = temporary.filePath("certificate.pem");
            QFile input(source);
            if (!input.open(QIODevice::ReadOnly) || input.size() > 1024 * 1024)
                throw std::runtime_error("Choose a readable public X.509 certificate.");
            const auto format = input.peek(100).contains("-----BEGIN CERTIFICATE-----") ? "PEM" : "DER";
            input.close();
            run("openssl", {"x509", "-inform", format, "-in", source, "-out", pem});
            const auto owner = QUuid::createUuid().toString(QUuid::WithoutBraces);
            arguments << "--add-db" << owner << pem << "--add-mok" << owner << pem;
        }
        run("virt-fw-vars", arguments);
        QFile old(path), result(output);
        if (!old.open(QIODevice::ReadOnly) || !result.open(QIODevice::ReadOnly) || old.size() != result.size())
            throw std::runtime_error("Firmware variable-store size changed; original variables were kept.");
        const auto original = old.readAll(), updated = result.readAll();
        old.close(); result.close();
        write(path, updated);
        try { if (save) save(); }
        catch (...) { write(path, original); throw; }
    }
};
}
