// SPDX-License-Identifier: BSD-3-Clause
// Copyright 2026 Nitrux Latinoamericana S.C. <hello@nxos.org>

#include "DeviceManager.h"
#include <fstream>
#include <iostream>
#include <thread>
#include <chrono>
#include <cctype>

namespace VxM
{

DeviceManager::DeviceManager(const std::string &pciAddress)
    : m_pciAddress(pciAddress)
    , m_fullAddress(normalizePciAddress(pciAddress))
{
    if (m_fullAddress.empty()) {
        throw std::runtime_error("Invalid PCI address format: " + pciAddress);
    }
    m_sysPath = std::filesystem::path("/sys/bus/pci/devices") / m_fullAddress;

    if (!std::filesystem::exists(m_sysPath)) {
        throw std::runtime_error("PCI device does not exist: " + m_fullAddress);
    }
}

bool DeviceManager::isBoundToVfio() const
{
    // CRITICAL FIX: Only return true if the device is ACTUALLY bound to vfio-pci.
    // Previously, this returned true if driver_override was set, even if binding failed.
    // This caused a false positive where VxM would skip binding and QEMU would crash.
    //
    // The driver_override is just a hint to the kernel about which driver to prefer.
    // The actual binding status is determined by the driver symlink.
    return getCurrentDriver() == "vfio-pci";
}

std::string DeviceManager::getCurrentDriver() const
{
    std::filesystem::path driverPath = m_sysPath / "driver";
    if (std::filesystem::exists(driverPath)) {
        try {
            return std::filesystem::read_symlink(driverPath).filename().string();
        } catch (const std::filesystem::filesystem_error &e) {
            std::cerr << "[Warning] Failed to read driver symlink for " << m_fullAddress
                      << ": " << e.what() << std::endl;
            return "";
        }
    }
    return "";
}

bool DeviceManager::rebindToHost()
{
    if (!isBoundToVfio()) {
        return true; // Already not vfio
    }

    std::cout << "[VxM] Releasing control of " << m_pciAddress << "..." << std::endl;

    std::string currentDriver = getCurrentDriver();
    bool needsUnbind = (currentDriver == "vfio-pci");

    // 1. Clear driver_override to allow automatic driver selection
    std::filesystem::path overridePath = m_sysPath / "driver_override";
    if (!writeSysfs(overridePath, "\n")) {
        std::cerr << "[Warning] Failed to clear driver_override for " << m_fullAddress << std::endl;
    }

    // 2. Unbind from vfio-pci (only if actually bound)
    if (needsUnbind) {
        std::filesystem::path unbindPath = "/sys/bus/pci/drivers/vfio-pci/unbind";
        if (!writeSysfs(unbindPath, m_fullAddress)) {
            std::cerr << "[Error] Failed to unbind " << m_fullAddress << " from vfio-pci" << std::endl;
            return false;
        }
    }

    // 3. Trigger driver probe to rebind to host driver
    std::filesystem::path probePath = "/sys/bus/pci/drivers_probe";
    if (!writeSysfs(probePath, m_fullAddress)) {
        std::cerr << "[Warning] Failed to trigger drivers_probe for " << m_fullAddress << std::endl;
        // Not a critical failure - device is unbound which may be acceptable
    }

    // 4. Poll to verify cleanup succeeded
    for (int i = 0; i < 20; i++) {
        if (!isBoundToVfio()) {
            std::string newDriver = getCurrentDriver();
            if (!newDriver.empty()) {
                std::cout << "[VxM] Device " << m_pciAddress << " rebound to " << newDriver << std::endl;
            } else {
                std::cout << "[VxM] Device " << m_pciAddress << " released (no driver bound)" << std::endl;
            }
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    std::cerr << "[Error] Failed to release " << m_fullAddress << " from vfio-pci" << std::endl;
    return false;
}

bool DeviceManager::writeSysfs(const std::filesystem::path &path, const std::string &value) const
{
    std::ofstream file(path);
    if (!file.is_open()) {
        return false;
    }
    file << value;
    file.flush();

    if (!file.good()) {
        return false;
    }

    return true;
}

std::string DeviceManager::normalizePciAddress(const std::string &addr)
{
    // Expected formats:
    //   Short:  BB:DD.F  (e.g., "01:00.0")
    //   Full:   DDDD:BB:DD.F  (e.g., "0000:01:00.0")
    //
    // We need to normalize to canonical form: 0000:BB:DD.F

    if (addr.empty()) {
        return "";
    }

    // Trim leading and trailing whitespace
    std::string trimmed = addr;
    size_t start = trimmed.find_first_not_of(" \t\n\r");
    size_t end = trimmed.find_last_not_of(" \t\n\r");

    if (start == std::string::npos) {
        return ""; // All whitespace
    }

    trimmed = trimmed.substr(start, end - start + 1);

    // Count colons to determine format
    size_t colonCount = 0;
    for (char c : trimmed) {
        if (c == ':') colonCount++;
    }

    // Validate basic structure
    size_t dotPos = trimmed.find('.');
    if (dotPos == std::string::npos) {
        std::cerr << "[Error] Invalid PCI address (missing dot): " << trimmed << std::endl;
        return "";
    }

    std::string normalized;

    if (colonCount == 1) {
        // Short form: BB:DD.F
        // Validate format more strictly
        size_t firstColon = trimmed.find(':');
        if (firstColon == std::string::npos || firstColon > 2 ||
            dotPos - firstColon - 1 > 2 || trimmed.length() - dotPos - 1 != 1) {
            std::cerr << "[Error] Invalid PCI address format: " << trimmed << std::endl;
            return "";
        }

        // Check all characters are hex digits or separators
        for (size_t i = 0; i < trimmed.length(); i++) {
            char c = trimmed[i];
            if (c != ':' && c != '.' && !std::isxdigit(static_cast<unsigned char>(c))) {
                std::cerr << "[Error] Invalid character in PCI address: " << trimmed << std::endl;
                return "";
            }
        }

        normalized = "0000:" + trimmed;
    } else if (colonCount == 2) {
        // Full form: DDDD:BB:DD.F
        size_t firstColon = trimmed.find(':');
        size_t secondColon = trimmed.find(':', firstColon + 1);

        if (firstColon > 4 || secondColon - firstColon - 1 > 2 ||
            dotPos - secondColon - 1 > 2 || trimmed.length() - dotPos - 1 != 1) {
            std::cerr << "[Error] Invalid PCI address format: " << trimmed << std::endl;
            return "";
        }

        // Check all characters are hex digits or separators
        for (size_t i = 0; i < trimmed.length(); i++) {
            char c = trimmed[i];
            if (c != ':' && c != '.' && !std::isxdigit(static_cast<unsigned char>(c))) {
                std::cerr << "[Error] Invalid character in PCI address: " << trimmed << std::endl;
                return "";
            }
        }

        normalized = trimmed;

        // Pad domain to 4 digits if needed
        if (firstColon < 4) {
            std::string domain = trimmed.substr(0, firstColon);
            while (domain.length() < 4) {
                domain = "0" + domain;
            }
            normalized = domain + trimmed.substr(firstColon);
        }
    } else {
        std::cerr << "[Error] Invalid PCI address (wrong colon count): " << trimmed << std::endl;
        return "";
    }

    return normalized;
}

} // namespace VxM
