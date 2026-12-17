// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include "ProfileManager.h"
#include <QString>
#include <QVariantList>
namespace VxM {
// An exclusive lock held for every offline operation, also used by the launcher.
class MachineLock {
public:
    explicit MachineLock(const std::string &id);
    ~MachineLock();
    MachineLock(const MachineLock &) = delete;
    MachineLock &operator=(const MachineLock &) = delete;
private:
    int m_file = -1;
    int m_global = -1;
};
class MachineOperations {
public:
    static void save(const Profile &profile, const std::filesystem::path &certificate = {});
    static void remove(const std::string &id);
    static Profile clone(const std::string &id, const std::string &name);
    static void exportMachine(const std::string &id, const std::filesystem::path &destination);
    static Profile importBundle(const std::filesystem::path &source, const std::string &name);
    static void growDisk(const std::string &id, uint64_t sizeGiB);
    static void addDisk(const std::string &id, uint64_t sizeGiB);
    static void removeDisk(const std::string &id, const std::string &filename);
    static QVariantList snapshots(const std::string &id);
    static void snapshot(const std::string &id, const std::string &name);
    static void restore(const std::string &id, const std::string &snapshotId);
    static void removeSnapshot(const std::string &id, const std::string &snapshotId);
};
}
