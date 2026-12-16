// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <cstdint>
namespace VxM {
struct ResourceBudget {
    uint64_t hostThreads;
    uint64_t totalMemoryGiB;
    uint64_t availableMemoryGiB;
    uint64_t reservedThreads = 0;
    uint64_t reservedMemoryGiB = 0;
};
struct ResourceRequest {
    uint64_t cores;
    uint64_t threadsPerCore;
    uint64_t memoryGiB;
    bool automatic;
};
ResourceRequest allocateResources(ResourceRequest request, const ResourceBudget &budget);
}
