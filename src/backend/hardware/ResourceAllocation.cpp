// SPDX-License-Identifier: BSD-3-Clause
#include "ResourceAllocation.h"
#include <algorithm>
#include <stdexcept>
namespace VxM {
ResourceRequest allocateResources(ResourceRequest request, const ResourceBudget &budget)
{
    const auto threads = budget.hostThreads > budget.reservedThreads + 1
        ? budget.hostThreads - budget.reservedThreads - 1 : 0;
    const auto totalMemory = budget.totalMemoryGiB > budget.reservedMemoryGiB + 2
        ? budget.totalMemoryGiB - budget.reservedMemoryGiB - 2 : 0;
    const auto memory = std::min(totalMemory, budget.availableMemoryGiB > 2 ? budget.availableMemoryGiB - 2 : 0);
    if (!request.threadsPerCore) throw std::runtime_error("Invalid CPU topology.");
    if (request.automatic) {
        request.cores = std::min(request.cores, threads / request.threadsPerCore);
        request.memoryGiB = std::min(request.memoryGiB, memory);
    }
    if (!request.cores || request.cores > threads / request.threadsPerCore || request.memoryGiB < 4 || request.memoryGiB > memory)
        throw std::runtime_error("Insufficient unreserved CPU or memory. Shut down another VM or reduce the allocation.");
    return request;
}
}
