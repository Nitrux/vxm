// SPDX-License-Identifier: BSD-3-Clause
#include "backend/hardware/ResourceAllocation.h"
#include <iostream>
#include <stdexcept>
static void require(bool value, const char *message) { if (!value) throw std::runtime_error(message); }
int main()
{
    try {
        const VxM::ResourceBudget host {16, 32, 24, 8, 12};
        const auto allocation = VxM::allocateResources({6, 2, 16, true}, host);
        require(allocation.cores == 3 && allocation.memoryGiB == 16, "Automatic allocation ignored other guests");
        bool rejected = false;
        try { VxM::allocateResources({5, 2, 16, false}, host); } catch (...) { rejected = true; }
        require(rejected, "Custom CPU overcommit was accepted");
        rejected = false;
        try { VxM::allocateResources({1, 2, 20, false}, host); } catch (...) { rejected = true; }
        require(rejected, "Reserved guest memory was ignored");
        const auto low = VxM::allocateResources({6, 2, 16, true}, {16, 32, 8});
        require(low.memoryGiB == 6, "Host available memory was ignored");
        rejected = false;
        try { VxM::allocateResources({1, 2, 4, true}, {2, 8, 8}); } catch (...) { rejected = true; }
        require(rejected, "Host CPU reserve was not enforced");
        std::cout << "Concurrent resource allocation tests passed.\n";
    } catch (const std::exception &error) { std::cerr << error.what() << '\n'; return 1; }
}
