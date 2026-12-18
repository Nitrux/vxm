cmake_minimum_required(VERSION 3.17)
project(vxm VERSION 1.0.0 LANGUAGES C CXX)

if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
    set(CMAKE_INSTALL_PREFIX "/usr" CACHE PATH "Install path prefix" FORCE)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
if(CMAKE_CONFIGURATION_TYPES)
    foreach(_cfg ${CMAKE_CONFIGURATION_TYPES})
        string(TOUPPER "${_cfg}" _cfg_upper)
        set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${_cfg_upper} "${CMAKE_BINARY_DIR}/bin")
    endforeach()
endif()

string(TIMESTAMP VXM_COPYRIGHT_YEAR "%Y")
add_compile_definitions(VXM_COPYRIGHT_YEAR="${VXM_COPYRIGHT_YEAR}")

# === 1. COMPILER FLAGS (x86-64-v3) ===
# Only apply x86-64 optimizations if we are actually compiling for x86_64.
if((CMAKE_CXX_COMPILER_ID MATCHES "GNU") OR (CMAKE_CXX_COMPILER_ID MATCHES "Clang"))
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64")
        add_compile_options(-march=x86-64-v3)
    endif()
endif()

add_executable(vxm
    src/cli/main.cpp
    src/backend/hardware/HardwareDetection.cpp
    src/backend/machines/VirtualMachine.cpp
    src/backend/hardware/ResourceAllocation.cpp
    src/backend/hardware/DeviceManager.cpp
    src/backend/machines/ProfileManager.cpp
    src/backend/storage/ImageTool.cpp
    src/backend/machines/MachineOperations.cpp
    src/backend/paths/MachinePaths.cpp
    src/backend/paths/UserPaths.cpp
    src/backend/input/InputManager.cpp
    src/backend/qemu/QemuConfiguration.cpp
    src/backend/qemu/LaunchLog.cpp
    src/backend/qemu/QmpClient.cpp
)

target_include_directories(vxm PRIVATE src)

find_package(ECM 6.13.0 REQUIRED NO_MODULE)
list(APPEND CMAKE_MODULE_PATH ${ECM_MODULE_PATH})

set(QT_NO_PRIVATE_MODULE_WARNING ON)
find_package(Qt6 6.9 REQUIRED COMPONENTS Core Gui Qml Quick QuickControls2 Network Concurrent)
if(NOT TARGET Qt6::GuiPrivate)
    find_package(Qt6 6.9 REQUIRED COMPONENTS GuiPrivate)
endif()
find_package(KF6 6.13.0 REQUIRED COMPONENTS CoreAddons I18n)
find_package(MauiKit4 4.0.5 REQUIRED COMPONENTS FileBrowsing TextEditor)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SPICE REQUIRED IMPORTED_TARGET spice-client-glib-2.0>=0.42)
pkg_check_modules(GSTREAMER REQUIRED IMPORTED_TARGET gstreamer-1.0)
pkg_check_modules(WAYLAND_CLIENT REQUIRED IMPORTED_TARGET wayland-client)
pkg_check_modules(WAYLAND_PROTOCOLS REQUIRED wayland-protocols)
pkg_get_variable(WAYLAND_PROTOCOLS_DATA wayland-protocols pkgdatadir)
find_program(WAYLAND_SCANNER_EXECUTABLE wayland-scanner REQUIRED)
set(VXM_SHORTCUTS_PROTOCOL "${WAYLAND_PROTOCOLS_DATA}/unstable/keyboard-shortcuts-inhibit/keyboard-shortcuts-inhibit-unstable-v1.xml")
set(VXM_SHORTCUTS_HEADER "${CMAKE_CURRENT_BINARY_DIR}/vxm-shortcuts-inhibit-client.h")
set(VXM_SHORTCUTS_SOURCE "${CMAKE_CURRENT_BINARY_DIR}/vxm-shortcuts-inhibit-protocol.c")
add_custom_command(OUTPUT "${VXM_SHORTCUTS_HEADER}" "${VXM_SHORTCUTS_SOURCE}"
    COMMAND "${WAYLAND_SCANNER_EXECUTABLE}" client-header "${VXM_SHORTCUTS_PROTOCOL}" "${VXM_SHORTCUTS_HEADER}"
    COMMAND "${WAYLAND_SCANNER_EXECUTABLE}" private-code "${VXM_SHORTCUTS_PROTOCOL}" "${VXM_SHORTCUTS_SOURCE}"
    DEPENDS "${VXM_SHORTCUTS_PROTOCOL}"
    VERBATIM)
add_library(vxm-keyboard-protocol STATIC "${VXM_SHORTCUTS_SOURCE}" "${VXM_SHORTCUTS_HEADER}")
set_target_properties(vxm-keyboard-protocol PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(vxm-keyboard-protocol PUBLIC "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(vxm-keyboard-protocol PUBLIC PkgConfig::WAYLAND_CLIENT)


add_executable(vxm-gui
    src/gui/main.cpp
    src/gui/MachineManager.cpp
    src/gui/MachineManager.h
    src/gui/SpiceConsole.h
    src/gui/SpiceConsole.cpp
    src/backend/qemu/QmpClient.cpp
    src/backend/machines/ProfileManager.cpp
    src/backend/storage/ImageTool.cpp
    src/backend/machines/MachineOperations.cpp
    src/backend/hardware/HardwareDetection.cpp
    src/backend/paths/MachinePaths.cpp
    src/backend/paths/UserPaths.cpp
    src/qml.qrc
)
set_target_properties(vxm-gui PROPERTIES AUTORCC ON AUTOMOC ON)
target_include_directories(vxm-gui PRIVATE src)
target_link_libraries(vxm PRIVATE Qt6::Core Qt6::Network)

find_package(Git QUIET)
set(VXM_GIT_BRANCH "")
set(VXM_GIT_COMMIT "")
if(GIT_FOUND AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.git")
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" rev-parse --abbrev-ref HEAD
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        OUTPUT_VARIABLE VXM_GIT_BRANCH
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" rev-parse --short HEAD
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        OUTPUT_VARIABLE VXM_GIT_COMMIT
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
endif()
if(NOT "$ENV{GITHUB_HEAD_REF}" STREQUAL "")
    set(VXM_GIT_BRANCH "$ENV{GITHUB_HEAD_REF}")
elseif(NOT "$ENV{GITHUB_REF_NAME}" STREQUAL "")
    set(VXM_GIT_BRANCH "$ENV{GITHUB_REF_NAME}")
endif()
if(VXM_GIT_COMMIT STREQUAL "" AND NOT "$ENV{GITHUB_SHA}" STREQUAL "")
    string(SUBSTRING "$ENV{GITHUB_SHA}" 0 7 VXM_GIT_COMMIT)
endif()
if(VXM_GIT_BRANCH STREQUAL "")
    set(VXM_GIT_BRANCH "Stable")
endif()
if(VXM_GIT_COMMIT STREQUAL "")
    set(VXM_GIT_COMMIT "unknown")
endif()

target_compile_definitions(vxm-gui PRIVATE
    VXM_VERSION="${PROJECT_VERSION}"
    VXM_GIT_BRANCH="${VXM_GIT_BRANCH}"
    VXM_GIT_COMMIT="${VXM_GIT_COMMIT}"
)
target_link_libraries(vxm-gui PRIVATE
    MauiKit4
    MauiKit4::FileBrowsing
    MauiKit4::TextEditor
    PkgConfig::SPICE
    PkgConfig::GSTREAMER
    Qt6::GuiPrivate
    vxm-keyboard-protocol
    Qt6::Core
    Qt6::Gui
    Qt6::Qml
    Qt6::Quick
    Qt6::QuickControls2
    Qt6::Network
    Qt6::Concurrent
    KF6::CoreAddons
    KF6::I18n
    KF6::I18nQml
)

install(TARGETS vxm vxm-gui
    RUNTIME DESTINATION bin
)

include(GNUInstallDirs)
install(FILES data/org.nitrux.vxm-gui.desktop
    DESTINATION "${CMAKE_INSTALL_DATADIR}/applications"
)

set(CPACK_PACKAGE_NAME "vxm")
set(CPACK_DEBIAN_PACKAGE_NAME "vxm")
set(CPACK_PACKAGE_VENDOR "Nitrux Latinoamericana S.C.")
set(CPACK_PACKAGE_CONTACT "uri_herrera@nxos.org")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Nitrux Hypervisor Orchestrator")
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "uri_herrera@nxos.org")
set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
set(CPACK_DEBIAN_PACKAGE_DEPENDS "clang, coreutils, curl, gstreamer1.0-plugins-base, gstreamer1.0-plugins-good, gstreamer1.0-pulseaudio, mauikit (>= 4.0.5), mauikit-filebrowsing (>= 4.0.5), mauikit-texteditor (>= 4.0.5), qml6-module-qtcore, qml6-module-qtqml, qml6-module-qtqml-models, qml6-module-qtquick, qml6-module-qtquick-controls, qml6-module-qtquick-layouts, qml6-module-qtquick-window, qml6-module-qtqml-workerscript, nitrux-vfio-settings, ovmf, qemu-efi-aarch64, qemu-system-gui, qemu-system-modules-spice, qemu-system-modules-opengl, qemu-system-x86, qemu-system-arm, qemu-utils, swtpm, virt-viewer, pkexec, pciutils, python3-virt-firmware, openssl")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
include(CPack)

include(CTest)
if(BUILD_TESTING)
    add_executable(vxm-paths-test tests/MachinePathsTest.cpp src/backend/paths/MachinePaths.cpp src/backend/paths/UserPaths.cpp)
    target_include_directories(vxm-paths-test PRIVATE src)
    add_test(NAME vxm-machine-paths COMMAND vxm-paths-test)

    add_executable(vxm-profiles-test
        tests/MachineProfilesTest.cpp
        src/backend/machines/ProfileManager.cpp
        src/backend/storage/ImageTool.cpp
        src/backend/machines/MachineOperations.cpp
        src/backend/paths/MachinePaths.cpp
        src/backend/hardware/HardwareDetection.cpp
        src/backend/machines/VirtualMachine.cpp
        src/backend/hardware/ResourceAllocation.cpp
        src/backend/hardware/DeviceManager.cpp
        src/backend/input/InputManager.cpp
        src/backend/qemu/QemuConfiguration.cpp
        src/backend/qemu/LaunchLog.cpp
    )
    target_include_directories(vxm-profiles-test PRIVATE src)
    target_link_libraries(vxm-profiles-test PRIVATE Qt6::Core)
    add_test(NAME vxm-machine-profiles COMMAND vxm-profiles-test)

    add_executable(vxm-gpu-binding-test tests/GpuBindingStateTest.cpp)
    target_include_directories(vxm-gpu-binding-test PRIVATE src)
    target_link_libraries(vxm-gpu-binding-test PRIVATE Qt6::Core)
    add_test(NAME vxm-gpu-binding-state COMMAND vxm-gpu-binding-test)

    add_executable(vxm-firmware-test tests/FirmwareSettingsTest.cpp)
    target_include_directories(vxm-firmware-test PRIVATE src)
    target_link_libraries(vxm-firmware-test PRIVATE Qt6::Core)
    add_test(NAME vxm-firmware-settings COMMAND vxm-firmware-test)
    set_tests_properties(vxm-firmware-settings PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)

    add_executable(vxm-standard-test tests/StandardExecutionTest.cpp src/backend/qemu/QemuConfiguration.cpp src/backend/qemu/LaunchLog.cpp)
    target_include_directories(vxm-standard-test PRIVATE src)
    add_test(NAME vxm-standard-execution COMMAND vxm-standard-test)

    add_executable(vxm-resources-test tests/ResourceAllocationTest.cpp src/backend/hardware/ResourceAllocation.cpp)
    target_include_directories(vxm-resources-test PRIVATE src)
    add_test(NAME vxm-resource-allocation COMMAND vxm-resources-test)

    add_executable(vxm-qemu-smoke-test tests/QemuSmokeTest.cpp src/backend/qemu/QemuConfiguration.cpp src/backend/qemu/QmpClient.cpp src/backend/paths/UserPaths.cpp)
    target_include_directories(vxm-qemu-smoke-test PRIVATE src)
    target_link_libraries(vxm-qemu-smoke-test PRIVATE Qt6::Core Qt6::Network)
    add_test(NAME vxm-qemu-smoke COMMAND vxm-qemu-smoke-test)
    set_tests_properties(vxm-qemu-smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
    add_test(NAME vxm-arm-smoke COMMAND vxm-qemu-smoke-test)
    set_tests_properties(vxm-arm-smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30 ENVIRONMENT "VXM_TEST_ARCHITECTURE=aarch64")

    add_executable(vxm-keyboard-test tests/KeyboardCaptureTest.cpp)
    target_include_directories(vxm-keyboard-test PRIVATE src)
    target_link_libraries(vxm-keyboard-test PRIVATE Qt6::Core Qt6::Gui Qt6::Quick Qt6::GuiPrivate vxm-keyboard-protocol)
    add_test(NAME vxm-keyboard-capture COMMAND vxm-keyboard-test)
    set_tests_properties(vxm-keyboard-capture PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 15)

    add_executable(vxm-glib-bridge-test tests/GlibEventBridgeTest.cpp)
    target_include_directories(vxm-glib-bridge-test PRIVATE src)
    target_link_libraries(vxm-glib-bridge-test PRIVATE Qt6::Core PkgConfig::SPICE)
    add_test(NAME vxm-glib-bridge COMMAND vxm-glib-bridge-test)
    add_test(NAME vxm-glib-bridge-fallback COMMAND vxm-glib-bridge-test)
    set_tests_properties(vxm-glib-bridge-fallback PROPERTIES ENVIRONMENT "QT_NO_GLIB=1")

    add_executable(vxm-framebuffer-test tests/FramebufferTextureTest.cpp)
    target_include_directories(vxm-framebuffer-test PRIVATE src)
    target_link_libraries(vxm-framebuffer-test PRIVATE Qt6::Core Qt6::Gui Qt6::Quick Qt6::GuiPrivate)
    add_test(NAME vxm-framebuffer-texture COMMAND vxm-framebuffer-test)
    set_tests_properties(vxm-framebuffer-texture PROPERTIES SKIP_RETURN_CODE 77)

    add_executable(vxm-console-smoke-test
        tests/ConsoleSmokeTest.cpp src/gui/SpiceConsole.cpp src/gui/SpiceConsole.h
        src/backend/machines/ProfileManager.cpp src/backend/storage/ImageTool.cpp src/backend/hardware/HardwareDetection.cpp
        src/backend/paths/MachinePaths.cpp src/backend/qemu/QemuConfiguration.cpp src/backend/qemu/QmpClient.cpp)
    set_target_properties(vxm-console-smoke-test PROPERTIES AUTOMOC ON)
    target_include_directories(vxm-console-smoke-test PRIVATE src)
    target_link_libraries(vxm-console-smoke-test PRIVATE Qt6::Core Qt6::Gui Qt6::Quick Qt6::Network Qt6::Concurrent Qt6::GuiPrivate vxm-keyboard-protocol PkgConfig::SPICE PkgConfig::GSTREAMER)
    add_test(NAME vxm-console-smoke COMMAND vxm-console-smoke-test)
    set_tests_properties(vxm-console-smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software")

    add_test(NAME vxm-console-no-glib COMMAND vxm-console-smoke-test)
    set_tests_properties(vxm-console-no-glib PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_NO_GLIB=1")

    add_executable(vxm-manager-test
        tests/MachineManagerTest.cpp src/gui/MachineManager.cpp src/gui/MachineManager.h
        src/backend/machines/ProfileManager.cpp src/backend/storage/ImageTool.cpp src/backend/machines/MachineOperations.cpp
        src/backend/hardware/HardwareDetection.cpp src/backend/paths/MachinePaths.cpp src/backend/qemu/QmpClient.cpp)
    set_target_properties(vxm-manager-test PROPERTIES AUTOMOC ON)
    target_include_directories(vxm-manager-test PRIVATE src)
    target_link_libraries(vxm-manager-test PRIVATE Qt6::Core Qt6::Gui Qt6::Network Qt6::Concurrent)
    add_test(NAME vxm-gui-manager COMMAND vxm-manager-test)

    find_package(Threads REQUIRED)
    add_executable(vxm-qmp-test tests/QmpClientTest.cpp src/backend/qemu/QmpClient.cpp)
    target_include_directories(vxm-qmp-test PRIVATE src)
    target_link_libraries(vxm-qmp-test PRIVATE Qt6::Core Qt6::Network Threads::Threads)
    add_test(NAME vxm-qmp-protocol COMMAND vxm-qmp-test)
endif()

if(NOT TARGET uninstall)
    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake_uninstall.cmake.in"
        "${CMAKE_CURRENT_BINARY_DIR}/cmake_uninstall.cmake"
        IMMEDIATE @ONLY)

    add_custom_target(uninstall
        COMMAND ${CMAKE_COMMAND} -P ${CMAKE_CURRENT_BINARY_DIR}/cmake_uninstall.cmake)
endif()

# Generated translation catalogs.
include("${CMAKE_CURRENT_SOURCE_DIR}/translations/Translations.cmake" OPTIONAL)
