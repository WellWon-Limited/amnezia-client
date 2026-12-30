# Test client of the Windows silent self-update (deploy/tribe/windows-update-e2e.ps1, CI only, never shipped):
# the app half as it is (client/platforms/windows/avpn_selfupdate_win.cpp) without the app. Built as
# AmneziaVPN.exe with a version resource, because the service serves only this installation's app.
cmake_minimum_required(VERSION 3.25)
project(tribe_win_update_e2e LANGUAGES CXX RC)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
find_package(Qt6 REQUIRED COMPONENTS Core Network)
get_filename_component(REPO "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
add_executable(AmneziaVPN
    main.cpp
    version.rc
    ${REPO}/client/platforms/windows/avpn_selfupdate_win.h
    ${REPO}/client/platforms/windows/avpn_selfupdate_win.cpp
)
target_include_directories(AmneziaVPN PRIVATE ${REPO}/client ${REPO}/client/core/serviceEngine)
target_compile_definitions(AmneziaVPN PRIVATE UNICODE _UNICODE)
target_link_libraries(AmneziaVPN PRIVATE Qt6::Core Qt6::Network advapi32)
