cmake_minimum_required(VERSION 3.25.0 FATAL_ERROR)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(PROJECT AmneziaVPN)
if(NOT AMNEZIAVPN_VERSION)
    set(AMNEZIAVPN_VERSION 5.0.3.1 CACHE STRING "Client app version")
endif()

# AVPN: Tribe — СОБСТВЕННАЯ версия (ВСЕ платформы: iOS/macOS/Android/Windows) перекрывает upstream
# Amnezia. НИКОГДА не откатываемся на 4.9.x. Значение живёт в tribe_version.cmake (наш файл — апстрим
# его не трогает → merge не перетрёт). Бампать ТОЛЬКО там. См. docs/amnezia-fork/VERSIONING.md. // AVPN
include(${CMAKE_CURRENT_LIST_DIR}/tribe_version.cmake)
set(AMNEZIAVPN_VERSION ${TRIBE_VERSION})

set(QT_CREATOR_SKIP_PACKAGE_MANAGER_SETUP ON CACHE BOOL "" FORCE)
set(CMAKE_PROJECT_TOP_LEVEL_INCLUDES
    ${CMAKE_SOURCE_DIR}/cmake/platform_settings.cmake
    ${CMAKE_SOURCE_DIR}/cmake/recipes_bootstrap.cmake
    ${CMAKE_SOURCE_DIR}/cmake/conan_provider.cmake
    CACHE STRING "" FORCE)

project(${PROJECT} VERSION ${AMNEZIAVPN_VERSION}
        DESCRIPTION "AmneziaVPN"
        HOMEPAGE_URL "https://amnezia.org/"
)

option(AMNEZIA_BUILD_TESTS "Build test executables" OFF)

# AVPN: "Tribe for Windows 7" - a separate Windows build line for Windows 7 SP1 / 8 / 8.1 x64 from the same
# sources (Qt 6.8.5 with the Windows 7 backport, go-legacy-win7, MSVC 14.44, app-local runtime): see
# deploy/win7 and .github/workflows/tribe-windows7.yml. Code differences are gated by AVPN_WIN7 only; the
# normal Windows build (option off) is unchanged.
option(AVPN_WIN7 "Build the Tribe for Windows 7 line (Windows only)" OFF)
if(AVPN_WIN7)
    if(NOT WIN32)
        message(FATAL_ERROR "AVPN_WIN7 is a Windows-only build line")
    endif()
    # Windows 7 headers: a Windows 8+ declaration fails at compile time instead of reaching the import check
    # (and no newer struct layout - cbSize - is passed to a Windows 7 API). A file that resolves a newer API
    # at run time opts back in locally (client/platforms/windows/daemon/dnsutilswindows.cpp).
    add_compile_definitions(AVPN_WIN7=1 _WIN32_WINNT=0x0601 WINVER=0x0601)
endif()

# trigger conan to kick off `conan install` globally
find_package(OpenSSL REQUIRED)
if (PREBUILTS_ONLY)
    return()
endif()

string(TIMESTAMP CURRENT_DATE "%Y-%m-%d")
set(RELEASE_DATE "${CURRENT_DATE}")

set(APP_MAJOR_VERSION ${CMAKE_PROJECT_VERSION_MAJOR}.${CMAKE_PROJECT_VERSION_MINOR}.${CMAKE_PROJECT_VERSION_PATCH})

# Android has two mutually exclusive Play tracks. Apply the track offset after
# selecting Tribe's monotonic base code.
set(APP_ANDROID_VERSION_CODE ${TRIBE_ANDROID_VERSION_CODE})
if(DEFINED APP_ANDROID_VERSION_CODE_OFFSET
   AND NOT "${APP_ANDROID_VERSION_CODE_OFFSET}" STREQUAL "")
    math(EXPR APP_ANDROID_VERSION_CODE
         "${APP_ANDROID_VERSION_CODE} + ${APP_ANDROID_VERSION_CODE_OFFSET}")
endif()
set(APP_ANDROID_VERSION_CODE "${APP_ANDROID_VERSION_CODE}" CACHE INTERNAL
    "Computed Tribe Android versionCode" FORCE)

if(ANDROID)
    set(APP_BUILD_NUMBER ${APP_ANDROID_VERSION_CODE})
else()
    set(APP_BUILD_NUMBER ${CMAKE_PROJECT_VERSION_TWEAK})
endif()

if(${CMAKE_SYSTEM_NAME} STREQUAL "Linux")
    set(MZ_PLATFORM_NAME "linux")
elseif(${CMAKE_SYSTEM_NAME} STREQUAL "Windows")
    set(MZ_PLATFORM_NAME "windows")
elseif(${CMAKE_SYSTEM_NAME} STREQUAL "Darwin")
    set(MZ_PLATFORM_NAME "macos")
elseif(${CMAKE_SYSTEM_NAME} STREQUAL "Android")
    set(MZ_PLATFORM_NAME "android")
elseif(${CMAKE_SYSTEM_NAME} STREQUAL "iOS")
    set(MZ_PLATFORM_NAME "ios")
elseif(${CMAKE_SYSTEM_NAME} STREQUAL "Emscripten")
    set(MZ_PLATFORM_NAME "wasm")
endif()

set(QT_BUILD_TOOLS_WHEN_CROSS_COMPILING ON)

if(APPLE AND NOT IOS)
    if(CMAKE_BUILD_TYPE STREQUAL "Debug")
        set(AMN_PF_RULE_IDENTITY "user { root }")
    else()
        # AVPN: своя группа — не делить amnvpn с официальной Amnezia
        set(AMN_PF_RULE_IDENTITY "group { tribevpn }")
    endif()

    # AVPN: pf-файлы переименованы amn.* -> tribe.* (= BRAND_IDENTIFIER в macosfirewall.cpp)
    configure_file(
        "${CMAKE_SOURCE_DIR}/deploy/data/pf-templates/tribe.400.allowPIA.conf.in"
        "${CMAKE_CURRENT_BINARY_DIR}/tribe.400.allowPIA.conf"
        @ONLY
    )

    file(COPY_FILE
        "${CMAKE_CURRENT_BINARY_DIR}/tribe.400.allowPIA.conf"
        "${CMAKE_SOURCE_DIR}/deploy/data/macos/pf/tribe.400.allowPIA.conf"
        ONLY_IF_DIFFERENT
    )
endif()


add_subdirectory(client)

if(NOT IOS AND NOT ANDROID AND NOT MACOS_NE)
    add_subdirectory(service)
endif()

if ((LINUX AND NOT ANDROID) OR (APPLE AND NOT IOS AND NOT MACOS_NE) OR (WIN32))
    include(${CMAKE_SOURCE_DIR}/cmake/CPack.cmake)
endif()
