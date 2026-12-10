if(APPLE)
    get_property(generator_is_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
    if (generator_is_multi_config)
        set(CONAN_INSTALL_BUILD_CONFIGURATIONS Release Debug MinSizeRel RelWithDebInfo)
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "iOS")
        set(CMAKE_OSX_DEPLOYMENT_TARGET "16.0" CACHE STRING "" FORCE)
        set(CMAKE_OSX_ARCHITECTURES "arm64" CACHE STRING "" FORCE)
    elseif(MACOS_NE)
        set(_CONAN_INSTALL_ARGS "-o=&:macos_ne=True")
        set(CMAKE_OSX_DEPLOYMENT_TARGET "12.0" CACHE STRING "" FORCE)
        set(CMAKE_OSX_ARCHITECTURES "arm64;x86_64" CACHE STRING "" FORCE)
    else()
        set(CMAKE_OSX_DEPLOYMENT_TARGET "13.0" CACHE STRING "" FORCE)  # AVPN: desktop minimum macOS 13.0 (upstream 12.0)
        set(CMAKE_OSX_ARCHITECTURES "arm64;x86_64" CACHE STRING "" FORCE)
    endif()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Android")
    set(_CONAN_INSTALL_ARGS
        "-c=tools.android:cmake_legacy_toolchain=false"
        "-c=tools.build:sharedlinkflags=['-Wl,-z,max-page-size=16384']"
        "-c=tools.build:exelinkflags=['-Wl,-z,max-page-size=16384']")
    set(CMAKE_ANDROID_STL_TYPE "c++_shared" CACHE STRING "")
endif()

if (WIN32 OR APPLE)
    set(CMAKE_INSTALL_BINDIR ".")
endif()

# Apple NE-based apps do not support any dylibs or variations
# So Qt would use the openssl bundled with system, not application
if (NOT(CMAKE_SYSTEM_NAME STREQUAL "iOS" OR (APPLE AND MACOS_NE)))
    list(APPEND _CONAN_INSTALL_ARGS "-o=openssl/*:shared=True")
endif()

# AVPN (Tribe for Windows 7, deploy/win7): the Windows 7 line builds every Go part with go-legacy-win7
# (deploy/win7/conan/win7.profile, added to both contexts). A tool_require does not change a package id, so
# the Go parts are always rebuilt here - a cached or remote stock-Go binary must never be picked up; the
# import check of the workflow (deploy/win7/pecheck) fails on one anyway.
if(WIN32 AND AVPN_WIN7)
    set(_AVPN_WIN7_PROFILE "${CMAKE_SOURCE_DIR}/deploy/win7/conan/win7.profile")
    set(CONAN_HOST_PROFILE "default;auto-cmake;${_AVPN_WIN7_PROFILE}" CACHE STRING "Conan host profile" FORCE)
    set(CONAN_BUILD_PROFILE "default;${_AVPN_WIN7_PROFILE}" CACHE STRING "Conan build profile" FORCE)
    list(APPEND _CONAN_INSTALL_ARGS "--build=awg-windows/*" "--build=tun2socks/*" "--build=amnezia-xray-bindings/*")
endif()

list(PREPEND _CONAN_INSTALL_ARGS "--build=missing")
list(JOIN _CONAN_INSTALL_ARGS ";" _CONAN_INSTALL_ARGS_JOINED)
set(CONAN_INSTALL_ARGS ${_CONAN_INSTALL_ARGS_JOINED} CACHE STRING "" FORCE)
