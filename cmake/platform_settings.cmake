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
# A build directory belongs to one line for life: the Conan profiles and the conan output folder of the other
# line stay in its cache otherwise (switching AVPN_WIN7 off in a Windows 7 build directory would keep the
# go-legacy-win7 profiles). The legacy line also has its own Conan home: the Go parts it rebuilds have the
# same package ids as the normal ones (a tool_require does not change a package id), so in a shared cache a
# later normal build could pick the go-legacy-win7 binaries.
if(AVPN_WIN7)
    set(_avpn_build_line "windows7")
else()
    set(_avpn_build_line "normal")
endif()
if(DEFINED CACHE{AVPN_BUILD_LINE} AND NOT AVPN_BUILD_LINE STREQUAL _avpn_build_line)
    message(FATAL_ERROR "This build directory was configured for the ${AVPN_BUILD_LINE} line; AVPN_WIN7 now asks for "
                        "the ${_avpn_build_line} line. Use a separate build directory for each line.")
endif()
set(AVPN_BUILD_LINE "${_avpn_build_line}" CACHE INTERNAL "AVPN: the build line of this build directory")
# The Windows 7 Conan home carries a marker file; the normal line refuses a Conan home with that marker, and the
# Windows 7 line refuses a home that is already a Conan home without it (a custom shared CONAN_HOME of the
# developer) - so neither line can write into the other's package store, whatever CONAN_HOME says.
set(_avpn_win7_home_marker ".tribe-windows7-conan-home")
if(DEFINED ENV{CONAN_HOME} AND NOT "$ENV{CONAN_HOME}" STREQUAL "")
    file(TO_CMAKE_PATH "$ENV{CONAN_HOME}" _avpn_env_home)
else()
    set(_avpn_env_home "")
endif()
if(WIN32 AND NOT AVPN_WIN7)
    if(_avpn_env_home STREQUAL "")
        file(TO_CMAKE_PATH "$ENV{USERPROFILE}/.conan2" _avpn_env_home)
    endif()
    if(EXISTS "${_avpn_env_home}/${_avpn_win7_home_marker}")
        message(FATAL_ERROR "The Conan home ${_avpn_env_home} belongs to the Windows 7 line (AVPN_WIN7); "
                            "the normal Windows build must not use it - set CONAN_HOME to another directory.")
    endif()
endif()
if(WIN32 AND AVPN_WIN7)
    set(AVPN_WIN7_CONAN_HOME "$ENV{USERPROFILE}/.conan2-tribe-win7" CACHE PATH
        "AVPN: Conan home of the Windows 7 line (never the normal one)")
    file(TO_CMAKE_PATH "${AVPN_WIN7_CONAN_HOME}" _avpn_win7_home)
    file(TO_CMAKE_PATH "$ENV{USERPROFILE}/.conan2" _avpn_normal_home)
    if(_avpn_win7_home STREQUAL _avpn_normal_home OR _avpn_win7_home STREQUAL ""
       OR (NOT _avpn_env_home STREQUAL "" AND _avpn_win7_home STREQUAL _avpn_env_home))
        message(FATAL_ERROR "AVPN_WIN7_CONAN_HOME must not be the normal Conan home "
                            "(${_avpn_normal_home} or CONAN_HOME=${_avpn_env_home})")
    endif()
    if(NOT EXISTS "${_avpn_win7_home}/${_avpn_win7_home_marker}"
       AND (EXISTS "${_avpn_win7_home}/settings.yml" OR EXISTS "${_avpn_win7_home}/profiles"))
        message(FATAL_ERROR "AVPN_WIN7_CONAN_HOME=${_avpn_win7_home} is an existing Conan home of another build "
                            "(no ${_avpn_win7_home_marker} in it); give the Windows 7 line its own directory.")
    endif()
    file(WRITE "${_avpn_win7_home}/${_avpn_win7_home_marker}" "Conan home of the Tribe Windows 7 line (AVPN_WIN7)\n")
    # Every conan call of this configure (recipes_bootstrap.cmake, conan_provider.cmake) inherits it.
    set(ENV{CONAN_HOME} "${_avpn_win7_home}")
    message(STATUS "AVPN_WIN7: Conan home ${_avpn_win7_home}")
    set(_AVPN_WIN7_PROFILE "${CMAKE_SOURCE_DIR}/deploy/win7/conan/win7.profile")
    set(CONAN_HOST_PROFILE "default;auto-cmake;${_AVPN_WIN7_PROFILE}" CACHE STRING "Conan host profile" FORCE)
    set(CONAN_BUILD_PROFILE "default;${_AVPN_WIN7_PROFILE}" CACHE STRING "Conan build profile" FORCE)
    list(APPEND _CONAN_INSTALL_ARGS "--build=awg-windows/*" "--build=tun2socks/*" "--build=amnezia-xray-bindings/*")
endif()

list(PREPEND _CONAN_INSTALL_ARGS "--build=missing")
list(JOIN _CONAN_INSTALL_ARGS ";" _CONAN_INSTALL_ARGS_JOINED)
set(CONAN_INSTALL_ARGS ${_CONAN_INSTALL_ARGS_JOINED} CACHE STRING "" FORCE)
