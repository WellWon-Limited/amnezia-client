message("Client android ${CMAKE_ANDROID_ARCH_ABI} build")

if(NOT DEFINED APP_ANDROID_MIN_SDK)
    set(APP_ANDROID_MIN_SDK 28)
endif()

# Option to build Play variant (with Google Play Billing) instead of OSS
# When ON, adds target android_play_apk: cmake --build . --target android_play_apk
option(ANDROID_BUILD_PLAY "Add android_play_apk target for Google Play Billing build" OFF)
set(ANDROID_PLATFORM "android-${APP_ANDROID_MIN_SDK}" CACHE STRING
    "The minimum API level supported by the application or library" FORCE)

# set QTP0002 policy: target properties that specify Android-specific paths may contain generator expressions
qt_policy(SET QTP0002 NEW)

set_target_properties(${PROJECT} PROPERTIES
    QT_ANDROID_VERSION_NAME ${CMAKE_PROJECT_VERSION}
    QT_ANDROID_VERSION_CODE ${APP_ANDROID_VERSION_CODE}
    QT_ANDROID_MIN_SDK_VERSION ${APP_ANDROID_MIN_SDK}
    QT_ANDROID_TARGET_SDK_VERSION 36
    QT_ANDROID_SDK_BUILD_TOOLS_REVISION 36.0.0
)

set(QT_ANDROID_MULTI_ABI_FORWARD_VARS "QT_NO_GLOBAL_APK_TARGET_PART_OF_ALL;CMAKE_BUILD_TYPE")

# We need to include qtprivate api's
# As QAndroidBinder is not yet implemented with a public api
# Check if Qt6::CorePrivate is available (may not be in all Qt versions/configurations)
if(TARGET Qt6::CorePrivate)
    set(LIBS ${LIBS} Qt6::CorePrivate)
endif()
set(LIBS ${LIBS} -ljnigraphics)

link_directories(${CMAKE_CURRENT_SOURCE_DIR}/platforms/android)

set(HEADERS ${HEADERS}
    ${CMAKE_CURRENT_SOURCE_DIR}/platforms/android/android_controller.h
    ${CMAKE_CURRENT_SOURCE_DIR}/platforms/android/android_utils.h
    ${CMAKE_CURRENT_SOURCE_DIR}/platforms/android/avpn_selfupdate_android.h # AVPN (2026-11-16): site APK self-update
    ${CMAKE_CURRENT_SOURCE_DIR}/core/protocols/androidVpnProtocol.h
    ${CMAKE_CURRENT_SOURCE_DIR}/core/utils/installedAppsImageProvider.h
)

set(SOURCES ${SOURCES}
    ${CMAKE_CURRENT_SOURCE_DIR}/platforms/android/android_controller.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/platforms/android/avpn_fcm_bridge.cpp # AVPN (Task 9): FCM-мост
    ${CMAKE_CURRENT_SOURCE_DIR}/platforms/android/avpn_selfupdate_android.cpp # AVPN (2026-11-16): site APK self-update
    ${CMAKE_CURRENT_SOURCE_DIR}/platforms/android/android_utils.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/protocols/androidVpnProtocol.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/core/utils/installedAppsImageProvider.cpp
)


find_package(awg-android REQUIRED)
set_property(TARGET ${PROJECT} APPEND PROPERTY QT_ANDROID_EXTRA_LIBS
    $<TARGET_FILE:amnezia::awg-android>
    ${AMNEZIA_ANDROID_LIBWG_PATH}
    ${AMNEZIA_ANDROID_LIBWG_QUICK_PATH}
)

find_package(amnezia-libxray REQUIRED)
file(COPY ${AMNEZIA_LIBXRAY_PATH} DESTINATION ${CMAKE_CURRENT_SOURCE_DIR}/android/xray/libXray)

find_package(openvpn-pt-android REQUIRED)
get_filename_component(OPENVPN_PT_ANDROID_LIB_DIR ${OPENVPN_PT_ANDROID_LIBCK_OVPN_PLUGIN_PATH} DIRECTORY)
set_property(TARGET ${PROJECT} APPEND PROPERTY QT_ANDROID_EXTRA_LIBS
    ${OPENVPN_PT_ANDROID_LIBCK_OVPN_PLUGIN_PATH}
    ${OPENVPN_PT_ANDROID_LIB_DIR}/libovpn3.so
    ${OPENVPN_PT_ANDROID_LIB_DIR}/libovpnutil.so
    ${OPENVPN_PT_ANDROID_LIB_DIR}/librsapss.so
)

set(APP_ANDROID_PACKAGE_SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/android)

# AVPN: activate the marked call sites only in the staged development source.
# The normal Gradle source tree has no references to the development classes.
string(TOLOWER "$ENV{AVPN_DEV_TOOLS}" _avpn_android_dev)
if((AVPN_DEV_TOOLS AND NOT _avpn_android_dev MATCHES "^(1|true|on)$") OR
   (NOT AVPN_DEV_TOOLS AND _avpn_android_dev MATCHES "^(1|true|on)$"))
    message(FATAL_ERROR "AVPN_DEV_TOOLS changed: configure Android in a fresh build directory")
endif()
if(APP_ANDROID_MAX_SDK OR AVPN_DEV_TOOLS)
    set(APP_ANDROID_PACKAGE_SOURCE_DIR ${CMAKE_CURRENT_BINARY_DIR}/android-package-source)
    file(REMOVE_RECURSE ${APP_ANDROID_PACKAGE_SOURCE_DIR})
    file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/android/ DESTINATION ${APP_ANDROID_PACKAGE_SOURCE_DIR})
    # The staged copy is made at configure time: any edit under android/ must restage it (review, Sol F3).
    file(GLOB_RECURSE _avpn_android_staged LIST_DIRECTORIES false CONFIGURE_DEPENDS
        RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}/android" "${CMAKE_CURRENT_SOURCE_DIR}/android/*")
    list(FILTER _avpn_android_staged EXCLUDE REGEX "(^|/)(build|\\.gradle|\\.cxx|__pycache__)/")
    list(TRANSFORM _avpn_android_staged PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/android/")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${_avpn_android_staged})
endif()

if(AVPN_DEV_TOOLS)
    foreach(path IN ITEMS src/org/amnezia/vpn/AmneziaVpnService.kt xray/src/main/kotlin/Xray.kt)
        file(READ "${APP_ANDROID_PACKAGE_SOURCE_DIR}/${path}" original)
        string(REPLACE "// AVPN_DEV_TOOLS " "" activated "${original}")
        if(activated STREQUAL original)
            message(FATAL_ERROR "Missing development hooks in ${path}")
        endif()
        file(WRITE "${APP_ANDROID_PACKAGE_SOURCE_DIR}/${path}" "${activated}")
    endforeach()
endif()

if(APP_ANDROID_MAX_SDK)
    set(manifest_path ${APP_ANDROID_PACKAGE_SOURCE_DIR}/AndroidManifest.xml)
    set(manifest_anchor "android:installLocation=\"auto\">")
    file(READ ${manifest_path} manifest_contents)
    string(REPLACE
        "${manifest_anchor}"
        "${manifest_anchor}\n\n    <uses-sdk android:maxSdkVersion=\"${APP_ANDROID_MAX_SDK}\" />"
        patched_contents "${manifest_contents}")
    if(patched_contents STREQUAL manifest_contents)
        message(FATAL_ERROR
            "Failed to set maxSdkVersion=${APP_ANDROID_MAX_SDK}: anchor '${manifest_anchor}' "
            "not found in ${CMAKE_CURRENT_SOURCE_DIR}/android/AndroidManifest.xml")
    endif()
    file(WRITE ${manifest_path} "${patched_contents}")
endif()

set_property(TARGET ${PROJECT} PROPERTY QT_ANDROID_PACKAGE_SOURCE_DIR ${APP_ANDROID_PACKAGE_SOURCE_DIR})

# AVPN (upstream nodes, decision A-6): the pinned, cut geo pair (recipes/tribe-xray-geo). libxray tribe.2 embeds
# no geo files, so the pair travels as APK assets tribe-geo/{geosite.dat,geoip.dat,SHA256SUMS}; Xray.kt
# (XrayGeoInstall) copies them into filesDir/xray-geo, checks the hashes and passes that directory as datDir.
# Copied into the package source dir at configure time, like the libxray AAR above (androiddeployqt copies its
# assets/ into the APK).
find_package(tribe-xray-geo REQUIRED)
foreach(TRIBE_GEO_FILE IN ITEMS "${TRIBE_XRAY_GEOSITE_DAT_PATH}" "${TRIBE_XRAY_GEOIP_DAT_PATH}"
                                "${TRIBE_XRAY_GEO_SHA256SUMS_PATH}")
    if(NOT EXISTS "${TRIBE_GEO_FILE}")
        message(FATAL_ERROR "tribe-xray-geo did not provide ${TRIBE_GEO_FILE}")
    endif()
endforeach()
file(COPY "${TRIBE_XRAY_GEOSITE_DAT_PATH}" "${TRIBE_XRAY_GEOIP_DAT_PATH}" "${TRIBE_XRAY_GEO_SHA256SUMS_PATH}"
     DESTINATION "${APP_ANDROID_PACKAGE_SOURCE_DIR}/assets/tribe-geo")

if(QT_USE_TARGET_ANDROID_BUILD_DIR)
    set(_android_build_dir "${CMAKE_CURRENT_BINARY_DIR}/android-build-${PROJECT}")
else()
    set(_android_build_dir "${CMAKE_CURRENT_BINARY_DIR}/android-build")
endif()

add_custom_target(android_gradle_clean
    COMMAND ./gradlew clean
    WORKING_DIRECTORY "${_android_build_dir}"
    COMMENT "Cleaning Android Gradle build cache"
)

# Always-available debug target: build Play Debug APK and copy to standard output path
# so Qt Creator's deploy step picks it up automatically
add_custom_target(android_play_debug_install
    COMMAND ./gradlew assemblePlayDebug
    COMMAND sh -c "cp build/outputs/apk/play/debug/*.apk build/outputs/apk/android-build-${PROJECT}-debug.apk"
    WORKING_DIRECTORY "${_android_build_dir}"
    COMMENT "Building Android Play Debug APK and copying to deploy path"
    DEPENDS ${PROJECT}
)

if(ANDROID_BUILD_PLAY)
    if(CMAKE_BUILD_TYPE STREQUAL "Debug")
        set(_gradle_suffix "Debug")
    else()
        set(_gradle_suffix "Release")
    endif()
    add_custom_target(android_play_apk
        COMMAND ./gradlew assemblePlay${_gradle_suffix}
        WORKING_DIRECTORY "${_android_build_dir}"
        COMMENT "Building Android Play APK (assemblePlay${_gradle_suffix})"
        DEPENDS ${PROJECT}
    )
    add_custom_target(android_play_aab
        COMMAND ./gradlew bundlePlay${_gradle_suffix}
        WORKING_DIRECTORY "${_android_build_dir}"
        COMMENT "Building Android Play AAB (bundlePlay${_gradle_suffix})"
        DEPENDS ${PROJECT}
    )
endif()
