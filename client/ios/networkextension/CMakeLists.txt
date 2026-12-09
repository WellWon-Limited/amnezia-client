enable_language(Swift)

set(CLIENT_ROOT_DIR ${CMAKE_CURRENT_LIST_DIR}/../..)

add_executable(${CLIENT_IOS_NE_TARGET_NAME})
set_target_properties(${CLIENT_IOS_NE_TARGET_NAME} PROPERTIES
    XCODE_PRODUCT_TYPE com.apple.product-type.app-extension
    BUNDLE_EXTENSION appex

    MACOSX_BUNDLE_INFO_PLIST ${CMAKE_CURRENT_SOURCE_DIR}/Info.plist.in
    MACOSX_BUNDLE_INFO_STRING "${CLIENT_NETWORK_EXTENSION_NAME}"
    MACOSX_BUNDLE_BUNDLE_NAME "${CLIENT_NETWORK_EXTENSION_NAME}"
    MACOSX_BUNDLE_GUI_IDENTIFIER "${BUILD_IOS_APP_IDENTIFIER}.network-extension"
    MACOSX_BUNDLE_BUNDLE_VERSION "${CMAKE_PROJECT_VERSION_TWEAK}"
    MACOSX_BUNDLE_LONG_VERSION_STRING "${APPLE_PROJECT_VERSION}-${CMAKE_PROJECT_VERSION_TWEAK}"
    MACOSX_BUNDLE_SHORT_VERSION_STRING "${APPLE_PROJECT_VERSION}"

    XCODE_ATTRIBUTE_PRODUCT_BUNDLE_IDENTIFIER "${BUILD_IOS_APP_IDENTIFIER}.network-extension"
    XCODE_ATTRIBUTE_CODE_SIGN_ENTITLEMENTS ${CLIENT_IOS_NE_ENTITLEMENTS_PATH}
    XCODE_ATTRIBUTE_MARKETING_VERSION "${APP_MAJOR_VERSION}"
    XCODE_ATTRIBUTE_CURRENT_PROJECT_VERSION "${CMAKE_PROJECT_VERSION_TWEAK}"
    # The extension has its own crash UUID; preserve its Release symbols too.
    XCODE_ATTRIBUTE_DEBUG_INFORMATION_FORMAT "dwarf-with-dsym"
    XCODE_ATTRIBUTE_GCC_GENERATE_DEBUGGING_SYMBOLS "YES"
    XCODE_ATTRIBUTE_DWARF_DSYM_FOLDER_PATH "$(BUILD_DIR)/$(CONFIGURATION)$(EFFECTIVE_PLATFORM_NAME)"
    XCODE_ATTRIBUTE_PRODUCT_NAME "${CLIENT_NETWORK_EXTENSION_NAME}"

    XCODE_ATTRIBUTE_APPLICATION_EXTENSION_API_ONLY "YES"
    XCODE_ATTRIBUTE_TARGETED_DEVICE_FAMILY "1,2"

    XCODE_ATTRIBUTE_LD_RUNPATH_SEARCH_PATHS "@executable_path/../../Frameworks"

    XCODE_LINK_BUILD_PHASE_MODE KNOWN_LOCATION
)

set_target_properties(${CLIENT_IOS_NE_TARGET_NAME} PROPERTIES
    XCODE_ATTRIBUTE_CODE_SIGN_STYLE Automatic
)

set_target_properties(${CLIENT_IOS_NE_TARGET_NAME} PROPERTIES
    XCODE_ATTRIBUTE_SWIFT_VERSION "5.0"
    XCODE_ATTRIBUTE_CLANG_ENABLE_MODULES "YES"
    XCODE_ATTRIBUTE_SWIFT_OBJC_BRIDGING_HEADER "${CMAKE_CURRENT_SOURCE_DIR}/WireGuardNetworkExtension-Bridging-Header.h"
    XCODE_ATTRIBUTE_SWIFT_OPTIMIZATION_LEVEL "-Onone"
    XCODE_ATTRIBUTE_SWIFT_PRECOMPILE_BRIDGING_HEADER "NO"
)

set_target_properties(${CLIENT_IOS_NE_TARGET_NAME} PROPERTIES
    XCODE_ATTRIBUTE_DEVELOPMENT_TEAM "${BUILD_VPN_DEVELOPMENT_TEAM}"
)

# AVPN (build 147, plan ios-ondemand-xray §9): the device verification fault hook of the keep-tunnel Xray recovery
# (PacketTunnelProvider+XrayRecovery.swift, `#if TRIBE_XRAY_FAULT_HOOK`). OFF by default and never set by a release
# script: a build for TestFlight or the store must not contain it (check_ios_start_park_wiring.sh P10). A device
# round configures with -DTRIBE_XRAY_FAULT_HOOK=ON.
option(TRIBE_XRAY_FAULT_HOOK "Device verification only: fault injection into the Xray extension" OFF)
if(TRIBE_XRAY_FAULT_HOOK)
    message(WARNING "TRIBE_XRAY_FAULT_HOOK is ON: this extension is a device verification build, not a release")
    set_target_properties(${CLIENT_IOS_NE_TARGET_NAME} PROPERTIES
        XCODE_ATTRIBUTE_SWIFT_ACTIVE_COMPILATION_CONDITIONS "$(inherited) TRIBE_XRAY_FAULT_HOOK"
    )
endif()

find_library(FW_ASSETS_LIBRARY AssetsLibrary)
find_library(FW_MOBILE_CORE MobileCoreServices)
find_library(FW_UI_KIT UIKit)
find_library(FW_LIBRESOLV libresolv.9.tbd)

target_link_libraries(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE ${FW_ASSETS_LIBRARY})
target_link_libraries(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE ${FW_MOBILE_CORE})
target_link_libraries(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE ${FW_UI_KIT})
target_link_libraries(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE ${FW_LIBRESOLV})

target_compile_options(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE -DGROUP_ID=\"${BUILD_IOS_GROUP_IDENTIFIER}\")
target_compile_options(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE -DNETWORK_EXTENSION=1)

find_package(awg-apple REQUIRED)
if(NOT IS_DIRECTORY "${AWG_APPLE_SOURCE_DIR}")
    message(FATAL_ERROR "awg-apple package did not provide its patched Swift sources")
endif()
set(WG_APPLE_SOURCE_DIR "${AWG_APPLE_SOURCE_DIR}")

target_sources(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/WireGuardAdapter.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/TribeRoaming.swift
    # AVPN (build 141, awg-apple tribe.14): pure verdict rule of the tunnel-side data watch
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/TribeDataWatch.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/PacketTunnelSettingsGenerator.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/DNSResolver.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardNetworkExtension/ErrorNotifier.swift
    ${WG_APPLE_SOURCE_DIR}/Shared/Keychain.swift
    ${WG_APPLE_SOURCE_DIR}/Shared/Model/TunnelConfiguration+WgQuickConfig.swift
    ${WG_APPLE_SOURCE_DIR}/Shared/Model/NETunnelProviderProtocol+Extension.swift
    ${WG_APPLE_SOURCE_DIR}/Shared/Model/String+ArrayConversion.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/TunnelConfiguration.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/IPAddressRange.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/Endpoint.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/DNSServer.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/InterfaceConfiguration.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/PeerConfiguration.swift
    ${WG_APPLE_SOURCE_DIR}/Shared/FileManager+Extension.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardKitC/x25519.c
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/Array+ConcurrentMap.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/IPAddress+AddrInfo.swift
    ${WG_APPLE_SOURCE_DIR}/WireGuardKit/PrivateKey.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/HevSocksTunnel.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/NELogController.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/Log.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/TribeSharedState.swift
    ${CLIENT_GROUP_IDENTIFIER_SWIFT_FILE}
    ${CLIENT_ROOT_DIR}/platforms/ios/LogRecord.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/PacketTunnelProvider.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/PacketTunnelProvider+WireGuard.swift
    # AVPN (build 141, data watch): plan file reader, provider runtime, provider glue
    ${CLIENT_ROOT_DIR}/platforms/ios/TribeWatchPlan.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/TribeDataWatchRuntime.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/PacketTunnelProvider+DataWatch.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/PacketTunnelProvider+OpenVPN.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/PacketTunnelProvider+Xray.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/IPv4RouteSpec.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/IPv6RouteSpec.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/WGConfig.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/XrayConfig.swift
    # AVPN (floor 19.11): the RU split of an own Xray session inside the core (Network-only)
    ${CLIENT_ROOT_DIR}/platforms/ios/XrayDirectSplit.swift
    # AVPN (build 147, plan ios-ondemand-xray): keep-tunnel recovery of the Xray core - rules (Foundation-only) + provider glue
    ${CLIENT_ROOT_DIR}/platforms/ios/XrayCoreRecovery.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/PacketTunnelProvider+XrayRecovery.swift
    # AVPN (этап D3): runtime-статус + жизненный цикл protect-колбэка xray-пути (Foundation-only)
    ${CLIENT_ROOT_DIR}/platforms/ios/TunnelRuntimeStatus.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/XraySocketCallbackLifecycle.swift
    # AVPN (upstream nodes): lease machine + renewer (Foundation-only), tunables, provider glue
    ${CLIENT_ROOT_DIR}/platforms/ios/UpstreamLeaseMachine.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/UpstreamLeaseWire.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/UpstreamLeaseRenewer.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/UpstreamProxyMeter.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/XrayTunables.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/PacketTunnelProvider+Upstream.swift
    # AVPN (Scanner, lane L4): probe host relay (Foundation-only) + provider glue
    ${CLIENT_ROOT_DIR}/platforms/ios/TribeScanHost.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/PacketTunnelProvider+Scan.swift
    ${CLIENT_ROOT_DIR}/platforms/ios/iosglue.mm
)

target_sources(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/PrivacyInfo.xcprivacy
)

set_property(TARGET ${CLIENT_IOS_NE_TARGET_NAME} APPEND PROPERTY RESOURCE
    ${CMAKE_CURRENT_SOURCE_DIR}/PrivacyInfo.xcprivacy
)

# AVPN (upstream nodes): the pinned, cut geo pair (recipes/tribe-xray-geo) as plain resources at the
# top of the appex bundle (<appex>/geosite.dat, <appex>/geoip.dat); the extension passes
# Bundle.main.resourcePath as datDir (PacketTunnelProvider+Xray.swift).
find_package(tribe-xray-geo REQUIRED)
foreach(TRIBE_GEO_FILE IN ITEMS "${TRIBE_XRAY_GEOSITE_DAT_PATH}" "${TRIBE_XRAY_GEOIP_DAT_PATH}")
    if(NOT EXISTS "${TRIBE_GEO_FILE}")
        message(FATAL_ERROR "tribe-xray-geo did not provide ${TRIBE_GEO_FILE}")
    endif()
endforeach()
target_sources(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE
    ${TRIBE_XRAY_GEOSITE_DAT_PATH}
    ${TRIBE_XRAY_GEOIP_DAT_PATH}
)
set_property(TARGET ${CLIENT_IOS_NE_TARGET_NAME} APPEND PROPERTY RESOURCE
    ${TRIBE_XRAY_GEOSITE_DAT_PATH}
    ${TRIBE_XRAY_GEOIP_DAT_PATH}
)

target_include_directories(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE ${CLIENT_ROOT_DIR})
target_include_directories(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE ${CMAKE_CURRENT_BINARY_DIR})

find_package(openvpnadapter REQUIRED)
# FIXME(ygurov): https://github.com/conan-io/conan/issues/20034
set_property(TARGET amnezia::openvpnadapter APPEND PROPERTY IMPORTED_CONFIGURATIONS DEBUG)
set_property(TARGET amnezia::openvpnadapter APPEND PROPERTY IMPORTED_CONFIGURATIONS MINSIZEREL)
set_property(TARGET amnezia::openvpnadapter APPEND PROPERTY IMPORTED_CONFIGURATIONS RELEASE)
set_property(TARGET amnezia::openvpnadapter APPEND PROPERTY IMPORTED_CONFIGURATIONS RELWITHDEBINFO)
target_link_libraries(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE amnezia::openvpnadapter)

target_link_libraries(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE amnezia::awg-apple)

find_package(hev-socks5-tunnel REQUIRED)
# FIXME(ygurov): https://github.com/conan-io/conan/issues/20034
set_property(TARGET heiher::hev-socks5-tunnel APPEND PROPERTY IMPORTED_CONFIGURATIONS DEBUG)
set_property(TARGET heiher::hev-socks5-tunnel APPEND PROPERTY IMPORTED_CONFIGURATIONS MINSIZEREL)
set_property(TARGET heiher::hev-socks5-tunnel APPEND PROPERTY IMPORTED_CONFIGURATIONS RELEASE)
set_property(TARGET heiher::hev-socks5-tunnel APPEND PROPERTY IMPORTED_CONFIGURATIONS RELWITHDEBINFO)
target_link_libraries(${CLIENT_IOS_NE_TARGET_NAME} PRIVATE heiher::hev-socks5-tunnel)
