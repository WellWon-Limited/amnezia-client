cmake_minimum_required(VERSION 3.22)
project(TribeCoreChecks LANGUAGES CXX)
enable_testing()
option(WITH_FACADE "Build the scanner facade checks with OpenSSL and zlib" OFF)
if(WIN32)
    if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
        message(FATAL_ERROR "Use a 64-bit MSVC developer shell")
    endif()
    find_package(Qt6 6.10.1 EXACT REQUIRED COMPONENTS Core Network)
    add_compile_options(/utf-8 /bigobj /EHsc /UNDEBUG)
else()
    message(STATUS "Host smoke check only. Windows behavior requires the MSVC run.")
    find_package(Qt6 6.10 REQUIRED COMPONENTS Core Network)
    add_compile_options(-UNDEBUG)
endif()
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
get_filename_component(client "${CMAKE_CURRENT_SOURCE_DIR}/../../../client" ABSOLUTE)
set(engine "${client}/core/serviceEngine")
set(tests "${engine}/tests")
# As in build_path_integration.sh, only declarations from the qtkeychain submodule are used.
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/qkeychain_export.h" "#pragma once\n#define QKEYCHAIN_EXPORT\n")
include_directories("${CMAKE_CURRENT_BINARY_DIR}" "${client}" "${engine}" "${tests}")

function(check name)
    if(DEFINED fixture_${name})
        set(source "${fixture_${name}}")
    else()
        set(source "${tests}/${name}_check.cpp")
    endif()
    add_executable(${name} "${source}" ${ARGN})
    target_link_libraries(${name} PRIVATE Qt6::Core Qt6::Network)
    add_test(NAME ${name} COMMAND ${name} ${check_args_${name}})
    set_tests_properties(${name} PROPERTIES TIMEOUT 120)
endfunction()

# Only change fixture inputs in the build tree. Fail on upstream drift.
function(fixture name old new expected)
    set(source "${tests}/${name}_check.cpp")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${source}")
    file(READ "${source}" contents)
    string(LENGTH "${contents}" before)
    string(REPLACE "${old}" "" stripped "${contents}")
    string(LENGTH "${stripped}" after)
    string(LENGTH "${old}" width)
    math(EXPR count "(${before} - ${after}) / ${width}")
    if(NOT count EQUAL expected)
        message(FATAL_ERROR "${name}: expected ${expected} fixture matches, found ${count}")
    endif()
    string(REPLACE "${old}" "${new}" contents "${contents}")
    set(copy "${CMAKE_CURRENT_BINARY_DIR}/${name}_check.cpp")
    file(WRITE "${copy}" "${contents}")
    set(fixture_${name} "${copy}" PARENT_SCOPE)
    message(STATUS "${name}: adapted ${count} fixture(s) in ${copy}")
endfunction()

# The global switch alone cannot enable Xray on Windows. The separate gate
# matrix below also exercises missing, disabled and legacy Windows switches.
fixture(path_integration [=[{QStringLiteral("xray_client"), true}]=] [=[{QStringLiteral("xray_client"), true}, {QStringLiteral("xray_client_windows_v2"), true}]=] 11)
fixture(engine_reliability [=[{QStringLiteral("xray_client"), on}]=] [=[{QStringLiteral("xray_client"), on}, {QStringLiteral("xray_client_windows_v2"), on}]=] 1)

add_library(engine_checks STATIC "${engine}/ServiceEngine.cpp" "${engine}/SubscriptionParser.cpp"
    "${engine}/Prober.cpp" "${engine}/AwgConfigBuilder.cpp")
target_link_libraries(engine_checks PUBLIC Qt6::Core Qt6::Network)
foreach(name IN ITEMS path_integration engine_reliability)
    check(${name})
    target_link_libraries(${name} PRIVATE engine_checks)
endforeach()

if(WIN32)
    include("${CMAKE_CURRENT_SOURCE_DIR}/../gate/runtime.cmake")
endif()
set(check_args_scan_vectors --dir "${tests}/vectors")
foreach(name IN ITEMS windows_recovery attempt_churn crash_guard restart_guard node_ranking
        path_engine network_key_physical uplink_known_down desktop_awg_stats win_app_path
        win_xray_ru_split xray_platform_gate scan_core scan_vectors)
    check(${name})
endforeach()
check(scan_path_prober "${engine}/ScanPathProber.cpp")
check(scan_path_prober_model "${engine}/ScanPathProber.cpp")

if(WITH_FACADE)
    set(CMAKE_FIND_PACKAGE_PREFER_CONFIG ON)
    find_package(ZLIB REQUIRED)
    find_package(OpenSSL REQUIRED)
    # A reply must finish before manager retirement. A refused TCP connection
    # can take longer than the original deadline on Windows.
    fixture(scanner_facade [=[QPointer<QNetworkReply> held(h->get(QNetworkRequest(QUrl(QStringLiteral("http://127.0.0.1:1/x")))));]=]
        [=[QTcpServer fixture;
    CHECK(fixture.listen(QHostAddress::LocalHost, 0));
    QObject::connect(&fixture, &QTcpServer::newConnection, &fixture, [&] {
        auto *socket = fixture.nextPendingConnection();
        QObject::connect(socket, &QTcpSocket::readyRead, socket, [socket] {
            socket->readAll();
            socket->write("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok");
            socket->disconnectFromHost();
        });
    });
    h->setProxy(QNetworkProxy::NoProxy);
    QPointer<QNetworkReply> held(h->get(QNetworkRequest(QUrl(QStringLiteral("http://127.0.0.1:%1/x").arg(fixture.serverPort())))));
    QObject::connect(held.data(), &QNetworkReply::finished, h, [held] {
        CHECK(held && held->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt() == 200);
    });]=] 1)
    check(scanner_facade "${engine}/TribeScanner.cpp" "${engine}/ScanApiClient.cpp"
        "${engine}/Ed25519Verify.cpp" "${engine}/UpstreamLeaseClient.cpp")
    set_target_properties(scanner_facade PROPERTIES AUTOMOC ON)
    target_link_libraries(scanner_facade PRIVATE OpenSSL::Crypto ZLIB::ZLIB)
endif()
