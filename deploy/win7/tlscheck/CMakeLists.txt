# A CI-only probe for the Windows 7 line (not shipped): run from a copy of the staged bundle, it proves that the
# bundle's Qt picks the OpenSSL TLS backend from plugins/tls and completes a real TLS handshake with the
# bundled libssl/libcrypto. See .github/workflows/tribe-windows7.yml, step "TLS backend in the bundle".
cmake_minimum_required(VERSION 3.21)
project(tribe_win7_tlscheck LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
find_package(Qt6 REQUIRED COMPONENTS Core Network)
add_executable(tlscheck main.cpp)
target_link_libraries(tlscheck PRIVATE Qt6::Core Qt6::Network)
