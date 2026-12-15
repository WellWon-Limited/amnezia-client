# The Windows Qt link API creates a Shell shortcut, not an NTFS symlink.
# Check both artifacts and retain the original product assertion on the real link.
set(input "${tests}/xray_platform_gate_check.cpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${input}")
file(READ "${input}" gate)
set(old [=[check(QFile::link(d + "/tun2socks.exe", d + "/amnezia_xray.dll"), "link amnezia_xray.dll");]=])
set(replacement [=[const auto dll = (d + "/amnezia_xray.dll").toStdWString();
    check(QFile::link(d + "/tun2socks.exe", d + "/test.lnk"), "create Windows shortcut");
    check(QFileInfo(d + "/test.lnk").isShortcut(), "Shell shortcut exists");
    check(!std::filesystem::is_symlink((d + "/test.lnk").toStdWString()), "shortcut is not a symbolic link");
    std::error_code ec;
    std::filesystem::create_symlink((d + "/tun2socks.exe").toStdWString(), dll, ec);
    check(!ec && std::filesystem::is_symlink(dll), "link amnezia_xray.dll");
    check(QFileInfo(d + "/amnezia_xray.dll").isSymLink(), "Qt detects the native symlink");]=])
string(FIND "${gate}" "${old}" start)
if(start LESS 0)
    message(FATAL_ERROR "The upstream runtime fixture has changed")
endif()
string(REPLACE "${old}" "${replacement}" gate "${gate}")
set(fixture_xray_platform_gate "${CMAKE_CURRENT_BINARY_DIR}/xray_platform_gate_check.cpp")
file(WRITE "${fixture_xray_platform_gate}" "#include <filesystem>\n${gate}")
