# AVPN: Tribe for Windows 7 (AVPN_WIN7, deploy/win7) builds against Qt 6.8.5 - the newest Qt with a Windows 7
# backport - while the shared QML is written for Qt 6.10. The one Qt 6.9+ QML API the client uses is the
# ContextMenu attached type of QtQuick.Controls (6.9): on Qt 6.8 a file that uses it does not load at all
# (every TribeField, the support chat composer, three upstream text controls). QML resources are loaded at
# run time from qml.qrc, so for this build only the manifest is regenerated in the build tree: every file
# keeps its resource path, and a file that uses ContextMenu is served from a copy without those bindings.
# What the Windows 7 build loses: the right-click menu of text fields (keyboard copy/paste works).
# A newer Qt-only QML API found later is handled here the same way, never by editing the shared QML.
# Found by qmllint of the whole client QML with Qt 6.8.3 against 6.11.1 (only-6.8 warnings), 2026-12-10.

# Writes <build>/avpn-win7-qml/qml.qrc and sets out_var to it.
function(avpn_win7_qml_qrc out_var src_qrc)
    get_filename_component(_qml_dir "${src_qrc}" DIRECTORY)
    set(_out_dir "${CMAKE_CURRENT_BINARY_DIR}/avpn-win7-qml")
    file(READ "${src_qrc}" _qrc)
    string(REGEX MATCH "<qresource[^>]*>" _qresource "${_qrc}")
    string(REGEX MATCHALL "<qresource[^>]*>" _groups "${_qrc}")
    string(REGEX MATCHALL "<file>[^<]+</file>" _entries "${_qrc}")
    string(REGEX MATCHALL "<file[ \t][^>]*>" _attributed "${_qrc}")
    list(LENGTH _groups _group_count)
    # Only the form this converter preserves: one <qresource> group, plain <file> entries. Anything else
    # (a second prefix, an alias or another attribute) fails the configure instead of being dropped.
    if(NOT _qresource OR NOT _entries OR NOT _group_count EQUAL 1 OR _attributed)
        message(FATAL_ERROR "AVPN_WIN7: ${src_qrc} is not one <qresource> group of plain <file> entries; "
                            "extend client/cmake/avpn_win7.cmake before building the Windows 7 line")
    endif()
    set(_files "")
    set(_patched "")
    set(_depends "${src_qrc}")
    foreach(_entry IN LISTS _entries)
        string(REGEX REPLACE "^<file>([^<]+)</file>$" "\\1" _rel "${_entry}")
        set(_path "${_qml_dir}/${_rel}")
        if(_rel MATCHES "\\.qml$")
            # Every QML file is a configure input: one that gains a Qt 6.9 binding regenerates the manifest.
            list(APPEND _depends "${_path}")
            file(READ "${_path}" _text)
            if(_text MATCHES "(^|[^A-Za-z0-9_])ContextMenu\\.")
                # ContextMenu.onRequested: function(position) { <one line> }
                string(REGEX REPLACE "\n[ \t]*ContextMenu\\.onRequested: function\\(position\\) {\n[^\n]*\n[ \t]*}[ \t]*" ""
                       _text "${_text}")
                # ContextMenu.menu: <one line>
                string(REGEX REPLACE "\n[ \t]*ContextMenu\\.menu:[^\n]*" "" _text "${_text}")
                if(_text MATCHES "(^|[^A-Za-z0-9_])ContextMenu\\.")
                    message(FATAL_ERROR "AVPN_WIN7: ${_rel} uses the Qt 6.9 ContextMenu API in a form "
                                        "client/cmake/avpn_win7.cmake does not strip yet")
                endif()
                set(_path "${_out_dir}/${_rel}")
                file(WRITE "${_path}.tmp" "${_text}")
                file(COPY_FILE "${_path}.tmp" "${_path}" ONLY_IF_DIFFERENT)
                file(REMOVE "${_path}.tmp")
                list(APPEND _patched "${_rel}")
            endif()
        endif()
        string(APPEND _files "        <file alias=\"${_rel}\">${_path}</file>\n")
    endforeach()
    file(WRITE "${_out_dir}/qml.qrc.tmp" "<RCC>\n    ${_qresource}\n${_files}    </qresource>\n</RCC>\n")
    file(COPY_FILE "${_out_dir}/qml.qrc.tmp" "${_out_dir}/qml.qrc" ONLY_IF_DIFFERENT)
    file(REMOVE "${_out_dir}/qml.qrc.tmp")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${_depends})
    list(JOIN _patched ", " _patched_text)
    message(STATUS "AVPN_WIN7: QML served without the Qt 6.9 ContextMenu API: ${_patched_text}")
    set(${out_var} "${_out_dir}/qml.qrc" PARENT_SCOPE)
endfunction()
