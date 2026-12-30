if(NOT DEFINED SIGNTOOL_SUBJECT_NAME)
    set(SIGNTOOL_SUBJECT_NAME "$ENV{SIGNTOOL_SUBJECT_NAME}")
endif()
if(NOT DEFINED SIGNTOOL_CERT_HAS_UI)
    set(SIGNTOOL_CERT_HAS_UI "$ENV{SIGNTOOL_CERT_HAS_UI}")
endif()
if(NOT DEFINED CODESIGN_SIGNATURE)
    set(CODESIGN_SIGNATURE "$ENV{CODESIGN_SIGNATURE}")
endif()
if(NOT DEFINED CODESIGN_KEYCHAIN)
    set(CODESIGN_KEYCHAIN "$ENV{CODESIGN_KEYCHAIN}")
endif()

if(WIN32)
	set(AMNEZIA_PACKAGE_DIR "${CPACK_TEMPORARY_DIRECTORY}/packages/AmneziaVPN/data")
    if(SIGNTOOL_SUBJECT_NAME)
        include(${CMAKE_CURRENT_LIST_DIR}/util/signtool.cmake)
        signtool_sign_files("${AMNEZIA_PACKAGE_DIR}/*.exe" "${SIGNTOOL_SUBJECT_NAME}" "${SIGNTOOL_CERT_HAS_UI}")
		signtool_sign_files("${AMNEZIA_PACKAGE_DIR}/*.dll" "${SIGNTOOL_SUBJECT_NAME}" "${SIGNTOOL_CERT_HAS_UI}")
    endif()
    # The list of what a complete installation is, for the silent update (deploy/tribe/tribe-update-runner.ps1
    # FilesComplete): after signing, so the sizes are final. The Windows 7 package has no silent update.
    if(EXISTS "${AMNEZIA_PACKAGE_DIR}/AmneziaVPN.exe" AND NOT CPACK_PACKAGE_FILE_NAME MATCHES "windows7")
        file(REMOVE "${AMNEZIA_PACKAGE_DIR}/tribe-files.txt")
        file(GLOB_RECURSE tribe_files LIST_DIRECTORIES false RELATIVE "${AMNEZIA_PACKAGE_DIR}" "${AMNEZIA_PACKAGE_DIR}/*")
        list(LENGTH tribe_files tribe_count)
        set(tribe_list "tribe-files ${tribe_count}\n")
        foreach(tribe_file IN LISTS tribe_files)
            file(SIZE "${AMNEZIA_PACKAGE_DIR}/${tribe_file}" tribe_size)
            string(APPEND tribe_list "${tribe_size} ${tribe_file}\n")
        endforeach()
        file(WRITE "${AMNEZIA_PACKAGE_DIR}/tribe-files.txt" "${tribe_list}")
    endif()
endif()

if(APPLE)
    file(GLOB_RECURSE all_subdirs LIST_DIRECTORIES true "${CPACK_TEMPORARY_DIRECTORY}/*")

    set(frameworks ${all_subdirs})
    list(FILTER frameworks INCLUDE REGEX [[.*\.framework$]])

    file(GLOB_RECURSE dylibs "${CPACK_TEMPORARY_DIRECTORY}/*.dylib")

    set(bundle ${all_subdirs})
    list(FILTER bundle INCLUDE REGEX [[.*\.app$]])
    list(GET bundle 0 bundle)

    file(GLOB_RECURSE execs "${bundle}/Contents/MacOS/*")
    set(client_exec ${execs})
    list(FILTER client_exec INCLUDE REGEX [[AmneziaVPN$]])
    set(service_exec ${execs})
    list(FILTER service_exec INCLUDE REGEX [[Tribe-service$]]) # AVPN: имя демона
    set(other_execs ${execs})
    list(FILTER other_execs EXCLUDE REGEX [[AmneziaVPN$|Tribe-service$]]) # AVPN: имя демона

    list(APPEND files "${frameworks}" "${dylibs}" "${other_execs}" "${service_exec}" "${client_exec}" "${bundle}")

    if (files AND CODESIGN_SIGNATURE)
        include(${CMAKE_CURRENT_LIST_DIR}/util/codesign.cmake)
        codesign_sign_files("${files}" "${CODESIGN_SIGNATURE}" "${CODESIGN_KEYCHAIN}")
    endif()
endif()
