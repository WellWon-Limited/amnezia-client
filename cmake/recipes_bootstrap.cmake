find_program(CONAN_COMMAND "conan" REQUIRED
    HINTS
		"${CMAKE_SOURCE_DIR}/.venv/Scripts"
        "${CMAKE_SOURCE_DIR}/.venv/bin"
        "/opt/homebrew/bin"
)

file(GLOB_RECURSE LOCAL_RECIPES "${CMAKE_SOURCE_DIR}/recipes/*/conanfile.py")
list(REMOVE_ITEM LOCAL_RECIPES "${CMAKE_SOURCE_DIR}/recipes/go/conanfile.py")
foreach(RECIPE ${LOCAL_RECIPES})
    get_filename_component(RECIPE_DIR ${RECIPE} DIRECTORY)
    execute_process(
        COMMAND ${CONAN_COMMAND} export ${RECIPE_DIR}
    )
endforeach()

# FIXME(ygurov): export all versions declared on recipies_bootstrap call
execute_process(
    COMMAND ${CONAN_COMMAND} export "${CMAKE_SOURCE_DIR}/recipes/go" --version 1.26.0
)
execute_process(
    COMMAND ${CONAN_COMMAND} export "${CMAKE_SOURCE_DIR}/recipes/go" --version 1.23.12
)
# AVPN: amnezia-xray-core v1.261101.0 (awg-apple tribe.12, xray-bindings 1.4.0-tribe.1,
# libxray 1.0.3-tribe.2 and 1.0.3-tribe.3, tribe-xray-geo) declares `go 1.27`.
execute_process(
    COMMAND ${CONAN_COMMAND} export "${CMAKE_SOURCE_DIR}/recipes/go" --version 1.27.4
)
# AVPN: security releases (11.12.2026). 1.26.12: awg-go, awg-windows, tun2socks. 1.27.5: the Xray core
# packages (awg-apple tribe.23, xray-bindings 1.4.0-tribe.2; libxray takes it with its next version). 1.26.0 / 1.27.4 stay
# exported to rebuild released packages (and tribe-xray-geo, whose Go only cuts data files).
foreach(_tribe_go_version 1.26.12 1.27.5)
    execute_process(
        COMMAND ${CONAN_COMMAND} export "${CMAKE_SOURCE_DIR}/recipes/go" --version ${_tribe_go_version}
        RESULT_VARIABLE _tribe_go_export_result
    )
    if(NOT _tribe_go_export_result EQUAL 0)
        message(FATAL_ERROR "conan export of recipes/go --version ${_tribe_go_version} failed: ${_tribe_go_export_result}")
    endif()
endforeach()
# AVPN (Tribe for Windows 7, deploy/win7): go-legacy-win7 toolchains that deploy/win7/conan/win7.profile
# puts in place of stock Go (1.26.0 / 1.26.12 -> 1.26.12-win7.1, 1.27.4 / 1.27.5 -> 1.27.5-win7.1). Exported only
# for that build; 1.26.11-win7.1 / 1.27.4-win7.1 stay in recipes/go/conandata.yml to rebuild older packages.
if(AVPN_WIN7)
    foreach(_avpn_win7_go 1.26.12-win7.1 1.27.5-win7.1)
        execute_process(
            COMMAND ${CONAN_COMMAND} export "${CMAKE_SOURCE_DIR}/recipes/go" --version ${_avpn_win7_go}
            RESULT_VARIABLE _avpn_win7_go_result
        )
        if(NOT _avpn_win7_go_result EQUAL 0)
            message(FATAL_ERROR "conan export of recipes/go --version ${_avpn_win7_go} failed: ${_avpn_win7_go_result}")
        endif()
    endforeach()
endif()

execute_process(
    COMMAND ${CONAN_COMMAND} remote add amnezia "https://artifactory.amnezia.org/artifactory/api/conan/client-prebuilts" --force
)
