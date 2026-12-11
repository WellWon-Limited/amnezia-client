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
# packages (awg-apple tribe.23, xray-bindings 1.4.0-tribe.2, libxray 1.0.3-tribe.4). 1.26.0 / 1.27.4 stay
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

execute_process(
    COMMAND ${CONAN_COMMAND} remote add amnezia "https://artifactory.amnezia.org/artifactory/api/conan/client-prebuilts" --force
)
