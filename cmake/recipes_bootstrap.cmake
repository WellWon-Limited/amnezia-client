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
# AVPN: amnezia-xray-core v1.261101.0 (awg-apple tribe.12+, xray-bindings 1.4.0-tribe.1/.2,
# libxray 1.0.3-tribe.2 to 1.0.3-tribe.4, tribe-xray-geo) declares `go 1.27`.
execute_process(
    COMMAND ${CONAN_COMMAND} export "${CMAKE_SOURCE_DIR}/recipes/go" --version 1.27.4
)
# AVPN (Tribe for Windows 7, deploy/win7): go-legacy-win7 toolchains that deploy/win7/conan/win7.profile
# puts in place of go/1.26.0 and go/1.27.4. Exported only for that build.
if(AVPN_WIN7)
    foreach(_avpn_win7_go 1.26.11-win7.1 1.27.4-win7.1)
        execute_process(
            COMMAND ${CONAN_COMMAND} export "${CMAKE_SOURCE_DIR}/recipes/go" --version ${_avpn_win7_go}
        )
    endforeach()
endif()

execute_process(
    COMMAND ${CONAN_COMMAND} remote add amnezia "https://artifactory.amnezia.org/artifactory/api/conan/client-prebuilts" --force
)
