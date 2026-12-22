cmake_minimum_required(VERSION 3.12.1)

set(VERSION_SRC ${CMAKE_CURRENT_SOURCE_DIR}/src/version/og_version.c)
set(DRIVER_VERSION_SRC ${CMAKE_CURRENT_SOURCE_DIR}/src/version/client_version.c)
set(OGSQL_VERSION_SRC ${CMAKE_CURRENT_SOURCE_DIR}/src/version/ogsql_version.c)

link_directories(${OGRACDB_LIB} ${OGRACDB_LIBRARY} ${OPENSSL_LIB_PATH} ${PCRE_LIB_PATH} ${Z_LIB_PATH}
        ${ODBC_LIB_PATH} ${VPP_LIB_PATH} ${KMC_LIB_PATH} ${ZSTD_LIB_PATH} ${AES_LIB_PATH}
        ${UUID_LIB_PATH})

set(OGRACDB_TAG "oGRACd_${COMMIT_ID}")
set(EXECUTABLE_OUTPUT_PATH ${OGRACDB_BIN})
set(LIBRARY_OUTPUT_PATH ${OGRACDB_LIB})

# Keep scripts in the same output directory as the compiled server tools.
# An always-run target also refreshes incremental builds after script edits.
add_custom_target(dual_ctl ALL
    COMMAND ${CMAKE_COMMAND} -E make_directory "${OGRACDB_BIN}"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_CURRENT_SOURCE_DIR}/deploy/action/dual_cluster/dual_ctl"
        "${OGRACDB_BIN}/dual_ctl"
    VERBATIM
)
if(UNIX)
    add_custom_command(TARGET dual_ctl POST_BUILD
        COMMAND chmod 500 "${OGRACDB_BIN}/dual_ctl"
        VERBATIM
    )
endif()

MESSAGE(STATUS ${DD_OG_LIB_VERSION})
MESSAGE(STATUS ${DD_CT_LIB_VER_APINAME})

set(ADMIN_SCRIPT_SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/admin/scripts")
file(GLOB_RECURSE ADMIN_SCRIPT_FILES
    LIST_DIRECTORIES false
    RELATIVE "${ADMIN_SCRIPT_SRC_DIR}"
    "${ADMIN_SCRIPT_SRC_DIR}/*"
)

foreach(DIALECT_SCRIPT_DIR IN ITEMS dialect_b_scripts dialect_c_scripts)
    foreach(ADMIN_SCRIPT_FILE IN LISTS ADMIN_SCRIPT_FILES)
        set(SRC_FILE "${ADMIN_SCRIPT_SRC_DIR}/${ADMIN_SCRIPT_FILE}")
        set(DST_FILE "${CMAKE_CURRENT_SOURCE_DIR}/admin/${DIALECT_SCRIPT_DIR}/${ADMIN_SCRIPT_FILE}")
        if(NOT EXISTS "${DST_FILE}")
            get_filename_component(DST_DIR "${DST_FILE}" DIRECTORY)
            file(MAKE_DIRECTORY "${DST_DIR}")
            file(COPY "${SRC_FILE}" DESTINATION "${DST_DIR}")
        endif()
    endforeach()
endforeach()

if (UNIX)
    add_compile_definitions(WSEC_COMPILE_CAC_OPENSSL)
    add_compile_definitions(WSEC_USE_OPENSSL_110)
    add_compile_definitions(WSEC_AES_GCM_SUPPORT)
    add_compile_definitions(WSEC_ERR_CODE_BASE=0x10000000)
    add_compile_definitions(WSEC_DEBUG)
    add_compile_definitions(WSEC_TRACE_MEMORY)
    add_compile_definitions(WSEC_COMPILE_MIP_OTHER)
endif ()

# add subdir
add_subdirectory(src)
if(TARGET ogracd)
    add_dependencies(ogracd dual_ctl)
endif()
if(NOT USE_OSS_BUILD)
   add_subdirectory(test)
endif()