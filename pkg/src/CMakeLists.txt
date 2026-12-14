add_compile_options(-Werror)
# 保持 GCC 10.3 基线的编译参数不变，仅为新版编译器增加兼容豁免。
if (CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 11)
    add_compile_options(-Wno-format-security)
    add_compile_options(-Wno-maybe-uninitialized)
    add_compile_options(-Wno-stringop-overread)
    add_compile_options(-Wno-dangling-pointer)
endif ()
# enum-int-mismatch 仅对 C 有效，C++ 下会报 "not valid for C++"。
if (CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL 13)
    add_compile_options($<$<COMPILE_LANGUAGE:C>:-Wno-enum-int-mismatch>)
endif ()
add_compile_options(-Wno-psabi)
add_compile_options(-Wno-stringop-overflow)
add_compile_options(-Wno-array-bounds)

execute_process(
        COMMAND uname -m
        OUTPUT_VARIABLE OS_ARCH
        OUTPUT_STRIP_TRAILING_WHITESPACE
)
if (OS_ARCH STREQUAL "aarch64")
    # USE_H1620 already sets -mcpu=tsv110 (or armv8.2-a+crc+lse). A later
    # -march here would override that and drop TSV110-specific features.
    if (NOT USE_H1620)
        add_compile_options(-march=armv8.2-a+crc+lse)
    endif ()
    # SCN UB SIGBUS/ESB protection (dtc_shmem_scn_sigbus.c) is only compiled on
    # ARM64; the define is consumed under __aarch64__ and is a no-op elsewhere.
    add_compile_options(-DENABLE_ARM64_ESB)
endif()

include_directories(
    "${OGRACDB_SRC}/upgrade_check"
)

add_subdirectory(common)
add_subdirectory(driver)
add_subdirectory(kernel)
add_subdirectory(server)
add_subdirectory(rbp)
if(TARGET ogracd AND TARGET rbps)
    add_dependencies(ogracd rbps)
endif()
add_subdirectory(ogsql)
add_subdirectory(protocol)
add_subdirectory(rc)
add_subdirectory(mec)
add_subdirectory(tms)
add_subdirectory(utils)
add_subdirectory(cms)
add_subdirectory(cluster)
add_subdirectory(fdsa)
add_subdirectory(ogrst)
add_subdirectory(dbstool)

if(NOT USE_OSS_BUILD)
    add_subdirectory(ogbox)
endif()
