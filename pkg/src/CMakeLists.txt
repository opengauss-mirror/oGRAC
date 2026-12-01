add_compile_options(-Werror)
# Ubuntu gcc 默认开启 -Wformat-security（RHEL/openEuler 默认不开），
# OG_THROW_ERROR 等宏会触发 "format not a string literal" 告警，
# 叠加 -Werror 后编译失败；此处按本文件既有惯例关闭该告警，其他平台无影响。
add_compile_options(-Wno-format-security)
# gcc13+ 新增 -Wenum-int-mismatch 默认告警（RHEL/openEuler 的 gcc7/10 无此检查），
# ogconn/cs 系列头文件 int 声明与 status_t(enum) 定义不一致会报错，此处关闭。
# 该选项仅对 C 有效（C++ 下 gcc 会报"not valid for C++"），故限定 C 语言。
add_compile_options($<$<COMPILE_LANGUAGE:C>:-Wno-enum-int-mismatch>)
# 以下告警在 Release(-O2) 优化下才触发，gcc11~13 逐步增强：
# maybe-uninitialized(变量或未初始化)、stringop-overread(内联后误报读越界)、
# dangling-pointer(局部变量地址存入结构体)。oe 的 gcc10.3 不产生或不拦截，
# 此处关闭，对其他平台无影响。
add_compile_options(-Wno-maybe-uninitialized)
add_compile_options(-Wno-stringop-overread)
add_compile_options(-Wno-dangling-pointer)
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
