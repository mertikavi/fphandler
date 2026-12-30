cmake_minimum_required(VERSION 3.20)
project(fphandler C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

enable_testing()

find_library(IOKIT_FRAMEWORK IOKit REQUIRED)
find_library(COREFOUNDATION_FRAMEWORK CoreFoundation REQUIRED)

set(OPENSSL_ROOT_DIR "/usr/local/opt/openssl@3")
# Static: root binaries must not load dylibs from user-writable Homebrew paths.
set(OPENSSL_USE_STATIC_LIBS TRUE)
find_package(OpenSSL REQUIRED)

add_library(fphandler_matcher STATIC
    src/matcher/sigfm.c
)
target_include_directories(fphandler_matcher PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(fphandler_matcher PUBLIC m)
target_compile_options(fphandler_matcher PRIVATE -O3 -mpopcnt -Wall -Wno-unused-parameter -Wno-sign-compare)

add_library(fphandler_hal STATIC
    src/hal/usb_probe.c
    src/hal/gxfp_spi_io.c
    src/hal/gx51_wb.c
    src/hal/gx51_factory.c
    src/hal/gx51_image.c
    src/hal/gx51_session.c
    src/storage/template_store.c
)
target_include_directories(fphandler_hal PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/kext/GoodixSPI
)
target_link_libraries(fphandler_hal PUBLIC
    fphandler_matcher
    OpenSSL::SSL
    OpenSSL::Crypto
    ${IOKIT_FRAMEWORK}
    ${COREFOUNDATION_FRAMEWORK}
)
target_compile_options(fphandler_hal PRIVATE -O2 -Wall -Wextra -Wno-deprecated-declarations)

add_executable(fphandler
    src/cli/main.c
)
target_link_libraries(fphandler PRIVATE
    fphandler_hal
    fphandler_ipc
)
target_compile_options(fphandler PRIVATE -O2 -Wall -Wextra)

add_executable(test_core
    tests/test_core.c
)
target_link_libraries(test_core PRIVATE
    fphandler_hal
)
target_compile_options(test_core PRIVATE -O2 -Wall -Wextra)
add_test(NAME fphandler_core COMMAND test_core)

add_library(fphandler_ipc STATIC src/ipc/fp_ipc.c)
target_include_directories(fphandler_ipc PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_options(fphandler_ipc PRIVATE -O2 -Wall -Wextra)

add_executable(fphandlerd src/daemon/main.c src/daemon/server.c)
target_link_libraries(fphandlerd PRIVATE fphandler_hal fphandler_ipc)
target_compile_options(fphandlerd PRIVATE -O2 -Wall -Wextra)

add_library(pam_fphandler MODULE src/pam/pam_fphandler.c)
set_target_properties(pam_fphandler PROPERTIES PREFIX "" SUFFIX ".so")
target_link_libraries(pam_fphandler PRIVATE fphandler_ipc pam)
target_compile_options(pam_fphandler PRIVATE -O2 -Wall -Wextra)

add_executable(test_daemon tests/test_daemon.c src/daemon/server.c)
target_link_libraries(test_daemon PRIVATE fphandler_hal fphandler_ipc)
target_compile_options(test_daemon PRIVATE -O2 -Wall -Wextra)
add_test(NAME fphandler_daemon COMMAND test_daemon)
set_tests_properties(fphandler_daemon PROPERTIES TIMEOUT 60)
