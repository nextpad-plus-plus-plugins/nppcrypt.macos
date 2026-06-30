cmake_minimum_required(VERSION 3.20)
project(nppcrypt VERSION 1.0.0 LANGUAGES C CXX OBJCXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_OBJCXX_STANDARD 17)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_OSX_DEPLOYMENT_TARGET "11.0")
set(CMAKE_OSX_ARCHITECTURES "arm64;x86_64")

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

set(NPP_MACOS_DIR      "${CMAKE_SOURCE_DIR}/../../notepad-plus-plus-macos")
set(NPP_WIN_DIR        "${CMAKE_SOURCE_DIR}/../../notepad-plus-plus")
set(SCINTILLA_INCLUDE  "${NPP_WIN_DIR}/scintilla/include")
set(NPP_PLUGIN_INCLUDE "${NPP_MACOS_DIR}/src")
set(SRC                "${CMAKE_SOURCE_DIR}/src")

# ════════════════════════════════════════════════════════════════════════════
#  Crypto++ 8.1  — bundled, built as a universal STATIC library (no ARC).
#  Glob every .cpp then drop the test / bench / CLI driver units that pull in
#  a main()/validation harness we don't want in the plugin.
# ════════════════════════════════════════════════════════════════════════════
file(GLOB CRYPTOPP_SRC "${SRC}/cryptopp/*.cpp")
set(CRYPTOPP_EXCLUDE
    test.cpp bench1.cpp bench2.cpp bench3.cpp datatest.cpp
    regtest1.cpp regtest2.cpp regtest3.cpp regtest4.cpp
    fipstest.cpp fipsalgt.cpp pch.cpp adhoc.cpp dlltest.cpp cryptlib_bds.cpp
    validat0.cpp validat1.cpp validat2.cpp validat3.cpp validat4.cpp
    validat5.cpp validat6.cpp validat7.cpp validat8.cpp validat9.cpp validat10.cpp)
foreach(f ${CRYPTOPP_EXCLUDE})
    list(REMOVE_ITEM CRYPTOPP_SRC "${SRC}/cryptopp/${f}")
endforeach()

add_library(cryptopp STATIC ${CRYPTOPP_SRC})
target_include_directories(cryptopp PUBLIC "${SRC}/cryptopp")
# Disable the assembly/intrinsics auto-detection mess for a clean universal build;
# the C++ fallbacks keep the byte-output identical to the Windows plugin.
target_compile_definitions(cryptopp PRIVATE
    CRYPTOPP_DISABLE_ASM=1
    CRYPTOPP_ENABLE_NAMESPACE_WEAK=1
    NDEBUG)
target_compile_options(cryptopp PRIVATE -w -fvisibility=hidden -O2)

# ════════════════════════════════════════════════════════════════════════════
#  Bundled support libs: scrypt (C), bcrypt (C++), keccak (C++), tinyxml2 (C++)
#  SSE2 scrypt units are #ifdef-guarded on CPUSUPPORT_X86_SSE2 so they compile
#  empty on arm64 and active on x86_64 — no per-arch surgery required.
# ════════════════════════════════════════════════════════════════════════════
file(GLOB SCRYPT_SRC   "${SRC}/scrypt/*.c")
file(GLOB BCRYPT_SRC   "${SRC}/bcrypt/*.cpp")
file(GLOB KECCAK_SRC   "${SRC}/keccak/*.cpp")
file(GLOB TINYXML2_SRC "${SRC}/tinyxml2/*.cpp")

add_library(nppcrypt_deps STATIC ${SCRYPT_SRC} ${BCRYPT_SRC} ${KECCAK_SRC} ${TINYXML2_SRC})
target_include_directories(nppcrypt_deps PUBLIC "${SRC}")
target_compile_options(nppcrypt_deps PRIVATE -w -fvisibility=hidden -O2)

# ════════════════════════════════════════════════════════════════════════════
#  Plugin dylib
#   - vendored crypto core (plain C++): crypt / crypt_help / cryptheader /
#     exception / preferences_mac  — reused verbatim for format compatibility
#   - macOS glue (ObjC++ / ARC): nppcrypt.mm (+ included nppcrypt_dialogs.mm),
#     help_mac.mm
# ════════════════════════════════════════════════════════════════════════════
add_library(nppcrypt SHARED
    ${SRC}/nppcrypt.mm
    ${SRC}/help_mac.mm
    ${SRC}/crypt.cpp
    ${SRC}/crypt_help.cpp
    ${SRC}/cryptheader.cpp
    ${SRC}/exception.cpp
    ${SRC}/preferences_mac.cpp
)
target_include_directories(nppcrypt PRIVATE
    ${NPP_PLUGIN_INCLUDE}
    ${SCINTILLA_INCLUDE}
    ${SRC}
    "${SRC}/cryptopp")

target_link_libraries(nppcrypt PRIVATE
    nppcrypt_deps
    cryptopp
    "-framework Cocoa")

target_compile_options(nppcrypt PRIVATE
    -Wall -Wno-unused-parameter -fvisibility=hidden
    $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>)

# dylib MUST be named nppcrypt.dylib (folder base name) — see PORTING_PLAYBOOK step 6.
set_target_properties(nppcrypt PROPERTIES PREFIX "" OUTPUT_NAME "nppcrypt" SUFFIX ".dylib")
target_link_options(nppcrypt PRIVATE "-Wl,-current_version,${PROJECT_VERSION}")

set(PLUGIN_INSTALL_DIR "$ENV{HOME}/Library/Application Support/Nextpad++/plugins/nppcrypt")
install(TARGETS nppcrypt DESTINATION "${PLUGIN_INSTALL_DIR}")
