cmake_minimum_required(VERSION 3.20)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" FILESYSTEM_VERSION LIMIT_COUNT 1)
project(FilesystemNTFS VERSION ${FILESYSTEM_VERSION} LANGUAGES C CXX)
include(CTest)
include(FetchContent)
find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(Threads REQUIRED)
# Both direct CMake builds and the native installer compile source-owned NTFS
# codec objects. A release source tree may already contain the immutable helper
# revision. A fresh checkout retrieves that same revision into the build tree.
set(NTFS_HELPERS_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/vendor/ntfs-3g")
set(NTFS_HELPERS_REV "78414d93613532fd82f3a82aba5d4a1c32898781")
if(EXISTS "${NTFS_HELPERS_SOURCE}/SOURCE-REVISION")
  file(STRINGS "${NTFS_HELPERS_SOURCE}/SOURCE-REVISION" NTFS_ACTUAL_REV LIMIT_COUNT 1)
elseif(EXISTS "${NTFS_HELPERS_SOURCE}")
  message(FATAL_ERROR "Existing NTFS helper directory lacks verified source provenance")
else()
  FetchContent_Declare(ntfs_codec
    GIT_REPOSITORY https://github.com/tuxera/ntfs-3g.git
    GIT_TAG ${NTFS_HELPERS_REV}
    # The adapted build below owns the helper configuration and PIC flags.
    SOURCE_SUBDIR no-cmake-project)
  FetchContent_MakeAvailable(ntfs_codec)
  set(NTFS_HELPERS_SOURCE "${ntfs_codec_SOURCE_DIR}")
  find_package(Git REQUIRED)
  execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${NTFS_HELPERS_SOURCE}" rev-parse HEAD
    OUTPUT_VARIABLE NTFS_ACTUAL_REV OUTPUT_STRIP_TRAILING_WHITESPACE
    COMMAND_ERROR_IS_FATAL ANY)
endif()
if(NOT NTFS_ACTUAL_REV STREQUAL NTFS_HELPERS_REV)
  message(FATAL_ERROR "Incorrect pinned NTFS helper source revision")
endif()
set(NTFS3G_INCLUDE_DIR "${NTFS_HELPERS_SOURCE}/include")
set(NTFS_HELPERS_BUILD "${CMAKE_CURRENT_BINARY_DIR}/ntfs-helpers-pic")
execute_process(
  COMMAND /bin/sh "${CMAKE_CURRENT_SOURCE_DIR}/standalone/build_ntfs_codec.sh"
          "${NTFS_HELPERS_SOURCE}" "${NTFS_HELPERS_BUILD}" "${BUILD_TESTING}"
  RESULT_VARIABLE NTFS_HELPERS_RC
  OUTPUT_VARIABLE NTFS_HELPERS_OUTPUT
  ERROR_VARIABLE NTFS_HELPERS_ERRORS)
if(NOT NTFS_HELPERS_RC EQUAL 0)
  message(FATAL_ERROR "Pinned NTFS helper PIC build failed:\n${NTFS_HELPERS_OUTPUT}\n${NTFS_HELPERS_ERRORS}")
endif()
set(NTFS3G_LIBRARY "${NTFS_HELPERS_BUILD}/libntfs-3g/.libs/libntfs-3g.a")
if(BUILD_TESTING AND NOT EXISTS "${NTFS3G_LIBRARY}")
  message(FATAL_ERROR "Missing source-compiled position-independent NTFS helper archive")
endif()
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(INFILTRATR_COMMON_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(INFILTRATR_COMMON_BUILD_SHARED OFF CACHE BOOL "" FORCE)
FetchContent_Declare(infiltratr_common
 GIT_REPOSITORY https://github.com/Infiltrator-Projects/Libraries.git
 GIT_TAG 75a99474380a886ca7e8e29205d7e46ebd9f01d0)
FetchContent_MakeAvailable(infiltratr_common)
# Common is a link-time dependency; its development files must not be installed
# by this standalone filesystem package.
set_property(DIRECTORY "${infiltratr_common_SOURCE_DIR}" PROPERTY EXCLUDE_FROM_ALL TRUE)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/version.h" "#define LD_VERSION \"${PROJECT_VERSION}\"\n")
add_library(ntfs-formatter OBJECT formatter/mkntfs.c formatter/format_device.c
 formatter/boot.c formatter/attrdef.c formatter/sd.c)
target_include_directories(ntfs-formatter SYSTEM PRIVATE "${NTFS3G_INCLUDE_DIR}/ntfs-3g")
target_compile_definitions(ntfs-formatter PRIVATE
 _GNU_SOURCE _FILE_OFFSET_BITS=64 HAVE_STDDEF_H HAVE_SYS_TYPES_H HAVE_STDARG_H
 HAVE_TIME_H HAVE_SYS_STAT_H HAVE_STDIO_H HAVE_FFS)
target_compile_options(ntfs-formatter PRIVATE -Wall -Wextra -Werror -fvisibility=hidden)
# The imported on-disk structures use packed little-endian fields on x86-64.
set_source_files_properties(formatter/mkntfs.c formatter/sd.c PROPERTIES
 COMPILE_OPTIONS "-Wno-address-of-packed-member")
# Only the test oracle uses the hosted archive. Compile the pinned codec
# sources that service a Common V2 device without the host filesystem layer.
set(ntfs_codec_units acls attrib attrlist bitmap bootsect cache collate compress
    device dir ea index inode lcnalloc logfile mft misc mst object_id
    reparse runlist security unistr volume xattrs)
add_library(ntfs-media OBJECT)
foreach(unit IN LISTS ntfs_codec_units)
  target_sources(ntfs-media PRIVATE "${NTFS_HELPERS_SOURCE}/libntfs-3g/${unit}.c")
endforeach()
target_compile_definitions(ntfs-media PRIVATE HAVE_CONFIG_H)
foreach(t IN ITEMS ntfs-media ntfs-formatter)
  target_include_directories(${t} PRIVATE "${NTFS_HELPERS_BUILD}"
      "${NTFS3G_INCLUDE_DIR}/ntfs-3g" "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(${t} PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/module/codec_env.h"
    -ffunction-sections -fdata-sections -fvisibility=hidden -fno-lto
    -ffreestanding -fno-builtin -fno-stack-protector -fno-tree-loop-distribute-patterns -mno-red-zone -mgeneral-regs-only -fcf-protection=none -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
endforeach()
add_library(ntfs-driver SHARED
 native/ntfs_disk.c
 native/ntfs_ro_v2.c
 native/ntfs_common.c native/ntfs_catalog.c
 module/ntfs_v2_probe.c module/ntfs_v2_writer.c
 $<TARGET_OBJECTS:ntfs-formatter> $<TARGET_OBJECTS:ntfs-media>
 "${infiltratr_common_SOURCE_DIR}/src/arithmetic.c")
set_target_properties(ntfs-driver PROPERTIES PREFIX "" OUTPUT_NAME "NTFS" SUFFIX ".so")
target_compile_definitions(ntfs-driver PRIVATE IFS_NTFS_STANDALONE HAVE_TIME_H _GNU_SOURCE _FILE_OFFSET_BITS=64)
target_compile_options(ntfs-driver PRIVATE -Wall -Wextra -Wpedantic -Werror
 -ffunction-sections -fdata-sections -fvisibility=hidden)
target_include_directories(ntfs-driver SYSTEM PRIVATE "${NTFS3G_INCLUDE_DIR}")
target_link_options(ntfs-driver PRIVATE -Wl,-z,defs -Wl,--gc-sections
 "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/module/v2-only.map")
target_include_directories(ntfs-driver PRIVATE
 "${CMAKE_CURRENT_SOURCE_DIR}/native" "${CMAKE_CURRENT_SOURCE_DIR}/compat"
 "${CMAKE_CURRENT_SOURCE_DIR}/include" "${CMAKE_CURRENT_BINARY_DIR}"
 "${infiltratr_common_SOURCE_DIR}/include")
# One standalone Common V2 ELF. Boot supplies a read-only host at run time.
target_sources(ntfs-driver PRIVATE module/standalone.c)
set_source_files_properties(module/standalone.c PROPERTIES COMPILE_OPTIONS "-fno-lto")
set_target_properties(ntfs-driver PROPERTIES NO_SONAME TRUE)
target_include_directories(ntfs-driver PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
target_compile_options(ntfs-driver PRIVATE -ffunction-sections -fdata-sections -fvisibility=hidden
  -ffreestanding -fno-builtin -fno-stack-protector -fno-tree-loop-distribute-patterns -mno-red-zone -mgeneral-regs-only -fcf-protection=none -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
# GCC training and sanitizer runs use compiler instrumentation. Never install
# those temporary objects. The final profile-use build must pass the ELF audit.
if("${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_RELEASE} ${CMAKE_SHARED_LINKER_FLAGS}" MATCHES "-f(profile-generate|sanitize)")
  set(IFS_TEST_INSTRUMENTED TRUE)
  target_link_options(ntfs-driver PRIVATE -Wl,-Bsymbolic)
  install(CODE [[message(FATAL_ERROR "Instrumented test output cannot be installed")]])
else()
  target_link_options(ntfs-driver PRIVATE
    -ffreestanding -fno-builtin -fno-stack-protector -fno-tree-loop-distribute-patterns -mno-red-zone -mgeneral-regs-only -fcf-protection=none -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
    -nostdlib -Wl,-Bsymbolic,-z,defs,-z,noexecstack,-z,relro,-z,now,-z,nopack-relative-relocs,-z,max-page-size=4096 -Wl,--gc-sections)
  add_custom_command(TARGET ntfs-driver POST_BUILD
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/check-single-driver.sh" "$<TARGET_FILE:ntfs-driver>"
    VERBATIM)
endif()

if(BUILD_TESTING)
 # Historical native worker, Defragmenter adapter and fixture API are
 # retained for regression only; none is linked into shipped NTFS.so.
 add_library(ntfs-legacy-test-support SHARED
  native/ntfs_disk.c
  native/ntfs_common.c native/ntfs_catalog.c
  native/ntfs_plan.c native/ntfs_plan_db.cpp native/ntfs_transaction.c
  native/ntfs_worker.c compat/legacy_services.c compat/runtime_alloc.c
  module/ntfs_module.c fixtures/ntfs_codec.c module/ntfs_fixture_bridge.c)
 set_source_files_properties(native/ntfs_worker.c
  PROPERTIES COMPILE_DEFINITIONS "main=ifs_ntfs_worker_main")
 set_source_files_properties(fixtures/ntfs_codec.c
  PROPERTIES COMPILE_DEFINITIONS "ldtm_raw_ntfs=ifs_ntfs_raw_fixture")
 target_compile_definitions(ntfs-legacy-test-support PRIVATE _GNU_SOURCE _FILE_OFFSET_BITS=64)
 target_include_directories(ntfs-legacy-test-support PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/native" "${CMAKE_CURRENT_SOURCE_DIR}/compat"
  "${CMAKE_CURRENT_SOURCE_DIR}/include" "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/include"
  "${CMAKE_CURRENT_BINARY_DIR}" "${infiltratr_common_SOURCE_DIR}/include")
 target_link_libraries(ntfs-legacy-test-support PRIVATE ntfs-driver
  InfiltratrCommon::Common OpenSSL::Crypto SQLite::SQLite3 Threads::Threads
  "${NTFS3G_LIBRARY}")
endif()

if(BUILD_TESTING)
 # Qualify V2 directly against bounded host I/O, without publishing a
 # probe-only binary as a fully functional NTFS filesystem.
 add_executable(ntfs-v2-probe-test
   tests/test_ntfs_v2_probe.c)
 target_link_libraries(ntfs-v2-probe-test PRIVATE
   ntfs-driver ntfs-legacy-test-support InfiltratrCommon::Common)
 target_include_directories(ntfs-v2-probe-test PRIVATE
   "${CMAKE_CURRENT_SOURCE_DIR}/native")
 target_include_directories(ntfs-v2-probe-test PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
 target_compile_options(ntfs-v2-probe-test PRIVATE
   -Wall -Wextra -Wpedantic -Werror)
 add_test(NAME ntfs-native-v2-probe COMMAND ntfs-v2-probe-test)
 add_executable(ntfs-v2-format-test tests/test_ntfs_v2_format.c)
 target_compile_definitions(ntfs-v2-format-test PRIVATE _GNU_SOURCE _FILE_OFFSET_BITS=64)
 target_compile_options(ntfs-v2-format-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
 target_include_directories(ntfs-v2-format-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/native")
 target_link_libraries(ntfs-v2-format-test PRIVATE ntfs-driver ntfs-legacy-test-support InfiltratrCommon::Common SQLite::SQLite3 OpenSSL::Crypto)
 # The disposable media seeder is compiled from the source-embedded NTFS
 # helpers. No distribution NTFS filesystem utility is needed by CTest.
 add_executable(ntfs-native-seed-media tests/native_seed_media.c)
 target_compile_definitions(ntfs-native-seed-media PRIVATE HAVE_TIME_H)
 target_include_directories(ntfs-native-seed-media SYSTEM PRIVATE "${NTFS3G_INCLUDE_DIR}")
 target_compile_options(ntfs-native-seed-media PRIVATE -Wall -Wextra -Werror)
 target_link_libraries(ntfs-native-seed-media PRIVATE "${NTFS3G_LIBRARY}" Threads::Threads)
 add_test(NAME ntfs-native-v2-format
  COMMAND /bin/sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_ntfs_format.sh"
    "$<TARGET_FILE:ntfs-v2-format-test>" "$<TARGET_FILE:ntfs-native-seed-media>")
 add_test(NAME ntfs-native-v2-format-1024
  COMMAND /bin/sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_ntfs_4kn.sh"
    "$<TARGET_FILE:ntfs-v2-format-test>" 1024)
 add_test(NAME ntfs-native-v2-format-2048
  COMMAND /bin/sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_ntfs_4kn.sh"
    "$<TARGET_FILE:ntfs-v2-format-test>" 2048)
 add_test(NAME ntfs-native-v2-format-4kn
  COMMAND /bin/sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_ntfs_4kn.sh"
    "$<TARGET_FILE:ntfs-v2-format-test>" 4096)
 # Test relocation bounds and recovery failures on a temporary regular file.
 # Only the workspace code is linked; target access is supplied by the fixture.
 add_executable(ntfs-workspace-safety-test tests/test_ntfs_workspace_safety.c native/ntfs_plan.c)
 target_compile_definitions(ntfs-workspace-safety-test PRIVATE _GNU_SOURCE _FILE_OFFSET_BITS=64)
 target_compile_options(ntfs-workspace-safety-test PRIVATE -Wall -Wextra -Wpedantic -Werror
   -ffunction-sections -fdata-sections)
 target_link_options(ntfs-workspace-safety-test PRIVATE -Wl,--gc-sections)
 target_include_directories(ntfs-workspace-safety-test PRIVATE
   "${CMAKE_CURRENT_SOURCE_DIR}/native" "${CMAKE_CURRENT_SOURCE_DIR}/compat"
   "${CMAKE_CURRENT_SOURCE_DIR}/include")
 target_link_libraries(ntfs-workspace-safety-test PRIVATE InfiltratrCommon::Common
   SQLite::SQLite3 OpenSSL::Crypto)
 add_test(NAME ntfs-workspace-safety COMMAND ntfs-workspace-safety-test)
 add_executable(ntfs-stream-index-test tests/test_ntfs_stream_index.c)
 target_include_directories(ntfs-stream-index-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/native" "${infiltratr_common_SOURCE_DIR}/include")
 target_link_libraries(ntfs-stream-index-test PRIVATE ntfs-legacy-test-support SQLite::SQLite3)
 add_test(NAME ntfs-native-stream-index COMMAND ntfs-stream-index-test)

 add_executable(ntfs-v2-namespace-test tests/test_ntfs_v2_namespace.c)
 target_compile_definitions(ntfs-v2-namespace-test PRIVATE _GNU_SOURCE _FILE_OFFSET_BITS=64)
 target_compile_options(ntfs-v2-namespace-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
 target_include_directories(ntfs-v2-namespace-test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  "${infiltratr_common_SOURCE_DIR}/include")
 target_link_libraries(ntfs-v2-namespace-test PRIVATE ntfs-driver InfiltratrCommon::Common ${CMAKE_DL_LIBS})
 add_test(NAME ntfs-v2-real-media-namespace
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/ntfs-v2-namespace.sh"
   "$<TARGET_FILE:ntfs-v2-namespace-test>" "$<TARGET_FILE:ntfs-native-seed-media>" "$<TARGET_FILE:ntfs-v2-format-test>")
 add_executable(ntfs-disk-media tests/test_disk_media.c)
 target_compile_options(ntfs-disk-media PRIVATE -Wall -Wextra -Wpedantic -Werror)
 target_include_directories(ntfs-disk-media PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
 target_link_libraries(ntfs-disk-media PRIVATE ${CMAKE_DL_LIBS})
 add_test(NAME ntfs-native-disk-sectors
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/disk-media.sh"
    "$<TARGET_FILE:ntfs-disk-media>" "$<TARGET_FILE:ntfs-v2-namespace-test>" "$<TARGET_FILE:ntfs-driver>"
    "$<TARGET_FILE:ntfs-v2-format-test>" "$<TARGET_FILE:ntfs-native-seed-media>")
 add_test(NAME ntfs-production-v2-only
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_production_v2.sh"
    "$<TARGET_FILE:ntfs-driver>")
 # Native installation trains the production V2 reader in memory. Keep
 # formatting, media mutation and recovery regressions in full CI testing.
 set_tests_properties(ntfs-native-v2-probe ntfs-production-v2-only
   PROPERTIES LABELS "install-smoke" TIMEOUT 30)

 # Validate the native FILE attribute decoder shared by the hosted and
 # freestanding Common V2 provider. The real-image V2 test above stays
 # mandatory and cannot be replaced by this corruption micro-regression.
 add_executable(ntfs-v2-duplicate-attribute-test
   tests/test_ntfs_duplicate_attribute.c native/ntfs_disk.c)
 target_include_directories(ntfs-v2-duplicate-attribute-test PRIVATE
   "${CMAKE_CURRENT_SOURCE_DIR}/native"
   "${infiltratr_common_SOURCE_DIR}/include")
 target_compile_options(ntfs-v2-duplicate-attribute-test PRIVATE
   -Wall -Wextra -Wpedantic -Werror)
 add_test(NAME ntfs-v2-duplicate-attribute-rejection
   COMMAND ntfs-v2-duplicate-attribute-test)

 add_executable(ntfs-journal-test tests/test_ntfs_journal.c)
 target_include_directories(ntfs-journal-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/native")
 target_link_libraries(ntfs-journal-test PRIVATE ntfs-legacy-test-support)
 add_test(NAME ntfs-journal-argument-validation COMMAND ntfs-journal-test)

endif()
install(TARGETS ntfs-driver LIBRARY DESTINATION /System/Filesystems)
# Runtime documentation: ship one PDF with this independent shared object.
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/docs/NTFS.pdf"
        DESTINATION /System/Resources/Documentation RENAME Filesystem-NTFS.pdf)
