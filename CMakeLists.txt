cmake_minimum_required(VERSION 3.12)
project(netos
        DESCRIPTION "A Netos implementation"
        LANGUAGES C
        VERSION 0.8.0)

enable_testing()

find_program(CARGO_EXECUTABLE cargo REQUIRED)

set(CMAKE_FIND_LIBRARY_SUFFIXES ".a")
set(LINK_SEARCH_START_STATIC ON)
set(LINK_SEARCH_END_STATIC ON)

#set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static -static-libgcc")

if(COMPILER_CLANG)
    set(CMAKE_C_COMPILER "clang")
elseif(COMPILER_GCC)
    set(CMAKE_C_COMPILER "gcc")
elseif(COMPILER_ARM)
    set(CMAKE_C_COMPILER "aarch64-linux-gnu-gcc")
endif()

set(CMAKE_C_FLAGS "-Wall -Werror -Werror=format -Wextra -Wno-unused-parameter -Os")
#set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wconversion -Wsign-conversion") # implicit conversion
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wcast-qual") # casting qualifiers
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wstrict-prototypes -Wold-style-definition") # prototypes
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wshadow -Wundef -Wformat=2 -Wnull-dereference") # format checks
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wimplicit-fallthrough") # missing break in switch

if(COMPILER_GCC)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wlogical-op -Wduplicated-cond -Wduplicated-branches") # missing break in switch
    #set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fanalyzer") # path sensitive static analysis
endif()

if(DEBUG)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -g -ggdb")
else() # production build options
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -DNDEBUG")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fstack-protector-strong -fstack-clash-protection")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -D_FORTIFY_SOURCE=3 -fPIE")
endif()

if(STATIC_BUILD)
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static")
elseif(DEBUG)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address -fsanitize=bounds")
endif()


SET(PROTOCOL_SRC
    ./protocols/eth.c
    ./protocols/arp_parse.c
    ./protocols/vlan.c
    ./protocols/macsec_parse.c
    ./protocols/ipv4_parse.c
    ./protocols/ipv6_parse.c
    ./protocols/tcp_parse.c
    ./protocols/udp_parse.c
    ./protocols/checksum.c
    ./protocols/checksum_l4.c
    ./protocols/icmp_parse.c
    ./protocols/icmp6_parse.c
    ./protocols/mka_parse.c
    ./protocols/mqtt_parse.c
    ./protocols/dhcp_parse.c
    ./protocols/dns_parse.c
    ./protocols/ieee_8021qbb_parse.c
    ./protocols/ripng_parse.c
    ./protocols/lldp_parse.c
    ./protocols/tftp_parse.c
    ./protocols/ntp_parse.c
    ./common/fnv_hash.c)

SET(SWITCHING_SRC
    ./switching/atu.c
    ./switching/vlan_conv.c)

SET(PLATFORM_SRC
    ./platform/lib/raw_socket.c
    ./platform/lib/net_ioctl.c
    ./platform/lib/pthread_intf.c
    ./platform/lib/cpu_affinity.c
    ./platform/lib/mmap_intf.c
    ./platform/gcd/gcd.c
    ./platform/lib/pcap_intf.c
    ./platform/lib/pcapng.c
    ./platform/lib/virt_intf.c
    ./platform/lib/unix_intf.c
    ./platform/lib/unix_util.c
    ./platform/lib/backtrace.c
    ./common/hash_tables.c
    ./common/pkt_buffer.c
    ./common/buffer_pool.c
    ./common/list.c
    ./common/queue.c
    ./common/ring.c
    ./common/common.c
    ./common/mem_ops.c
    ./logging/netos_log.c)

set(CRYPTO_SRC
    ./crypto/crypto_intf.c
    ./crypto/lms.c
    ./crypto/crypto_rng.c
    ./crypto/crypto_rng_linux.c)

if(WITH_WOLFSSL)
    set(CRYPTO_SRC
        ${CRYPTO_SRC}
        ./crypto/crypto_wolfssl_intf.c)
    set(CRYPTO_LINKER_FLAGS "wolfssl")
endif()

SET(EVENT_SRC
    ./events/event_mgr.c
    ./events/event_buffer.c)

SET(LIB_SRC
    ${PROTOCOL_SRC}
    ${SWITCHING_SRC}
    ${PLATFORM_SRC}
    ${EVENT_SRC})

SET(NETOS_SRC
    ./core/main.c
    ./core/packet_parser.c
    ./core/netos_config.c
    ./core/rules_config.c
    ./core/ctrl_intf.c
    ./protocols/arp.c
    ./protocols/macsec.c
    ./protocols/icmp.c
    ./protocols/icmp6.c
    ./protocols/ip.c
    ./protocols/mka.c
    ./protocols/ripng.c
    ./protocols/lldp.c
    ./protocols/udp.c
    ./protocols/mqtt.c
    ./protocols/tcp.c
    ./protocols/ndp.c
    ./protocols/tftp.c
    ./egress/egress_controller.c
    ./egress/egress_sp.c
    ./egress/egress_rr.c
    ./egress/egress_pfifo.c
    ./egress/egress_bfifo.c
    ./egress/egress_sfq.c
    ./egress/egress_drr.c
    ./egress/egress_pfifo_fast.c
    ./statistics/statistics.c)

set(TOOL_PGEN_SRC
    ./tools/pgen/pgen.c
    ./tools/pgen/pgen_arp_ops.c)

set(TOOL_NETCTL_SRC
    ./tools/netctl/netctl.c)

set(TOOL_PQC_SRC
    ./tools/pqc/pqc_sign_verify.c)

set(TEST_PCAPNG
    ./tests/test_pcapng.c)

include_directories(
                ./protocols/
                ./common/
                ./platform/lib/
                ./platform/gcd/
                ./logging/
                ./events/
                ./egress/
                ./statistics/
                ./core/
                ./switching/
                ./crypto/
                ./intf/
                /usr/include/libxml2/
                ./tools/pgen/)

add_library(netos STATIC ${LIB_SRC})

set(TEST_DLL_SRC
    ./tests/test_dll.c)

set(TEST_QUEUE_SRC
    ./tests/test_queue.c)

set(TEST_HASH_TABLE_SRC
    ./tests/test_hash_table.c)

set(TEST_LMS_SRC
    ./tests/test_lms.c)

set(TEST_MKA_SRC
    ./tests/test_mka.c)

add_executable(netos_test_dll ${TEST_DLL_SRC})
target_link_libraries(netos_test_dll PRIVATE netos)

add_test(NAME dll COMMAND netos_test_dll)
set_tests_properties(dll PROPERTIES TIMEOUT 10)

add_executable(netos_test_queue ${TEST_QUEUE_SRC})
target_link_libraries(netos_test_queue PRIVATE netos)

add_test(NAME queue COMMAND netos_test_queue)
set_tests_properties(queue PROPERTIES TIMEOUT 10)

add_executable(netos_test_hash_table ${TEST_HASH_TABLE_SRC})
target_link_libraries(netos_test_hash_table PRIVATE netos)

add_executable(netos_test_lms ${TEST_LMS_SRC})
target_link_libraries(netos_test_lms PRIVATE netos_crypto wolfssl m netos)

add_executable(netos_test_mka ${TEST_MKA_SRC})
target_link_libraries(netos_test_mka PRIVATE netos_crypto wolfssl m netos)

add_test(NAME hash_table COMMAND netos_test_hash_table)
set_tests_properties(hash_table PROPERTIES TIMEOUT 10)

add_test(NAME pcapng COMMAND netos_pcapng_test ${CMAKE_SOURCE_DIR}/tests/fixtures/test_no_options.pcapng)
set_tests_properties(pcapng PROPERTIES TIMEOUT 10)

add_test(NAME lms_test_vectors COMMAND netos_test_lms -o 3 -t 7 -q 0)
set_tests_properties(lms_test_vectors PROPERTIES TIMEOUT 30)

add_test(NAME mka_test COMMAND netos_test_mka)
set_tests_properties(mka_test PROPERTIES TIMEOUT 10)

add_library(netos_crypto STATIC ${CRYPTO_SRC})

add_executable(netos_pgen ${TOOL_PGEN_SRC})
target_link_libraries(netos_pgen PRIVATE netos netos_crypto ${CRYPTO_LINKER_FLAGS} readline tinfo ncurses pthread m)

add_executable(netctl ${TOOL_NETCTL_SRC})
target_link_libraries(netctl PRIVATE netos netos_crypto ${CRYPTO_LINKER_FLAGS} readline tinfo ncurses pthread m)

add_executable(lms_sign_verify ${TOOL_PQC_SRC})
target_link_libraries(lms_sign_verify PRIVATE netos_crypto netos ${CRYPTO_LINKER_FLAGS} readline tinfo ncurses pthread m)

add_executable(netosd ${NETOS_SRC})

add_executable(netos_pcapng_test ${TEST_PCAPNG})
target_link_libraries(netos_pcapng_test PRIVATE netos)

if(COMPILER_ARM)
    target_link_directories(netosd PRIVATE /usr/lib/aarch64-linux-gnu/)
endif()

if(STATIC_BUILD)
    target_link_libraries(netosd PRIVATE netos_crypto ${CRYPTO_LINKER_FLAGS} netos xml2 icui18n icuuc icudata z lzma m pthread stdc++ dl m)
else()
    target_link_libraries(netosd PRIVATE netos netos_crypto ${CRYPTO_LINKER_FLAGS} xml2 m z lzma icuuc m)
endif()

add_custom_target(pcapng_rust ALL
    COMMAND ${CARGO_EXECUTABLE} build --manifest-path ${CMAKE_SOURCE_DIR}/rust/pcapng/Cargo.toml
    COMMENT "Building Rust pcapng library")

add_custom_target(protocols_rust ALL
    COMMAND ${CARGO_EXECUTABLE} build --manifest-path ${CMAKE_SOURCE_DIR}/rust/protocols/Cargo.toml
    COMMENT "Build Rust Network Protocols library")

add_custom_target(pktdump_rust ALL
    COMMAND ${CARGO_EXECUTABLE} build --manifest-path ${CMAKE_SOURCE_DIR}/rust/pktdump/Cargo.toml
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
    ${CMAKE_SOURCE_DIR}/rust/pktdump/target/debug/pktdump
    ${CMAKE_BINARY_DIR}/
    COMMENT "Build Rust Packet dump tool")

add_custom_target(linux_abs ALL
    COMMAND ${CARGO_EXECUTABLE} build --manifest-path ${CMAKE_SOURCE_DIR}/rust/linux_abs/Cargo.toml
    COMMENT "Build Rust Linux abstraction")

add_custom_target(lms_rust ALL
    COMMAND ${CARGO_EXECUTABLE} build --manifest-path ${CMAKE_SOURCE_DIR}/rust/lms/Cargo.toml
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
    ${CMAKE_SOURCE_DIR}/rust/lms/target/debug/lms_rust
    ${CMAKE_BINARY_DIR}/
    COMMENT "Build Rust based LMS tooling")

add_custom_target(nwos_rust ALL
    COMMAND ${CARGO_EXECUTABLE} build --manifest-path ${CMAKE_SOURCE_DIR}/rust/nwos/Cargo.toml
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
    ${CMAKE_SOURCE_DIR}/rust/nwos/target/debug/nwos
    ${CMAKE_BINARY_DIR}/
    COMMENT "Build Rust based nwos")

set_property(DIRECTORY APPEND PROPERTY ADDITIONAL_CLEAN_FILES
    ${CMAKE_SOURCE_DIR}/rust/pcapng/target
    ${CMAKE_SOURCE_DIR}/rust/protocols/target
    ${CMAKE_SOURCE_DIR}/rust/pktdump/target
    ${CMAKE_SOURCE_DIR}/rust/linux_abs/target
    ${CMAKE_SOURCE_DIR}/rust/lms/target
    ${CMAKE_SOURCE_DIR}/rust/nwos/target)

#add_test(NAME pcapng_rust_test
#    COMMAND ${CARGO_EXECUTABLE} test --manifest-path ../rust/pcapng/Cargo.toml)

#add_test(NAME dummy_iface_setup
#    COMMAND python3 ${CMAKE_SOURCE_DIR}/scripts/gen_interfaces.py create dummy 1)
#set_tests_properties(dummy_iface_setup PROPERTIES FIXTURES_SETUP dummy_iface)

#add_test(NAME dummy_iface_cleanup
#    COMMAND python3 ${CMAKE_SOURCE_DIR}/scripts/gen_interfaces.py delete dummy 1)
#set_tests_properties(dummy_iface_cleanup PROPERTIES FIXTURES_CLEANUP dummy_iface)

# Fails in CI because of rust env setup .. need to check why
#add_test(NAME rust_linux_abs
#    COMMAND ${CARGO_EXECUTABLE} test --manifest-path ${CMAKE_SOURCE_DIR}/rust/linux_abs/Cargo.toml -- --nocapture)
#set_tests_properties(rust_linux_abs PROPERTIES FIXTURES_REQUIRED dummy_iface)

