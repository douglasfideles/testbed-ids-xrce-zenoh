# Wrapper ESP-IDF para o clone LOCAL do zenoh-pico 1.10.1.
# O clone é um projeto CMake standalone (não é componente IDF nativo), então
# replicamos aqui a mesma lista de fontes do CMakeLists.txt do upstream
# (core globbed, linhas 536-562) + os fontes de plataforma de cmake/platforms/espidf.cmake.
# config.h é gerado em include/zenoh-pico/config.h (defaults do 1.10.1, feature set TCP client).
# Reprodutibilidade: clone pinado na tag 1.10.1.

set(ZP "${CMAKE_CURRENT_LIST_DIR}/../../../../../zenoh-pico")

if(NOT EXISTS "${ZP}/include/zenoh-pico.h")
  message(FATAL_ERROR "Clone do zenoh-pico não encontrado em ${ZP}")
endif()

file(GLOB_RECURSE ZP_CORE
  "${ZP}/src/api/*.c"
  "${ZP}/src/collections/*.c"
  "${ZP}/src/net/*.c"
  "${ZP}/src/protocol/*.c"
  "${ZP}/src/runtime/*.c"
  "${ZP}/src/session/*.c"
  "${ZP}/src/transport/*.c"
  "${ZP}/src/utils/*.c"
  "${ZP}/src/system/common/*.c"
)
file(GLOB ZP_LINK
  "${ZP}/src/link/config/*.c"
  "${ZP}/src/link/multicast/*.c"
  "${ZP}/src/link/unicast/*.c"
  "${ZP}/src/link/transport/common/*.c"
)
set(ZP_EXPLICIT
  "${ZP}/src/link/link.c"
  "${ZP}/src/link/endpoint.c"
  "${ZP}/src/link/transport/tcp/address.c"
  "${ZP}/src/link/transport/udp/address.c"
  "${ZP}/src/link/transport/upper/serial_protocol.c"
  "${ZP}/src/link/transport/upper/tls_stream.c"
)
# Plataforma espidf (cmake/platforms/espidf.cmake) + multicast (features default ON)
set(ZP_PLAT
  "${ZP}/src/system/espidf/system.c"
  "${ZP}/src/system/socket/esp32.c"
  "${ZP}/src/link/transport/tcp/tcp_esp32.c"
  "${ZP}/src/link/transport/udp/udp_esp32.c"
  "${ZP}/src/link/transport/udp/udp_multicast_esp32.c"
  "${ZP}/src/link/transport/serial/uart_espidf.c"
)

idf_component_register(
  SRCS ${ZP_CORE} ${ZP_LINK} ${ZP_EXPLICIT} ${ZP_PLAT}
  INCLUDE_DIRS "${ZP}/include" "${CMAKE_CURRENT_LIST_DIR}/include"
  REQUIRES lwip pthread esp_timer esp_hw_support newlib esp_driver_uart heap
)
target_compile_definitions(${COMPONENT_LIB} PUBLIC ZENOH_ESPIDF)
# zenoh-pico é código vendored; o -Werror do ESP-IDF barra warnings do upstream.
# -w silencia TODOS os warnings só deste componente (main.c mantém warnings normais).
target_compile_options(${COMPONENT_LIB} PRIVATE -w)
