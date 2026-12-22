idf_component_register(
  SRCS "main.c"
  INCLUDE_DIRS "."
  REQUIRES zenoh-pico esp_wifi nvs_flash esp_event esp_timer esp_hw_support
)
