// Nó Zenoh do testbed D1 — zenoh-pico (client) publicando telemetria periódica.
//
// Fidelidade com o nó XRCE (esp32-Micro-XRCE-DDS-Client/xrce_testbed_pkg):
//   - MESMO payload semântico: {node_id, seq, timestamp_us, sensor_value(float)}.
//   - MESMO gerador sintético do sensor: 25 + 5*sin(t) + ruído leve (esp_random).
//   - MESMA cadência (CONFIG_ZPUB_PERIOD_MS, default 100 ms).
// A serialização de fio difere por protocolo (esperado — é o que comparamos);
// o CONTEÚDO (campos/valores/cadência) é equivalente ao XRCE.
//
// Base: examples/espidf/z_pub.c do zenoh-pico 1.10.1 (ZettaScale, EPL-2.0/Apache-2.0).
// Modo client -> zenohd (router) no Raspberry Pi 4, locator tcp/<IP>:<porta>.

#include <esp_event.h>
#include <esp_log.h>
#include <esp_random.h>
#include <esp_system.h>
#include <esp_timer.h>
#include <esp_wifi.h>
#include <freertos/FreeRTOS.h>
#include <freertos/event_groups.h>
#include <freertos/task.h>
#include <math.h>
#include <nvs_flash.h>
#include <stdio.h>
#include <string.h>
#include <zenoh-pico.h>
#include "sensor_trace.h"  /* trace real Edge-IIoTset (temp+umidade) por node_id */

#define TAG "zpub"
#define KEYEXPR "testbed/telemetry"
#define WIFI_CONNECTED_BIT BIT0
// Retry de Wi-Fi INFINITO, espaçado. Robustez p/ captura de 3 dias: um hiccup do
// roteador/nobreak NÃO pode derrubar o nó permanentemente (o XRCE já faz isso via
// xrce_wifi_policy). O espaçamento evita o laço apertado connect/disconnect, que
// injetaria tempestade de assoc/deauth no pcap (contaminaria o benigno).
#define WIFI_RETRY_MS 2000

static EventGroupHandle_t s_event_group;
static esp_timer_handle_t s_wifi_retry_timer;

static void wifi_retry_cb(void *arg) { (void)arg; esp_wifi_connect(); }

// Payload equivalente ao testbed::Telemetry do XRCE (empacotado, little-endian do ESP32).
typedef struct __attribute__((packed)) {
    uint32_t node_id;
    uint32_t seq;
    uint64_t timestamp_us;
    float temperature;   // °C — trace real Edge-IIoTset (DHT11)
    float humidity;      // %  — trace real Edge-IIoTset (DHT11)
} telemetry_t;

// Jitter DETERMINÍSTICO: xorshift semeado por node_id — MESMO algoritmo do XRCE,
// reprodutível pelo IoTZoo. Período = base ± J ms.
#define ZPUB_JITTER_MS 40
static uint32_t jprng;
static uint32_t jitter_period_ms(void) {
    uint32_t x = jprng; x ^= x << 13; x ^= x >> 17; x ^= x << 5; jprng = x;
    int off = (int)(x % (2u * ZPUB_JITTER_MS + 1u)) - ZPUB_JITTER_MS;  // [-J,+J]
    int ms = CONFIG_ZPUB_PERIOD_MS + off; if (ms < 10) ms = 10;
    return (uint32_t)ms;
}

static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data) {
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        // Reagenda a reconexão em WIFI_RETRY_MS — INFINITO (nunca desiste).
        xEventGroupClearBits(s_event_group, WIFI_CONNECTED_BIT);
        esp_timer_start_once(s_wifi_retry_timer, (uint64_t)WIFI_RETRY_MS * 1000);
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = (ip_event_got_ip_t *)data;
        ESP_LOGI(TAG, "IP obtido: " IPSTR, IP2STR(&e->ip_info.ip));
        xEventGroupSetBits(s_event_group, WIFI_CONNECTED_BIT);
    }
}

static void wifi_init_sta(void) {
    s_event_group = xEventGroupCreate();
    const esp_timer_create_args_t rt = { .callback = wifi_retry_cb, .name = "wifi_retry" };
    ESP_ERROR_CHECK(esp_timer_create(&rt, &s_wifi_retry_timer));
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    esp_event_handler_instance_t h_any, h_ip;
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL, &h_any));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL, &h_ip));

    wifi_config_t wc = {.sta = {.ssid = CONFIG_ZPUB_WIFI_SSID, .password = CONFIG_ZPUB_WIFI_PASS}};
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());

    ESP_LOGI(TAG, "Conectando ao SSID %s...", CONFIG_ZPUB_WIFI_SSID);
    xEventGroupWaitBits(s_event_group, WIFI_CONNECTED_BIT, pdFALSE, pdTRUE, portMAX_DELAY);
}

void app_main(void) {
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    ESP_LOGI(TAG, "Nó Zenoh do testbed — node_id=%d, zenohd %s:%d, cadência %d ms", CONFIG_ZPUB_NODE_ID,
             CONFIG_ZPUB_ROUTER_IP, CONFIG_ZPUB_ROUTER_PORT, CONFIG_ZPUB_PERIOD_MS);

    wifi_init_sta();

    // Config Zenoh: modo client, conecta no zenohd (router) por TCP.
    char locator[64];
    snprintf(locator, sizeof(locator), "tcp/%s:%d", CONFIG_ZPUB_ROUTER_IP, CONFIG_ZPUB_ROUTER_PORT);

    z_owned_config_t config;
    z_config_default(&config);
    zp_config_insert(z_loan_mut(config), Z_CONFIG_MODE_KEY, "client");
    zp_config_insert(z_loan_mut(config), Z_CONFIG_CONNECT_KEY, locator);

    ESP_LOGI(TAG, "Abrindo sessão Zenoh (%s)...", locator);
    z_owned_session_t s;
    while (z_open(&s, z_move(config), NULL) < 0) {
        ESP_LOGW(TAG, "z_open falhou (zenohd no ar? %s). Retentando em 2s...", locator);
        vTaskDelay(pdMS_TO_TICKS(2000));
        z_config_default(&config);
        zp_config_insert(z_loan_mut(config), Z_CONFIG_MODE_KEY, "client");
        zp_config_insert(z_loan_mut(config), Z_CONFIG_CONNECT_KEY, locator);
    }
    ESP_LOGI(TAG, "Sessão aberta.");

    // Tarefas de leitura/lease do zenoh-pico.
    if (zp_start_read_task(z_loan_mut(s), NULL) < 0 || zp_start_lease_task(z_loan_mut(s), NULL) < 0) {
        ESP_LOGE(TAG, "Falha ao iniciar tasks read/lease");
        z_drop(z_move(s));
        return;
    }

    z_view_keyexpr_t ke;
    z_view_keyexpr_from_str_unchecked(&ke, KEYEXPR);
    z_owned_publisher_t pub;
    if (z_declare_publisher(z_loan(s), &pub, z_loan(ke), NULL) < 0) {
        ESP_LOGE(TAG, "Falha ao declarar publisher p/ '%s'", KEYEXPR);
        z_drop(z_move(s));
        return;
    }
    ESP_LOGI(TAG, "Publisher declarado em '%s' — nó %d online", KEYEXPR, CONFIG_ZPUB_NODE_ID);

    // Replay do trace real (janela por node_id) + jitter semeado — idêntico ao XRCE.
    jprng = (uint32_t)CONFIG_ZPUB_NODE_ID * 2654435761u; if (jprng == 0) jprng = 1u;
    int w = (CONFIG_ZPUB_NODE_ID - 1) % SENSOR_TRACE_NODES; if (w < 0) w = 0;
    uint32_t seq = 0;

    while (1) {
        const sensor_sample_t *s = &SENSOR_TRACE[w][seq % SENSOR_TRACE_LEN];
        telemetry_t t = {
            .node_id = (uint32_t)CONFIG_ZPUB_NODE_ID,
            .seq = seq++,
            .timestamp_us = (uint64_t)esp_timer_get_time(),
            .temperature = s->temperature,
            .humidity = s->humidity,
        };

        z_owned_bytes_t payload;
        z_bytes_copy_from_buf(&payload, (const uint8_t *)&t, sizeof(t));
        z_publisher_put(z_loan(pub), z_move(payload), NULL);

        vTaskDelay(pdMS_TO_TICKS(jitter_period_ms()));
    }
}
