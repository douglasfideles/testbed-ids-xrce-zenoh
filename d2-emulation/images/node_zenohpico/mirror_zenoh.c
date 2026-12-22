// =====================================================================
// Nó Zenoh EMULADO (D2) — espelho 1:1 do firmware firmware/esp32-zenoh/main/main.c
// do D1, com a MESMA biblioteca: zenoh-pico 1.10.1 (build Linux com os mesmos
// valores de config.h do firmware: batch 2048, frag 4096, lease 10 s, TCP_NODELAY,
// INTEREST, AUTO_RECONNECT...). Substitui o espelho em Python/eclipse-zenoh (Rust),
// cujo enquadramento, keepalive e ACKs não são os do zenoh-pico.
//
// Reproduz o firmware:
//   - modo client -> zenohd por tcp/<ROUTER_IP>:<ZENOH_PORT>; z_open com retry de 2 s
//   - zp_start_read_task + zp_start_lease_task; publisher em "testbed/telemetry"
//   - payload PACKED <IIQff> {node_id, seq, timestamp_us, temperature, humidity},
//     timestamp_us = tempo desde o boot (esp_timer) -> aqui desde o início do processo
//   - laço: put e depois sleep(base ± jitter) RELATIVO (vTaskDelay, tick 1 kHz),
//     jitter xorshift32 semeado por node_id*2654435761
//   - trace real Edge-IIoTset (/trace.csv: temperature,humidity), seq % len
//
// Config por ambiente: ROUTER_IP, ZENOH_PORT, NODE_ID, PERIOD_MS, JITTER_MS, TRACE,
// TIME_SCALE (k, default 1).
//
// MODO ACELERADO (TIME_SCALE=k>1): sleep entre puts = (100 ± 40 ms)/k em tempo real e
// timestamp_us = uptime VIRTUAL (real*k). O lease/keepalive da sessão é escalado pelo
// ROUTER (zenohd --cfg transport/link/tx/lease = 10000/k): o zenoh-pico usa
// min(lease do router, Z_TRANSPORT_LEASE) — src/transport/unicast/transport.c.
// O retry de z_open (2 s) também anda em tempo virtual. Não acelera: TCP/IP do kernel.
// =====================================================================
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <zenoh-pico.h>

#define KEYEXPR  "testbed/telemetry"
#define MAX_LINE 256

typedef struct __attribute__((packed)) {
    uint32_t node_id;
    uint32_t seq;
    uint64_t timestamp_us;
    float temperature;
    float humidity;
} telemetry_t;

static uint32_t jprng;
static int g_period_ms = 100, g_jitter_ms = 40;
static uint64_t g_boot_us;
static double g_k = 1.0;   // TIME_SCALE

static uint64_t mono_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)(ts.tv_nsec / 1000);
}

static uint32_t jitter_period_ms(void)
{
    uint32_t x = jprng; x ^= x << 13; x ^= x >> 17; x ^= x << 5; jprng = x;
    int off = (int)(x % (2u * (uint32_t)g_jitter_ms + 1u)) - g_jitter_ms;  // [-J,+J]
    int ms = g_period_ms + off; if (ms < 10) ms = 10;
    return (uint32_t)ms;
}

static int load_trace(const char* path, float** temp, float** hum)
{
    FILE* fp = fopen(path, "r");
    if (!fp) { printf("[zenoh] ERRO: trace '%s' nao abre\n", path); return -1; }
    size_t cap = 2048, n = 0;
    float* t = malloc(cap * sizeof(float));
    float* h = malloc(cap * sizeof(float));
    char line[MAX_LINE];
    int first = 1;
    while (fgets(line, sizeof(line), fp)) {
        if (first) { first = 0; continue; }
        float a, b;
        if (sscanf(line, "%f,%f", &a, &b) == 2) {
            if (n == cap) { cap *= 2; t = realloc(t, cap * sizeof(float)); h = realloc(h, cap * sizeof(float)); }
            t[n] = a; h[n] = b; n++;
        }
    }
    fclose(fp);
    *temp = t; *hum = h;
    return (int)n;
}

static void make_config(z_owned_config_t* config, const char* locator)
{
    z_config_default(config);
    zp_config_insert(z_loan_mut(*config), Z_CONFIG_MODE_KEY, "client");
    zp_config_insert(z_loan_mut(*config), Z_CONFIG_CONNECT_KEY, locator);
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    g_boot_us = mono_us();

    const char* ip    = getenv("ROUTER_IP")  ? getenv("ROUTER_IP")  : "10.0.0.101";
    int port          = getenv("ZENOH_PORT") ? atoi(getenv("ZENOH_PORT")) : 7447;
    const char* trace = getenv("TRACE")      ? getenv("TRACE")      : "/trace.csv";
    int node_id       = getenv("NODE_ID")    ? atoi(getenv("NODE_ID")) : 1;
    if (getenv("PERIOD_MS")) g_period_ms = atoi(getenv("PERIOD_MS"));
    if (getenv("JITTER_MS")) g_jitter_ms = atoi(getenv("JITTER_MS"));
    if (getenv("TIME_SCALE")) g_k = atof(getenv("TIME_SCALE"));
    if (g_k <= 0) g_k = 1.0;

    float *temp = NULL, *hum = NULL;
    int tn = load_trace(trace, &temp, &hum);
    if (tn <= 0) return 1;

    char locator[64];
    snprintf(locator, sizeof(locator), "tcp/%s:%d", ip, port);
    printf("[zenoh] zenoh-pico node_id=%d router=%s key=%s trace=%s(%d) period=%dms jit=%dms k=%g\n",
           node_id, locator, KEYEXPR, trace, tn, g_period_ms, g_jitter_ms, g_k);

    z_owned_config_t config;
    make_config(&config, locator);
    z_owned_session_t s;
    while (z_open(&s, z_move(config), NULL) < 0) {
        printf("[zenoh] z_open falhou (zenohd no ar? %s). Retentando em 2s...\n", locator);
        usleep((useconds_t)(2000000.0 / g_k));
        make_config(&config, locator);
    }
    printf("[zenoh] sessao aberta\n");

    if (zp_start_read_task(z_loan_mut(s), NULL) < 0 || zp_start_lease_task(z_loan_mut(s), NULL) < 0) {
        printf("[zenoh] falha ao iniciar tasks read/lease\n");
        z_drop(z_move(s));
        return 1;
    }

    z_view_keyexpr_t ke;
    z_view_keyexpr_from_str_unchecked(&ke, KEYEXPR);
    z_owned_publisher_t pub;
    if (z_declare_publisher(z_loan(s), &pub, z_loan(ke), NULL) < 0) {
        printf("[zenoh] falha ao declarar publisher em '%s'\n", KEYEXPR);
        z_drop(z_move(s));
        return 1;
    }
    printf("[zenoh] publisher declarado em '%s' — no %d online\n", KEYEXPR, node_id);

    jprng = (uint32_t)node_id * 2654435761u; if (jprng == 0) jprng = 1u;
    uint32_t seq = 0;
    double vclock_us = 0;   // relógio virtual ideal (só no modo acelerado)
    for (;;) {
        telemetry_t t = {
            .node_id      = (uint32_t)node_id,
            .seq          = seq,
            .timestamp_us = (uint64_t)((double)(mono_us() - g_boot_us) * g_k),
            .temperature  = temp[seq % (uint32_t)tn],
            .humidity     = hum[seq % (uint32_t)tn],
        };
        seq++;
        uint64_t put_t0 = mono_us();
        z_owned_bytes_t payload;
        z_bytes_copy_from_buf(&payload, (const uint8_t*)&t, sizeof(t));
        z_publisher_put(z_loan(pub), z_move(payload), NULL);
        uint64_t put_us = mono_us() - put_t0;          // custo real do put
        uint32_t ms = jitter_period_ms();             // virtual

        if (g_k == 1.0) {
            // Firmware: vTaskDelay RELATIVO depois do put.
            struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L };
            nanosleep(&ts, NULL);
        } else {
            // Acelerado: mesma semântica (próximo put = fim do put + período), mas num
            // relógio VIRTUAL ideal, com sleep até prazo ABSOLUTO. Assim (a) o custo real
            // do put conta como put_us e não put_us*k, e (b) o atraso de cada acordar do
            // nanosleep (~0,1–0,2 ms reais na VM do Docker = 6–12 ms virtuais com k=60)
            // não se acumula de um intervalo para o outro.
            if (vclock_us == 0) vclock_us = (double)(put_t0 - g_boot_us) * g_k;
            vclock_us += (double)put_us + (double)ms * 1000.0;
            uint64_t wake = g_boot_us + (uint64_t)(vclock_us / g_k);    // real, monotônico
            uint64_t now = mono_us();
            if (wake < now) {          // atrasou (put bloqueado, reconexão): realinha,
                vclock_us = (double)(now - g_boot_us) * g_k;   // sem rajada de recuperação
                continue;
            }
            struct timespec ts = { .tv_sec = (time_t)(wake / 1000000ull),
                                   .tv_nsec = (long)(wake % 1000000ull) * 1000L };
            clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
        }
    }
}
