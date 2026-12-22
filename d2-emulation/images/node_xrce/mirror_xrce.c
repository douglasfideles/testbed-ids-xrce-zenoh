// =====================================================================
// Nó XRCE-DDS EMULADO (D2) — espelho 1:1 do firmware xrce_testbed_pkg do D1
// (esp32-Micro-XRCE-DDS-Client/xrce_testbed_pkg/main/{app_main,xrce_node}.c).
//
// Reproduz o nó físico no que aparece na rede:
//   - streams BEST-EFFORT de saída e entrada (app_main.c: use_reliable = false).
//     A versão anterior usava reliable + run_session_time(50 ms) por amostra,
//     gerando 1 ACK por mensagem e ~157 ms de período (6,35 msg/s contra 9,5 no D1).
//   - entidades iguais às do firmware: participant, topics rt/telemetry e rt/command,
//     publisher + datawriter (telemetria), subscriber + datareader (comando) e
//     request_data no datareader.
//   - amostra = Micro-CDR {uint32 node_id, uint32 seq, uint64 ts_us,
//     float temperature, float humidity}; ts_us = tempo desde o boot (esp_timer),
//     aqui o tempo desde o início do processo.
//   - cadência 100 ms ± 40 ms por xorshift semeado por node_id, com deadline
//     ABSOLUTO (next_pub += period) e realinhamento se atrasar mais de um período.
//   - flush explícito após cada amostra; entre amostras, run_session_timeout até o
//     próximo deadline.
//   - liveness: ping ao Agent a cada 3 s (timeout 200 ms, 2 tentativas); se falhar,
//     reconecta (delete_session, 500 ms, recria entidades); 5 min sem Agent → exit(1)
//     (o --restart on-failure do container faz o papel do esp_restart()).
//   - session key = 0xA0000000 | node_id.
//
// Config por ambiente: AGENT_IP, AGENT_PORT, NODE_ID, PERIOD_MS, JITTER_MS, TRACE,
// TIME_SCALE (k, default 1).
//
// MODO ACELERADO (TIME_SCALE=k>1): o nó vive num RELÓGIO VIRTUAL que anda k vezes mais
// rápido que o real. Todo o agendamento do firmware (período+jitter, ping de 3 s,
// timeout de 200 ms, espera de 500 ms na reconexão, restart após 5 min) é feito em
// tempo virtual, e ts_us no payload é o uptime VIRTUAL. Depois de reescalar o pcap
// (processing/rescale_time.py, t' = T0v + (t - T0r)*k) a cadência volta a ser
// 100 ms ± 40 ms. O que NÃO acelera: pilha TCP/IP do kernel, ARP, Agent.
// =====================================================================
#include <uxr/client/client.h>
#include <uxr/client/util/ping.h>
#include <ucdr/microcdr.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <stdint.h>
#include <stdbool.h>

#define NODE_MTU              1024                    // UCLIENT_CUSTOM_TRANSPORT_MTU do firmware
#define NODE_STREAM_HISTORY   8
#define NODE_OUT_BUFFER_SIZE  (NODE_MTU * NODE_STREAM_HISTORY)
#define NODE_PING_PERIOD_MS   3000
#define NODE_PING_TIMEOUT_MS  200
#define NODE_PING_ATTEMPTS    2
#define NODE_DEAD_RESTART_MS  (5 * 60 * 1000)
#define MAX_LINE              256
#define TELEMETRY_CDR_SIZE    32                      // TELEMETRY_MAX_CDR_SIZE do firmware: 24 B de
                                                      // <IIQff> + 8 B não escritos (sobra do buffer,
                                                      // igual ao que o ESP32 põe na rede)

static uint32_t g_jstate;
static int      g_period_ms = 100;
static int      g_jitter_ms = 40;
static double   g_k = 1.0;          // TIME_SCALE
static int64_t  g_boot_us;          // real, CLOCK_MONOTONIC

static int64_t real_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

// uptime VIRTUAL em µs (= real com k=1) — o "esp_timer_get_time()" do nó.
static uint64_t uptime_us(void) { return (uint64_t)((double)(real_us() - g_boot_us) * g_k); }
// relógio VIRTUAL em ms — base de todo o agendamento (o "xTaskGetTickCount()").
static int64_t mono_ms(void) { return (int64_t)(uptime_us() / 1000u); }
// dorme um intervalo VIRTUAL (ms) -> real = v/k
static bool g_session_alive = false;   /* = node->stats.session_alive do firmware */
static void vsleep_ms(double v_ms) { usleep((useconds_t)(v_ms * 1000.0 / g_k)); }
// timeout real (ms, >=1) equivalente a um timeout virtual
static int real_timeout_ms(int v_ms) { int r = (int)(v_ms / g_k); return r < 1 ? 1 : r; }

// xorshift32 semeado por node_id — idêntico a jittered_period() do firmware.
static int jittered_period_ms(void)
{
    uint32_t x = g_jstate;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    g_jstate = x;
    int off = (int)(x % (2u * (uint32_t)g_jitter_ms + 1u)) - g_jitter_ms;  // [-J,+J]
    int ms = g_period_ms + off;
    if (ms < 10) ms = 10;
    return ms;
}

static int load_trace(const char* path, float** temp, float** hum)
{
    FILE* fp = fopen(path, "r");
    if (!fp) { printf("[xrce] ERRO: trace '%s' nao abre\n", path); return -1; }
    size_t cap = 2048, n = 0;
    float* t = malloc(cap * sizeof(float));
    float* h = malloc(cap * sizeof(float));
    char line[MAX_LINE];
    int first = 1;
    while (fgets(line, sizeof(line), fp)) {
        if (first) { first = 0; continue; }   // cabeçalho
        float a, b;
        if (sscanf(line, "%f,%f", &a, &b) == 2) {
            if (n == cap) {
                cap *= 2;
                t = realloc(t, cap * sizeof(float));
                h = realloc(h, cap * sizeof(float));
            }
            t[n] = a; h[n] = b; n++;
        }
    }
    fclose(fp);
    *temp = t; *hum = h;
    return (int)n;
}

// Comandos (rt/command) são aceitos e descartados — o D1 também não recebe nenhum
// durante a campanha; o datareader existe para o tráfego de criação ser o mesmo.
static void on_topic(uxrSession* s, uxrObjectId o, uint16_t r, uxrStreamId sid,
                     struct ucdrBuffer* ub, uint16_t len, void* args)
{
    (void)s; (void)o; (void)r; (void)sid; (void)ub; (void)len; (void)args;
}

typedef struct {
    uxrUDPTransport transport;
    uxrSession      session;
    uint8_t         out_buf[NODE_OUT_BUFFER_SIZE];
    uxrStreamId     out_stream;
    uxrStreamId     in_stream;
    uxrObjectId     datawriter_id;
    uint32_t        node_id;
} node_t;

// Espelho de create_entities() do firmware.
static bool create_entities(node_t* n)
{
    uxr_init_session(&n->session, &n->transport.comm, 0xA0000000u | n->node_id);
    uxr_set_topic_callback(&n->session, on_topic, NULL);
    if (!uxr_create_session(&n->session)) {
        printf("[xrce] create_session falhou (Agent no ar?)\n");
        return false;
    }

    n->out_stream = uxr_create_output_best_effort_stream(&n->session, n->out_buf,
                                                         sizeof(n->out_buf));
    n->in_stream  = uxr_create_input_best_effort_stream(&n->session);

    uxrObjectId participant_id = uxr_object_id(0x01, UXR_PARTICIPANT_ID);
    uxrObjectId pub_id         = uxr_object_id(0x01, UXR_PUBLISHER_ID);
    uxrObjectId sub_id         = uxr_object_id(0x01, UXR_SUBSCRIBER_ID);
    uxrObjectId topic_tele_id  = uxr_object_id(0x01, UXR_TOPIC_ID);
    uxrObjectId topic_cmd_id   = uxr_object_id(0x02, UXR_TOPIC_ID);
    uxrObjectId datareader_id  = uxr_object_id(0x01, UXR_DATAREADER_ID);
    n->datawriter_id           = uxr_object_id(0x01, UXR_DATAWRITER_ID);

    uint16_t reqs[7];
    uint8_t  status[7];
    reqs[0] = uxr_buffer_create_participant_xml(&n->session, n->out_stream, participant_id, 0,
                "<dds><participant><rtps><name>testbed_node</name></rtps></participant></dds>",
                UXR_REPLACE);
    reqs[1] = uxr_buffer_create_topic_xml(&n->session, n->out_stream, topic_tele_id, participant_id,
                "<dds><topic><name>rt/telemetry</name>"
                "<dataType>testbed::Telemetry</dataType></topic></dds>", UXR_REPLACE);
    reqs[2] = uxr_buffer_create_topic_xml(&n->session, n->out_stream, topic_cmd_id, participant_id,
                "<dds><topic><name>rt/command</name>"
                "<dataType>testbed::Command</dataType></topic></dds>", UXR_REPLACE);
    reqs[3] = uxr_buffer_create_publisher_xml(&n->session, n->out_stream, pub_id, participant_id,
                "", UXR_REPLACE);
    reqs[4] = uxr_buffer_create_datawriter_xml(&n->session, n->out_stream, n->datawriter_id, pub_id,
                "<dds><data_writer><topic><kind>NO_KEY</kind>"
                "<name>rt/telemetry</name><dataType>testbed::Telemetry</dataType>"
                "</topic></data_writer></dds>", UXR_REPLACE);
    reqs[5] = uxr_buffer_create_subscriber_xml(&n->session, n->out_stream, sub_id, participant_id,
                "", UXR_REPLACE);
    reqs[6] = uxr_buffer_create_datareader_xml(&n->session, n->out_stream, datareader_id, sub_id,
                "<dds><data_reader><topic><kind>NO_KEY</kind>"
                "<name>rt/command</name><dataType>testbed::Command</dataType>"
                "</topic></data_reader></dds>", UXR_REPLACE);

    if (!uxr_run_session_until_all_status(&n->session, 1000, reqs, status, 7)) {
        printf("[xrce] falha criando entidades XRCE\n");
        return false;
    }

    uxrDeliveryControl dc = {
        .max_samples          = UXR_MAX_SAMPLES_UNLIMITED,
        .max_elapsed_time     = UXR_MAX_ELAPSED_TIME_UNLIMITED,
        .max_bytes_per_second = UXR_MAX_BYTES_PER_SECOND_UNLIMITED,
        .min_pace_period      = 0,
    };
    if (uxr_buffer_request_data(&n->session, n->out_stream, datareader_id,
                                n->in_stream, &dc) == UXR_INVALID_REQUEST_ID) {
        printf("[xrce] request_data falhou\n");
        return false;
    }
    uxr_flash_output_streams(&n->session);
    printf("[xrce] entidades criadas — no %u online\n", n->node_id);
    g_session_alive = true;
    return true;
}

static bool reconnect(node_t* n)
{
    printf("[xrce] sessao caiu — reconectando no %u...\n", n->node_id);
    uxr_delete_session(&n->session);
    g_session_alive = false;
    vsleep_ms(500);
    return create_entities(n);
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    g_boot_us = real_us();

    const char* ip    = getenv("AGENT_IP")   ? getenv("AGENT_IP")   : "10.0.0.101";
    const char* port  = getenv("AGENT_PORT") ? getenv("AGENT_PORT") : "8888";
    const char* trace = getenv("TRACE")      ? getenv("TRACE")      : "/trace.csv";
    int node_id       = getenv("NODE_ID")    ? atoi(getenv("NODE_ID")) : 1;
    if (getenv("PERIOD_MS")) g_period_ms = atoi(getenv("PERIOD_MS"));
    if (getenv("JITTER_MS")) g_jitter_ms = atoi(getenv("JITTER_MS"));
    if (getenv("TIME_SCALE")) g_k = atof(getenv("TIME_SCALE"));
    if (g_k <= 0) g_k = 1.0;

    g_jstate = (uint32_t)node_id * 2654435761u; if (g_jstate == 0) g_jstate = 1u;

    float *temp = NULL, *hum = NULL;
    int tn = load_trace(trace, &temp, &hum);
    if (tn <= 0) return 1;

    printf("[xrce] node_id=%d agent=%s:%s best-effort trace=%s(%d) period=%dms jit=%dms k=%g\n",
           node_id, ip, port, trace, tn, g_period_ms, g_jitter_ms, g_k);

    static node_t n;
    n.node_id = (uint32_t)node_id;
    while (!uxr_init_udp_transport(&n.transport, UXR_IPv4, ip, port)) {
        printf("[xrce] transporte UDP falhou; retry 2s\n"); sleep(2);
    }
    while (!create_entities(&n)) {
        printf("[xrce] retentando conexao ao Agent em 2s...\n");
        sleep(2);
    }

    uint32_t seq = 0;
    int64_t period    = jittered_period_ms();
    int64_t next_pub  = mono_ms() + period;
    int64_t last_ping = mono_ms();
    int64_t last_ok   = mono_ms();

    for (;;) {
        if (mono_ms() - next_pub >= 0) {
            ucdrBuffer mb;
            if (uxr_prepare_output_stream(&n.session, n.out_stream, n.datawriter_id, &mb,
                                          TELEMETRY_CDR_SIZE) != UXR_INVALID_REQUEST_ID) {
                ucdr_serialize_uint32_t(&mb, n.node_id);
                ucdr_serialize_uint32_t(&mb, seq);
                ucdr_serialize_uint64_t(&mb, uptime_us());
                ucdr_serialize_float(&mb, temp[seq % (uint32_t)tn]);
                ucdr_serialize_float(&mb, hum[seq % (uint32_t)tn]);
            } else {
                printf("[xrce] WARN: publish falhou (buffer de saida cheio)\n");
            }
            seq++;   // o firmware incrementa mesmo se o prepare falhar (node->seq++ antes)
            uxr_flash_output_streams(&n.session);

            period = jittered_period_ms();
            next_pub += period;
            if (mono_ms() - next_pub >= 0) next_pub = mono_ms() + period;
        }

        if (mono_ms() - last_ping >= NODE_PING_PERIOD_MS) {
            /* Como no firmware (xrce_node_check_agent): sem sessão viva não há ping, vai direto
               para a reconexão. Sem isso o espelho mandava 2 GET_INFO a mais por ciclo quando a
               criação das entidades falhava (o que acontece nas janelas de DiscoveryFlood). */
            if ((g_session_alive
                 && uxr_ping_agent_session(&n.session, real_timeout_ms(NODE_PING_TIMEOUT_MS),
                                           NODE_PING_ATTEMPTS))
                || reconnect(&n)) {
                last_ok = mono_ms();
            } else {
                vsleep_ms(1000);
            }
            last_ping = mono_ms();
            if (mono_ms() - last_ok >= NODE_DEAD_RESTART_MS) {
                printf("[xrce] Agent inalcancavel ha %d s — saindo (restart do container)\n",
                       NODE_DEAD_RESTART_MS / 1000);
                exit(1);
            }
        }

        int64_t slack = next_pub - mono_ms();          // virtual (ms)
        if (slack > 0) {
            int r = (int)(slack / g_k);                 // real (ms)
            if (r >= 1) uxr_run_session_timeout(&n.session, r);
            else        vsleep_ms((double)slack);       // < 1 ms real: só dorme
        }
    }
}
