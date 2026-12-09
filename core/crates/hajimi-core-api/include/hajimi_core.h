#ifndef HAJIMI_CORE_H
#define HAJIMI_CORE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum HajimiRuntimeState {
    HAJIMI_STATE_STOPPED = 0,
    HAJIMI_STATE_STARTING = 1,
    HAJIMI_STATE_RUNNING = 2,
    HAJIMI_STATE_RELOADING = 3,
    HAJIMI_STATE_DEGRADED = 4,
    HAJIMI_STATE_STOPPING = 5,
} HajimiRuntimeState;

typedef struct HajimiTelemetrySnapshot {
    uint64_t uplink_bytes_per_sec;
    uint64_t downlink_bytes_per_sec;
    uint64_t total_uplink_bytes;
    uint64_t total_downlink_bytes;
    uint32_t active_tcp_sessions;
    /* Current count of active NAT-tracked UDP relay sessions. */
    uint32_t active_udp_flows;
    uint32_t runtime_state;
    /* Count of active TCP sessions routed via PQC-enabled outbound nodes (e.g. QVeil / PQC=true). */
    uint32_t pqc_active_sessions;
} HajimiTelemetrySnapshot;

int32_t hajimi_core_init(const char* config_text);
int32_t hajimi_core_start(void);
int32_t hajimi_core_attach_tun_fd(int64_t os_tun_handle, uint16_t mtu);
int32_t hajimi_core_activate_tun_via_unix_ipc(const char* sock_path, const char* if_name, uint16_t mtu);
int32_t hajimi_core_reload_config(const char* config_text);
int32_t hajimi_core_poll_telemetry(HajimiTelemetrySnapshot* out_snapshot);
int32_t hajimi_core_set_log_enabled(int32_t enabled);
int32_t hajimi_core_is_log_enabled(void);
int32_t hajimi_core_stop(void);

#ifdef __cplusplus
}
#endif

#endif /* HAJIMI_CORE_H */
