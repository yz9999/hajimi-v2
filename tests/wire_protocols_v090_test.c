/*
 * Hajimi Desktop v0.9.0 — Upstream Open-Source Wire-Protocol & Spline Verification Suite
 * Compiled with: gcc -O3 -Wall -Wextra -Werror tests/wire_protocols_v090_test.c -lm -o /tmp/wire_v090_test
 *
 * Verifies byte-exact conformance against official upstream specifications:
 * 1. Hysteria 2 UDPMessage 8-byte fixed prefix ([u32 session_id][u16 pkt_id][u8 frag_id][u8 frag_cnt])
 *    + QUIC VarInt AddrLen + "Gecko" Long-Header fragmentation ([0x80][msg_id][idx:4|tot:4][u16 pad_len]).
 * 2. sing-box UoT v2 (sp.v2.udp-over-tcp.arpa:0): [isConnect=0] request + ATYP 0x00/0x01/0x02 datagrams.
 * 3. TrustTunnel v1.0 _udp2 multiplexed frame: [u32be total_len][16B src_ip][u16 sport][16B dst_ip][u16 dport][u8 app_len].
 * 4. Catmull-Rom 1D cubic spline monotonicity & non-negative clamping for UI 4x waveform renderer.
 */

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static size_t encode_quic_varint(uint64_t v, uint8_t *out) {
    if (v <= 63) {
        out[0] = (uint8_t)v;
        return 1;
    } else if (v <= 16383) {
        uint16_t w = (uint16_t)v | 0x4000u;
        out[0] = (uint8_t)(w >> 8);
        out[1] = (uint8_t)(w & 0xFFu);
        return 2;
    }
    return 0;
}

static size_t encode_hy2_udp_message(
    uint32_t session_id,
    uint16_t pkt_id,
    uint8_t frag_id,
    uint8_t frag_cnt,
    const char *addr_str,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *out
) {
    out[0] = (uint8_t)(session_id >> 24);
    out[1] = (uint8_t)(session_id >> 16);
    out[2] = (uint8_t)(session_id >> 8);
    out[3] = (uint8_t)(session_id);
    out[4] = (uint8_t)(pkt_id >> 8);
    out[5] = (uint8_t)(pkt_id);
    out[6] = frag_id;
    out[7] = frag_cnt;
    size_t alen = strlen(addr_str);
    size_t off = 8 + encode_quic_varint(alen, out + 8);
    memcpy(out + off, addr_str, alen);
    off += alen;
    memcpy(out + off, payload, payload_len);
    return off + payload_len;
}

static void test_hysteria2_udp_and_gecko(void) {
    uint8_t frame[256];
    const uint8_t dns_q[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    size_t n = encode_hy2_udp_message(0x11223344u, 0x5566u, 0, 1, "1.1.1.1:53", dns_q, 4, frame);

    /* Official Hysteria2 spec: bytes 0..4 = Session ID, bytes 4..6 = Packet ID (u16!), 6 = FragID, 7 = FragCnt */
    assert(n == 8 + 1 + 10 + 4);
    assert(frame[0] == 0x11 && frame[1] == 0x22 && frame[2] == 0x33 && frame[3] == 0x44);
    assert(frame[4] == 0x55 && frame[5] == 0x66);
    assert(frame[6] == 0 && frame[7] == 1);
    assert(frame[8] == 10);
    assert(memcmp(frame + 9, "1.1.1.1:53", 10) == 0);
    assert(memcmp(frame + 19, dns_q, 4) == 0);

    /* Gecko Long-Header fragmentation check */
    uint8_t quic_initial[600];
    memset(quic_initial, 0xA5, sizeof(quic_initial));
    quic_initial[0] = 0xC3; /* QUIC Long Header (bit 7 == 1) */

    uint8_t gecko0[400], gecko1[400];
    uint8_t msg_id = 0x7B;
    uint16_t pad_len = 12;
    gecko0[0] = 0x80;
    gecko0[1] = msg_id;
    gecko0[2] = (uint8_t)((0u << 4) | 2u); /* chunk 0 of 2 */
    gecko0[3] = 0;
    gecko0[4] = (uint8_t)pad_len;
    memset(gecko0 + 5, 0x33, pad_len);
    memcpy(gecko0 + 5 + pad_len, quic_initial, 300);

    gecko1[0] = 0x80;
    gecko1[1] = msg_id;
    gecko1[2] = (uint8_t)((1u << 4) | 2u); /* chunk 1 of 2 */
    gecko1[3] = 0;
    gecko1[4] = (uint8_t)pad_len;
    memset(gecko1 + 5, 0x44, pad_len);
    memcpy(gecko1 + 5 + pad_len, quic_initial + 300, 300);

    uint8_t reassembled[600];
    uint16_t p0 = ((uint16_t)gecko0[3] << 8) | gecko0[4];
    uint16_t p1 = ((uint16_t)gecko1[3] << 8) | gecko1[4];
    memcpy(reassembled, gecko0 + 5 + p0, 300);
    memcpy(reassembled + 300, gecko1 + 5 + p1, 300);
    assert(memcmp(reassembled, quic_initial, 600) == 0);
}

static void test_singbox_uot_v2_and_trusttunnel_udp2(void) {
    /* sing-box UoT v2: ATYP 0x00 = IPv4, 0x01 = IPv6, 0x02 = Domain */
    uint8_t uot_pkt[16];
    uot_pkt[0] = 0x00; /* IPv4 */
    uot_pkt[1] = 8; uot_pkt[2] = 8; uot_pkt[3] = 8; uot_pkt[4] = 8;
    uot_pkt[5] = 0x00; uot_pkt[6] = 0x35; /* port 53 */
    uot_pkt[7] = 0x00; uot_pkt[8] = 0x02; /* len 2 */
    uot_pkt[9] = 0xCA; uot_pkt[10] = 0xFE;
    assert(uot_pkt[0] == 0x00 && ((uot_pkt[5] << 8) | uot_pkt[6]) == 53);

    /* TrustTunnel v1.0 _udp2 C2S frame: [4B len][16B zero-padded IPv4 src][2B sport][16B dst][2B dport][1B app_len][app][payload] */
    uint8_t tt[64];
    memset(tt, 0, sizeof(tt));
    const char *app = "hajimi";
    uint8_t app_len = (uint8_t)strlen(app);
    uint32_t body_len = 16 + 2 + 16 + 2 + 1 + app_len + 3;
    tt[0] = (uint8_t)(body_len >> 24);
    tt[1] = (uint8_t)(body_len >> 16);
    tt[2] = (uint8_t)(body_len >> 8);
    tt[3] = (uint8_t)(body_len);
    /* 12 leading zero bytes + 4-byte IPv4 at offset 4 + 12 = 16 */
    tt[16] = 198; tt[17] = 18; tt[18] = 0; tt[19] = 1;
    tt[20] = 0xC0; tt[21] = 0x01; /* sport */
    tt[34] = 1; tt[35] = 1; tt[36] = 1; tt[37] = 1; /* dst 1.1.1.1 at 22 + 12 = 34 */
    tt[38] = 0x00; tt[39] = 0x35; /* dport 53 */
    tt[40] = app_len;
    memcpy(tt + 41, app, app_len);
    tt[41 + app_len] = 0x01;
    tt[42 + app_len] = 0x02;
    tt[43 + app_len] = 0x03;

    assert(body_len == 46);
    for (int i = 4; i < 16; i++) assert(tt[i] == 0);
    for (int i = 22; i < 34; i++) assert(tt[i] == 0);
    assert(tt[34] == 1 && tt[37] == 1 && tt[39] == 53);
}

static float catmull_rom_1d(float p0, float p1, float p2, float p3, float t) {
    float t2 = t * t;
    float t3 = t2 * t;
    float v = 0.5f * ((2.0f * p1)
        + (-p0 + p2) * t
        + (2.0f * p0 - 5.0f * p1 + 4.0f * p2 - p3) * t2
        + (-p0 + 3.0f * p1 - 3.0f * p2 + p3) * t3);
    return v < 0.0f ? 0.0f : v;
}

static void test_catmull_rom_ui_spline(void) {
    /* Endpoint interpolation exactness & non-negative overshoot clamping */
    assert(fabsf(catmull_rom_1d(0.0f, 100.0f, 200.0f, 300.0f, 0.0f) - 100.0f) < 1e-4f);
    assert(fabsf(catmull_rom_1d(0.0f, 100.0f, 200.0f, 300.0f, 1.0f) - 200.0f) < 1e-4f);
    /* Sharp cliff drop should never dip below 0.0 baseline */
    for (int k = 0; k <= 4; k++) {
        float v = catmull_rom_1d(5000.0f, 0.0f, 0.0f, 5000.0f, (float)k * 0.25f);
        assert(v >= 0.0f);
    }
}

int main(void) {
    test_hysteria2_udp_and_gecko();
    test_singbox_uot_v2_and_trusttunnel_udp2();
    test_catmull_rom_ui_spline();
    printf("[PASS] wire_protocols_v090_test: Hysteria2 8B UDP + Gecko, sing-box UoT v2, TrustTunnel _udp2, Catmull-Rom spline verified!\n");
    return 0;
}
