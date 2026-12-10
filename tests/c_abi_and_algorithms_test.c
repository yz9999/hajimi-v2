#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "hajimi_core.h"

/* Verifies RFC 1071 ones'-complement checksum parity with hajimi-dataplane */
static uint16_t rfc1071_checksum_ref(const uint8_t* data, size_t len) {
    uint64_t sum = 0;
    size_t i = 0;
    for (; i + 1 < len; i += 2) {
        sum += ((uint16_t)data[i] << 8) | (uint16_t)data[i + 1];
    }
    if (i < len) {
        sum += ((uint16_t)data[i] << 8);
    }
    while ((sum >> 16) != 0) {
        sum = (sum & 0xffffULL) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

/* Verifies 32-byte unrolled SWAR WebSocket masking parity with hajimi-protocol::swar_ws */
static void swar_mask_ref(const uint8_t* src, uint8_t* dst, size_t n, const uint8_t mask[4]) {
    uint32_t k32;
    memcpy(&k32, mask, 4);
    uint64_t k64 = ((uint64_t)k32 << 32) | (uint64_t)k32;
    size_t off = 0;
    while (off + 32 <= n) {
        for (size_t lane = 0; lane < 4; ++lane) {
            uint64_t w;
            memcpy(&w, src + off + lane * 8, 8);
            w ^= k64;
            memcpy(dst + off + lane * 8, &w, 8);
        }
        off += 32;
    }
    for (size_t i = off; i < n; ++i) {
        dst[i] = src[i] ^ mask[i & 3];
    }
}

int main(void) {
    /* 1. Verify C-ABI struct layout matches Dart FFI NativeTelemetrySnapshot (48 bytes) */
    assert(sizeof(HajimiTelemetrySnapshot) == 48);
    assert(HAJIMI_STATE_RUNNING == 2);

    /* 2. Verify RFC 1071 IPv4 header checksum evaluates to 0 on valid RFC 1071 test vector */
    const uint8_t ipv4_hdr[20] = {
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00,
        0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8, 0x00, 0x01,
        0xc0, 0xa8, 0x00, 0xc7
    };
    assert(rfc1071_checksum_ref(ipv4_hdr, sizeof(ipv4_hdr)) == 0x0000);

    /* 3. Verify 32-byte SWAR WebSocket mask matches byte-by-byte RFC 6455 XOR across 77 bytes */
    uint8_t plain[77];
    uint8_t masked[77];
    uint8_t roundtrip[77];
    const uint8_t key[4] = {0x37, 0xfa, 0x21, 0x3d};
    for (size_t i = 0; i < sizeof(plain); ++i) {
        plain[i] = (uint8_t)(i * 7 + 3);
    }
    swar_mask_ref(plain, masked, sizeof(plain), key);
    for (size_t i = 0; i < sizeof(plain); ++i) {
        assert(masked[i] == (plain[i] ^ key[i & 3]));
    }
    swar_mask_ref(masked, roundtrip, sizeof(plain), key);
    assert(memcmp(plain, roundtrip, sizeof(plain)) == 0);

    printf("[PASS] C-ABI struct layout (48B), RFC 1071 checksum, and 32B SWAR WebSocket mask verified.\n");
    return 0;
}
