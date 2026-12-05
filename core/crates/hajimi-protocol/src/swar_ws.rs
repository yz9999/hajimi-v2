//! 32-byte unrolled SWAR single-pass WebSocket frame copy+mask (`hajimi_ws_encode_frame`).

pub fn ws_encode_masked_frame(opcode: u8, fin: bool, mask_key: [u8; 4], payload: &[u8], out: &mut Vec<u8>) {
    let first_byte = (if fin { 0x80 } else { 0x00 }) | (opcode & 0x0f);
    out.push(first_byte);
    let len = payload.len();
    if len <= 125 {
        out.push(0x80 | (len as u8));
    } else if len <= 65535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask_key);
    let start = out.len();
    out.resize(start + len, 0);
    swar_copy_and_mask(payload, &mut out[start..start + len], mask_key);
}

#[inline]
pub fn swar_copy_and_mask(src: &[u8], dst: &mut [u8], mask_key: [u8; 4]) {
    assert_eq!(src.len(), dst.len());
    let key64 = u64::from_ne_bytes([
        mask_key[0], mask_key[1], mask_key[2], mask_key[3],
        mask_key[0], mask_key[1], mask_key[2], mask_key[3],
    ]);
    let mut offset = 0usize;
    let n = src.len();

    while offset + 32 <= n {
        for lane in 0..4 {
            let idx = offset + lane * 8;
            let mut word = [0u8; 8];
            word.copy_from_slice(&src[idx..idx + 8]);
            let masked = u64::from_ne_bytes(word) ^ key64;
            dst[idx..idx + 8].copy_from_slice(&masked.to_ne_bytes());
        }
        offset += 32;
    }
    while offset + 8 <= n {
        let mut word = [0u8; 8];
        word.copy_from_slice(&src[offset..offset + 8]);
        let masked = u64::from_ne_bytes(word) ^ key64;
        dst[offset..offset + 8].copy_from_slice(&masked.to_ne_bytes());
        offset += 8;
    }
    for i in offset..n {
        dst[i] = src[i] ^ mask_key[i & 3];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_swar_mask_matches_rfc6455_scalar() {
        let key = [0x37, 0xfa, 0x21, 0x3d];
        let plain: Vec<u8> = (0..113).map(|i| (i * 13 + 5) as u8).collect();
        let mut masked = vec![0u8; plain.len()];
        swar_copy_and_mask(&plain, &mut masked, key);
        for i in 0..plain.len() {
            assert_eq!(masked[i], plain[i] ^ key[i & 3]);
        }
        let mut unmasked = vec![0u8; plain.len()];
        swar_copy_and_mask(&masked, &mut unmasked, key);
        assert_eq!(unmasked, plain);
    }
}
