use std::collections::BTreeMap;
use std::time::Duration;

/// O(1) circular ring-buffer byte queue without O(N^2) memmove.
pub struct BoundedByteQueue {
    buf: Vec<u8>,
    head: usize,
    len: usize,
}

impl BoundedByteQueue {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: vec![0u8; capacity.max(1)],
            head: 0,
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn available_write(&self) -> usize {
        self.buf.len() - self.len
    }

    pub fn enqueue(&mut self, src: &[u8]) -> usize {
        let writable = src.len().min(self.available_write());
        if writable == 0 {
            return 0;
        }
        let cap = self.buf.len();
        let tail = (self.head + self.len) % cap;
        let first = writable.min(cap - tail);
        self.buf[tail..tail + first].copy_from_slice(&src[..first]);
        if writable > first {
            let second = writable - first;
            self.buf[..second].copy_from_slice(&src[first..writable]);
        }
        self.len += writable;
        writable
    }

    pub fn dequeue(&mut self, dst: &mut [u8]) -> usize {
        let readable = dst.len().min(self.len);
        if readable == 0 {
            return 0;
        }
        let cap = self.buf.len();
        let first = readable.min(cap - self.head);
        dst[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        if readable > first {
            let second = readable - first;
            dst[first..readable].copy_from_slice(&self.buf[..second]);
        }
        self.head = (self.head + readable) % cap;
        self.len -= readable;
        readable
    }
}

/// Out-of-order TCP segment reassembler with overlap coalescing and RFC 2018 SACK block generation.
pub struct TcpReassembler {
    next_seq: u32,
    max_buffered_bytes: usize,
    buffered_bytes: usize,
    segments: BTreeMap<u32, Vec<u8>>,
}

impl TcpReassembler {
    pub fn new(initial_seq: u32, max_buffered_bytes: usize) -> Self {
        Self {
            next_seq: initial_seq,
            max_buffered_bytes,
            buffered_bytes: 0,
            segments: BTreeMap::new(),
        }
    }

    pub fn push_segment(&mut self, mut seq: u32, mut data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }
        let behind = self.next_seq.wrapping_sub(seq);
        if behind > 0 && behind < 0x8000_0000 {
            let trim = (behind as usize).min(data.len());
            data = &data[trim..];
            seq = seq.wrapping_add(trim as u32);
        }
        if data.is_empty() {
            return Vec::new();
        }
        if self.buffered_bytes + data.len() > self.max_buffered_bytes && seq != self.next_seq {
            return Vec::new();
        }

        let seg_end = seq.wrapping_add(data.len() as u32);
        let mut merged_start = seq;
        let mut merged_buf = data.to_vec();

        let keys: Vec<u32> = self.segments.keys().copied().collect();
        for k in keys {
            let existing = &self.segments[&k];
            let k_end = k.wrapping_add(existing.len() as u32);
            if !(seg_end < k || merged_start > k_end) {
                let existing = self.segments.remove(&k).unwrap();
                self.buffered_bytes -= existing.len();
                let new_start = k.min(merged_start);
                let new_end = k_end.max(merged_start.wrapping_add(merged_buf.len() as u32));
                let mut combined = vec![0u8; new_end.wrapping_sub(new_start) as usize];
                let off_old = k.wrapping_sub(new_start) as usize;
                combined[off_old..off_old + existing.len()].copy_from_slice(&existing);
                let off_new = merged_start.wrapping_sub(new_start) as usize;
                combined[off_new..off_new + merged_buf.len()].copy_from_slice(&merged_buf);
                merged_start = new_start;
                merged_buf = combined;
            }
        }

        self.buffered_bytes += merged_buf.len();
        self.segments.insert(merged_start, merged_buf);

        let mut ready = Vec::new();
        while let Some(chunk) = self.segments.remove(&self.next_seq) {
            self.buffered_bytes -= chunk.len();
            self.next_seq = self.next_seq.wrapping_add(chunk.len() as u32);
            ready.extend_from_slice(&chunk);
        }
        ready
    }

    pub fn sack_blocks(&self) -> Vec<(u32, u32)> {
        self.segments
            .iter()
            .take(4)
            .map(|(&start, buf)| (start, start.wrapping_add(buf.len() as u32)))
            .collect()
    }
}

pub struct BdpEstimator {
    srtt_us: Option<f64>,
    rttvar_us: f64,
    rto_us: f64,
    peak_bw_bytes_per_sec: f64,
}

impl BdpEstimator {
    pub fn new() -> Self {
        Self {
            srtt_us: None,
            rttvar_us: 0.0,
            rto_us: 1_000_000.0,
            peak_bw_bytes_per_sec: 0.0,
        }
    }

    pub fn on_rtt_sample(&mut self, rtt: Duration, delivered_bytes: usize) {
        let sample_us = rtt.as_micros().max(1) as f64;
        match self.srtt_us {
            None => {
                self.srtt_us = Some(sample_us);
                self.rttvar_us = sample_us / 2.0;
            }
            Some(srtt) => {
                let err = (srtt - sample_us).abs();
                self.rttvar_us = 0.75 * self.rttvar_us + 0.25 * err;
                self.srtt_us = Some(0.875 * srtt + 0.125 * sample_us);
            }
        }
        let srtt = self.srtt_us.unwrap_or(sample_us);
        self.rto_us = (srtt + (4.0 * self.rttvar_us).max(10_000.0)).clamp(50_000.0, 60_000_000.0);
        let bw = (delivered_bytes as f64) / (sample_us / 1_000_000.0);
        self.peak_bw_bytes_per_sec = (self.peak_bw_bytes_per_sec * 0.85).max(bw);
    }

    pub fn recommended_window(&self) -> usize {
        let min_rtt_sec = self.srtt_us.unwrap_or(50_000.0) / 1_000_000.0;
        ((self.peak_bw_bytes_per_sec * min_rtt_sec * 2.0) as usize).clamp(64 * 1024, 16 * 1024 * 1024)
    }

    pub fn rto(&self) -> Duration {
        Duration::from_micros(self.rto_us as u64)
    }
}
