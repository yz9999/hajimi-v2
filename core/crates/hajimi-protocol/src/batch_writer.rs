//! 32 KiB stream/datagram batch write coalescer (`OrderedWriter` & `PreparedStreamDatagram`).

pub const MAX_BATCH_COALESCE_BYTES: usize = 32 * 1024;

pub struct OrderedBatchWriter {
    staging: Vec<u8>,
    pub flush_count: u64,
    pub coalesced_chunks: u64,
}

impl OrderedBatchWriter {
    pub fn new() -> Self {
        Self {
            staging: Vec::with_capacity(MAX_BATCH_COALESCE_BYTES),
            flush_count: 0,
            coalesced_chunks: 0,
        }
    }

    pub fn push_stream_chunk(&mut self, chunk: &[u8]) -> Option<Vec<u8>> {
        if chunk.len() >= MAX_BATCH_COALESCE_BYTES && self.staging.is_empty() {
            self.flush_count += 1;
            return Some(chunk.to_vec());
        }
        if self.staging.len() + chunk.len() > MAX_BATCH_COALESCE_BYTES {
            let drained = self.flush_pending();
            self.staging.extend_from_slice(chunk);
            self.coalesced_chunks += 1;
            return drained;
        }
        self.staging.extend_from_slice(chunk);
        self.coalesced_chunks += 1;
        if self.staging.len() == MAX_BATCH_COALESCE_BYTES {
            return self.flush_pending();
        }
        None
    }

    pub fn push_stream_datagram(&mut self, datagram: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
        if datagram.len() > u16::MAX as usize {
            return Err("UDP datagram exceeds 65535-byte framing limit");
        }
        let needed = 2 + datagram.len();
        let mut flushed = None;
        if self.staging.len() + needed > MAX_BATCH_COALESCE_BYTES && !self.staging.is_empty() {
            flushed = self.flush_pending();
        }
        self.staging.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
        self.staging.extend_from_slice(datagram);
        self.coalesced_chunks += 1;
        Ok(flushed)
    }

    pub fn flush_pending(&mut self) -> Option<Vec<u8>> {
        if self.staging.is_empty() {
            return None;
        }
        self.flush_count += 1;
        let mut out = Vec::with_capacity(MAX_BATCH_COALESCE_BYTES);
        std::mem::swap(&mut self.staging, &mut out);
        Some(out)
    }
}
