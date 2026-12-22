//! Standalone Layer 3 GOP-aware semi-reliable media strategy (`vlink_media_strategy`).
//! Sits strictly above Layer 2 encrypted sessions (never bypasses Noise).

#[derive(Debug, Clone, Copy, Default)]
pub struct MediaTelemetry {
    pub tx_queued_bytes: u64,
    pub srtt_ms: u32,
    pub loss_permille: u16,
    pub max_dgram_bytes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaDecision {
    SendStream,
    SendDatagram,
    DropWaitIdr,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MediaFrameMeta {
    pub frame_id: u64,
    pub pts_us: u64,
    pub capture_ms: u64,
    pub payload_len: u32,
    pub ttl_ms: u32,
    pub is_config: bool,
    pub is_keyframe: bool,
}

#[derive(Debug)]
pub struct GopStrategy {
    pub max_queue_bytes: u64,
    pub default_ttl_ms: u32,
    pub pli_interval_ms: u32,
    pub awaiting_idr: bool,
    last_pli_ms: Option<u64>,
    pub frames_sent: u64,
    pub frames_dropped: u64,
    pub pli_requests: u64,
}

impl GopStrategy {
    pub fn new(max_queue_bytes: u64, default_ttl_ms: u32, pli_interval_ms: u32) -> Self {
        Self {
            max_queue_bytes: if max_queue_bytes == 0 { 256 * 1024 } else { max_queue_bytes },
            default_ttl_ms: if default_ttl_ms == 0 { 150 } else { default_ttl_ms },
            pli_interval_ms: if pli_interval_ms == 0 { 500 } else { pli_interval_ms },
            awaiting_idr: false,
            last_pli_ms: None,
            frames_sent: 0,
            frames_dropped: 0,
            pli_requests: 0,
        }
    }

    fn maybe_pli(&mut self, now_ms: u64, on_pli: &mut impl FnMut(u64)) {
        let should = match self.last_pli_ms {
            None => true,
            Some(prev) => now_ms >= prev && (now_ms - prev) >= u64::from(self.pli_interval_ms),
        };
        if should {
            self.last_pli_ms = Some(now_ms);
            self.pli_requests += 1;
            on_pli(now_ms);
        }
    }

    pub fn decide(
        &mut self,
        meta: &MediaFrameMeta,
        tel: Option<&MediaTelemetry>,
        now_ms: u64,
        mut on_pli: impl FnMut(u64),
    ) -> MediaDecision {
        if meta.is_config {
            self.frames_sent += 1;
            return MediaDecision::SendStream;
        }
        let ttl = if meta.ttl_ms == 0 { self.default_ttl_ms } else { meta.ttl_ms };
        let expired = now_ms >= meta.capture_ms && (now_ms - meta.capture_ms) > u64::from(ttl);
        let congested = tel.is_some_and(|t| t.tx_queued_bytes > self.max_queue_bytes);

        if meta.is_keyframe {
            if expired && congested {
                self.awaiting_idr = true;
                self.frames_dropped += 1;
                self.maybe_pli(now_ms, &mut on_pli);
                return MediaDecision::DropWaitIdr;
            }
            self.awaiting_idr = false;
            self.frames_sent += 1;
            return MediaDecision::SendStream; // IDR always travels reliably
        }

        if self.awaiting_idr || expired || congested {
            self.awaiting_idr = true;
            self.frames_dropped += 1;
            self.maybe_pli(now_ms, &mut on_pli);
            return MediaDecision::DropWaitIdr;
        }

        self.frames_sent += 1;
        if tel.is_some_and(|t| t.max_dgram_bytes > 0 && meta.payload_len <= t.max_dgram_bytes) {
            MediaDecision::SendDatagram
        } else {
            MediaDecision::SendStream
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gop_strategy_protects_config_and_idr_and_throttles_pli() {
        let mut s = GopStrategy::new(100_000, 150, 500);
        let ok = MediaTelemetry { tx_queued_bytes: 4096, max_dgram_bytes: 1200, ..Default::default() };
        let hot = MediaTelemetry { tx_queued_bytes: 200_000, max_dgram_bytes: 0, ..Default::default() };
        let mut plis = 0;

        let cfg = MediaFrameMeta { capture_ms: 100, payload_len: 64, is_config: true, ..Default::default() };
        assert_eq!(s.decide(&cfg, Some(&hot), 1000, |_| plis += 1), MediaDecision::SendStream);

        let p = MediaFrameMeta { capture_ms: 1040, payload_len: 900, ..Default::default() };
        assert_eq!(s.decide(&p, Some(&hot), 1050, |_| plis += 1), MediaDecision::DropWaitIdr);
        assert_eq!(plis, 1);
        assert_eq!(s.decide(&p, Some(&ok), 1150, |_| plis += 1), MediaDecision::DropWaitIdr);
        assert_eq!(plis, 1); // rate-limited

        let idr = MediaFrameMeta { capture_ms: 1200, payload_len: 800, is_keyframe: true, ..Default::default() };
        assert_eq!(s.decide(&idr, Some(&ok), 1210, |_| plis += 1), MediaDecision::SendStream);
        assert!(!s.awaiting_idr);
    }
}
