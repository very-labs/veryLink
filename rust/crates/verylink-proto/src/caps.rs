//! Backward-compatible `VLCAPS` & `VLDRAIN` control frames (encapsulated inside `0x31` PROBE)
//! and session memory budget profiles (`Standard` vs `LowMemory` <2 MB RSS).

pub const PROTO_VER: u16 = 2;

pub const CAP_ABS_FLOW: u32 = 1 << 0;
pub const CAP_CHAN_PRIO: u32 = 1 << 1;
pub const CAP_CHAN_ABORT: u32 = 1 << 2;
pub const CAP_VARINT_CH: u32 = 1 << 3;
pub const CAP_MULTI_BRIDGE: u32 = 1 << 4;
pub const CAP_TIERED_AUTH: u32 = 1 << 5;

pub const LOCAL_CAPS: u32 =
    CAP_ABS_FLOW | CAP_CHAN_PRIO | CAP_CHAN_ABORT | CAP_VARINT_CH | CAP_MULTI_BRIDGE | CAP_TIERED_AUTH;

pub const INITIAL_STREAM_WIN: u32 = 64 * 1024;
pub const MAX_STREAM_WIN: u32 = 2 * 1024 * 1024;
pub const MAX_CONN_WIN: u32 = 8 * 1024 * 1024;
pub const CONN_MUX_MEM_CAP: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryProfile {
    pub max_stream_win: u32,
    pub max_conn_win: u32,
    pub mux_mem_cap: usize,
    pub tcp_out_cap: usize,
    pub tcp_highwater: usize,
}

impl MemoryProfile {
    pub const STANDARD: Self = Self {
        max_stream_win: MAX_STREAM_WIN,
        max_conn_win: MAX_CONN_WIN,
        mux_mem_cap: CONN_MUX_MEM_CAP,
        tcp_out_cap: 8 * 1024 * 1024,
        tcp_highwater: 3 * 1024 * 1024,
    };

    /// `< 2 MB` RSS profile for strict sandboxes (e.g. mobile keyboard extensions).
    pub const LOW_MEMORY: Self = Self {
        max_stream_win: INITIAL_STREAM_WIN,
        max_conn_win: 256 * 1024,
        mux_mem_cap: 512 * 1024,
        tcp_out_cap: 256 * 1024,
        tcp_highwater: 96 * 1024,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapsFrame {
    pub proto_ver: u16,
    pub caps_mask: u32,
    pub max_stream_win: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainFrame {
    pub grace_seconds: u16,
    pub flags: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeControl {
    PlainProbe,
    Caps(CapsFrame),
    Drain(DrainFrame),
}

pub fn encode_caps_probe(frame: CapsFrame) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..6].copy_from_slice(b"VLCAPS");
    out[6..8].copy_from_slice(&frame.proto_ver.to_be_bytes());
    out[8..12].copy_from_slice(&frame.caps_mask.to_be_bytes());
    out[12..16].copy_from_slice(&frame.max_stream_win.to_be_bytes());
    out
}

pub fn encode_drain_probe(frame: DrainFrame) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[..7].copy_from_slice(b"VLDRAIN");
    out[7..9].copy_from_slice(&frame.grace_seconds.to_be_bytes());
    out[9] = frame.flags;
    out
}

pub fn decode_probe_payload(payload: &[u8]) -> ProbeControl {
    if payload.len() == 16 && &payload[..6] == b"VLCAPS" {
        return ProbeControl::Caps(CapsFrame {
            proto_ver: u16::from_be_bytes([payload[6], payload[7]]),
            caps_mask: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
            max_stream_win: u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]),
        });
    }
    if payload.len() == 10 && &payload[..7] == b"VLDRAIN" {
        return ProbeControl::Drain(DrainFrame {
            grace_seconds: u16::from_be_bytes([payload[7], payload[8]]),
            flags: payload[9],
        });
    }
    ProbeControl::PlainProbe
}

/// Negotiate effective capabilities & stream window ceiling (immutable once negotiated).
pub fn negotiate(local_profile: MemoryProfile, peer: CapsFrame) -> (u32, u32) {
    let caps = LOCAL_CAPS & peer.caps_mask;
    if (caps & CAP_ABS_FLOW) == 0 {
        return (caps, INITIAL_STREAM_WIN);
    }
    let raw = peer.max_stream_win.min(local_profile.max_stream_win);
    let mut sw = INITIAL_STREAM_WIN;
    while sw < local_profile.max_stream_win && (sw << 1) <= raw {
        sw <<= 1;
    }
    (caps, sw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_and_drain_wire_compat() {
        let cf = CapsFrame { proto_ver: PROTO_VER, caps_mask: LOCAL_CAPS, max_stream_win: MAX_STREAM_WIN };
        let wire = encode_caps_probe(cf);
        assert_eq!(decode_probe_payload(&wire), ProbeControl::Caps(cf));

        let (caps, sw_std) = negotiate(MemoryProfile::STANDARD, cf);
        assert_eq!(caps, LOCAL_CAPS);
        assert_eq!(sw_std, MAX_STREAM_WIN);

        let (_, sw_low) = negotiate(MemoryProfile::LOW_MEMORY, cf);
        assert_eq!(sw_low, INITIAL_STREAM_WIN);

        let df = DrainFrame { grace_seconds: 30, flags: 0 };
        assert_eq!(decode_probe_payload(&encode_drain_probe(df)), ProbeControl::Drain(df));
        assert_eq!(decode_probe_payload(&[1, 2, 3, 4]), ProbeControl::PlainProbe);
    }
}
