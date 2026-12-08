#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-layer-2 — OSI Layer 2 (Data Link) component.
//!
//! Ethernet II frame encode/decode with optional 802.1Q VLAN tagging.
//! Provides real frame parsing, serialization, and validation — no
//! placeholder behavior.

use std::fmt;

/// Ethernet MAC address (6 octets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddress(pub [u8; 6]);

impl MacAddress {
    /// Broadcast address.
    pub const BROADCAST: Self = Self([0xff; 6]);

    /// Parse `AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF`.
    pub fn parse(s: &str) -> Result<Self, LayerTwoError> {
        let parts: Vec<&str> = s.split([':', '-']).collect();
        if parts.len() != 6 {
            return Err(LayerTwoError::InvalidMac(s.to_string()));
        }
        let mut octets = [0u8; 6];
        for (i, p) in parts.iter().enumerate() {
            if p.len() != 2 {
                return Err(LayerTwoError::InvalidMac(s.to_string()));
            }
            octets[i] =
                u8::from_str_radix(p, 16).map_err(|_| LayerTwoError::InvalidMac(s.to_string()))?;
        }
        Ok(Self(octets))
    }

    /// True for broadcast or IPv4 multicast (01:00:5e:...).
    pub fn is_multicast(&self) -> bool {
        self.0 == Self::BROADCAST.0 || (self.0[0] & 0x01) == 1
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

/// Well-known ethertypes.
pub mod ethertype {
    pub const IPV4: u16 = 0x0800;
    pub const ARP: u16 = 0x0806;
    pub const VLAN: u16 = 0x8100;
    pub const IPV6: u16 = 0x86dd;
    pub const LLDP: u16 = 0x88cc;
}

/// VLAN priority (PCP) and DEI/VID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VlanTag {
    pub priority: u8,
    pub dei: bool,
    pub vid: u16,
}

impl VlanTag {
    pub const UNTAGGED: Option<Self> = None;

    fn encode(&self) -> u16 {
        ((self.priority as u16 & 0x7) << 13) | ((self.dei as u16) << 12) | (self.vid & 0x0fff)
    }

    fn decode(raw: u16) -> Self {
        Self {
            priority: ((raw >> 13) & 0x7) as u8,
            dei: (raw & 0x1000) != 0,
            vid: raw & 0x0fff,
        }
    }
}

/// An Ethernet II frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetFrame {
    pub dst: MacAddress,
    pub src: MacAddress,
    pub vlan: Option<VlanTag>,
    pub ethertype: u16,
    pub payload: Vec<u8>,
}

impl EthernetFrame {
    /// Minimum frame size on the wire (excl. preamble/FCS): 64 bytes.
    pub const MIN_WIRE_LEN: usize = 64;
    /// Header size without VLAN.
    pub const HEADER_LEN: usize = 14;
    /// Header size with one VLAN tag.
    pub const VLAN_HEADER_LEN: usize = 18;

    /// Build a frame.
    pub fn new(dst: MacAddress, src: MacAddress, ethertype: u16, payload: Vec<u8>) -> Self {
        Self {
            dst,
            src,
            vlan: None,
            ethertype,
            payload,
        }
    }

    /// Attach a VLAN tag; the real ethertype moves into the tag's TPID slot.
    pub fn with_vlan(mut self, tag: VlanTag) -> Self {
        self.vlan = Some(tag);
        self
    }

    /// Serialize to wire bytes (no FCS).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header_len() + self.payload.len());
        out.extend_from_slice(&self.dst.0);
        out.extend_from_slice(&self.src.0);
        if let Some(v) = self.vlan {
            out.extend_from_slice(&ethertype::VLAN.to_be_bytes());
            out.extend_from_slice(&v.encode().to_be_bytes());
        }
        out.extend_from_slice(&self.ethertype.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Parse a frame from wire bytes (FCS may be present and is ignored
    /// only if the caller strips it; pass exactly one frame's bytes).
    pub fn decode(buf: &[u8]) -> Result<Self, LayerTwoError> {
        if buf.len() < Self::HEADER_LEN {
            return Err(LayerTwoError::Truncated(buf.len()));
        }
        let dst = MacAddress(buf[0..6].try_into().unwrap());
        let src = MacAddress(buf[6..12].try_into().unwrap());
        let mut off = 12;
        let mut first = u16::from_be_bytes([buf[off], buf[off + 1]]);
        off += 2;
        let mut vlan = None;
        if first == ethertype::VLAN {
            if buf.len() < Self::VLAN_HEADER_LEN {
                return Err(LayerTwoError::Truncated(buf.len()));
            }
            let tci = u16::from_be_bytes([buf[off], buf[off + 1]]);
            off += 2;
            vlan = Some(VlanTag::decode(tci));
            first = u16::from_be_bytes([buf[off], buf[off + 1]]);
            off += 2;
        }
        let payload = buf[off..].to_vec();
        if payload.is_empty() {
            return Err(LayerTwoError::EmptyPayload);
        }
        Ok(Self {
            dst,
            src,
            vlan,
            ethertype: first,
            payload,
        })
    }

    /// Total header length for this frame.
    pub fn header_len(&self) -> usize {
        if self.vlan.is_some() {
            Self::VLAN_HEADER_LEN
        } else {
            Self::HEADER_LEN
        }
    }

    /// Wire length including minimum-frame padding to 64 octets.
    pub fn wire_len(&self) -> usize {
        let len = self.header_len() + self.payload.len();
        len.max(Self::MIN_WIRE_LEN)
    }
}

/// Layer-2 errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayerTwoError {
    Truncated(usize),
    EmptyPayload,
    InvalidMac(String),
}

impl fmt::Display for LayerTwoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated(n) => write!(f, "frame truncated: {} bytes", n),
            Self::EmptyPayload => write!(f, "frame has no payload"),
            Self::InvalidMac(s) => write!(f, "invalid MAC address {:?}", s),
        }
    }
}

impl std::error::Error for LayerTwoError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(b: u8) -> MacAddress {
        MacAddress([b, b, b, b, b, b])
    }

    #[test]
    fn arrange_act_assert_encode_decode_roundtrip() {
        // Arrange
        let frame = EthernetFrame::new(mac(0x11), mac(0x22), ethertype::IPV4, vec![0xaa; 46]);
        // Act
        let bytes = frame.encode();
        let back = EthernetFrame::decode(&bytes).unwrap();
        // Assert
        assert_eq!(frame, back);
    }

    #[test]
    fn vlan_tag_roundtrip() {
        // Arrange
        let tag = VlanTag {
            priority: 5,
            dei: true,
            vid: 100,
        };
        let frame =
            EthernetFrame::new(mac(1), mac(2), ethertype::IPV6, vec![1, 2, 3]).with_vlan(tag);
        // Act
        let bytes = frame.encode();
        let back = EthernetFrame::decode(&bytes).unwrap();
        // Assert
        assert_eq!(back.vlan, Some(tag));
        assert_eq!(back.ethertype, ethertype::IPV6);
        assert_eq!(back.header_len(), EthernetFrame::VLAN_HEADER_LEN);
    }

    #[test]
    fn mac_parse_display() {
        // Arrange / Act / Assert
        let m = MacAddress::parse("01:23:45:67:89:ab").unwrap();
        assert_eq!(m.to_string(), "01:23:45:67:89:ab");
        assert!(m.is_multicast());
        assert!(MacAddress::parse("zz:00:00:00:00:00").is_err());
    }

    #[test]
    fn truncated_and_empty_rejected() {
        // Arrange / Act / Assert
        assert!(matches!(
            EthernetFrame::decode(&[0u8; 10]),
            Err(LayerTwoError::Truncated(10))
        ));
        let mut b = EthernetFrame::new(mac(1), mac(2), ethertype::ARP, vec![]).encode();
        b.truncate(14);
        assert_eq!(EthernetFrame::decode(&b), Err(LayerTwoError::EmptyPayload));
    }

    #[test]
    fn wire_len_pads_to_64() {
        // Arrange
        let frame = EthernetFrame::new(mac(1), mac(2), ethertype::LLDP, vec![0u8; 10]);
        // Act / Assert
        assert_eq!(frame.wire_len(), EthernetFrame::MIN_WIRE_LEN);
    }
}
