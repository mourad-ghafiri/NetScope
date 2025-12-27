//! Packet data structures.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Quick display summary for packet list view.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PacketSummary {
    /// Source address (IP or MAC).
    pub source: String,
    /// Destination address (IP or MAC).
    pub destination: String,
    /// Highest-level protocol detected.
    pub protocol: String,
    /// Protocol color for UI display (hex format).
    pub protocol_color: Option<String>,
    /// Short info string (e.g., "80 → 443 [SYN]").
    pub info: String,
    /// Port information (e.g., "80 → 443" for TCP/UDP, empty for others).
    pub port: String,
}

impl PacketSummary {
    pub fn new(source: String, destination: String, protocol: String, info: String) -> Self {
        Self {
            source,
            destination,
            protocol,
            protocol_color: None, // Colors are provided by plugin themes
            info,
            port: String::new(),
        }
    }

    /// Set protocol color from a theme.
    pub fn with_color(mut self, color: Option<String>) -> Self {
        self.protocol_color = color;
        self
    }
}

/// Represents a captured network packet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Packet {
    /// Unique packet identifier within the capture session.
    pub id: u64,
    /// Timestamp when packet was captured.
    pub timestamp: DateTime<Utc>,
    /// Raw packet data.
    pub data: Vec<u8>,
    /// Packet length (may differ from data.len() if truncated).
    pub length: usize,
    /// Summary for quick display in packet list.
    pub summary: PacketSummary,
}

impl Packet {
    /// Create a new packet from raw data (with default empty summary).
    pub fn new(id: u64, data: Vec<u8>) -> Self {
        let length = data.len();
        Self {
            id,
            timestamp: Utc::now(),
            data,
            length,
            summary: PacketSummary::default(),
        }
    }

    /// Create a packet with a pre-computed summary.
    pub fn with_summary(id: u64, data: Vec<u8>, summary: PacketSummary) -> Self {
        let length = data.len();
        Self {
            id,
            timestamp: Utc::now(),
            data,
            length,
            summary,
        }
    }

    /// Update the packet's summary after dissection.
    pub fn set_summary(&mut self, summary: PacketSummary) {
        self.summary = summary;
    }

    /// Get elapsed time since capture start (for display).
    pub fn elapsed_since(&self, start: DateTime<Utc>) -> f64 {
        let duration = self.timestamp - start;
        duration.num_milliseconds() as f64 / 1000.0
    }
}
