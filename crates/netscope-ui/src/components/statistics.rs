//! Protocol statistics tracking.

use std::collections::HashMap;

/// Protocol statistics tracking.
#[derive(Debug, Clone, Default)]
pub struct ProtocolStats {
    /// Protocol -> packet count.
    pub protocol_counts: HashMap<String, u64>,
    /// Protocol -> byte count.
    pub protocol_bytes: HashMap<String, u64>,
    /// Source IP -> packet count.
    pub endpoint_counts: HashMap<String, u64>,
    /// (src, dst) -> packet count for conversations.
    pub conversation_counts: HashMap<(String, String), u64>,
    /// Packet length histogram bins.
    pub length_distribution: [u64; 8],
}

impl ProtocolStats {
    /// Create new empty statistics.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a packet with all its protocol layers.
    pub fn record_packet(
        &mut self,
        all_protocols: &[String],
        top_protocol: &str,
        source: &str,
        destination: &str,
        length: u32,
    ) {
        // Count each protocol layer
        for protocol in all_protocols {
            *self.protocol_counts.entry(protocol.clone()).or_insert(0) += 1;
            *self.protocol_bytes.entry(protocol.clone()).or_insert(0) += length as u64;
        }

        // Fallback for empty protocols
        if all_protocols.is_empty() && !top_protocol.is_empty() {
            *self.protocol_counts.entry(top_protocol.to_string()).or_insert(0) += 1;
            *self.protocol_bytes.entry(top_protocol.to_string()).or_insert(0) += length as u64;
        }

        // Endpoint counts
        if !source.is_empty() {
            *self.endpoint_counts.entry(source.to_string()).or_insert(0) += 1;
        }
        if !destination.is_empty() {
            *self.endpoint_counts.entry(destination.to_string()).or_insert(0) += 1;
        }

        // Conversation counts
        if !source.is_empty() && !destination.is_empty() {
            let key = if source < destination {
                (source.to_string(), destination.to_string())
            } else {
                (destination.to_string(), source.to_string())
            };
            *self.conversation_counts.entry(key).or_insert(0) += 1;
        }

        // Length distribution
        let bin = match length {
            0..=64 => 0,
            65..=128 => 1,
            129..=256 => 2,
            257..=512 => 3,
            513..=1024 => 4,
            1025..=1500 => 5,
            1501..=9000 => 6,
            _ => 7,
        };
        self.length_distribution[bin] += 1;
    }
}
