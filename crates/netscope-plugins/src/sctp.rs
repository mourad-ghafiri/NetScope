//! SCTP (Stream Control Transmission Protocol) Dissector

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

/// SCTP protocol dissector.
#[derive(Default)]
pub struct SctpPlugin;

crate::register_plugin!(SctpPlugin);

impl ProtocolPlugin for SctpPlugin {
    fn name(&self) -> &'static str {
        "SCTP"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Transport
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        ctx.hint.as_deref() == Some("SCTP") && data.len() >= 12
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.6, 0.8, 0.95), (0.1, 0.3, 0.5, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 12 {
            return None;
        }

        let mut fields = HashMap::new();

        let src_port = u16::from_be_bytes([data[0], data[1]]);
        let dst_port = u16::from_be_bytes([data[2], data[3]]);
        let verification_tag = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let checksum = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);

        fields.insert("source_port".to_string(), FieldValue::Number(src_port as i64));
        fields.insert("destination_port".to_string(), FieldValue::Number(dst_port as i64));
        fields.insert("verification_tag".to_string(), FieldValue::String(format!("0x{:08x}", verification_tag)));
        fields.insert("checksum".to_string(), FieldValue::String(format!("0x{:08x}", checksum)));

        // Parse first chunk type if present
        if data.len() >= 16 {
            let chunk_type = data[12];
            let chunk_flags = data[13];
            let chunk_length = u16::from_be_bytes([data[14], data[15]]);
            
            let chunk_name = Self::chunk_type_name(chunk_type);
            fields.insert("chunk_type".to_string(), FieldValue::String(chunk_name));
            fields.insert("chunk_flags".to_string(), FieldValue::Number(chunk_flags as i64));
            fields.insert("chunk_length".to_string(), FieldValue::Number(chunk_length as i64));
        }

        Some(DissectResult {
            protocol: "SCTP".to_string(),
            fields,
            next_protocol: None,
            next_offset: None, theme: None,
        })
    }
}

impl SctpPlugin {
    fn chunk_type_name(chunk_type: u8) -> String {
        match chunk_type {
            0 => "DATA".to_string(),
            1 => "INIT".to_string(),
            2 => "INIT ACK".to_string(),
            3 => "SACK".to_string(),
            4 => "HEARTBEAT".to_string(),
            5 => "HEARTBEAT ACK".to_string(),
            6 => "ABORT".to_string(),
            7 => "SHUTDOWN".to_string(),
            8 => "SHUTDOWN ACK".to_string(),
            9 => "ERROR".to_string(),
            10 => "COOKIE ECHO".to_string(),
            11 => "COOKIE ACK".to_string(),
            14 => "SHUTDOWN COMPLETE".to_string(),
            _ => format!("Type {}", chunk_type),
        }
    }
}
