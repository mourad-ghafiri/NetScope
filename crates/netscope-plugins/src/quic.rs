//! QUIC Protocol Dissector
//!
//! Deterministic detection via QUIC version field.

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

/// QUIC protocol dissector.
#[derive(Default)]
pub struct QuicPlugin;

crate::register_plugin!(QuicPlugin);

impl ProtocolPlugin for QuicPlugin {
    fn name(&self) -> &'static str {
        "QUIC"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Application
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("QUIC") {
            return data.len() >= 5;
        }
        // Deterministic: QUIC long header with valid version
        if data.len() >= 5 && (data[0] & 0x80) != 0 {
            let version = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
            return Self::is_quic_version(version);
        }
        false
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.55, 1.0, 0.65), (0.08, 0.38, 0.12, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 5 {
            return None;
        }

        let mut fields = HashMap::new();

        let first_byte = data[0];
        let is_long_header = (first_byte & 0x80) != 0;
        let fixed_bit = (first_byte & 0x40) != 0;

        fields.insert("fixed_bit".to_string(), FieldValue::Bool(fixed_bit));

        if is_long_header {
            fields.insert("header_form".to_string(), FieldValue::String("Long".to_string()));
            
            let packet_type = (first_byte & 0x30) >> 4;
            let type_str = Self::long_header_type(packet_type);
            fields.insert("packet_type".to_string(), FieldValue::String(type_str.clone()));
            fields.insert("type".to_string(), FieldValue::String(type_str));
            
            if data.len() >= 5 {
                let version = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
                fields.insert("version".to_string(), FieldValue::String(format!("0x{:08x}", version)));
                fields.insert("version_name".to_string(), FieldValue::String(Self::version_to_string(version)));
            }

            if data.len() >= 6 {
                let dcid_len = data[5] as usize;
                fields.insert("dcid_length".to_string(), FieldValue::Number(dcid_len as i64));
                
                let dcid_end = 6 + dcid_len;
                if data.len() >= dcid_end + 1 {
                    let scid_len = data[dcid_end] as usize;
                    fields.insert("scid_length".to_string(), FieldValue::Number(scid_len as i64));
                }
            }
        } else {
            fields.insert("header_form".to_string(), FieldValue::String("Short".to_string()));
            fields.insert("type".to_string(), FieldValue::String("1-RTT".to_string()));
            
            let spin_bit = (first_byte & 0x20) != 0;
            let key_phase = (first_byte & 0x04) != 0;
            
            fields.insert("spin_bit".to_string(), FieldValue::Bool(spin_bit));
            fields.insert("key_phase".to_string(), FieldValue::Bool(key_phase));
        }

        Some(DissectResult {
            protocol: "QUIC".to_string(),
            fields,
            next_protocol: None,
            next_offset: None, theme: None,
        })
    }
}

impl QuicPlugin {
    fn is_quic_version(version: u32) -> bool {
        matches!(version, 
            0x00000001 | // QUIC v1
            0x6b3343cf | // QUIC v2
            0xff000000..=0xffffffff | // Draft versions
            0x51303030..=0x51303439 | // Google QUIC
            0x00000000 // Version negotiation
        )
    }

    fn version_to_string(version: u32) -> String {
        match version {
            0x00000000 => "Version Negotiation".to_string(),
            0x00000001 => "QUIC v1 (RFC 9000)".to_string(),
            0x6b3343cf => "QUIC v2".to_string(),
            v if (0xff000000..=0xffffffff).contains(&v) => format!("Draft-{}", v & 0xff),
            v if (0x51303030..=0x51303439).contains(&v) => {
                let q = ((v >> 16) & 0xff) as u8 as char;
                let n1 = ((v >> 8) & 0xff) as u8 as char;
                let n2 = (v & 0xff) as u8 as char;
                format!("Google QUIC {}{}{}", q, n1, n2)
            }
            _ => format!("Unknown (0x{:08x})", version),
        }
    }

    fn long_header_type(packet_type: u8) -> String {
        match packet_type {
            0 => "Initial".to_string(),
            1 => "0-RTT".to_string(),
            2 => "Handshake".to_string(),
            3 => "Retry".to_string(),
            _ => format!("Type {}", packet_type),
        }
    }
}
