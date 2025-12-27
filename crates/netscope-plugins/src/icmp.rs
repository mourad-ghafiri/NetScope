//! ICMP (Internet Control Message Protocol) Dissector

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

/// ICMP protocol dissector.
#[derive(Default)]
pub struct IcmpPlugin;

crate::register_plugin!(IcmpPlugin);

impl ProtocolPlugin for IcmpPlugin {
    fn name(&self) -> &'static str {
        "ICMP"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Network
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        ctx.hint.as_deref() == Some("ICMP") && data.len() >= 4
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.9, 0.7, 0.9), (0.35, 0.15, 0.35, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 4 {
            return None;
        }

        let mut fields = HashMap::new();

        let icmp_type = data[0];
        let code = data[1];
        let checksum = u16::from_be_bytes([data[2], data[3]]);

        let type_str = Self::type_to_string(icmp_type);
        fields.insert("type".to_string(), FieldValue::String(type_str.clone()));
        fields.insert("type_code".to_string(), FieldValue::Number(icmp_type as i64));
        fields.insert("code".to_string(), FieldValue::Number(code as i64));
        fields.insert("checksum".to_string(), FieldValue::String(format!("0x{:04x}", checksum)));

        match icmp_type {
            0 | 8 => {
                // Echo Reply/Request
                if data.len() >= 8 {
                    let identifier = u16::from_be_bytes([data[4], data[5]]);
                    let sequence = u16::from_be_bytes([data[6], data[7]]);
                    fields.insert("identifier".to_string(), FieldValue::Number(identifier as i64));
                    fields.insert("sequence".to_string(), FieldValue::Number(sequence as i64));
                    if data.len() > 8 {
                        fields.insert("data_length".to_string(), FieldValue::Number((data.len() - 8) as i64));
                    }
                }
            }
            3 => {
                let code_str = Self::unreachable_code_to_string(code);
                fields.insert("code_description".to_string(), FieldValue::String(code_str));
            }
            11 => {
                let code_str = if code == 0 { "TTL exceeded in transit" } else { "Fragment reassembly time exceeded" };
                fields.insert("code_description".to_string(), FieldValue::String(code_str.to_string()));
            }
            _ => {}
        }

        Some(DissectResult {
            protocol: "ICMP".to_string(),
            fields,
            next_protocol: None,
            next_offset: None, theme: None,
        })
    }
}

impl IcmpPlugin {
    fn type_to_string(icmp_type: u8) -> String {
        match icmp_type {
            0 => "Echo Reply".to_string(),
            3 => "Destination Unreachable".to_string(),
            4 => "Source Quench".to_string(),
            5 => "Redirect".to_string(),
            8 => "Echo Request".to_string(),
            9 => "Router Advertisement".to_string(),
            10 => "Router Solicitation".to_string(),
            11 => "Time Exceeded".to_string(),
            12 => "Parameter Problem".to_string(),
            13 => "Timestamp Request".to_string(),
            14 => "Timestamp Reply".to_string(),
            _ => format!("Type {}", icmp_type),
        }
    }

    fn unreachable_code_to_string(code: u8) -> String {
        match code {
            0 => "Network Unreachable".to_string(),
            1 => "Host Unreachable".to_string(),
            2 => "Protocol Unreachable".to_string(),
            3 => "Port Unreachable".to_string(),
            4 => "Fragmentation Needed".to_string(),
            5 => "Source Route Failed".to_string(),
            _ => format!("Code {}", code),
        }
    }
}
