//! IPv6 protocol plugin.

use crate::plugin::{DissectResult, FieldValue, ProtocolPlugin, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;
use std::net::Ipv6Addr;

/// IPv6 layer 3 dissector.
#[derive(Default)]
pub struct Ipv6Plugin;

crate::register_plugin!(Ipv6Plugin);

impl ProtocolPlugin for Ipv6Plugin {
    fn name(&self) -> &'static str {
        "IPv6"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Network
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("IPv6") { return data.len() >= 40; }
        data.len() >= 40 && (data[0] >> 4) == 6
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.6, 0.85, 0.6), (0.1, 0.25, 0.1, 0.2))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 40 {
            return None;
        }

        let mut fields = HashMap::new();

        let version = data[0] >> 4;
        fields.insert("version".to_string(), FieldValue::Number(version as i64));

        let traffic_class = ((data[0] & 0x0F) << 4) | (data[1] >> 4);
        fields.insert("traffic_class".to_string(), FieldValue::Number(traffic_class as i64));

        let flow_label = ((data[1] as u32 & 0x0F) << 16) | ((data[2] as u32) << 8) | (data[3] as u32);
        fields.insert("flow_label".to_string(), FieldValue::Number(flow_label as i64));

        let payload_length = u16::from_be_bytes([data[4], data[5]]);
        fields.insert("payload_length".to_string(), FieldValue::Number(payload_length as i64));

        let next_header = data[6];
        fields.insert("next_header".to_string(), FieldValue::Number(next_header as i64));
        fields.insert("next_header_name".to_string(), FieldValue::String(next_header_name(next_header)));

        let hop_limit = data[7];
        fields.insert("hop_limit".to_string(), FieldValue::Number(hop_limit as i64));

        let mut src_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&data[8..24]);
        let source = Ipv6Addr::from(src_bytes);
        fields.insert("source".to_string(), FieldValue::String(source.to_string()));

        let mut dst_bytes = [0u8; 16];
        dst_bytes.copy_from_slice(&data[24..40]);
        let destination = Ipv6Addr::from(dst_bytes);
        fields.insert("destination".to_string(), FieldValue::String(destination.to_string()));

        let next_protocol = match next_header {
            6 => Some("TCP".to_string()),
            17 => Some("UDP".to_string()),
            58 => Some("ICMPv6".to_string()),
            132 => Some("SCTP".to_string()),
            _ => None,
        };

        Some(DissectResult {
            protocol: self.name().to_string(),
            fields,
            next_offset: Some(40), theme: None,
            next_protocol,
        })
    }
}

fn next_header_name(nh: u8) -> String {
    match nh {
        0 => "Hop-by-Hop Options".to_string(),
        6 => "TCP".to_string(),
        17 => "UDP".to_string(),
        41 => "IPv6 Encapsulation".to_string(),
        43 => "Routing".to_string(),
        44 => "Fragment".to_string(),
        50 => "ESP".to_string(),
        51 => "AH".to_string(),
        58 => "ICMPv6".to_string(),
        59 => "No Next Header".to_string(),
        60 => "Destination Options".to_string(),
        132 => "SCTP".to_string(),
        _ => format!("{}", nh),
    }
}
