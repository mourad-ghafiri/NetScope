//! ARP protocol plugin.

use crate::plugin::{DissectResult, FieldValue, ProtocolPlugin, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;
use std::net::Ipv4Addr;

/// ARP (Address Resolution Protocol) dissector.
#[derive(Default)]
pub struct ArpPlugin;

crate::register_plugin!(ArpPlugin);

impl ProtocolPlugin for ArpPlugin {
    fn name(&self) -> &'static str {
        "ARP"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Link
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        ctx.hint.as_deref() == Some("ARP") && data.len() >= 28
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((1.0, 0.9, 0.5), (0.5, 0.4, 0.1, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 28 {
            return None;
        }

        let mut fields = HashMap::new();

        // Hardware Type (2 bytes)
        let hw_type = u16::from_be_bytes([data[0], data[1]]);
        fields.insert("hardware_type".to_string(), FieldValue::Number(hw_type as i64));
        fields.insert("hardware_type_name".to_string(), FieldValue::String(
            if hw_type == 1 { "Ethernet".to_string() } else { format!("{}", hw_type) }
        ));

        // Protocol Type (2 bytes)
        let proto_type = u16::from_be_bytes([data[2], data[3]]);
        fields.insert("protocol_type".to_string(), FieldValue::Number(proto_type as i64));
        fields.insert("protocol_type_name".to_string(), FieldValue::String(
            if proto_type == 0x0800 { "IPv4".to_string() } else { format!("0x{:04X}", proto_type) }
        ));

        // Hardware/Protocol Address Lengths
        let hw_len = data[4];
        let proto_len = data[5];
        fields.insert("hardware_length".to_string(), FieldValue::Number(hw_len as i64));
        fields.insert("protocol_length".to_string(), FieldValue::Number(proto_len as i64));

        // Operation (2 bytes)
        let operation = u16::from_be_bytes([data[6], data[7]]);
        fields.insert("operation".to_string(), FieldValue::Number(operation as i64));
        fields.insert("operation_name".to_string(), FieldValue::String(
            match operation {
                1 => "Request".to_string(),
                2 => "Reply".to_string(),
                3 => "RARP Request".to_string(),
                4 => "RARP Reply".to_string(),
                _ => format!("{}", operation),
            }
        ));

        // For standard Ethernet/IPv4 ARP
        if hw_len == 6 && proto_len == 4 && data.len() >= 28 {
            let sender_mac = format_mac(&data[8..14]);
            let sender_ip = Ipv4Addr::new(data[14], data[15], data[16], data[17]);
            let target_mac = format_mac(&data[18..24]);
            let target_ip = Ipv4Addr::new(data[24], data[25], data[26], data[27]);

            fields.insert("sender_mac".to_string(), FieldValue::String(sender_mac.clone()));
            fields.insert("sender_ip".to_string(), FieldValue::String(sender_ip.to_string()));
            fields.insert("target_mac".to_string(), FieldValue::String(target_mac.clone()));
            fields.insert("target_ip".to_string(), FieldValue::String(target_ip.to_string()));

            let info = match operation {
                1 => format!("Who has {}? Tell {}", target_ip, sender_ip),
                2 => format!("{} is at {}", sender_ip, sender_mac),
                _ => format!("Operation {}", operation),
            };
            fields.insert("info".to_string(), FieldValue::String(info));
        }

        Some(DissectResult {
            protocol: self.name().to_string(),
            fields,
            next_offset: None, theme: None,
            next_protocol: None,
        })
    }
}

fn format_mac(bytes: &[u8]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}
