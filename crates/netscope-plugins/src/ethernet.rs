//! Ethernet II protocol plugin.

use crate::plugin::{DissectResult, FieldValue, ProtocolPlugin, ProtocolLayer, DissectContext, ProtocolTheme};
use etherparse::Ethernet2Header;
use std::collections::HashMap;

/// Ethernet II layer 2 dissector.
#[derive(Default)]
pub struct EthernetPlugin;

crate::register_plugin!(EthernetPlugin);

impl ProtocolPlugin for EthernetPlugin {
    fn name(&self) -> &'static str {
        "Ethernet"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Link
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        ctx.hint.is_none() && data.len() >= 14
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.7, 0.7, 0.7), (0.2, 0.2, 0.2, 0.2))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 14 {
            return None;
        }

        let header = Ethernet2Header::from_slice(data).ok()?.0;

        let mut fields = HashMap::new();
        
        fields.insert(
            "source".to_string(),
            FieldValue::String(format_mac(&header.source)),
        );
        fields.insert(
            "destination".to_string(),
            FieldValue::String(format_mac(&header.destination)),
        );
        fields.insert(
            "ether_type".to_string(),
            FieldValue::Number(header.ether_type.0 as i64),
        );
        fields.insert(
            "ether_type_name".to_string(),
            FieldValue::String(ether_type_name(header.ether_type.0)),
        );

        let next_protocol = match header.ether_type.0 {
            0x0800 => Some("IPv4".to_string()),
            0x0806 => Some("ARP".to_string()),
            0x86DD => Some("IPv6".to_string()),
            0x8100 => Some("VLAN".to_string()),
            _ => None,
        };

        Some(DissectResult {
            protocol: self.name().to_string(),
            fields,
            next_offset: Some(14), theme: None,
            next_protocol,
        })
    }
}

fn format_mac(bytes: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

fn ether_type_name(ether_type: u16) -> String {
    match ether_type {
        0x0800 => "IPv4".to_string(),
        0x0806 => "ARP".to_string(),
        0x86DD => "IPv6".to_string(),
        0x8100 => "802.1Q VLAN".to_string(),
        0x88A8 => "802.1ad QinQ".to_string(),
        0x8847 => "MPLS Unicast".to_string(),
        0x8848 => "MPLS Multicast".to_string(),
        _ => format!("0x{:04X}", ether_type),
    }
}
