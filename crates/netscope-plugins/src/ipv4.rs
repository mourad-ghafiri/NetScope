//! IPv4 protocol plugin.

use crate::plugin::{DissectResult, FieldValue, ProtocolPlugin, ProtocolLayer, DissectContext, ProtocolTheme};
use etherparse::Ipv4Header;
use std::collections::HashMap;
use std::net::Ipv4Addr;

/// IPv4 layer 3 dissector.
#[derive(Default)]
pub struct Ipv4Plugin;

crate::register_plugin!(Ipv4Plugin);

impl ProtocolPlugin for Ipv4Plugin {
    fn name(&self) -> &'static str {
        "IPv4"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Network
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("IPv4") { return data.len() >= 20; }
        data.len() >= 20 && (data[0] >> 4) == 4
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.7, 0.9, 0.7), (0.1, 0.3, 0.1, 0.2))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        let (header, _) = Ipv4Header::from_slice(data).ok()?;

        let mut fields = HashMap::new();
        
        fields.insert("version".to_string(), FieldValue::Number(4));
        fields.insert("ihl".to_string(), FieldValue::Number(header.ihl() as i64));
        fields.insert("total_length".to_string(), FieldValue::Number(header.total_len as i64));
        fields.insert("ttl".to_string(), FieldValue::Number(header.time_to_live as i64));
        fields.insert("protocol".to_string(), FieldValue::Number(header.protocol.0 as i64));
        fields.insert("protocol_name".to_string(), FieldValue::String(ip_protocol_name(header.protocol.0)));
        fields.insert("source".to_string(), FieldValue::String(Ipv4Addr::from(header.source).to_string()));
        fields.insert("destination".to_string(), FieldValue::String(Ipv4Addr::from(header.destination).to_string()));

        let next_protocol = match header.protocol.0 {
            1 => Some("ICMP".to_string()),
            2 => Some("IGMP".to_string()),
            6 => Some("TCP".to_string()),
            17 => Some("UDP".to_string()),
            132 => Some("SCTP".to_string()),
            _ => None,
        };

        let header_len = (header.ihl() as usize) * 4;

        Some(DissectResult {
            protocol: self.name().to_string(),
            fields,
            next_offset: Some(header_len), theme: None,
            next_protocol,
        })
    }
}

fn ip_protocol_name(protocol: u8) -> String {
    match protocol {
        1 => "ICMP".to_string(),
        2 => "IGMP".to_string(),
        6 => "TCP".to_string(),
        17 => "UDP".to_string(),
        41 => "IPv6".to_string(),
        47 => "GRE".to_string(),
        50 => "ESP".to_string(),
        51 => "AH".to_string(),
        58 => "ICMPv6".to_string(),
        89 => "OSPF".to_string(),
        132 => "SCTP".to_string(),
        _ => format!("{}", protocol),
    }
}
