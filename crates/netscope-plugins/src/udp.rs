//! UDP protocol plugin.

use crate::plugin::{DissectResult, FieldValue, ProtocolPlugin, ProtocolTheme, ProtocolLayer, DissectContext};
use etherparse::UdpHeader;
use std::collections::HashMap;

/// UDP layer 4 dissector.
#[derive(Default)]
pub struct UdpPlugin;

crate::register_plugin!(UdpPlugin);

impl ProtocolPlugin for UdpPlugin {
    fn name(&self) -> &'static str {
        "UDP"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Transport
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        // UDP only via IP protocol field hint
        ctx.hint.as_deref() == Some("UDP") && data.len() >= 8
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.9, 1.0, 1.0), (0.15, 0.45, 0.5, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        let (header, _) = UdpHeader::from_slice(data).ok()?;

        let mut fields = HashMap::new();
        
        fields.insert("source_port".to_string(), FieldValue::Number(header.source_port as i64));
        fields.insert("destination_port".to_string(), FieldValue::Number(header.destination_port as i64));
        fields.insert("length".to_string(), FieldValue::Number(header.length as i64));
        fields.insert("checksum".to_string(), FieldValue::Number(header.checksum as i64));

        // Determine application layer protocol from ports
        let next_protocol = guess_app_protocol(header.source_port, header.destination_port);

        Some(DissectResult {
            protocol: self.name().to_string(),
            fields,
            next_offset: Some(8), theme: None,
            next_protocol,
        })
    }
}

fn guess_app_protocol(src: u16, dst: u16) -> Option<String> {
    for port in [dst, src] {
        let result = match port {
            53 | 5353 => Some("DNS"),
            67 | 68 => Some("DHCP"),
            123 => Some("NTP"),
            161 | 162 => Some("SNMP"),
            443 => Some("QUIC"),
            500 => Some("IKE"),
            514 => Some("Syslog"),
            1194 => Some("OpenVPN"),
            1883 | 8883 => Some("MQTT"),
            1900 => Some("SSDP"),
            4500 => Some("IPSec-NAT-T"),
            5060 | 5061 => Some("SIP"),
            51820 => Some("WireGuard"),
            _ => None,
        };
        if result.is_some() {
            return result.map(|s| s.to_string());
        }
    }
    None
}
