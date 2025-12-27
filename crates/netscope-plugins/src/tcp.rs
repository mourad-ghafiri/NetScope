//! TCP protocol plugin.

use crate::plugin::{DissectResult, FieldValue, ProtocolPlugin, ProtocolTheme, ProtocolLayer, DissectContext};
use etherparse::TcpHeader;
use std::collections::HashMap;

/// TCP layer 4 dissector.
#[derive(Default)]
pub struct TcpPlugin;

crate::register_plugin!(TcpPlugin);

impl ProtocolPlugin for TcpPlugin {
    fn name(&self) -> &'static str {
        "TCP"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Transport
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        // TCP only via IP protocol field hint
        ctx.hint.as_deref() == Some("TCP") && data.len() >= 20
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.9, 0.95, 1.0), (0.15, 0.35, 0.55, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        let (header, _) = TcpHeader::from_slice(data).ok()?;

        let mut fields = HashMap::new();
        
        fields.insert("source_port".to_string(), FieldValue::Number(header.source_port as i64));
        fields.insert("destination_port".to_string(), FieldValue::Number(header.destination_port as i64));
        fields.insert("sequence".to_string(), FieldValue::Number(header.sequence_number as i64));
        fields.insert("acknowledgment".to_string(), FieldValue::Number(header.acknowledgment_number as i64));
        fields.insert("window".to_string(), FieldValue::Number(header.window_size as i64));
        
        // Flags
        let mut flags = Vec::new();
        if header.syn { flags.push("SYN"); }
        if header.ack { flags.push("ACK"); }
        if header.fin { flags.push("FIN"); }
        if header.rst { flags.push("RST"); }
        if header.psh { flags.push("PSH"); }
        if header.urg { flags.push("URG"); }
        fields.insert("flags".to_string(), FieldValue::String(flags.join(", ")));

        // Determine application layer protocol from ports
        let next_protocol = guess_app_protocol(header.source_port, header.destination_port);
        let header_len = (header.data_offset() as usize) * 4;

        Some(DissectResult {
            protocol: self.name().to_string(),
            fields,
            next_offset: Some(header_len), theme: None,
            next_protocol,
        })
    }
}

fn guess_app_protocol(src: u16, dst: u16) -> Option<String> {
    for port in [dst, src] {
        let result = match port {
            20 | 21 => Some("FTP"),
            22 => Some("SSH"),
            25 | 465 | 587 => Some("SMTP"),
            53 => Some("DNS"),
            80 | 8080 => Some("HTTP"),
            110 => Some("POP3"),
            143 => Some("IMAP"),
            443 => Some("TLS"),
            3389 => Some("RDP"),
            5060 | 5061 => Some("SIP"),
            _ => None,
        };
        if result.is_some() {
            return result.map(|s| s.to_string());
        }
    }
    None
}
