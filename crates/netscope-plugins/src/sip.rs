//! SIP Protocol Dissector

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

#[derive(Default)]
pub struct SipPlugin;

crate::register_plugin!(SipPlugin);

impl ProtocolPlugin for SipPlugin {
    fn name(&self) -> &'static str { "SIP" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("SIP") { return Self::looks_like_sip(data); }
        // Port-based (5060, 5061)
        if ctx.has_any_port(&[5060, 5061]) { return Self::looks_like_sip(data); }
        false
    }
    fn theme(&self) -> ProtocolTheme { ProtocolTheme::new((1.0, 0.75, 0.85), (0.45, 0.15, 0.25, 0.3)) }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        let text = std::str::from_utf8(data).ok()?;
        let mut fields = HashMap::new();

        let first_line = text.lines().next()?;
        
        if first_line.starts_with("SIP/") {
            // Response
            let parts: Vec<&str> = first_line.splitn(3, ' ').collect();
            if parts.len() >= 2 {
                fields.insert("type".to_string(), FieldValue::String("Response".to_string()));
                if let Ok(code) = parts[1].parse::<i64>() {
                    fields.insert("status_code".to_string(), FieldValue::Number(code));
                }
            }
        } else {
            // Request
            let parts: Vec<&str> = first_line.split_whitespace().collect();
            if parts.len() >= 2 {
                fields.insert("type".to_string(), FieldValue::String("Request".to_string()));
                fields.insert("method".to_string(), FieldValue::String(parts[0].to_string()));
                fields.insert("request_uri".to_string(), FieldValue::String(parts[1].to_string()));
            }
        }

        // Parse Call-ID header
        for line in text.lines().skip(1) {
            if line.to_lowercase().starts_with("call-id:") {
                fields.insert("call_id".to_string(), FieldValue::String(line[8..].trim().to_string()));
                break;
            }
        }

        Some(DissectResult { protocol: "SIP".to_string(), fields, next_protocol: None, next_offset: None, theme: None })
    }
}

impl SipPlugin {
    fn looks_like_sip(data: &[u8]) -> bool {
        if data.len() < 4 { return false; }
        let methods: &[&[u8]] = &[b"INVI", b"ACK ", b"BYE ", b"CANC", b"REGI", b"OPTI", b"SIP/"];
        methods.iter().any(|m| data.starts_with(m))
    }
}
