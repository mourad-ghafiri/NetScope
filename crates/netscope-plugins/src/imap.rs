//! IMAP Protocol Dissector (Internet Message Access Protocol)

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolTheme, ProtocolLayer, DissectContext};
use std::collections::HashMap;

#[derive(Default)]
pub struct ImapPlugin;

crate::register_plugin!(ImapPlugin);

impl ProtocolPlugin for ImapPlugin {
    fn name(&self) -> &'static str { "IMAP" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("IMAP") { return data.len() >= 4; }
        
        // IMAP ports: 143 (plain), 993 (IMAPS)
        if ctx.has_port(143) && data.len() >= 4 {
            // Check for IMAP patterns: starts with "* " or tag like "A001 "
            if data.starts_with(b"* ") || (data[0].is_ascii_alphanumeric() && data.len() > 5) {
                return true;
            }
        }
        false
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.9, 0.6, 0.3), (0.4, 0.2, 0.1, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 4 { return None; }
        let mut fields = HashMap::new();
        
        let text = String::from_utf8_lossy(data);
        let line = text.lines().next().unwrap_or("");
        
        if line.starts_with("* ") {
            // Untagged response
            fields.insert("type".to_string(), FieldValue::String("Untagged Response".to_string()));
            let response = line.trim_start_matches("* ").split_whitespace().next().unwrap_or("");
            fields.insert("response".to_string(), FieldValue::String(response.to_string()));
        } else if line.starts_with("+ ") {
            // Continuation
            fields.insert("type".to_string(), FieldValue::String("Continuation".to_string()));
        } else {
            // Tagged command or response
            let parts: Vec<&str> = line.splitn(3, ' ').collect();
            if parts.len() >= 2 {
                fields.insert("tag".to_string(), FieldValue::String(parts[0].to_string()));
                let cmd = parts[1].to_uppercase();
                
                let is_response = cmd == "OK" || cmd == "NO" || cmd == "BAD" || cmd == "BYE";
                if is_response {
                    fields.insert("type".to_string(), FieldValue::String("Response".to_string()));
                    fields.insert("status".to_string(), FieldValue::String(cmd));
                } else {
                    fields.insert("type".to_string(), FieldValue::String("Command".to_string()));
                    fields.insert("command".to_string(), FieldValue::String(cmd));
                }
            }
        }

        Some(DissectResult { protocol: "IMAP".to_string(), fields, next_protocol: None, next_offset: None, theme: None })
    }
}
