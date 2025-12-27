//! POP3 Protocol Dissector (Post Office Protocol v3)

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolTheme, ProtocolLayer, DissectContext};
use std::collections::HashMap;

#[derive(Default)]
pub struct Pop3Plugin;

crate::register_plugin!(Pop3Plugin);

impl ProtocolPlugin for Pop3Plugin {
    fn name(&self) -> &'static str { "POP3" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("POP3") { return data.len() >= 3; }
        
        // POP3 ports: 110 (plain), 995 (POP3S)
        if ctx.has_port(110) && data.len() >= 3 {
            // Check for POP3 patterns: +OK, -ERR, or commands
            if data.starts_with(b"+OK") || data.starts_with(b"-ERR") {
                return true;
            }
            // Commands are uppercase words
            let text = String::from_utf8_lossy(&data[..data.len().min(10)]);
            let cmd = text.split_whitespace().next().unwrap_or("");
            let pop_cmds = ["USER", "PASS", "STAT", "LIST", "RETR", "DELE", "NOOP", "RSET", "QUIT", "TOP", "UIDL", "APOP", "CAPA"];
            if pop_cmds.contains(&cmd) {
                return true;
            }
        }
        false
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.8, 0.5, 0.2), (0.3, 0.2, 0.1, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 3 { return None; }
        let mut fields = HashMap::new();
        
        let text = String::from_utf8_lossy(data);
        let line = text.lines().next().unwrap_or("");
        
        if line.starts_with("+OK") {
            fields.insert("type".to_string(), FieldValue::String("Response".to_string()));
            fields.insert("status".to_string(), FieldValue::String("OK".to_string()));
            let msg = line.trim_start_matches("+OK").trim();
            if !msg.is_empty() {
                fields.insert("message".to_string(), FieldValue::String(msg.to_string()));
            }
        } else if line.starts_with("-ERR") {
            fields.insert("type".to_string(), FieldValue::String("Response".to_string()));
            fields.insert("status".to_string(), FieldValue::String("ERR".to_string()));
            let msg = line.trim_start_matches("-ERR").trim();
            fields.insert("message".to_string(), FieldValue::String(msg.to_string()));
        } else {
            // Command
            fields.insert("type".to_string(), FieldValue::String("Command".to_string()));
            let parts: Vec<&str> = line.splitn(2, ' ').collect();
            fields.insert("command".to_string(), FieldValue::String(parts[0].to_uppercase()));
            if parts.len() > 1 {
                fields.insert("argument".to_string(), FieldValue::String(parts[1].to_string()));
            }
        }

        Some(DissectResult { protocol: "POP3".to_string(), fields, next_protocol: None, next_offset: None, theme: None })
    }
}
