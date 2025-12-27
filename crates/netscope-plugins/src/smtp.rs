//! SMTP Protocol Dissector

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

#[derive(Default)]
pub struct SmtpPlugin;

crate::register_plugin!(SmtpPlugin);

impl ProtocolPlugin for SmtpPlugin {
    fn name(&self) -> &'static str { "SMTP" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("SMTP") { return data.len() >= 4; }
        ctx.has_any_port(&[25, 465, 587]) && data.len() >= 4
    }
    fn theme(&self) -> ProtocolTheme { ProtocolTheme::new((0.9, 0.7, 1.0), (0.35, 0.15, 0.45, 0.3)) }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        let text = std::str::from_utf8(data).ok()?;
        let mut fields = HashMap::new();

        let first_line = text.lines().next()?.trim();
        
        // Check if response (starts with 3-digit code)
        if first_line.len() >= 3 && first_line[..3].chars().all(|c| c.is_ascii_digit()) {
            if let Ok(code) = first_line[..3].parse::<i64>() {
                fields.insert("type".to_string(), FieldValue::String("Response".to_string()));
                fields.insert("response_code".to_string(), FieldValue::Number(code));
                fields.insert("message".to_string(), FieldValue::String(first_line[3..].trim().to_string()));
            }
        } else {
            // Command
            let parts: Vec<&str> = first_line.splitn(2, ' ').collect();
            fields.insert("type".to_string(), FieldValue::String("Command".to_string()));
            fields.insert("command".to_string(), FieldValue::String(parts[0].to_uppercase()));
            if parts.len() > 1 {
                fields.insert("argument".to_string(), FieldValue::String(parts[1].to_string()));
            }
        }

        Some(DissectResult { protocol: "SMTP".to_string(), fields, next_protocol: None, next_offset: None, theme: None })
    }
}
