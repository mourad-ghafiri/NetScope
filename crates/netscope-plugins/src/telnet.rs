//! Telnet Protocol Dissector

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolTheme, ProtocolLayer, DissectContext};
use std::collections::HashMap;

#[derive(Default)]
pub struct TelnetPlugin;

crate::register_plugin!(TelnetPlugin);

impl ProtocolPlugin for TelnetPlugin {
    fn name(&self) -> &'static str { "Telnet" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("Telnet") { return data.len() >= 1; }
        
        // Telnet port: 23
        if ctx.has_port(23) && data.len() >= 1 {
            // Check for telnet IAC commands (0xFF) or printable ASCII
            if data[0] == 0xFF || data.iter().all(|&b| b.is_ascii() || b == 0xFF) {
                return true;
            }
        }
        false
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.6, 0.8, 0.6), (0.2, 0.3, 0.2, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.is_empty() { return None; }
        let mut fields = HashMap::new();
        
        // Check for IAC (Interpret As Command) sequences
        if data[0] == 0xFF && data.len() >= 2 {
            let command = data[1];
            let cmd_name = match command {
                240 => "SE (Subnegotiation End)",
                241 => "NOP",
                242 => "Data Mark",
                243 => "Break",
                244 => "Interrupt Process",
                245 => "Abort Output",
                246 => "Are You There",
                247 => "Erase Character",
                248 => "Erase Line",
                249 => "Go Ahead",
                250 => "SB (Subnegotiation Begin)",
                251 => "WILL",
                252 => "WON'T",
                253 => "DO",
                254 => "DON'T",
                255 => "IAC",
                _ => "Unknown"
            };
            
            fields.insert("type".to_string(), FieldValue::String("Command".to_string()));
            fields.insert("command".to_string(), FieldValue::String(cmd_name.to_string()));
            fields.insert("command_code".to_string(), FieldValue::Number(command as i64));
            
            // Parse option if present (for WILL/WON'T/DO/DON'T)
            if command >= 251 && command <= 254 && data.len() >= 3 {
                let option = data[2];
                let opt_name = match option {
                    0 => "Binary Transmission",
                    1 => "Echo",
                    3 => "Suppress Go Ahead",
                    5 => "Status",
                    6 => "Timing Mark",
                    24 => "Terminal Type",
                    31 => "Window Size",
                    32 => "Terminal Speed",
                    33 => "Remote Flow Control",
                    34 => "Linemode",
                    36 => "Environment Variables",
                    _ => "Unknown Option"
                };
                fields.insert("option".to_string(), FieldValue::String(opt_name.to_string()));
                fields.insert("option_code".to_string(), FieldValue::Number(option as i64));
            }
        } else {
            // Data payload
            fields.insert("type".to_string(), FieldValue::String("Data".to_string()));
            let text = String::from_utf8_lossy(data);
            let preview: String = text.chars().take(50).collect();
            fields.insert("data_preview".to_string(), FieldValue::String(preview));
            fields.insert("data_length".to_string(), FieldValue::Number(data.len() as i64));
        }

        Some(DissectResult { protocol: "Telnet".to_string(), fields, next_protocol: None, next_offset: None, theme: None })
    }
}
