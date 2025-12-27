//! NTP Protocol Dissector

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

#[derive(Default)]
pub struct NtpPlugin;

crate::register_plugin!(NtpPlugin);

impl ProtocolPlugin for NtpPlugin {
    fn name(&self) -> &'static str { "NTP" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("NTP") { return data.len() >= 48; }
        // Port-based (123) + structure validation
        if ctx.has_port(123) && data.len() >= 48 {
            let li_vn_mode = data[0];
            let mode = li_vn_mode & 0x07;
            let version = (li_vn_mode >> 3) & 0x07;
            return mode <= 7 && version >= 1 && version <= 4;
        }
        false
    }
    fn theme(&self) -> ProtocolTheme { ProtocolTheme::new((1.0, 0.9, 0.6), (0.45, 0.35, 0.05, 0.3)) }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 48 { return None; }
        let mut fields = HashMap::new();

        let li_vn_mode = data[0];
        let mode = li_vn_mode & 0x07;
        let version = (li_vn_mode >> 3) & 0x07;
        let leap = (li_vn_mode >> 6) & 0x03;
        let stratum = data[1];

        fields.insert("leap".to_string(), FieldValue::Number(leap as i64));
        fields.insert("version".to_string(), FieldValue::Number(version as i64));
        fields.insert("mode".to_string(), FieldValue::Number(mode as i64));
        fields.insert("mode_name".to_string(), FieldValue::String(mode_name(mode)));
        fields.insert("type".to_string(), FieldValue::String(mode_name(mode)));
        fields.insert("stratum".to_string(), FieldValue::Number(stratum as i64));

        Some(DissectResult { protocol: "NTP".to_string(), fields, next_protocol: None, next_offset: None, theme: None })
    }
}

fn mode_name(mode: u8) -> String {
    match mode { 1 => "Symmetric Active", 2 => "Symmetric Passive", 3 => "Client", 4 => "Server", 5 => "Broadcast", 6 => "Control", 7 => "Private", _ => "Reserved" }.to_string()
}
