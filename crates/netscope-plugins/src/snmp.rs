//! SNMP Protocol Dissector

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

#[derive(Default)]
pub struct SnmpPlugin;

crate::register_plugin!(SnmpPlugin);

impl ProtocolPlugin for SnmpPlugin {
    fn name(&self) -> &'static str { "SNMP" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("SNMP") { return data.len() >= 2; }
        ctx.has_any_port(&[161, 162]) && data.len() >= 2 && data[0] == 0x30
    }
    fn theme(&self) -> ProtocolTheme { ProtocolTheme::new((1.0, 0.85, 0.55), (0.4, 0.3, 0.0, 0.3)) }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 2 { return None; }
        let mut fields = HashMap::new();
        
        if data[0] == 0x30 {
            fields.insert("type".to_string(), FieldValue::String("SEQUENCE".to_string()));
            // Parse version if present
            if data.len() > 4 && data[2] == 0x02 {
                let version = data[4];
                let version_str = match version { 0 => "v1", 1 => "v2c", 3 => "v3", _ => "unknown" };
                fields.insert("version".to_string(), FieldValue::String(version_str.to_string()));
            }
        }

        Some(DissectResult { protocol: "SNMP".to_string(), fields, next_protocol: None, next_offset: None, theme: None })
    }
}
