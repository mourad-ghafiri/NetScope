//! RDP (Remote Desktop Protocol) Dissector

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolTheme, ProtocolLayer, DissectContext};
use std::collections::HashMap;

#[derive(Default)]
pub struct RdpPlugin;

crate::register_plugin!(RdpPlugin);

impl ProtocolPlugin for RdpPlugin {
    fn name(&self) -> &'static str { "RDP" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("RDP") { return data.len() >= 4; }
        // Port-based ONLY (3389) + TPKT validation
        if ctx.has_port(3389) && data.len() >= 4 {
            // TPKT: version 3, reserved 0
            if data[0] == 0x03 && data[1] == 0x00 {
                let length = u16::from_be_bytes([data[2], data[3]]);
                return length >= 4 && (length as usize) <= data.len() + 10;
            }
        }
        false
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.8, 0.7, 1.0), (0.3, 0.2, 0.5, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 4 { return None; }
        let mut fields = HashMap::new();

        if data[0] == 0x03 && data[1] == 0x00 {
            let length = u16::from_be_bytes([data[2], data[3]]);
            fields.insert("header_type".to_string(), FieldValue::String("TPKT".to_string()));
            fields.insert("version".to_string(), FieldValue::Number(3));
            fields.insert("length".to_string(), FieldValue::Number(length as i64));

            if data.len() >= 7 {
                let cotp_type = data[5];
                let type_name = match cotp_type {
                    0xE0 => "Connection Request", 0xD0 => "Connection Confirm",
                    0xF0 => "Data", 0x80 => "Disconnect Request", _ => "Unknown"
                };
                fields.insert("cotp_type".to_string(), FieldValue::String(type_name.to_string()));
                fields.insert("type".to_string(), FieldValue::String(type_name.to_string()));
            }
        }

        Some(DissectResult { protocol: "RDP".to_string(), fields, next_protocol: None, next_offset: None, theme: None })
    }
}
