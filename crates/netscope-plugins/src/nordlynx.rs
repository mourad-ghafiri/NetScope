//! NordLynx Protocol Dissector
//! NordLynx is NordVPN's proprietary WireGuard-based VPN protocol.

use crate::plugin::{DissectResult, FieldValue, ProtocolPlugin, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

#[derive(Default)]
pub struct NordLynxPlugin;

crate::register_plugin!(NordLynxPlugin);

impl ProtocolPlugin for NordLynxPlugin {
    fn name(&self) -> &'static str { "NordLynx" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Session }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("NordLynx") { return data.len() >= 4; }
        
        // NordLynx uses WireGuard on various ports (not just 51820)
        // Common NordLynx ports: 51820, 1194, 443, 80
        let nordlynx_ports = [51820, 1194, 443, 80];
        
        if nordlynx_ports.iter().any(|&p| ctx.has_port(p)) && data.len() >= 4 {
            let msg_type = data[0];
            let reserved = &data[1..4];
            // WireGuard message structure: valid types 1-4, reserved must be zeros
            return msg_type >= 1 && msg_type <= 4 && reserved == [0, 0, 0];
        }
        false
    }

    fn theme(&self) -> ProtocolTheme { 
        ProtocolTheme::new((0.3, 0.6, 1.0), (0.1, 0.2, 0.4, 0.3))  // Blue theme for NordVPN
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 4 { return None; }
        let mut fields = HashMap::new();

        let msg_type = data[0];
        let type_name = match msg_type {
            1 => "Handshake Initiation",
            2 => "Handshake Response",
            3 => "Cookie Reply",
            4 => "Transport Data",
            _ => "Unknown"
        };
        
        fields.insert("message_type".to_string(), FieldValue::Number(msg_type as i64));
        fields.insert("type".to_string(), FieldValue::String(type_name.to_string()));
        fields.insert("protocol_base".to_string(), FieldValue::String("WireGuard".to_string()));

        // Parse WireGuard-style fields
        if msg_type == 1 && data.len() >= 148 {
            let sender = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
            fields.insert("sender_index".to_string(), FieldValue::Number(sender as i64));
        } else if msg_type == 4 && data.len() >= 16 {
            let receiver = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
            let counter = u64::from_le_bytes([data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15]]);
            fields.insert("receiver_index".to_string(), FieldValue::Number(receiver as i64));
            fields.insert("counter".to_string(), FieldValue::Number(counter as i64));
        }

        Some(DissectResult { 
            protocol: "NordLynx".to_string(), 
            fields, 
            next_protocol: None, 
            next_offset: None, 
            theme: None 
        })
    }
}
