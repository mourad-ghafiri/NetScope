//! OpenVPN Protocol Dissector
//! Supports OpenVPN on various ports

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolTheme, ProtocolLayer, DissectContext};
use std::collections::HashMap;

#[derive(Default)]
pub struct OpenVpnPlugin;

crate::register_plugin!(OpenVpnPlugin);

impl ProtocolPlugin for OpenVpnPlugin {
    fn name(&self) -> &'static str { "OpenVPN" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Session }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("OpenVPN") { return data.len() >= 2; }
        
        // OpenVPN common ports: 1194 (default), 443, 80, 53 (stealth)
        let openvpn_ports = [1194, 443, 80, 53];
        
        if openvpn_ports.iter().any(|&p| ctx.has_port(p)) && data.len() >= 2 {
            let opcode = (data[0] >> 3) & 0x1F;
            return opcode >= 1 && opcode <= 10;
        }
        false
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((1.0, 0.75, 0.4), (0.5, 0.3, 0.1, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 2 { return None; }
        let mut fields = HashMap::new();
        
        let opcode = (data[0] >> 3) & 0x1F;
        let key_id = data[0] & 0x07;

        let opcode_name = match opcode {
            1 => "P_CONTROL_HARD_RESET_CLIENT_V1",
            2 => "P_CONTROL_HARD_RESET_SERVER_V1",
            3 => "P_CONTROL_SOFT_RESET_V1",
            4 => "P_CONTROL_V1",
            5 => "P_ACK_V1",
            6 => "P_DATA_V1",
            7 => "P_CONTROL_HARD_RESET_CLIENT_V2",
            8 => "P_CONTROL_HARD_RESET_SERVER_V2",
            9 => "P_DATA_V2",
            10 => "P_CONTROL_HARD_RESET_CLIENT_V3",
            _ => "Unknown"
        };

        fields.insert("opcode".to_string(), FieldValue::Number(opcode as i64));
        fields.insert("opcode_name".to_string(), FieldValue::String(opcode_name.to_string()));
        fields.insert("type".to_string(), FieldValue::String(opcode_name.to_string()));
        fields.insert("key_id".to_string(), FieldValue::Number(key_id as i64));
        
        // Parse session ID for control packets (opcode 1-5, 7-8, 10)
        if (opcode >= 1 && opcode <= 5) || opcode == 7 || opcode == 8 || opcode == 10 {
            if data.len() >= 9 {
                let session_id = u64::from_be_bytes([
                    data[1], data[2], data[3], data[4],
                    data[5], data[6], data[7], data[8]
                ]);
                fields.insert("session_id".to_string(), FieldValue::Number(session_id as i64));
            }
        }

        Some(DissectResult { 
            protocol: "OpenVPN".to_string(), 
            fields, 
            next_protocol: None, 
            next_offset: None, 
            theme: None 
        })
    }
}
