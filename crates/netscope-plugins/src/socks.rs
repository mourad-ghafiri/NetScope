//! SOCKS Protocol Dissector (SOCKS4/SOCKS5 Proxy)

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolTheme, ProtocolLayer, DissectContext};
use std::collections::HashMap;

#[derive(Default)]
pub struct SocksPlugin;

crate::register_plugin!(SocksPlugin);

impl ProtocolPlugin for SocksPlugin {
    fn name(&self) -> &'static str { "SOCKS" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Session }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("SOCKS") { return data.len() >= 2; }
        
        // SOCKS ports: 1080 (default), 1081
        if (ctx.has_port(1080) || ctx.has_port(1081)) && data.len() >= 2 {
            // SOCKS5 greeting: version=5, num_methods
            if data[0] == 0x05 && data.len() >= 2 && (data[1] as usize) < 10 {
                return true;
            }
            // SOCKS4 request: version=4, command
            if data[0] == 0x04 && data.len() >= 8 && (data[1] == 1 || data[1] == 2) {
                return true;
            }
        }
        false
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.7, 0.5, 0.8), (0.3, 0.2, 0.4, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 2 { return None; }
        let mut fields = HashMap::new();
        
        let version = data[0];
        fields.insert("version".to_string(), FieldValue::Number(version as i64));
        
        if version == 0x05 {
            // SOCKS5
            fields.insert("protocol_version".to_string(), FieldValue::String("SOCKS5".to_string()));
            
            // Detect message type
            if data.len() >= 3 && data[1] < 10 {
                // Greeting (version, num_methods, methods...)
                let num_methods = data[1] as usize;
                fields.insert("type".to_string(), FieldValue::String("Client Greeting".to_string()));
                fields.insert("num_auth_methods".to_string(), FieldValue::Number(num_methods as i64));
                
                if data.len() >= 2 + num_methods {
                    let methods: Vec<String> = data[2..2+num_methods].iter().map(|&m| {
                        match m {
                            0x00 => "No Auth".to_string(),
                            0x01 => "GSSAPI".to_string(),
                            0x02 => "Username/Password".to_string(),
                            0xFF => "No Acceptable".to_string(),
                            _ => format!("0x{:02X}", m)
                        }
                    }).collect();
                    fields.insert("auth_methods".to_string(), FieldValue::String(methods.join(", ")));
                }
            } else if data.len() == 2 {
                // Server method selection
                fields.insert("type".to_string(), FieldValue::String("Server Method Selection".to_string()));
                let method = data[1];
                let method_name = match method {
                    0x00 => "No Auth",
                    0x02 => "Username/Password",
                    0xFF => "No Acceptable Method",
                    _ => "Unknown"
                };
                fields.insert("selected_method".to_string(), FieldValue::String(method_name.to_string()));
            } else if data.len() >= 10 && (data[1] == 1 || data[1] == 2 || data[1] == 3) {
                // Connection request
                let cmd = data[1];
                let cmd_name = match cmd {
                    1 => "CONNECT",
                    2 => "BIND",
                    3 => "UDP ASSOCIATE",
                    _ => "Unknown"
                };
                fields.insert("type".to_string(), FieldValue::String("Connection Request".to_string()));
                fields.insert("command".to_string(), FieldValue::String(cmd_name.to_string()));
                
                // Address type
                let atype = data[3];
                let atype_name = match atype {
                    0x01 => "IPv4",
                    0x03 => "Domain",
                    0x04 => "IPv6",
                    _ => "Unknown"
                };
                fields.insert("address_type".to_string(), FieldValue::String(atype_name.to_string()));
            }
        } else if version == 0x04 {
            // SOCKS4
            fields.insert("protocol_version".to_string(), FieldValue::String("SOCKS4".to_string()));
            
            let cmd = data[1];
            let cmd_name = match cmd {
                1 => "CONNECT",
                2 => "BIND",
                _ => "Unknown"
            };
            fields.insert("type".to_string(), FieldValue::String("Request".to_string()));
            fields.insert("command".to_string(), FieldValue::String(cmd_name.to_string()));
            
            if data.len() >= 8 {
                let port = u16::from_be_bytes([data[2], data[3]]);
                let ip = format!("{}.{}.{}.{}", data[4], data[5], data[6], data[7]);
                fields.insert("destination_port".to_string(), FieldValue::Number(port as i64));
                fields.insert("destination_ip".to_string(), FieldValue::String(ip));
            }
        }

        Some(DissectResult { protocol: "SOCKS".to_string(), fields, next_protocol: None, next_offset: None, theme: None })
    }
}
