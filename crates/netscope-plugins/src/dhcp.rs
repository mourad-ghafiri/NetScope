//! DHCP Protocol Dissector
//!
//! Deterministic detection via DHCP magic cookie.

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

/// DHCP protocol dissector.
#[derive(Default)]
pub struct DhcpPlugin;

crate::register_plugin!(DhcpPlugin);

impl ProtocolPlugin for DhcpPlugin {
    fn name(&self) -> &'static str {
        "DHCP"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Application
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("DHCP") {
            return data.len() >= 240;
        }
        // Port-based (67/68) + magic cookie validation
        if ctx.has_any_port(&[67, 68]) && data.len() >= 240 {
            // DHCP magic cookie at offset 236
            return &data[236..240] == &[0x63, 0x82, 0x53, 0x63];
        }
        // Deterministic: magic cookie without port
        if data.len() >= 240 {
            return &data[236..240] == &[0x63, 0x82, 0x53, 0x63];
        }
        false
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((1.0, 0.85, 0.5), (0.5, 0.35, 0.0, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 240 {
            return None;
        }

        let mut fields = HashMap::new();

        let op = data[0];
        let htype = data[1];
        let hlen = data[2];
        let xid = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let secs = u16::from_be_bytes([data[8], data[9]]);
        
        let op_name = match op {
            1 => "Request",
            2 => "Reply",
            _ => "Unknown",
        };
        
        fields.insert("op".to_string(), FieldValue::Number(op as i64));
        fields.insert("op_name".to_string(), FieldValue::String(op_name.to_string()));
        fields.insert("htype".to_string(), FieldValue::Number(htype as i64));
        fields.insert("hlen".to_string(), FieldValue::Number(hlen as i64));
        fields.insert("xid".to_string(), FieldValue::String(format!("0x{:08x}", xid)));
        fields.insert("secs".to_string(), FieldValue::Number(secs as i64));

        // Client/Your/Server/Gateway IPs
        let ciaddr = format!("{}.{}.{}.{}", data[12], data[13], data[14], data[15]);
        let yiaddr = format!("{}.{}.{}.{}", data[16], data[17], data[18], data[19]);
        let siaddr = format!("{}.{}.{}.{}", data[20], data[21], data[22], data[23]);
        let giaddr = format!("{}.{}.{}.{}", data[24], data[25], data[26], data[27]);
        
        fields.insert("client_ip".to_string(), FieldValue::String(ciaddr));
        fields.insert("your_ip".to_string(), FieldValue::String(yiaddr.clone()));
        fields.insert("server_ip".to_string(), FieldValue::String(siaddr));
        fields.insert("gateway_ip".to_string(), FieldValue::String(giaddr));

        // Parse DHCP options (after magic cookie)
        if data.len() > 240 {
            Self::parse_options(&data[240..], &mut fields);
        }

        Some(DissectResult {
            protocol: "DHCP".to_string(),
            fields,
            next_protocol: None,
            next_offset: None, theme: None,
        })
    }
}

impl DhcpPlugin {
    fn parse_options(data: &[u8], fields: &mut HashMap<String, FieldValue>) {
        let mut offset = 0;
        while offset < data.len() {
            let option_code = data[offset];
            
            if option_code == 255 { break; } // End
            if option_code == 0 { offset += 1; continue; } // Pad
            
            if offset + 1 >= data.len() { break; }
            let option_len = data[offset + 1] as usize;
            if offset + 2 + option_len > data.len() { break; }
            
            let option_data = &data[offset + 2..offset + 2 + option_len];
            
            match option_code {
                53 if option_len == 1 => {
                    let msg_type = option_data[0];
                    let msg_name = match msg_type {
                        1 => "DISCOVER",
                        2 => "OFFER",
                        3 => "REQUEST",
                        4 => "DECLINE",
                        5 => "ACK",
                        6 => "NAK",
                        7 => "RELEASE",
                        8 => "INFORM",
                        _ => "Unknown",
                    };
                    fields.insert("message_type".to_string(), FieldValue::Number(msg_type as i64));
                    fields.insert("message_type_name".to_string(), FieldValue::String(msg_name.to_string()));
                    fields.insert("type".to_string(), FieldValue::String(msg_name.to_string()));
                }
                1 if option_len == 4 => {
                    let mask = format!("{}.{}.{}.{}", option_data[0], option_data[1], option_data[2], option_data[3]);
                    fields.insert("subnet_mask".to_string(), FieldValue::String(mask));
                }
                3 if option_len >= 4 => {
                    let router = format!("{}.{}.{}.{}", option_data[0], option_data[1], option_data[2], option_data[3]);
                    fields.insert("router".to_string(), FieldValue::String(router));
                }
                6 if option_len >= 4 => {
                    let dns = format!("{}.{}.{}.{}", option_data[0], option_data[1], option_data[2], option_data[3]);
                    fields.insert("dns_server".to_string(), FieldValue::String(dns));
                }
                51 if option_len == 4 => {
                    let lease = u32::from_be_bytes([option_data[0], option_data[1], option_data[2], option_data[3]]);
                    fields.insert("lease_time".to_string(), FieldValue::Number(lease as i64));
                }
                54 if option_len == 4 => {
                    let server = format!("{}.{}.{}.{}", option_data[0], option_data[1], option_data[2], option_data[3]);
                    fields.insert("dhcp_server".to_string(), FieldValue::String(server));
                }
                _ => {}
            }
            
            offset += 2 + option_len;
        }
    }
}
