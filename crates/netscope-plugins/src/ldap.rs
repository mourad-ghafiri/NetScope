//! LDAP Protocol Dissector (Lightweight Directory Access Protocol)

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolTheme, ProtocolLayer, DissectContext};
use std::collections::HashMap;

#[derive(Default)]
pub struct LdapPlugin;

crate::register_plugin!(LdapPlugin);

impl ProtocolPlugin for LdapPlugin {
    fn name(&self) -> &'static str { "LDAP" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("LDAP") { return data.len() >= 6; }
        
        // LDAP ports: 389 (plain), 636 (LDAPS), 3268 (Global Catalog)
        if (ctx.has_port(389) || ctx.has_port(3268)) && data.len() >= 6 {
            // LDAP uses BER/DER encoding - starts with SEQUENCE tag (0x30)
            if data[0] == 0x30 {
                // Check length byte is reasonable
                let len = data[1] as usize;
                if len > 0 && len < 0x80 && data.len() >= len + 2 {
                    return true;
                }
                // Long form length
                if data[1] >= 0x81 && data[1] <= 0x84 {
                    return true;
                }
            }
        }
        false
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.5, 0.7, 0.9), (0.2, 0.3, 0.4, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 6 || data[0] != 0x30 { return None; }
        let mut fields = HashMap::new();
        
        // Parse BER length
        let (msg_len, offset) = if data[1] < 0x80 {
            (data[1] as usize, 2)
        } else {
            let len_bytes = (data[1] & 0x7F) as usize;
            if data.len() < 2 + len_bytes { return None; }
            let mut len = 0usize;
            for i in 0..len_bytes {
                len = (len << 8) | data[2 + i] as usize;
            }
            (len, 2 + len_bytes)
        };
        
        fields.insert("message_length".to_string(), FieldValue::Number(msg_len as i64));
        
        // Parse Message ID (INTEGER tag = 0x02)
        if data.len() > offset + 2 && data[offset] == 0x02 {
            let id_len = data[offset + 1] as usize;
            if data.len() > offset + 2 + id_len {
                let mut msg_id = 0i64;
                for i in 0..id_len {
                    msg_id = (msg_id << 8) | data[offset + 2 + i] as i64;
                }
                fields.insert("message_id".to_string(), FieldValue::Number(msg_id));
                
                // Operation tag follows
                let op_offset = offset + 2 + id_len;
                if data.len() > op_offset {
                    let op_tag = data[op_offset];
                    let op_name = match op_tag {
                        0x60 => "BindRequest",
                        0x61 => "BindResponse",
                        0x42 => "UnbindRequest",
                        0x63 => "SearchRequest",
                        0x64 => "SearchResultEntry",
                        0x65 => "SearchResultDone",
                        0x66 => "ModifyRequest",
                        0x67 => "ModifyResponse",
                        0x68 => "AddRequest",
                        0x69 => "AddResponse",
                        0x4A => "DelRequest",
                        0x6B => "DelResponse",
                        0x6C => "ModifyDNRequest",
                        0x6D => "ModifyDNResponse",
                        0x6E => "CompareRequest",
                        0x6F => "CompareResponse",
                        0x50 => "AbandonRequest",
                        0x73 => "SearchResultReference",
                        0x77 => "ExtendedRequest",
                        0x78 => "ExtendedResponse",
                        _ => "Unknown"
                    };
                    fields.insert("operation".to_string(), FieldValue::String(op_name.to_string()));
                    fields.insert("type".to_string(), FieldValue::String(op_name.to_string()));
                }
            }
        }

        Some(DissectResult { protocol: "LDAP".to_string(), fields, next_protocol: None, next_offset: None, theme: None })
    }
}
