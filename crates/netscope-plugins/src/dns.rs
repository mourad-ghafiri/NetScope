//! DNS Protocol Dissector
//!
//! Port-based detection (53, 5353) with structure validation.

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

/// DNS protocol dissector.
#[derive(Default)]
pub struct DnsPlugin;

crate::register_plugin!(DnsPlugin);

impl ProtocolPlugin for DnsPlugin {
    fn name(&self) -> &'static str {
        "DNS"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Application
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("DNS") {
            return data.len() >= 12;
        }
        // Port-based (53, 5353)
        if ctx.has_any_port(&[53, 5353]) && data.len() >= 12 {
            // Basic structure validation
            let flags = u16::from_be_bytes([data[2], data[3]]);
            let opcode = (flags >> 11) & 0x0F;
            let rcode = flags & 0x0F;
            // Valid opcode (0-5) and rcode (0-10)
            return opcode <= 5 && rcode <= 10;
        }
        false
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((1.0, 0.95, 0.7), (0.5, 0.45, 0.1, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 12 {
            return None;
        }

        let mut fields = HashMap::new();

        let txn_id = u16::from_be_bytes([data[0], data[1]]);
        fields.insert("transaction_id".to_string(), FieldValue::String(format!("0x{:04x}", txn_id)));

        let flags = u16::from_be_bytes([data[2], data[3]]);
        let qr = (flags >> 15) & 1;
        let opcode = (flags >> 11) & 0xF;
        let aa = (flags >> 10) & 1;
        let tc = (flags >> 9) & 1;
        let rd = (flags >> 8) & 1;
        let ra = (flags >> 7) & 1;
        let rcode = flags & 0xF;

        let qr_str = if qr == 0 { "Query" } else { "Response" };
        fields.insert("type".to_string(), FieldValue::String(qr_str.to_string()));
        
        let opcode_str = match opcode {
            0 => "Standard query",
            1 => "Inverse query",
            2 => "Server status",
            4 => "Notify",
            5 => "Update",
            _ => "Unknown",
        };
        fields.insert("opcode".to_string(), FieldValue::String(opcode_str.to_string()));

        if aa == 1 { fields.insert("authoritative".to_string(), FieldValue::Bool(true)); }
        if tc == 1 { fields.insert("truncated".to_string(), FieldValue::Bool(true)); }
        if rd == 1 { fields.insert("recursion_desired".to_string(), FieldValue::Bool(true)); }
        if ra == 1 { fields.insert("recursion_available".to_string(), FieldValue::Bool(true)); }

        let rcode_str = match rcode {
            0 => "No error",
            1 => "Format error",
            2 => "Server failure",
            3 => "NXDOMAIN",
            4 => "Not implemented",
            5 => "Refused",
            _ => "Unknown",
        };
        fields.insert("response_code".to_string(), FieldValue::String(rcode_str.to_string()));

        let qdcount = u16::from_be_bytes([data[4], data[5]]);
        let ancount = u16::from_be_bytes([data[6], data[7]]);
        let nscount = u16::from_be_bytes([data[8], data[9]]);
        let arcount = u16::from_be_bytes([data[10], data[11]]);

        fields.insert("questions".to_string(), FieldValue::Number(qdcount as i64));
        fields.insert("answers".to_string(), FieldValue::Number(ancount as i64));
        fields.insert("authority_rrs".to_string(), FieldValue::Number(nscount as i64));
        fields.insert("additional_rrs".to_string(), FieldValue::Number(arcount as i64));

        // Parse first question
        if qdcount > 0 && data.len() > 12 {
            if let Some((name, name_end)) = Self::parse_dns_name(data, 12) {
                fields.insert("query_name".to_string(), FieldValue::String(name));
                if data.len() >= name_end + 4 {
                    let qtype = u16::from_be_bytes([data[name_end], data[name_end + 1]]);
                    fields.insert("query_type".to_string(), FieldValue::String(Self::record_type(qtype)));
                }
            }
        }

        Some(DissectResult {
            protocol: "DNS".to_string(),
            fields,
            next_protocol: None,
            next_offset: None, theme: None,
        })
    }
}

impl DnsPlugin {
    fn parse_dns_name(data: &[u8], start: usize) -> Option<(String, usize)> {
        let mut name = String::new();
        let mut offset = start;
        let mut jumped = false;
        let mut end_offset = start;
        let mut max_jumps = 10;

        while offset < data.len() && max_jumps > 0 {
            let len = data[offset] as usize;
            
            if len == 0 {
                if !jumped { end_offset = offset + 1; }
                break;
            }

            if (len & 0xC0) == 0xC0 {
                if offset + 1 >= data.len() { return None; }
                let pointer = ((len & 0x3F) << 8) | (data[offset + 1] as usize);
                if !jumped { end_offset = offset + 2; }
                offset = pointer;
                jumped = true;
                max_jumps -= 1;
                continue;
            }

            if offset + 1 + len > data.len() { return None; }
            if !name.is_empty() { name.push('.'); }
            
            for i in 0..len {
                let c = data[offset + 1 + i];
                if c.is_ascii() && !c.is_ascii_control() {
                    name.push(c as char);
                } else {
                    name.push('?');
                }
            }

            offset += 1 + len;
            if !jumped { end_offset = offset; }
        }

        if name.is_empty() { None } else { Some((name, end_offset)) }
    }

    fn record_type(qtype: u16) -> String {
        match qtype {
            1 => "A".to_string(),
            2 => "NS".to_string(),
            5 => "CNAME".to_string(),
            6 => "SOA".to_string(),
            12 => "PTR".to_string(),
            15 => "MX".to_string(),
            16 => "TXT".to_string(),
            28 => "AAAA".to_string(),
            33 => "SRV".to_string(),
            255 => "ANY".to_string(),
            _ => format!("TYPE{}", qtype),
        }
    }
}
