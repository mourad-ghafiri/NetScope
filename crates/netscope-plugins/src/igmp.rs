//! IGMP (Internet Group Management Protocol) Dissector

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

/// IGMP protocol dissector.
#[derive(Default)]
pub struct IgmpPlugin;

crate::register_plugin!(IgmpPlugin);

impl ProtocolPlugin for IgmpPlugin {
    fn name(&self) -> &'static str {
        "IGMP"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Network
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        ctx.hint.as_deref() == Some("IGMP") && data.len() >= 8
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.85, 0.65, 0.85), (0.3, 0.1, 0.3, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 8 {
            return None;
        }

        let mut fields = HashMap::new();

        let igmp_type = data[0];
        let max_resp_time = data[1];
        let checksum = u16::from_be_bytes([data[2], data[3]]);
        let group_addr = format!("{}.{}.{}.{}", data[4], data[5], data[6], data[7]);

        let type_str = Self::type_to_string(igmp_type);
        fields.insert("type".to_string(), FieldValue::String(type_str));
        fields.insert("type_code".to_string(), FieldValue::Number(igmp_type as i64));
        fields.insert("max_response_time".to_string(), FieldValue::Number(max_resp_time as i64));
        fields.insert("checksum".to_string(), FieldValue::String(format!("0x{:04x}", checksum)));
        fields.insert("group_address".to_string(), FieldValue::String(group_addr));

        // IGMPv3 extended fields
        if igmp_type == 0x22 && data.len() >= 12 {
            let num_records = u16::from_be_bytes([data[6], data[7]]);
            fields.insert("num_group_records".to_string(), FieldValue::Number(num_records as i64));
        }

        Some(DissectResult {
            protocol: "IGMP".to_string(),
            fields,
            next_protocol: None,
            next_offset: None, theme: None,
        })
    }
}

impl IgmpPlugin {
    fn type_to_string(igmp_type: u8) -> String {
        match igmp_type {
            0x11 => "Membership Query".to_string(),
            0x12 => "IGMPv1 Membership Report".to_string(),
            0x16 => "IGMPv2 Membership Report".to_string(),
            0x17 => "Leave Group".to_string(),
            0x22 => "IGMPv3 Membership Report".to_string(),
            _ => format!("Type 0x{:02x}", igmp_type),
        }
    }
}
