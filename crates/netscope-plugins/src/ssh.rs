//! SSH Protocol Dissector
//!
//! Deterministic detection via "SSH-" prefix.

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

/// SSH protocol dissector.
#[derive(Default)]
pub struct SshPlugin;

crate::register_plugin!(SshPlugin);

impl ProtocolPlugin for SshPlugin {
    fn name(&self) -> &'static str {
        "SSH"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Session
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("SSH") {
            return data.len() >= 4;
        }
        // Port-based
        if ctx.has_port(22) {
            return data.len() >= 4;
        }
        data.len() >= 4 && &data[..4] == b"SSH-"
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.5, 0.95, 0.6), (0.05, 0.35, 0.1, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        let mut fields = HashMap::new();

        // Check if this is an SSH banner
        if data.starts_with(b"SSH-") {
            // Parse banner: SSH-protoversion-softwareversion
            if let Ok(text) = std::str::from_utf8(data) {
                let line = text.lines().next().unwrap_or("");
                if let Some((_, rest)) = line.split_once("SSH-") {
                    let parts: Vec<&str> = rest.splitn(3, '-').collect();
                    if parts.len() >= 2 {
                        fields.insert("protocol_version".to_string(), FieldValue::String(parts[0].to_string()));
                        let software = parts[1].split_whitespace().next().unwrap_or(parts[1]);
                        fields.insert("software_version".to_string(), FieldValue::String(software.to_string()));
                    }
                }
                fields.insert("type".to_string(), FieldValue::String("Banner".to_string()));
                fields.insert("banner".to_string(), FieldValue::String(line.trim().to_string()));
            }
        } else if data.len() >= 6 {
            // SSH Binary Packet Protocol
            let packet_length = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            let padding_length = data[4];
            
            fields.insert("type".to_string(), FieldValue::String("Packet".to_string()));
            fields.insert("packet_length".to_string(), FieldValue::Number(packet_length as i64));
            fields.insert("padding_length".to_string(), FieldValue::Number(padding_length as i64));
            
            if data.len() >= 6 {
                let msg_type = data[5];
                fields.insert("message_type".to_string(), FieldValue::Number(msg_type as i64));
                fields.insert("message_type_name".to_string(), FieldValue::String(Self::message_type_name(msg_type)));
            }
        }

        Some(DissectResult {
            protocol: "SSH".to_string(),
            fields,
            next_protocol: None,
            next_offset: None, theme: None,
        })
    }
}

impl SshPlugin {
    fn message_type_name(msg_type: u8) -> String {
        match msg_type {
            1 => "SSH_MSG_DISCONNECT".to_string(),
            2 => "SSH_MSG_IGNORE".to_string(),
            20 => "SSH_MSG_KEXINIT".to_string(),
            21 => "SSH_MSG_NEWKEYS".to_string(),
            30 => "SSH_MSG_KEXDH_INIT".to_string(),
            31 => "SSH_MSG_KEXDH_REPLY".to_string(),
            50 => "SSH_MSG_USERAUTH_REQUEST".to_string(),
            51 => "SSH_MSG_USERAUTH_FAILURE".to_string(),
            52 => "SSH_MSG_USERAUTH_SUCCESS".to_string(),
            90 => "SSH_MSG_CHANNEL_OPEN".to_string(),
            91 => "SSH_MSG_CHANNEL_OPEN_CONFIRMATION".to_string(),
            94 => "SSH_MSG_CHANNEL_DATA".to_string(),
            _ => format!("Type {}", msg_type),
        }
    }
}
