//! TLS/SSL protocol plugin.
//!
//! Deterministic detection via TLS record header pattern.

use crate::plugin::{DissectResult, FieldValue, ProtocolPlugin, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

/// TLS/SSL dissector.
#[derive(Default)]
pub struct TlsPlugin;

crate::register_plugin!(TlsPlugin);

impl ProtocolPlugin for TlsPlugin {
    fn name(&self) -> &'static str {
        "TLS"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Session
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("TLS") || ctx.hint.as_deref() == Some("SSL") {
            return data.len() >= 5;
        }
        // Deterministic: TLS record header
        // Content type 20-23, version 0x0301-0x0304, reasonable length
        if data.len() >= 5 {
            let content_type = data[0];
            let version_major = data[1];
            let version_minor = data[2];
            let record_length = u16::from_be_bytes([data[3], data[4]]) as usize;
            
            let valid_type = content_type >= 20 && content_type <= 23;
            let valid_version = version_major == 0x03 && version_minor <= 0x04;
            let valid_length = record_length > 0 && record_length <= 16384;
            
            return valid_type && valid_version && valid_length;
        }
        false
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.6, 1.0, 0.7), (0.1, 0.4, 0.15, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        if data.len() < 5 {
            return None;
        }

        let mut fields = HashMap::new();

        let content_type = data[0];
        let version_major = data[1];
        let version_minor = data[2];
        let record_length = u16::from_be_bytes([data[3], data[4]]) as usize;

        fields.insert("content_type".to_string(), FieldValue::Number(content_type as i64));
        fields.insert("content_type_name".to_string(), FieldValue::String(content_type_name(content_type)));
        fields.insert("version".to_string(), FieldValue::String(tls_version_string(version_major, version_minor)));
        fields.insert("record_length".to_string(), FieldValue::Number(record_length as i64));

        // Parse handshake messages
        if content_type == 22 && data.len() >= 6 {
            self.parse_handshake(&data[5..], &mut fields);
        }

        fields.insert("type".to_string(), FieldValue::String(content_type_name(content_type)));

        Some(DissectResult {
            protocol: self.name().to_string(),
            fields,
            next_offset: None, theme: None,
            next_protocol: None,
        })
    }
}

impl TlsPlugin {
    fn parse_handshake(&self, data: &[u8], fields: &mut HashMap<String, FieldValue>) {
        if data.len() < 4 {
            return;
        }

        let handshake_type = data[0];
        let handshake_length = ((data[1] as usize) << 16) | ((data[2] as usize) << 8) | (data[3] as usize);

        fields.insert("handshake_type".to_string(), FieldValue::Number(handshake_type as i64));
        fields.insert("handshake_type_name".to_string(), FieldValue::String(handshake_type_name(handshake_type)));
        fields.insert("handshake_length".to_string(), FieldValue::Number(handshake_length as i64));

        if handshake_type == 1 && data.len() >= 38 {
            self.parse_client_hello(&data[4..], fields);
        } else if handshake_type == 2 && data.len() >= 38 {
            self.parse_server_hello(&data[4..], fields);
        }
    }

    fn parse_client_hello(&self, data: &[u8], fields: &mut HashMap<String, FieldValue>) {
        if data.len() < 34 { return; }

        let client_version = tls_version_string(data[0], data[1]);
        fields.insert("client_version".to_string(), FieldValue::String(client_version));

        let mut offset = 34;
        if offset >= data.len() { return; }
        let session_id_len = data[offset] as usize;
        offset += 1 + session_id_len;

        if offset + 2 > data.len() { return; }
        let cipher_suites_len = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
        fields.insert("cipher_suites_count".to_string(), FieldValue::Number((cipher_suites_len / 2) as i64));
        offset += 2 + cipher_suites_len;

        if offset >= data.len() { return; }
        let compression_len = data[offset] as usize;
        offset += 1 + compression_len;

        if offset + 2 > data.len() { return; }
        let extensions_len = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
        offset += 2;

        // Parse extensions for SNI
        let extensions_end = offset + extensions_len.min(data.len() - offset);
        while offset + 4 <= extensions_end {
            let ext_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
            let ext_len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
            offset += 4;

            if ext_type == 0 && ext_len > 5 && offset + ext_len <= data.len() {
                if offset + 5 <= data.len() {
                    let name_len = u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as usize;
                    if offset + 5 + name_len <= data.len() {
                        if let Ok(sni) = std::str::from_utf8(&data[offset + 5..offset + 5 + name_len]) {
                            fields.insert("sni".to_string(), FieldValue::String(sni.to_string()));
                            fields.insert("server_name".to_string(), FieldValue::String(sni.to_string()));
                        }
                    }
                }
            }
            offset += ext_len;
        }
    }

    fn parse_server_hello(&self, data: &[u8], fields: &mut HashMap<String, FieldValue>) {
        if data.len() < 34 { return; }

        let server_version = tls_version_string(data[0], data[1]);
        fields.insert("server_version".to_string(), FieldValue::String(server_version));

        let mut offset = 34;
        if offset >= data.len() { return; }
        let session_id_len = data[offset] as usize;
        offset += 1 + session_id_len;

        if offset + 2 > data.len() { return; }
        let cipher_suite = u16::from_be_bytes([data[offset], data[offset + 1]]);
        fields.insert("cipher_suite".to_string(), FieldValue::Number(cipher_suite as i64));
        fields.insert("cipher_suite_name".to_string(), FieldValue::String(cipher_suite_name(cipher_suite)));
    }
}

fn content_type_name(ct: u8) -> String {
    match ct {
        20 => "ChangeCipherSpec".to_string(),
        21 => "Alert".to_string(),
        22 => "Handshake".to_string(),
        23 => "ApplicationData".to_string(),
        _ => format!("{}", ct),
    }
}

fn handshake_type_name(ht: u8) -> String {
    match ht {
        0 => "HelloRequest".to_string(),
        1 => "ClientHello".to_string(),
        2 => "ServerHello".to_string(),
        4 => "NewSessionTicket".to_string(),
        11 => "Certificate".to_string(),
        12 => "ServerKeyExchange".to_string(),
        13 => "CertificateRequest".to_string(),
        14 => "ServerHelloDone".to_string(),
        15 => "CertificateVerify".to_string(),
        16 => "ClientKeyExchange".to_string(),
        20 => "Finished".to_string(),
        _ => format!("{}", ht),
    }
}

fn tls_version_string(major: u8, minor: u8) -> String {
    match (major, minor) {
        (3, 0) => "SSL 3.0".to_string(),
        (3, 1) => "TLS 1.0".to_string(),
        (3, 2) => "TLS 1.1".to_string(),
        (3, 3) => "TLS 1.2".to_string(),
        (3, 4) => "TLS 1.3".to_string(),
        _ => format!("{}.{}", major, minor),
    }
}

fn cipher_suite_name(cs: u16) -> String {
    match cs {
        0x1301 => "TLS_AES_128_GCM_SHA256".to_string(),
        0x1302 => "TLS_AES_256_GCM_SHA384".to_string(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".to_string(),
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string(),
        _ => format!("0x{:04X}", cs),
    }
}
