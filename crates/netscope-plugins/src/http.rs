//! HTTP/1.x Protocol Dissector
//!
//! Deterministic detection via HTTP method/response prefix.

use crate::plugin::{ProtocolPlugin, DissectResult, FieldValue, ProtocolLayer, DissectContext, ProtocolTheme};
use std::collections::HashMap;

/// HTTP protocol dissector.
#[derive(Default)]
pub struct HttpPlugin;

crate::register_plugin!(HttpPlugin);

impl ProtocolPlugin for HttpPlugin {
    fn name(&self) -> &'static str {
        "HTTP"
    }

    fn layer(&self) -> ProtocolLayer {
        ProtocolLayer::Application
    }

    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        if ctx.hint.as_deref() == Some("HTTP") {
            return Self::looks_like_http(data);
        }
        // Port-based + content validation
        if ctx.has_any_port(&[80, 8080]) {
            return Self::looks_like_http(data);
        }
        Self::looks_like_http(data)
    }

    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((1.0, 0.8, 0.7), (0.5, 0.2, 0.1, 0.3))
    }

    fn dissect(&self, data: &[u8], _ctx: &DissectContext) -> Option<DissectResult> {
        let text = std::str::from_utf8(data).ok()?;
        let mut fields = HashMap::new();
        
        let first_line = text.lines().next()?;
        
        if first_line.starts_with("HTTP/") {
            Self::parse_response(first_line, &mut fields);
        } else {
            Self::parse_request(first_line, &mut fields);
        }

        // Parse important headers
        for line in text.lines().skip(1) {
            if line.is_empty() { break; }
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim().to_lowercase();
                let value = value.trim();
                match name.as_str() {
                    "host" => { fields.insert("host".to_string(), FieldValue::String(value.to_string())); }
                    "content-type" => { fields.insert("content_type".to_string(), FieldValue::String(value.to_string())); }
                    "content-length" => {
                        if let Ok(len) = value.parse::<i64>() {
                            fields.insert("content_length".to_string(), FieldValue::Number(len));
                        }
                    }
                    "user-agent" => {
                        let ua = if value.len() > 50 { format!("{}...", &value[..50]) } else { value.to_string() };
                        fields.insert("user_agent".to_string(), FieldValue::String(ua));
                    }
                    "server" => { fields.insert("server".to_string(), FieldValue::String(value.to_string())); }
                    _ => {}
                }
            }
        }

        Some(DissectResult {
            protocol: "HTTP".to_string(),
            fields,
            next_protocol: None,
            next_offset: None, theme: None,
        })
    }
}

impl HttpPlugin {
    /// Check if data looks like valid HTTP (deterministic).
    fn looks_like_http(data: &[u8]) -> bool {
        if data.len() < 4 { return false; }
        
        // Must be valid ASCII for first line
        let end = data.iter().position(|&b| b == b'\r' || b == b'\n').unwrap_or(data.len().min(256));
        let first_line = &data[..end];
        
        if !first_line.iter().all(|&b| b.is_ascii() && !b.is_ascii_control()) {
            return false;
        }
        
        // Check for HTTP methods or response
        let start = &data[..4.min(data.len())];
        matches!(start, b"GET " | b"POST" | b"PUT " | b"HEAD" | b"DELE" | b"OPTI" | b"PATC" | b"HTTP")
    }

    fn parse_request(line: &str, fields: &mut HashMap<String, FieldValue>) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            fields.insert("type".to_string(), FieldValue::String("Request".to_string()));
            fields.insert("method".to_string(), FieldValue::String(parts[0].to_string()));
            let uri = if parts[1].len() > 60 { format!("{}...", &parts[1][..60]) } else { parts[1].to_string() };
            fields.insert("uri".to_string(), FieldValue::String(uri));
            if parts.len() >= 3 {
                fields.insert("version".to_string(), FieldValue::String(parts[2].to_string()));
            }
        }
    }

    fn parse_response(line: &str, fields: &mut HashMap<String, FieldValue>) {
        let parts: Vec<&str> = line.splitn(3, ' ').collect();
        if parts.len() >= 2 {
            fields.insert("type".to_string(), FieldValue::String("Response".to_string()));
            fields.insert("version".to_string(), FieldValue::String(parts[0].to_string()));
            if let Ok(code) = parts[1].parse::<i64>() {
                fields.insert("status_code".to_string(), FieldValue::Number(code));
                fields.insert("status_text".to_string(), FieldValue::String(Self::status_text(code as u16)));
            }
            if parts.len() >= 3 {
                fields.insert("reason".to_string(), FieldValue::String(parts[2].to_string()));
            }
        }
    }

    fn status_text(code: u16) -> String {
        match code {
            200 => "OK".to_string(),
            201 => "Created".to_string(),
            204 => "No Content".to_string(),
            301 => "Moved Permanently".to_string(),
            302 => "Found".to_string(),
            304 => "Not Modified".to_string(),
            400 => "Bad Request".to_string(),
            401 => "Unauthorized".to_string(),
            403 => "Forbidden".to_string(),
            404 => "Not Found".to_string(),
            500 => "Internal Server Error".to_string(),
            502 => "Bad Gateway".to_string(),
            503 => "Service Unavailable".to_string(),
            _ => format!("{}", code),
        }
    }
}
