//! Protocol plugin trait definition.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// OSI Layer classification for protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolLayer {
    /// Layer 2 - Data Link (Ethernet, ARP)
    Link,
    /// Layer 3 - Network (IPv4, IPv6, ICMP, IGMP)
    Network,
    /// Layer 4 - Transport (TCP, UDP, SCTP)
    Transport,
    /// Layer 5 - Session (TLS, SSH)
    Session,
    /// Layer 7 - Application (HTTP, DNS, DHCP, etc.)
    Application,
}

/// Context passed to plugins during dissection.
#[derive(Debug, Clone, Default)]
pub struct DissectContext {
    /// Protocol hint from previous layer (e.g., "TCP", "IPv4").
    pub hint: Option<String>,
    /// Source port if known from transport layer.
    pub src_port: Option<u16>,
    /// Destination port if known from transport layer.
    pub dst_port: Option<u16>,
}

impl DissectContext {
    /// Create empty context (for first layer).
    pub fn new() -> Self {
        Self::default()
    }

    /// Create context with protocol hint.
    pub fn with_hint(hint: &str) -> Self {
        Self {
            hint: Some(hint.to_string()),
            ..Default::default()
        }
    }

    /// Check if either port matches the given value.
    pub fn has_port(&self, port: u16) -> bool {
        self.src_port == Some(port) || self.dst_port == Some(port)
    }

    /// Check if any port matches given list.
    pub fn has_any_port(&self, ports: &[u16]) -> bool {
        ports.iter().any(|p| self.has_port(*p))
    }
}

/// Result of protocol dissection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DissectResult {
    /// Protocol name (e.g., "TCP", "HTTP").
    pub protocol: String,
    /// Parsed fields as key-value pairs.
    pub fields: HashMap<String, FieldValue>,
    /// Offset where next protocol layer begins.
    pub next_offset: Option<usize>,
    /// Hint for next protocol parser.
    pub next_protocol: Option<String>,
    /// Theme colors for this protocol (text RGB, background RGBA).
    #[serde(skip)]
    pub theme: Option<ProtocolTheme>,
}

/// Field value types for protocol fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FieldValue {
    String(String),
    Number(i64),
    Bytes(Vec<u8>),
    Bool(bool),
}

/// Theme/styling for protocol display in packet list.
#[derive(Debug, Clone, Copy)]
pub struct ProtocolTheme {
    /// Text color as RGB (0.0-1.0).
    pub text_color: (f32, f32, f32),
    /// Background color as RGBA (0.0-1.0).
    pub background_color: (f32, f32, f32, f32),
}

impl ProtocolTheme {
    /// Create a new theme with specified colors.
    pub const fn new(text: (f32, f32, f32), bg: (f32, f32, f32, f32)) -> Self {
        Self {
            text_color: text,
            background_color: bg,
        }
    }

    /// Default theme (light gray text, no background).
    pub const fn default_theme() -> Self {
        Self {
            text_color: (0.9, 0.9, 0.9),
            background_color: (0.0, 0.0, 0.0, 0.0),
        }
    }
}

impl Default for ProtocolTheme {
    fn default() -> Self {
        Self::default_theme()
    }
}

/// Trait for protocol dissector plugins.
pub trait ProtocolPlugin: Send + Sync {
    /// Unique protocol identifier.
    fn name(&self) -> &'static str;

    /// Get the OSI layer this protocol operates at.
    fn layer(&self) -> ProtocolLayer;

    /// Check if this plugin can handle the data with given context.
    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool;

    /// Dissect the packet data.
    fn dissect(&self, data: &[u8], ctx: &DissectContext) -> Option<DissectResult>;

    /// Get theme/styling for this protocol.
    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::default()
    }
}

use std::sync::Arc;

/// Plugin registration entry for auto-discovery.
/// Each plugin submits one of these to the inventory.
pub struct PluginRegistration {
    /// Factory function to create the plugin instance.
    pub create: fn() -> Arc<dyn ProtocolPlugin>,
}

// Register PluginRegistration with inventory for compile-time collection
inventory::collect!(PluginRegistration);

/// Macro to register a plugin with the inventory system.
/// Usage: register_plugin!(TcpPlugin);
#[macro_export]
macro_rules! register_plugin {
    ($plugin:ty) => {
        inventory::submit! {
            $crate::plugin::PluginRegistration {
                create: || std::sync::Arc::new(<$plugin>::default()),
            }
        }
    };
}


