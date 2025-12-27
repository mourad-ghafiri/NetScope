//! NetScope Protocol Plugins
//! 
//! Plugin system for protocol dissection with built-in protocol support.

pub mod plugin;
pub mod ethernet;
pub mod ipv4;
pub mod ipv6;
pub mod tcp;
pub mod udp;
pub mod dns;
pub mod icmp;
pub mod http;
pub mod arp;
pub mod tls;
pub mod wireguard;
pub mod dhcp;
pub mod igmp;
pub mod sctp;
pub mod ssh;
pub mod ftp;
pub mod smtp;
pub mod ntp;
pub mod snmp;
pub mod sip;
pub mod quic;
pub mod mqtt;
pub mod openvpn;
pub mod rdp;
pub mod nordlynx;
pub mod imap;
pub mod pop3;
pub mod ldap;
pub mod telnet;
pub mod socks;

use std::sync::Arc;
use netscope_core::PacketSummary;

pub use plugin::{DissectResult, FieldValue, ProtocolPlugin, ProtocolTheme, ProtocolLayer, DissectContext, PluginRegistration};
pub use ethernet::EthernetPlugin;
pub use ipv4::Ipv4Plugin;
pub use ipv6::Ipv6Plugin;
pub use tcp::TcpPlugin;
pub use udp::UdpPlugin;
pub use dns::DnsPlugin;
pub use icmp::IcmpPlugin;
pub use http::HttpPlugin;
pub use arp::ArpPlugin;
pub use tls::TlsPlugin;
pub use wireguard::WireGuardPlugin;
pub use dhcp::DhcpPlugin;
pub use igmp::IgmpPlugin;
pub use sctp::SctpPlugin;
pub use ssh::SshPlugin;
pub use ftp::FtpPlugin;
pub use smtp::SmtpPlugin;
pub use ntp::NtpPlugin;
pub use snmp::SnmpPlugin;
pub use sip::SipPlugin;
pub use quic::QuicPlugin;
pub use mqtt::MqttPlugin;
pub use openvpn::OpenVpnPlugin;
pub use rdp::RdpPlugin;
pub use nordlynx::NordLynxPlugin;
pub use imap::ImapPlugin;
pub use pop3::Pop3Plugin;
pub use ldap::LdapPlugin;
pub use telnet::TelnetPlugin;
pub use socks::SocksPlugin;

/// Protocol dissector chain for parsing layered protocols.
pub struct ProtocolChain {
    plugins: Vec<Arc<dyn ProtocolPlugin>>,
}

impl ProtocolChain {
    /// Create a new chain with auto-discovered plugins.
    /// Plugins are discovered via the inventory system and sorted by layer.
    pub fn new() -> Self {
        use crate::plugin::PluginRegistration;
        
        // Collect all registered plugins from inventory
        let mut plugins: Vec<_> = inventory::iter::<PluginRegistration>
            .into_iter()
            .map(|reg| (reg.create)())
            .collect();
        
        // Sort by layer to ensure proper dissection order:
        // Link -> Network -> Transport -> Session -> Application
        plugins.sort_by_key(|p| match p.layer() {
            ProtocolLayer::Link => 0,
            ProtocolLayer::Network => 1,
            ProtocolLayer::Transport => 2,
            ProtocolLayer::Session => 3,
            ProtocolLayer::Application => 4,
        });
        
        Self { plugins }
    }

    /// Dissect packet data through the protocol chain.
    pub fn dissect(&self, data: &[u8]) -> Vec<DissectResult> {
        use crate::plugin::DissectContext;
        
        let mut results = Vec::new();
        let mut offset = 0;
        let mut ctx = DissectContext::new();
        let mut first_layer = true;

        while offset < data.len() {
            let remaining = &data[offset..];
            
            // Only continue if we're on the first layer OR we have a hint
            if !first_layer && ctx.hint.is_none() {
                break;
            }
            
            let result = self.plugins.iter()
                .find(|p| p.can_dissect(remaining, &ctx))
                .and_then(|p| {
                    let mut r = p.dissect(remaining, &ctx)?;
                    // Attach theme from plugin to result
                    r.theme = Some(p.theme());
                    Some(r)
                });

            match result {
                Some(r) => {
                    // Extract ports if present (transport layer protocols like TCP, UDP, SCTP)
                    if let Some(FieldValue::Number(src)) = r.fields.get("source_port") {
                        ctx.src_port = Some(*src as u16);
                    }
                    if let Some(FieldValue::Number(dst)) = r.fields.get("destination_port") {
                        ctx.dst_port = Some(*dst as u16);
                    }
                    
                    ctx.hint = r.next_protocol.clone();
                    let next_offset = r.next_offset.unwrap_or(remaining.len());
                    results.push(r);
                    offset += next_offset;
                    first_layer = false;
                }
                None => break,
            }
        }

        results
    }

    /// Get theme for a protocol by name.
    /// Looks up the protocol plugin and returns its theme.
    pub fn get_theme(&self, protocol: &str) -> ProtocolTheme {
        self.plugins
            .iter()
            .find(|p| p.name() == protocol)
            .map(|p| p.theme())
            .unwrap_or_default()
    }

    /// Dissect packet and generate a summary for display.
    pub fn dissect_with_summary(&self, data: &[u8]) -> (Vec<DissectResult>, PacketSummary) {
        let layers = self.dissect(data);
        let summary = self.generate_summary(&layers);
        (layers, summary)
    }

    /// Generate packet summary from dissection results.
    fn generate_summary(&self, layers: &[DissectResult]) -> PacketSummary {
        let mut source = String::new();
        let mut destination = String::new();
        let mut protocol = String::new();
        let mut info = String::new();
        let mut port = String::new();

        for layer in layers {
            // Update protocol to highest layer
            protocol = layer.protocol.clone();

            // Extract addresses based on protocol
            match layer.protocol.as_str() {
                "Ethernet" => {
                    if source.is_empty() {
                        source = Self::get_field_string(&layer.fields, "source");
                        destination = Self::get_field_string(&layer.fields, "destination");
                    }
                }
                "IPv4" | "IPv6" => {
                    // Prefer IP addresses over MAC
                    source = Self::get_field_string(&layer.fields, "source");
                    destination = Self::get_field_string(&layer.fields, "destination");
                }
                "TCP" => {
                    let src_port = Self::get_field_i64(&layer.fields, "source_port");
                    let dst_port = Self::get_field_i64(&layer.fields, "destination_port");
                    let flags = Self::get_field_string(&layer.fields, "flags");
                    port = format!("{} -> {}", src_port, dst_port);
                    info = format!("{} -> {} [{}]", src_port, dst_port, flags);
                }
                "UDP" => {
                    let src_port = Self::get_field_i64(&layer.fields, "source_port");
                    let dst_port = Self::get_field_i64(&layer.fields, "destination_port");
                    let length = Self::get_field_i64(&layer.fields, "length");
                    port = format!("{} -> {}", src_port, dst_port);
                    info = format!("{} -> {} Len={}", src_port, dst_port, length);
                }
                "DNS" => {
                    let query_type = Self::get_field_string(&layer.fields, "type");
                    let query_name = Self::get_field_string(&layer.fields, "query_name");
                    let qtype = Self::get_field_string(&layer.fields, "query_type");
                    if !query_name.is_empty() {
                        info = format!("{} {} {}", query_type, qtype, query_name);
                    } else {
                        info = query_type;
                    }
                }
                "ICMP" => {
                    let icmp_type = Self::get_field_string(&layer.fields, "type");
                    let seq = Self::get_field_i64(&layer.fields, "sequence");
                    if seq > 0 {
                        info = format!("{} seq={}", icmp_type, seq);
                    } else {
                        let code_desc = Self::get_field_string(&layer.fields, "code_description");
                        if !code_desc.is_empty() {
                            info = format!("{}: {}", icmp_type, code_desc);
                        } else {
                            info = icmp_type;
                        }
                    }
                }
                "HTTP" => {
                    let http_type = Self::get_field_string(&layer.fields, "type");
                    if http_type == "Request" {
                        let method = Self::get_field_string(&layer.fields, "method");
                        let uri = Self::get_field_string(&layer.fields, "uri");
                        info = format!("{} {}", method, uri);
                    } else {
                        let status = Self::get_field_i64(&layer.fields, "status_code");
                        let status_text = Self::get_field_string(&layer.fields, "status_text");
                        info = format!("{} {}", status, status_text);
                    }
                }
                "ARP" => {
                    info = Self::get_field_string(&layer.fields, "info");
                    if info.is_empty() {
                        let op = Self::get_field_string(&layer.fields, "operation_name");
                        info = op;
                    }
                }
                "TLS" => {
                    let hs_type = Self::get_field_string(&layer.fields, "handshake_type_name");
                    let sni = Self::get_field_string(&layer.fields, "sni");
                    if !sni.is_empty() {
                        info = format!("{} ({})", hs_type, sni);
                    } else if !hs_type.is_empty() {
                        info = hs_type;
                    } else {
                        info = Self::get_field_string(&layer.fields, "content_type_name");
                    }
                }
                "WireGuard" => {
                    let msg_type = Self::get_field_string(&layer.fields, "message_type_name");
                    let counter = Self::get_field_i64(&layer.fields, "counter");
                    if counter > 0 {
                        info = format!("{} counter={}", msg_type, counter);
                    } else {
                        info = msg_type;
                    }
                }
                "DHCP" => {
                    let msg_type = Self::get_field_string(&layer.fields, "message_type_name");
                    let your_ip = Self::get_field_string(&layer.fields, "your_ip");
                    if !your_ip.is_empty() && your_ip != "0.0.0.0" {
                        info = format!("{} - {}", msg_type, your_ip);
                    } else {
                        info = msg_type;
                    }
                }
                "IGMP" => {
                    let msg_type = Self::get_field_string(&layer.fields, "type");
                    let group = Self::get_field_string(&layer.fields, "group_address");
                    if !group.is_empty() && group != "0.0.0.0" {
                        info = format!("{} {}", msg_type, group);
                    } else {
                        info = msg_type;
                    }
                }
                "SCTP" => {
                    let src_port = Self::get_field_i64(&layer.fields, "source_port");
                    let dst_port = Self::get_field_i64(&layer.fields, "destination_port");
                    let chunk_type = Self::get_field_string(&layer.fields, "chunk_type");
                    port = format!("{} -> {}", src_port, dst_port);
                    info = format!("{} -> {} {}", src_port, dst_port, chunk_type);
                }
                "SSH" => {
                    let msg_type = Self::get_field_string(&layer.fields, "type");
                    let version = Self::get_field_string(&layer.fields, "version_string");
                    if !version.is_empty() {
                        info = version;
                    } else {
                        let ssh_msg = Self::get_field_string(&layer.fields, "message_type");
                        if !ssh_msg.is_empty() {
                            info = ssh_msg;
                        } else {
                            info = msg_type;
                        }
                    }
                }
                "FTP" => {
                    let ftp_type = Self::get_field_string(&layer.fields, "type");
                    if ftp_type == "Response" {
                        let code = Self::get_field_i64(&layer.fields, "code");
                        let msg = Self::get_field_string(&layer.fields, "message");
                        info = format!("{} {}", code, msg);
                    } else {
                        let cmd = Self::get_field_string(&layer.fields, "command");
                        let arg = Self::get_field_string(&layer.fields, "argument");
                        if !arg.is_empty() {
                            info = format!("{} {}", cmd, arg);
                        } else {
                            info = cmd;
                        }
                    }
                }
                "SMTP" => {
                    let smtp_type = Self::get_field_string(&layer.fields, "type");
                    if smtp_type == "Response" {
                        let code = Self::get_field_i64(&layer.fields, "code");
                        let msg = Self::get_field_string(&layer.fields, "message");
                        info = format!("{} {}", code, msg);
                    } else {
                        let cmd = Self::get_field_string(&layer.fields, "command");
                        info = cmd;
                    }
                }
                "NTP" => {
                    let mode = Self::get_field_string(&layer.fields, "mode_name");
                    let stratum = Self::get_field_string(&layer.fields, "stratum_name");
                    info = format!("{}, {}", mode, stratum);
                }
                "SNMP" => {
                    let version = Self::get_field_string(&layer.fields, "version_name");
                    let pdu = Self::get_field_string(&layer.fields, "pdu_name");
                    if !pdu.is_empty() {
                        info = format!("{} {}", version, pdu);
                    } else {
                        info = version;
                    }
                }
                "SIP" => {
                    let sip_type = Self::get_field_string(&layer.fields, "type");
                    if sip_type == "Request" {
                        let method = Self::get_field_string(&layer.fields, "method");
                        info = method;
                    } else {
                        let status = Self::get_field_i64(&layer.fields, "status_code");
                        let reason = Self::get_field_string(&layer.fields, "reason");
                        info = format!("{} {}", status, reason);
                    }
                }
                "QUIC" => {
                    let header_form = Self::get_field_string(&layer.fields, "header_form");
                    let packet_type = Self::get_field_string(&layer.fields, "packet_type");
                    let version = Self::get_field_string(&layer.fields, "version_name");
                    if header_form == "Long" {
                        info = format!("{} {}", packet_type, version);
                    } else {
                        info = "Protected Payload".to_string();
                    }
                }
                "MQTT" => {
                    let packet_type = Self::get_field_string(&layer.fields, "packet_type_name");
                    let topic = Self::get_field_string(&layer.fields, "topic");
                    if !topic.is_empty() {
                        info = format!("{} {}", packet_type, topic);
                    } else {
                        info = packet_type;
                    }
                }
                "OpenVPN-UDP" | "OpenVPN-TCP" | "OpenVPN" => {
                    let opcode = Self::get_field_string(&layer.fields, "opcode_name");
                    let mode = Self::get_field_string(&layer.fields, "transport_mode");
                    if !mode.is_empty() {
                        info = format!("{} ({})", opcode, mode);
                    } else {
                        info = opcode;
                    }
                }
                "NordLynx" => {
                    let msg_type = Self::get_field_string(&layer.fields, "type");
                    let counter = Self::get_field_i64(&layer.fields, "counter");
                    if counter > 0 {
                        info = format!("{} counter={}", msg_type, counter);
                    } else {
                        info = msg_type;
                    }
                }
                "RDP" => {
                    let header = Self::get_field_string(&layer.fields, "header_type");
                    let pdu = Self::get_field_string(&layer.fields, "pdu_type");
                    let mcs = Self::get_field_string(&layer.fields, "mcs_type");
                    if !mcs.is_empty() {
                        info = format!("{} - {}", header, mcs);
                    } else if !pdu.is_empty() {
                        info = format!("{} - {}", header, pdu);
                    } else {
                        info = header;
                    }
                }
                "IMAP" => {
                    let imap_type = Self::get_field_string(&layer.fields, "type");
                    let cmd = Self::get_field_string(&layer.fields, "command");
                    let status = Self::get_field_string(&layer.fields, "status");
                    if !cmd.is_empty() {
                        info = format!("{} {}", imap_type, cmd);
                    } else if !status.is_empty() {
                        info = format!("{} {}", imap_type, status);
                    } else {
                        info = imap_type;
                    }
                }
                "POP3" => {
                    let pop_type = Self::get_field_string(&layer.fields, "type");
                    let cmd = Self::get_field_string(&layer.fields, "command");
                    let status = Self::get_field_string(&layer.fields, "status");
                    if !cmd.is_empty() {
                        info = format!("{} {}", pop_type, cmd);
                    } else if !status.is_empty() {
                        info = format!("{} {}", pop_type, status);
                    } else {
                        info = pop_type;
                    }
                }
                "LDAP" => {
                    let operation = Self::get_field_string(&layer.fields, "operation");
                    let msg_id = Self::get_field_i64(&layer.fields, "message_id");
                    if msg_id > 0 {
                        info = format!("{} (id={})", operation, msg_id);
                    } else {
                        info = operation;
                    }
                }
                "Telnet" => {
                    let telnet_type = Self::get_field_string(&layer.fields, "type");
                    let cmd = Self::get_field_string(&layer.fields, "command");
                    if !cmd.is_empty() {
                        info = format!("{} {}", telnet_type, cmd);
                    } else {
                        info = telnet_type;
                    }
                }
                "SOCKS" => {
                    let proto_ver = Self::get_field_string(&layer.fields, "protocol_version");
                    let socks_type = Self::get_field_string(&layer.fields, "type");
                    let cmd = Self::get_field_string(&layer.fields, "command");
                    if !cmd.is_empty() {
                        info = format!("{} {} {}", proto_ver, socks_type, cmd);
                    } else {
                        info = format!("{} {}", proto_ver, socks_type);
                    }
                }
                _ => {}
            }
        }

        // If no info was set, use the protocol name
        if info.is_empty() && !protocol.is_empty() {
            info = protocol.clone();
        }

        // Create summary with port information
        let mut summary = PacketSummary::new(source, destination, protocol, info);
        summary.port = port;
        summary
    }

    /// Helper to extract string field value.
    fn get_field_string(fields: &std::collections::HashMap<String, FieldValue>, key: &str) -> String {
        match fields.get(key) {
            Some(FieldValue::String(s)) => s.clone(),
            _ => String::new(),
        }
    }

    /// Helper to extract i64 field value.
    fn get_field_i64(fields: &std::collections::HashMap<String, FieldValue>, key: &str) -> i64 {
        match fields.get(key) {
            Some(FieldValue::Number(n)) => *n,
            _ => 0,
        }
    }

    /// Add a custom plugin to the chain.
    pub fn add_plugin(&mut self, plugin: Arc<dyn ProtocolPlugin>) {
        self.plugins.push(plugin);
    }

    /// Get theme for a protocol by looking up the registered plugin.
    pub fn get_theme_for_protocol(&self, protocol: &str) -> ProtocolTheme {
        self.plugins.iter()
            .find(|p| p.name() == protocol)
            .map(|p| p.theme())
            .unwrap_or_default()
    }
}

impl Default for ProtocolChain {
    fn default() -> Self {
        Self::new()
    }
}
