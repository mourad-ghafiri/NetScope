//! Utility functions for NetScope.

pub mod process_tracker;
pub mod csv;

pub use process_tracker::build_port_process_map;
pub use csv::{export_packets_to_csv, import_packets_from_csv, generate_export_filename};

use crate::models::DeviceType;

/// Format bytes into human-readable string.
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Infer device type from IP patterns, protocols, and common network heuristics.
pub fn infer_device_type(ip: &str, protocol: &str) -> DeviceType {
    let protocol_upper = protocol.to_uppercase();
    
    // Exclude broadcast/special addresses - they're not devices
    if let Some(last_octet) = ip.split('.').last() {
        if let Ok(n) = last_octet.parse::<u8>() {
            if n == 0 || n == 255 {
                return DeviceType::Unknown;
            }
        }
    }
    
    // Gateway detection - typically .1 or .254 on local subnets
    if ip.ends_with(".1") || ip.ends_with(".254") {
        if ip.starts_with("192.168.") || ip.starts_with("10.") || 
           ip.starts_with("172.16.") || ip.starts_with("172.17.") ||
           ip.starts_with("172.18.") || ip.starts_with("172.19.") ||
           ip.starts_with("172.2") || ip.starts_with("172.30.") || ip.starts_with("172.31.") {
            return DeviceType::Gateway;
        }
    }
    
    // VPN protocols suggest a router/gateway ONLY if IP looks like gateway (.1 or .254)
    if protocol_upper == "WIREGUARD" || protocol_upper.contains("VPN") || 
       protocol_upper == "OPENVPN" || protocol_upper == "IPSEC" {
        if ip.ends_with(".1") || ip.ends_with(".254") {
            return DeviceType::Gateway;
        }
        // VPN client on non-gateway IP - treat as regular device
        return DeviceType::Unknown;
    }
    
    // Server protocols - indicate server role
    match protocol_upper.as_str() {
        "HTTP" | "HTTPS" | "SSH" | "FTP" | "SFTP" | "SMTP" | "IMAP" | "POP3" |
        "MYSQL" | "POSTGRESQL" | "REDIS" | "MONGODB" | "SMB" | "NFS" => {
            return DeviceType::Server;
        }
        _ => {}
    }
    
    // TLS/SSL typically indicates server
    if protocol_upper.contains("TLS") || protocol_upper.contains("SSL") {
        return DeviceType::Server;
    }
    
    // DNS servers
    if protocol_upper == "DNS" {
        return DeviceType::Server;
    }
    
    // DHCP servers
    if protocol_upper == "DHCP" {
        return DeviceType::Server;
    }
    
    // mDNS/Bonjour - Apple devices or local services
    if protocol_upper == "MDNS" || protocol_upper == "BONJOUR" {
        return DeviceType::Unknown; // Could be any local device
    }
    
    // Detect printer-like patterns
    if protocol_upper == "IPP" || protocol_upper.contains("PRINT") {
        return DeviceType::Printer;
    }
    
    DeviceType::Unknown
}

/// Infer application name from protocol.
pub fn infer_app_name(protocol: &str) -> String {
    let protocol_upper = protocol.to_uppercase();
    
    match protocol_upper.as_str() {
        "HTTP" | "HTTP2" => "Web Browser".to_string(),
        "HTTPS" | "TLS" | "SSL" => "Web Browser (Secure)".to_string(),
        "DNS" => "DNS Resolver".to_string(),
        "DHCP" => "DHCP Client".to_string(),
        "SSH" => "SSH Client".to_string(),
        "FTP" | "SFTP" => "FTP Client".to_string(),
        "SMTP" | "IMAP" | "POP3" => "Email Client".to_string(),
        "NTP" => "Time Sync".to_string(),
        "WIREGUARD" | "OPENVPN" => "VPN Client".to_string(),
        "MDNS" | "BONJOUR" => "mDNS Service".to_string(),
        "LLMNR" => "Name Resolution".to_string(),
        "ICMP" | "PING" => "Network Diagnostic".to_string(),
        "QUIC" => "Modern Web (QUIC)".to_string(),
        "TCP" => "TCP Application".to_string(),
        "UDP" => "UDP Application".to_string(),
        _ => format!("{} App", protocol)
    }
}
