//! Network device representation.

use std::collections::HashSet;
use chrono::{DateTime, Utc};
use super::device_type::DeviceType;

/// Represents a discovered network device.
#[derive(Debug, Clone)]
pub struct NetworkDevice {
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub device_type: DeviceType,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub packet_count: u64,
    pub protocols: HashSet<String>,
    pub connections: HashSet<String>,  // IPs this device communicates with
    pub ports: HashSet<u16>,
}

impl NetworkDevice {
    pub fn new(ip: String) -> Self {
        let now = Utc::now();
        Self {
            ip,
            mac: None,
            hostname: None,
            device_type: DeviceType::Unknown,
            first_seen: now,
            last_seen: now,
            bytes_sent: 0,
            bytes_recv: 0,
            packet_count: 0,
            protocols: HashSet::new(),
            connections: HashSet::new(),
            ports: HashSet::new(),
        }
    }
}
