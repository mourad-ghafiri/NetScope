//! Application/process information for network tracking.

use std::collections::HashSet;
use chrono::{DateTime, Utc};

/// Information about an application using network.
#[derive(Debug, Clone)]
pub struct AppInfo {
    /// Process name (e.g., "chrome", "safari", "curl")
    pub name: String,
    /// Process ID (if known)
    pub pid: Option<u32>,
    /// Number of packets
    pub packet_count: u64,
    /// Bytes sent
    pub bytes_sent: u64,
    /// Bytes received
    pub bytes_recv: u64,
    /// Protocols used
    pub protocols: HashSet<String>,
    /// Remote IPs contacted
    pub remote_ips: HashSet<String>,
    /// Remote ports used
    pub remote_ports: HashSet<u16>,
    /// First seen
    pub first_seen: DateTime<Utc>,
    /// Last seen
    pub last_seen: DateTime<Utc>,
}

impl AppInfo {
    /// Create new AppInfo with process name and PID.
    pub fn new(name: String, pid: u32) -> Self {
        let now = Utc::now();
        Self {
            name,
            pid: Some(pid),
            packet_count: 0,
            bytes_sent: 0,
            bytes_recv: 0,
            protocols: HashSet::new(),
            remote_ips: HashSet::new(),
            remote_ports: HashSet::new(),
            first_seen: now,
            last_seen: now,
        }
    }
}
