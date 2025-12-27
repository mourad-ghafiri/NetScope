//! Cross-platform process network tracking using netstat2 and sysinfo.

use std::collections::HashMap;
use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
use sysinfo::{System, Pid, ProcessRefreshKind};

/// Build a map of (local_port, protocol) -> (pid, process_name).
/// Uses netstat2 for socket information and sysinfo for process names.
pub fn build_port_process_map() -> HashMap<(u16, String), (u32, String)> {
    let mut map = HashMap::new();
    
    // Get socket information
    let af_flags = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let proto_flags = ProtocolFlags::TCP | ProtocolFlags::UDP;
    
    let sockets = match get_sockets_info(af_flags, proto_flags) {
        Ok(s) => s,
        Err(_) => return map,
    };
    
    // Build sysinfo System for process name lookup
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::new()
    );
    
    for socket in sockets {
        let (local_port, protocol, pid) = match &socket.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => {
                (tcp.local_port, "TCP".to_string(), socket.associated_pids.first().copied())
            }
            ProtocolSocketInfo::Udp(udp) => {
                (udp.local_port, "UDP".to_string(), socket.associated_pids.first().copied())
            }
        };
        
        if let Some(pid) = pid {
            // Get process name from sysinfo
            let process_name = sys.process(Pid::from_u32(pid))
                .map(|p| p.name().to_string_lossy().to_string())
                .unwrap_or_else(|| format!("PID {}", pid));
            
            map.insert((local_port, protocol), (pid, process_name));
        }
    }
    
    map
}
