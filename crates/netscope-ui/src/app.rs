//! Main application state and logic for NetScope.

use eframe::egui;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use chrono::{DateTime, Utc};
use tokio::sync::mpsc;

use netscope_core::{CaptureEngine, Packet};
use netscope_plugins::{DissectResult, ProtocolChain};

use crate::filter::{QueryFilter, SortColumn, SortDirection};
use crate::components::statistics::ProtocolStats;
use crate::models::{AppInfo, DeviceType, NetworkDevice, ViewMode};
use crate::utils::{infer_device_type, infer_app_name, build_port_process_map};

/// Main application state.
pub struct NetScope {
    // Core engines
    pub(crate) capture_engine: CaptureEngine,
    pub(crate) protocol_chain: ProtocolChain,
    
    // Capture state
    pub(crate) selected_interface: Option<String>,
    pub(crate) is_capturing: bool,
    pub(crate) is_paused: bool,
    pub(crate) capture_start: Option<DateTime<Utc>>,
    pub(crate) packet_receiver: Option<Arc<Mutex<mpsc::UnboundedReceiver<Packet>>>>,
    
    // Packet data
    pub(crate) packets: Vec<Packet>,
    pub(crate) packet_layers: Vec<Vec<DissectResult>>,
    pub(crate) selected_packet: Option<usize>,
    pub(crate) pending_selection: Option<usize>,
    
    // UI state
    pub(crate) expanded_layers: HashSet<String>,
    pub(crate) view_mode: ViewMode,
    pub(crate) selected_device: Option<String>,
    
    // Statistics
    pub(crate) packet_count: u64,
    pub(crate) bytes_captured: u64,
    pub(crate) protocol_stats: ProtocolStats,
    
    // Network discovery
    pub(crate) network_devices: HashMap<String, NetworkDevice>,
    
    // Application tracking (by PID)
    pub(crate) applications: HashMap<u32, AppInfo>,  // keyed by PID
    pub(crate) selected_app: Option<u32>,             // selected PID
    pub(crate) port_process_map: HashMap<(u16, String), (u32, String)>,
    pub(crate) last_process_refresh: std::time::Instant,
    
    // Sort and filter
    pub(crate) sort_column: SortColumn,
    pub(crate) sort_direction: SortDirection,
    pub(crate) filter_query: String,
    pub(crate) filter_error: Option<String>,
    pub(crate) active_filter: Option<QueryFilter>,
    
    // Tokio runtime for async operations
    #[allow(dead_code)]
    runtime: tokio::runtime::Runtime,
}

impl NetScope {
    /// Create a new NetScope application.
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        let runtime = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");
        
        Self {
            capture_engine: CaptureEngine::new(),
            protocol_chain: ProtocolChain::new(),
            selected_interface: None,
            is_capturing: false,
            is_paused: false,
            capture_start: None,
            packet_receiver: None,
            packets: Vec::new(),
            packet_layers: Vec::new(),
            selected_packet: None,
            pending_selection: None,
            expanded_layers: HashSet::new(),
            view_mode: ViewMode::default(),
            selected_device: None,
            packet_count: 0,
            bytes_captured: 0,
            protocol_stats: ProtocolStats::new(),
            network_devices: HashMap::new(),
            applications: HashMap::new(),
            selected_app: None,
            port_process_map: build_port_process_map(),
            last_process_refresh: std::time::Instant::now(),
            sort_column: SortColumn::default(),
            sort_direction: SortDirection::default(),
            filter_query: String::new(),
            filter_error: None,
            active_filter: None,
            runtime,
        }
    }
    
    /// Poll for new packets from capture thread.
    fn poll_packets(&mut self) {
        let receiver = match &self.packet_receiver {
            Some(r) => r.clone(),
            None => return,
        };
        
        const MAX_PACKETS_PER_POLL: usize = 50;
        const MAX_TOTAL_PACKETS: usize = 10_000;
        
        let mut packets_this_poll = 0;
        
        while packets_this_poll < MAX_PACKETS_PER_POLL {
            let packet = {
                let mut rx = receiver.lock().unwrap();
                rx.try_recv().ok()
            };
            
            match packet {
                Some(mut packet) => {
                    let (layers, summary) = self.protocol_chain.dissect_with_summary(&packet.data);
                    packet.set_summary(summary.clone());
                    
                    let all_protocols: Vec<String> = layers.iter()
                        .map(|layer| layer.protocol.clone())
                        .collect();
                    
                    self.protocol_stats.record_packet(
                        &all_protocols,
                        &summary.protocol,
                        &summary.source,
                        &summary.destination,
                        packet.length as u32,
                    );
                    
                    // Device discovery - track src and dst as network devices
                    self.record_device(&summary.source, &summary.destination, &summary.protocol, packet.length as u64, true);
                    self.record_device(&summary.destination, &summary.source, &summary.protocol, packet.length as u64, false);
                    
                    self.bytes_captured += packet.length as u64;
                    self.packet_count += 1;
                    self.packets.push(packet);
                    self.packet_layers.push(layers);
                    packets_this_poll += 1;
                    
                    if self.packets.len() > MAX_TOTAL_PACKETS {
                        self.packets.remove(0);
                        self.packet_layers.remove(0);
                        if let Some(ref mut idx) = self.selected_packet {
                            if *idx > 0 { *idx -= 1; } else { self.selected_packet = None; }
                        }
                    }
                }
                None => break,
            }
        }
    }
    
    /// Get available network interfaces.
    pub(crate) fn get_interfaces(&self) -> Vec<String> {
        self.capture_engine.list_interfaces()
            .into_iter()
            .map(|i| i.name)
            .collect()
    }
    
    /// Start packet capture.
    pub(crate) fn start_capture(&mut self, interface: String) {
        match self.capture_engine.start_capture(&interface) {
            Ok(rx) => {
                self.packet_receiver = Some(Arc::new(Mutex::new(rx)));
                self.capture_start = Some(Utc::now());
                self.is_capturing = true;
            }
            Err(e) => {
                tracing::error!("Failed to start capture: {}", e);
            }
        }
    }
    
    /// Stop packet capture.
    pub(crate) fn stop_capture(&mut self) {
        self.capture_engine.stop_capture();
        self.is_capturing = false;
    }
    
    /// Record a network device from captured packet.
    fn record_device(&mut self, ip: &str, peer_ip: &str, protocol: &str, bytes: u64, is_sender: bool) {
        // Skip empty addresses
        if ip.is_empty() {
            return;
        }
        
        // Skip broadcast addresses
        if ip == "ff:ff:ff:ff:ff:ff" || ip.contains("broadcast") {
            return;
        }
        
        // Skip MAC addresses (format: xx:xx:xx:xx:xx:xx or XX:XX:XX:XX:XX:XX)
        // MAC addresses have 5 colons, IPs have none or 0
        if ip.matches(':').count() >= 5 {
            return;
        }
        
        // Skip IPv6 link-local (fe80::) for cleaner display
        if ip.starts_with("fe80:") || ip.starts_with("fe80::") {
            return;
        }
        
        // Skip multicast addresses (224.x.x.x - 239.x.x.x)
        if let Some(first_octet) = ip.split('.').next() {
            if let Ok(n) = first_octet.parse::<u8>() {
                if (224..=239).contains(&n) {
                    return;
                }
            }
        }
        
        // Compute device type before mutable borrow
        let inferred_type = infer_device_type(ip, protocol);
        
        let device = self.network_devices.entry(ip.to_string()).or_insert_with(|| {
            NetworkDevice::new(ip.to_string())
        });
        
        device.last_seen = Utc::now();
        device.packet_count += 1;
        device.protocols.insert(protocol.to_string());
        device.connections.insert(peer_ip.to_string());
        
        if is_sender {
            device.bytes_sent += bytes;
        } else {
            device.bytes_recv += bytes;
        }
        
        // Update device type if still unknown
        if device.device_type == DeviceType::Unknown && inferred_type != DeviceType::Unknown {
            device.device_type = inferred_type;
        }
        
        // Track application based on port-to-process mapping
        self.record_application(protocol, peer_ip, bytes, is_sender);
    }
    
    /// Record application/process usage based on port-to-process mapping.
    fn record_application(&mut self, protocol: &str, remote_ip: &str, bytes: u64, is_sender: bool) {
        // Refresh process map periodically (every 2 seconds)
        if self.last_process_refresh.elapsed() > std::time::Duration::from_secs(2) {
            self.port_process_map = build_port_process_map();
            self.last_process_refresh = std::time::Instant::now();
        }
        
        // Try to find process by protocol (simplified - in real world we'd match by port)
        // For now, we'll iterate through known ports to find a match
        let proto_upper = protocol.to_uppercase();
        let proto_key = if proto_upper.contains("TCP") { "TCP" } else { "UDP" };
        
        // Find any process using this protocol type
        let process_info: Option<(u32, String)> = self.port_process_map.iter()
            .find(|((_, proto), _)| proto == proto_key)
            .map(|(_, (pid, name))| (*pid, name.clone()));
        
        if let Some((pid, process_name)) = process_info {
            let app = self.applications.entry(pid).or_insert_with(|| {
                AppInfo::new(process_name, pid)
            });
            
            app.packet_count += 1;
            app.last_seen = Utc::now();
            app.protocols.insert(protocol.to_string());
            app.remote_ips.insert(remote_ip.to_string());
            
            if is_sender {
                app.bytes_sent += bytes;
            } else {
                app.bytes_recv += bytes;
            }
        } else {
            // Fallback: use protocol as app identifier with PID 0
            let fallback_name = infer_app_name(protocol);
            let pid = 0u32;
            
            let app = self.applications.entry(pid).or_insert_with(|| {
                AppInfo::new(fallback_name, pid)
            });
            
            app.packet_count += 1;
            app.last_seen = Utc::now();
            app.protocols.insert(protocol.to_string());
            app.remote_ips.insert(remote_ip.to_string());
            
            if is_sender {
                app.bytes_sent += bytes;
            } else {
                app.bytes_recv += bytes;
            }
        }
    }
    
    /// Export packets to CSV file.
    pub(crate) fn export_packets_csv(&self) {
        use crate::utils::{export_packets_to_csv, generate_export_filename};
        use crate::filter::{PacketFilter, FilterResult};
        
        // Get filtered packets if filter is active
        let packets_to_export: Vec<_> = if let Some(ref filter) = self.active_filter {
            self.packets.iter()
                .filter(|p| matches!(filter.matches(p), FilterResult::Match))
                .cloned()
                .collect()
        } else {
            self.packets.clone()
        };
        
        if packets_to_export.is_empty() {
            eprintln!("No packets to export");
            return;
        }
        
        // Open file dialog
        let filename = generate_export_filename();
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("CSV files", &["csv"])
            .set_file_name(&filename)
            .save_file()
        {
            match export_packets_to_csv(&packets_to_export, &path) {
                Ok(count) => {
                    println!("Exported {} packets to {:?}", count, path);
                }
                Err(e) => {
                    eprintln!("Export failed: {}", e);
                }
            }
        }
    }
    
    /// Import packets from CSV file.
    pub(crate) fn import_packets_csv(&mut self) {
        use crate::utils::import_packets_from_csv;
        
        // Open file dialog
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("CSV files", &["csv"])
            .pick_file()
        {
            // Clear existing data first
            self.packets.clear();
            self.packet_layers.clear();
            self.selected_packet = None;
            self.packet_count = 0;
            self.bytes_captured = 0;
            self.protocol_stats = ProtocolStats::new();
            self.network_devices.clear();
            self.applications.clear();
            
            match import_packets_from_csv(&path) {
                Ok(imported) => {
                    let count = imported.len();
                    for packet in imported {
                        self.bytes_captured += packet.length as u64;
                        self.packet_count += 1;
                        
                        // Update protocol stats (simplified - just the top protocol)
                        let protocols = vec![packet.summary.protocol.clone()];
                        self.protocol_stats.record_packet(
                            &protocols,
                            &packet.summary.protocol,
                            &packet.summary.source,
                            &packet.summary.destination,
                            packet.length as u32,
                        );
                        
                        // Dissect packet layers (if we have raw data)
                        let layers = if !packet.data.is_empty() {
                            self.protocol_chain.dissect(&packet.data)
                        } else {
                            Vec::new()
                        };
                        
                        self.packets.push(packet);
                        self.packet_layers.push(layers);
                    }
                    println!("Imported {} packets from {:?}", count, path);
                }
                Err(e) => {
                    eprintln!("Import failed: {}", e);
                }
            }
        }
    }
}

impl eframe::App for NetScope {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Poll for packets if capturing and not paused
        if self.is_capturing && !self.is_paused {
            self.poll_packets();
            ctx.request_repaint();
        }
        
        // Configure dark theme
        ctx.set_visuals(egui::Visuals::dark());
        
        // Top panel - Capture controls
        egui::TopBottomPanel::top("top_panel").show(ctx, |ui| {
            ui.horizontal(|ui| {
                self.render_capture_controls(ui);
            });
        });
        
        // Bottom panel - Filter bar (only in Packets view)
        if self.view_mode == ViewMode::Packets {
            egui::TopBottomPanel::bottom("bottom_panel").show(ctx, |ui| {
                self.render_filter_bar(ui);
            });
        }
        
        // Central panel - View based on mode
        egui::CentralPanel::default().show(ctx, |ui| {
            match self.view_mode {
                ViewMode::Packets => self.render_main_content(ui),
                ViewMode::Statistics => self.render_statistics(ui),
                ViewMode::Network => self.render_network_view(ui),
                ViewMode::Applications => self.render_applications_view(ui),
            }
        });
        
        // Handle pending packet selection (after table rendering)
        if let Some(idx) = self.pending_selection.take() {
            self.selected_packet = Some(idx);
            self.expand_layers_for_packet(idx);
        }
    }
}
