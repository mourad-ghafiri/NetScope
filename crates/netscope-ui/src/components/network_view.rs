//! Network view UI components - device list, details, and topology.

use eframe::egui;
use crate::app::NetScope;
use crate::models::DeviceType;
use crate::utils::format_bytes;

impl NetScope {
    /// Render network view with device discovery and topology.
    pub fn render_network_view(&mut self, ui: &mut egui::Ui) {
        ui.heading("Network View");
        ui.separator();
        
        // Right panel - Device details (fixed width)
        egui::SidePanel::right("network_details_panel")
            .default_width(280.0)
            .min_width(200.0)
            .resizable(true)
            .show_inside(ui, |ui| {
                self.render_device_details(ui);
            });
        
        // Left panel - Device list
        egui::SidePanel::left("network_devices_panel")
            .default_width(220.0)
            .min_width(150.0)
            .resizable(true)
            .show_inside(ui, |ui| {
                self.render_device_list(ui);
            });
        
        // Center panel - Topology
        egui::CentralPanel::default().show_inside(ui, |ui| {
            self.render_network_topology(ui);
        });
    }
    
    /// Render device list panel (left side - with my device info).
    pub fn render_device_list(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().id_salt("device_list_scroll").show(ui, |ui| {
            // MY DEVICE INFO SECTION
            ui.strong("My Device");
            ui.separator();
            
            if let Some(ref iface) = self.selected_interface {
                let interfaces = self.capture_engine.list_interfaces();
                if let Some(info) = interfaces.iter().find(|i| &i.name == iface) {
                    egui::Grid::new("my_device_grid").num_columns(2).show(ui, |ui| {
                        ui.label("Interface:");
                        ui.colored_label(egui::Color32::LIGHT_GREEN, &info.name);
                        ui.end_row();
                        
                        if !info.description.is_empty() {
                            ui.label("Description:");
                            ui.label(&info.description);
                            ui.end_row();
                        }
                        
                        ui.label("Status:");
                        if info.is_up {
                            ui.colored_label(egui::Color32::GREEN, "UP");
                        } else {
                            ui.colored_label(egui::Color32::RED, "DOWN");
                        }
                        ui.end_row();
                        
                        if let Some(ref mac) = info.mac {
                            ui.label("MAC:");
                            ui.monospace(mac);
                            ui.end_row();
                        }
                        
                        for ip in &info.ips {
                            ui.label("IP:");
                            ui.monospace(ip);
                            ui.end_row();
                        }
                    });
                    
                    // Traffic summary
                    ui.add_space(8.0);
                    egui::Grid::new("my_traffic_grid").num_columns(2).show(ui, |ui| {
                        ui.label("Packets:");
                        ui.strong(format!("{}", self.packet_count));
                        ui.end_row();
                        
                        ui.label("Total Data:");
                        ui.label(format_bytes(self.bytes_captured));
                        ui.end_row();
                        
                        ui.label("Devices:");
                        ui.label(format!("{}", self.network_devices.len()));
                        ui.end_row();
                    });
                } else {
                    ui.label("Interface not found");
                }
            } else {
                ui.colored_label(egui::Color32::GRAY, "Select an interface");
            }
            
            ui.add_space(16.0);
            
            // DISCOVERED DEVICES SECTION
            ui.strong("Discovered Devices");
            ui.separator();
            
            let mut devices: Vec<_> = self.network_devices.values().collect();
            devices.sort_by(|a, b| (b.bytes_sent + b.bytes_recv).cmp(&(a.bytes_sent + a.bytes_recv)));
            
            if devices.is_empty() {
                ui.colored_label(egui::Color32::GRAY, "No devices yet");
            } else {
                for device in devices.iter().take(50) {
                    let is_selected = self.selected_device.as_ref() == Some(&device.ip);
                    
                    // Short display name
                    let short_ip = if device.ip.len() > 18 {
                        format!("{}...", &device.ip[..16])
                    } else {
                        device.ip.clone()
                    };
                    
                    let label = format!("{} {}", device.device_type.icon(), short_ip);
                    
                    if ui.selectable_label(is_selected, label).clicked() {
                        self.selected_device = Some(device.ip.clone());
                    }
                }
            }
        });
    }
    
    /// Render device details panel (right side).
    pub fn render_device_details(&self, ui: &mut egui::Ui) {
        ui.strong("Device Details");
        ui.separator();
        
        if let Some(ref selected_ip) = &self.selected_device {
            if let Some(device) = self.network_devices.get(selected_ip) {
                egui::ScrollArea::vertical().id_salt("device_details_scroll").show(ui, |ui| {
                    // Device info grid
                    egui::Grid::new("device_details_grid").num_columns(2).show(ui, |ui| {
                        ui.label("IP:");
                        ui.colored_label(device.device_type.color(), &device.ip);
                        ui.end_row();
                        
                        ui.label("Type:");
                        ui.label(format!("{} {}", device.device_type.icon(), device.device_type.label()));
                        ui.end_row();
                        
                        if let Some(ref mac) = device.mac {
                            ui.label("MAC:");
                            ui.monospace(mac);
                            ui.end_row();
                        }
                        
                        ui.label("Packets:");
                        ui.strong(format!("{}", device.packet_count));
                        ui.end_row();
                        
                        ui.label("Sent:");
                        ui.label(format_bytes(device.bytes_sent));
                        ui.end_row();
                        
                        ui.label("Received:");
                        ui.label(format_bytes(device.bytes_recv));
                        ui.end_row();
                        
                        ui.label("First Seen:");
                        ui.label(device.first_seen.format("%H:%M:%S").to_string());
                        ui.end_row();
                        
                        ui.label("Last Seen:");
                        ui.label(device.last_seen.format("%H:%M:%S").to_string());
                        ui.end_row();
                    });
                    
                    ui.add_space(12.0);
                    ui.strong("Protocols Used:");
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        for proto in &device.protocols {
                            ui.colored_label(egui::Color32::LIGHT_BLUE, format!("[{}]", proto));
                        }
                    });
                    
                    ui.add_space(12.0);
                    ui.strong(format!("Connections ({}):", device.connections.len()));
                    ui.separator();
                    for conn in device.connections.iter().take(15) {
                        if ui.small_button(conn).clicked() {
                            // Could select this device
                        }
                    }
                });
            } else {
                ui.colored_label(egui::Color32::GRAY, "Device not found");
            }
        } else {
            ui.colored_label(egui::Color32::GRAY, "Select a device from the list or click on the topology");
        }
    }
    
    /// Calculate edge-to-edge line points between two circles.
    fn edge_to_edge(from: egui::Pos2, from_radius: f32, to: egui::Pos2, to_radius: f32) -> (egui::Pos2, egui::Pos2) {
        let dir = to - from;
        let len = dir.length();
        if len < 0.001 {
            return (from, to);
        }
        let unit = dir / len;
        let start = from + unit * from_radius;
        let end = to - unit * to_radius;
        (start, end)
    }
    
    /// Render network topology visualization.
    pub fn render_network_topology(&mut self, ui: &mut egui::Ui) {
        ui.strong("Network Topology");
        ui.separator();
        
        if self.network_devices.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.colored_label(egui::Color32::GRAY, "Start capturing to discover devices...");
            });
            return;
        }
        
        // Use full available space
        let available_width = ui.available_width();
        let available_height = ui.available_height() - 40.0;
        let topology_height = available_height.max(350.0);
        
        // Get local device IPs and determine local subnet
        let local_ips: Vec<String> = self.selected_interface.as_ref()
            .and_then(|iface| {
                self.capture_engine.list_interfaces()
                    .iter()
                    .find(|i| &i.name == iface)
                    .map(|info| info.ips.clone())
            })
            .unwrap_or_default();
        
        // Extract exact IP of my device (without /prefix)
        let my_ip: Option<String> = local_ips.iter()
            .filter(|ip| ip.contains('.') && !ip.starts_with("127."))
            .next()
            .map(|ip| ip.split('/').next().unwrap_or(ip).to_string());
        
        // Extract local subnet prefix (e.g., "192.168.18" from "192.168.18.250/24")
        let local_subnet: Option<String> = my_ip.as_ref()
            .and_then(|ip| {
                let parts: Vec<&str> = ip.split('.').collect();
                if parts.len() >= 3 {
                    Some(format!("{}.{}.{}", parts[0], parts[1], parts[2]))
                } else {
                    None
                }
            });
        
        // Helper to check if IP is on local subnet
        let is_local_ip = |ip: &str| -> bool {
            if let Some(ref subnet) = local_subnet {
                // IPv4 local check
                if ip.contains('.') && ip.starts_with(subnet.as_str()) {
                    return true;
                }
            }
            // Common private ranges
            ip.starts_with("192.168.") || ip.starts_with("10.") || ip.starts_with("172.16.") ||
            ip.starts_with("172.17.") || ip.starts_with("172.18.") || ip.starts_with("172.19.") ||
            ip.starts_with("172.2") || ip.starts_with("172.30.") || ip.starts_with("172.31.")
        };
        
        // Helper to check if IP is a broadcast/special address (should not be gateway)
        let is_broadcast = |ip: &str| -> bool {
            if let Some(last_octet) = ip.split('.').last() {
                if let Ok(n) = last_octet.parse::<u8>() {
                    return n == 0 || n == 255;
                }
            }
            false
        };
        
        // Find gateway:
        // 1. First check for explicitly marked gateway device (must be local, not my device)
        // 2. Then look for standard gateway IPs (.1 or .254) on local subnet
        // 3. Finally, fallback to LOCAL device with most connections (not my device)
        let gw_ip = self.network_devices.values()
            .filter(|d| my_ip.as_ref() != Some(&d.ip))  // Never pick my device as gateway
            .find(|d| d.device_type == DeviceType::Gateway && is_local_ip(&d.ip) && !is_broadcast(&d.ip))
            .or_else(|| {
                // Look for standard gateway IPs on local subnet
                if let Some(ref subnet) = local_subnet {
                    let gw1 = format!("{}.1", subnet);
                    let gw254 = format!("{}.254", subnet);
                    self.network_devices.get(&gw1)
                        .or_else(|| self.network_devices.get(&gw254))
                } else {
                    None
                }
            })
            .or_else(|| {
                // Fallback: LOCAL device with most connections (must be local, not broadcast, not my device)
                self.network_devices.values()
                    .filter(|d| is_local_ip(&d.ip))
                    .filter(|d| !is_broadcast(&d.ip))
                    .filter(|d| my_ip.as_ref() != Some(&d.ip))  // Exclude my device
                    .max_by_key(|d| d.connections.len())
            })
            .map(|d| d.ip.clone());
        
        // Categorize devices: External (internet) vs Local
        let external_ips: Vec<_> = self.network_devices.values()
            .filter(|d| !is_local_ip(&d.ip) && Some(&d.ip) != gw_ip.as_ref())
            .filter(|d| !d.ip.contains(':')) // Skip IPv6 for now
            .filter(|d| !is_broadcast(&d.ip))
            .take(6)
            .cloned()
            .collect();
        
        // Local devices: on local subnet, not gateway, not broadcast
        let mut local_devices: Vec<_> = self.network_devices.values()
            .filter(|d| is_local_ip(&d.ip))
            .filter(|d| !is_broadcast(&d.ip))
            .filter(|d| Some(&d.ip) != gw_ip.as_ref())
            .filter(|d| d.device_type != DeviceType::Gateway)
            .take(11)  // Leave room for my device
            .cloned()
            .collect();
        
        // IMPORTANT: Add "my device" to local devices if it exists and isn't already there
        if let Some(ref my_device_ip) = my_ip {
            // Check if my device is already in the list
            let my_device_in_list = local_devices.iter().any(|d| &d.ip == my_device_ip);
            
            if !my_device_in_list {
                // Create a virtual entry for my device, or get from network_devices if exists
                let my_device = self.network_devices.get(my_device_ip)
                    .cloned()
                    .unwrap_or_else(|| {
                        // Create a minimal device entry for display
                        crate::models::NetworkDevice::new(my_device_ip.clone())
                    });
                // Insert at beginning so it's prominent
                local_devices.insert(0, my_device);
            }
        }
        
        // Define layer Y positions (top to bottom: External -> Gateway -> Local)
        let layer_y = [
            topology_height * 0.12,   // Layer 0: External/Internet IPs
            topology_height * 0.45,   // Layer 1: Gateway (center)
            topology_height * 0.78,   // Layer 2: Local devices
        ];
        
        // Allocate painter with click and hover sense
        let (response, painter) = ui.allocate_painter(
            egui::vec2(available_width, topology_height),
            egui::Sense::click().union(egui::Sense::hover())
        );
        let rect = response.rect;
        let center_x = rect.min.x + available_width / 2.0;
        
        // Get mouse position for hover effects
        let mouse_pos = response.hover_pos();
        
        // Draw background
        painter.rect_filled(rect, 6.0, egui::Color32::from_rgba_unmultiplied(18, 22, 32, 220));
        painter.rect_stroke(rect, 6.0, egui::Stroke::new(1.0, egui::Color32::from_gray(50)));
        
        // Track device positions for click detection
        let mut device_positions: Vec<(egui::Pos2, String)> = Vec::new();
        
        // Node sizes
        let ext_size = 24.0;
        let gw_size = 35.0;
        let local_size = 26.0;
        
        // === LAYER 0: External/Internet IPs ===
        let ext_y = rect.min.y + layer_y[0];
        let ext_count = external_ips.len().max(1);
        let ext_spacing = (available_width - 100.0) / ext_count as f32;
        let ext_start_x = rect.min.x + 50.0 + ext_spacing / 2.0;
        
        // === LAYER 1: Gateway (center) ===
        let gw_pos = egui::pos2(center_x, rect.min.y + layer_y[1]);
        
        // Draw external IPs first (so lines go behind)
        for (i, ext_device) in external_ips.iter().enumerate() {
            let pos = egui::pos2(ext_start_x + i as f32 * ext_spacing, ext_y);
            let is_hovered = mouse_pos.map(|mp| (mp - pos).length() < ext_size + 5.0).unwrap_or(false);
            let is_selected = self.selected_device.as_ref() == Some(&ext_device.ip);
            
            device_positions.push((pos, ext_device.ip.clone()));
            
            // Line from external to gateway (edge-to-edge)
            let (line_start, line_end) = Self::edge_to_edge(pos, ext_size, gw_pos, gw_size);
            painter.line_segment([line_start, line_end], egui::Stroke::new(1.5, egui::Color32::from_rgba_unmultiplied(100, 150, 200, 120)));
            
            // Hover glow
            if is_hovered || is_selected {
                painter.circle_filled(pos, ext_size + 6.0, egui::Color32::from_rgba_unmultiplied(100, 200, 255, 50));
            }
            
            // External node (cloud-like purple/blue)
            let color = if is_selected {
                egui::Color32::from_rgb(80, 200, 255)
            } else if is_hovered {
                egui::Color32::from_rgb(120, 140, 180)
            } else {
                egui::Color32::from_rgb(80, 100, 140)
            };
            painter.circle_filled(pos, ext_size, color);
            painter.circle_stroke(pos, ext_size, egui::Stroke::new(1.5, egui::Color32::from_gray(100)));
            
            // Cloud icon for external
            painter.text(egui::pos2(pos.x, pos.y - 2.0), egui::Align2::CENTER_CENTER, "☁️", egui::FontId::proportional(11.0), egui::Color32::WHITE);
            
            // IP label below
            painter.text(egui::pos2(pos.x, pos.y + ext_size + 8.0), egui::Align2::CENTER_CENTER, &ext_device.ip, egui::FontId::monospace(7.0), egui::Color32::from_gray(160));
            
            // Type label
            painter.text(egui::pos2(pos.x, pos.y + ext_size + 20.0), egui::Align2::CENTER_CENTER, "External", egui::FontId::proportional(8.0), egui::Color32::from_rgb(100, 140, 180));
        }
        
        // If no external IPs, draw a generic cloud
        if external_ips.is_empty() {
            let cloud_pos = egui::pos2(center_x, ext_y);
            painter.circle_filled(cloud_pos, 30.0, egui::Color32::from_rgb(80, 80, 100));
            painter.circle_stroke(cloud_pos, 30.0, egui::Stroke::new(2.0, egui::Color32::from_gray(100)));
            painter.text(cloud_pos, egui::Align2::CENTER_CENTER, "☁️", egui::FontId::proportional(18.0), egui::Color32::WHITE);
            painter.text(egui::pos2(cloud_pos.x, cloud_pos.y + 38.0), egui::Align2::CENTER_CENTER, "Internet", egui::FontId::monospace(8.0), egui::Color32::from_gray(140));
            // Line to gateway (edge-to-edge)
            let (line_start, line_end) = Self::edge_to_edge(cloud_pos, 30.0, gw_pos, gw_size);
            painter.line_segment([line_start, line_end], egui::Stroke::new(2.0, egui::Color32::from_rgba_unmultiplied(100, 150, 200, 150)));
        }
        
        if let Some(ref gw_ip_val) = gw_ip {
            if let Some(gw) = self.network_devices.get(gw_ip_val) {
                let is_hovered = mouse_pos.map(|mp| (mp - gw_pos).length() < gw_size + 5.0).unwrap_or(false);
                let is_selected = self.selected_device.as_ref() == Some(&gw.ip);
                
                device_positions.push((gw_pos, gw.ip.clone()));
                
                // Gateway glow
                if is_hovered || is_selected {
                    painter.circle_filled(gw_pos, gw_size + 8.0, egui::Color32::from_rgba_unmultiplied(100, 200, 255, 60));
                }
                
                // Gateway node
                let gw_color = if is_selected {
                    egui::Color32::from_rgb(80, 200, 255)
                } else if is_hovered {
                    egui::Color32::from_rgb(60, 180, 220)
                } else {
                    DeviceType::Gateway.color()
                };
                painter.circle_filled(gw_pos, gw_size, gw_color);
                painter.circle_stroke(gw_pos, gw_size, egui::Stroke::new(2.0, egui::Color32::WHITE));
                
                // Gateway icon and label
                painter.text(egui::pos2(gw_pos.x, gw_pos.y - 3.0), egui::Align2::CENTER_CENTER, "🌐", egui::FontId::proportional(18.0), egui::Color32::WHITE);
                // Full IP below
                painter.text(egui::pos2(gw_pos.x, gw_pos.y + gw_size + 8.0), egui::Align2::CENTER_CENTER, &gw.ip, egui::FontId::monospace(8.0), egui::Color32::from_gray(200));
                // Type label
                painter.text(egui::pos2(gw_pos.x, gw_pos.y + gw_size + 20.0), egui::Align2::CENTER_CENTER, "Gateway", egui::FontId::proportional(9.0), egui::Color32::from_rgb(100, 200, 100));
            }
        }
        // === LAYER 2: Local Devices ===
        let local_y = rect.min.y + layer_y[2];
        let local_count = local_devices.len().max(1);
        let local_spacing = (available_width - 80.0) / local_count as f32;
        let local_start_x = rect.min.x + 40.0 + local_spacing / 2.0;
        
        for (i, device) in local_devices.iter().enumerate() {
            let pos = egui::pos2(local_start_x + i as f32 * local_spacing, local_y);
            let is_hovered = mouse_pos.map(|mp| (mp - pos).length() < local_size + 5.0).unwrap_or(false);
            let is_selected = self.selected_device.as_ref() == Some(&device.ip);
            let is_my_device = my_ip.as_ref().map(|my| my == &device.ip).unwrap_or(false);
            
            device_positions.push((pos, device.ip.clone()));
            
            // Line to gateway (edge-to-edge)
            let line_color = if is_my_device {
                egui::Color32::from_rgba_unmultiplied(255, 180, 80, 200)
            } else {
                egui::Color32::from_rgba_unmultiplied(100, 180, 100, 140)
            };
            let (line_start, line_end) = Self::edge_to_edge(gw_pos, gw_size, pos, local_size);
            painter.line_segment([line_start, line_end], egui::Stroke::new(if is_my_device { 2.5 } else { 1.5 }, line_color));
            
            // My device glow (special golden yellow)
            if is_my_device {
                painter.circle_filled(pos, local_size + 12.0, egui::Color32::from_rgba_unmultiplied(255, 200, 80, 80));
            }
            
            // Hover glow
            if is_hovered || is_selected {
                painter.circle_filled(pos, local_size + 6.0, egui::Color32::from_rgba_unmultiplied(100, 200, 255, 60));
            }
            
            // Device node
            let color = if is_my_device {
                egui::Color32::from_rgb(255, 180, 80) // Golden for my device
            } else if is_selected {
                egui::Color32::from_rgb(80, 200, 255)
            } else if is_hovered {
                let base = device.device_type.color();
                egui::Color32::from_rgb(
                    ((base.r() as u16 + 30).min(255)) as u8,
                    ((base.g() as u16 + 30).min(255)) as u8,
                    ((base.b() as u16 + 30).min(255)) as u8,
                )
            } else {
                device.device_type.color()
            };
            painter.circle_filled(pos, local_size, color);
            let border = if is_my_device { egui::Color32::from_rgb(255, 220, 100) } else { egui::Color32::from_gray(80) };
            painter.circle_stroke(pos, local_size, egui::Stroke::new(if is_my_device { 3.0 } else { 1.5 }, border));
            
            // Icon
            let icon = device.device_type.icon();
            painter.text(egui::pos2(pos.x, pos.y - 2.0), egui::Align2::CENTER_CENTER, icon, egui::FontId::proportional(12.0), egui::Color32::WHITE);
            
            // Full IP below node
            painter.text(egui::pos2(pos.x, pos.y + local_size + 8.0), egui::Align2::CENTER_CENTER, &device.ip, egui::FontId::monospace(7.0), egui::Color32::from_gray(180));
            
            // Device type label
            let type_label = if is_my_device { "My Device" } else { device.device_type.label() };
            let type_color = if is_my_device { egui::Color32::from_rgb(255, 180, 80) } else { device.device_type.color() };
            painter.text(egui::pos2(pos.x, pos.y + local_size + 20.0), egui::Align2::CENTER_CENTER, type_label, egui::FontId::proportional(8.0), type_color);
        }
        
        // Handle click detection on devices
        if response.clicked() {
            if let Some(click_pos) = response.interact_pointer_pos() {
                for (pos, ip) in &device_positions {
                    let dist = (click_pos - *pos).length();
                    if dist < 35.0 {
                        self.selected_device = Some(ip.clone());
                        break;
                    }
                }
            }
        }
        
        ui.add_space(12.0);
        
        // Enhanced legend with styled pills
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            
            // My Device (special)
            let (my_rect, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
            ui.painter().circle_filled(my_rect.center(), 6.0, egui::Color32::from_rgb(255, 180, 80));
            ui.label("My Device");
            
            ui.separator();
            
            // Gateway
            let (gw_rect, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
            ui.painter().circle_filled(gw_rect.center(), 6.0, DeviceType::Gateway.color());
            ui.label("Gateway");
            
            // Server
            let (srv_rect, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
            ui.painter().circle_filled(srv_rect.center(), 6.0, DeviceType::Server.color());
            ui.label("Server");
            
            // Unknown
            let (unk_rect, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
            ui.painter().circle_filled(unk_rect.center(), 6.0, DeviceType::Unknown.color());
            ui.label("Client");
            
            ui.separator();
            ui.label(format!("{} devices", self.network_devices.len()));
        });
    }
}

