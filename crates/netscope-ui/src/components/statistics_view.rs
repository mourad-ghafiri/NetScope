//! Statistics view UI components - charts and stats panels.

use eframe::egui;
use chrono::Utc;
use crate::app::NetScope;
use crate::utils::format_bytes;

impl NetScope {
    /// Render comprehensive statistics panel with charts.
    pub fn render_statistics(&self, ui: &mut egui::Ui) {
        ui.heading("📊 Statistics Dashboard");
        ui.separator();
        
        // Split: Left = Info & Stats, Right = Charts
        egui::SidePanel::left("stats_info_panel")
            .default_width(350.0)
            .resizable(true)
            .show_inside(ui, |ui| {
                self.render_stats_info(ui);
            });
        
        egui::CentralPanel::default().show_inside(ui, |ui| {
            self.render_stats_charts(ui);
        });
    }
    
    /// Render statistics info panel (left side).
    pub fn render_stats_info(&self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            // Interface Information
            ui.strong("🔌 Interface Information");
            ui.separator();
            if let Some(ref iface) = self.selected_interface {
                let interfaces = self.capture_engine.list_interfaces();
                if let Some(info) = interfaces.iter().find(|i| &i.name == iface) {
                    egui::Grid::new("interface_grid").num_columns(2).show(ui, |ui| {
                        ui.label("Name:");
                        ui.colored_label(egui::Color32::LIGHT_GREEN, &info.name);
                        ui.end_row();
                        
                        ui.label("Description:");
                        ui.label(&info.description);
                        ui.end_row();
                        
                        ui.label("Status:");
                        ui.colored_label(
                            if info.is_up { egui::Color32::GREEN } else { egui::Color32::RED },
                            if info.is_up { "UP" } else { "DOWN" }
                        );
                        ui.end_row();
                        
                        if let Some(ref mac) = info.mac {
                            ui.label("MAC:");
                            ui.monospace(mac);
                            ui.end_row();
                        }
                        
                        if !info.ips.is_empty() {
                            ui.label("IPs:");
                            ui.vertical(|ui| {
                                for ip in &info.ips {
                                    ui.monospace(ip);
                                }
                            });
                            ui.end_row();
                        }
                    });
                }
            } else {
                ui.colored_label(egui::Color32::GRAY, "No interface selected");
            }
            
            ui.add_space(16.0);
            
            // Capture Statistics
            ui.strong("📈 Capture Statistics");
            ui.separator();
            egui::Grid::new("capture_stats_grid").num_columns(2).show(ui, |ui| {
                ui.label("Total Packets:");
                ui.strong(format!("{}", self.packet_count));
                ui.end_row();
                
                ui.label("Total Bytes:");
                ui.strong(format_bytes(self.bytes_captured));
                ui.end_row();
                
                ui.label("Capture Duration:");
                if let Some(start) = self.capture_start {
                    let duration = Utc::now() - start;
                    ui.label(format!("{}s", duration.num_seconds()));
                } else {
                    ui.label("-");
                }
                ui.end_row();
                
                ui.label("Packets/sec:");
                if let Some(start) = self.capture_start {
                    let secs = (Utc::now() - start).num_seconds().max(1);
                    ui.label(format!("{:.1}", self.packet_count as f64 / secs as f64));
                } else {
                    ui.label("-");
                }
                ui.end_row();
                
                ui.label("Unique Protocols:");
                ui.label(format!("{}", self.protocol_stats.protocol_counts.len()));
                ui.end_row();
                
                ui.label("Unique Endpoints:");
                ui.label(format!("{}", self.protocol_stats.endpoint_counts.len()));
                ui.end_row();
                
                ui.label("Conversations:");
                ui.label(format!("{}", self.protocol_stats.conversation_counts.len()));
                ui.end_row();
            });
            
            ui.add_space(16.0);
            
            // Protocol Distribution Table
            ui.strong("📋 Protocol Distribution");
            ui.separator();
            let mut protocols: Vec<_> = self.protocol_stats.protocol_counts.iter().collect();
            protocols.sort_by(|a, b| b.1.cmp(a.1));
            let total_packets = self.packet_count.max(1) as f64;
            
            for (protocol, count) in protocols.iter().take(12) {
                let theme = self.protocol_chain.get_theme(protocol);
                let (r, g, b) = theme.text_color;
                let color = egui::Color32::from_rgb(
                    (r * 255.0) as u8,
                    (g * 255.0) as u8,
                    (b * 255.0) as u8,
                );
                let percentage = **count as f64 / total_packets * 100.0;
                ui.horizontal(|ui| {
                    ui.colored_label(color, format!("{:<12}", protocol));
                    ui.label(format!("{:>6} ({:>5.1}%)", count, percentage));
                });
            }
            
            ui.add_space(16.0);
            
            // Top Endpoints
            ui.strong("🌐 Top Endpoints");
            ui.separator();
            let mut endpoints: Vec<_> = self.protocol_stats.endpoint_counts.iter().collect();
            endpoints.sort_by(|a, b| b.1.cmp(a.1));
            
            for (endpoint, count) in endpoints.iter().take(10) {
                ui.horizontal(|ui| {
                    ui.monospace(format!("{:<20}", endpoint));
                    ui.label(format!("{}", count));
                });
            }
            
            ui.add_space(16.0);
            
            // Top Conversations
            ui.strong("💬 Top Conversations");
            ui.separator();
            let mut convos: Vec<_> = self.protocol_stats.conversation_counts.iter().collect();
            convos.sort_by(|a, b| b.1.cmp(a.1));
            
            for ((src, dst), count) in convos.iter().take(8) {
                ui.horizontal(|ui| {
                    ui.monospace(format!("{} <-> {}", src, dst));
                    ui.label(format!("({})", count));
                });
            }
        });
    }
    
    /// Render statistics charts panel (right side).
    pub fn render_stats_charts(&self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.strong("📊 Protocol Distribution");
            ui.separator();
            self.render_protocol_bar_chart(ui);
            
            ui.add_space(24.0);
            
            ui.strong("📐 Packet Size Distribution");
            ui.separator();
            self.render_size_histogram(ui);
            
            ui.add_space(24.0);
            
            ui.strong("🥧 Protocol Share");
            ui.separator();
            self.render_protocol_pie_chart(ui);
        });
    }
    
    /// Render protocol bar chart with proper alignment.
    pub fn render_protocol_bar_chart(&self, ui: &mut egui::Ui) {
        let mut protocols: Vec<_> = self.protocol_stats.protocol_counts.iter().collect();
        protocols.sort_by(|a, b| b.1.cmp(a.1));
        let max_count = protocols.first().map(|(_, c)| **c).unwrap_or(1) as f64;
        
        let label_width = 80.0;
        let count_width = 60.0;
        let bar_max_width = (ui.available_width() - label_width - count_width - 20.0).max(100.0);
        
        for (protocol, count) in protocols.iter().take(10) {
            let theme = self.protocol_chain.get_theme(protocol);
            let (r, g, b) = theme.text_color;
            let bar_color = egui::Color32::from_rgb(
                (r * 255.0) as u8,
                (g * 255.0) as u8,
                (b * 255.0) as u8,
            );
            
            let bar_width = ((**count as f64 / max_count) * bar_max_width as f64).max(5.0);
            
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(label_width, 18.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| { ui.monospace(protocol.as_str()); }
                );
                
                let (rect, _) = ui.allocate_exact_size(
                    egui::vec2(bar_width as f32, 16.0),
                    egui::Sense::hover()
                );
                ui.painter().rect_filled(rect, 2.0, bar_color);
                
                ui.label(format!("{}", count));
            });
        }
    }
    
    /// Render packet size histogram with proper alignment.
    pub fn render_size_histogram(&self, ui: &mut egui::Ui) {
        let labels = ["0-64", "65-128", "129-256", "257-512", "513-1K", "1K-1.5K", "1.5K-9K", ">9K"];
        let max_count = self.protocol_stats.length_distribution.iter().max().copied().unwrap_or(1) as f64;
        
        let label_width = 80.0;
        let count_width = 60.0;
        let bar_max_width = (ui.available_width() - label_width - count_width - 20.0).max(100.0);
        
        for (i, &count) in self.protocol_stats.length_distribution.iter().enumerate() {
            let bar_width = ((count as f64 / max_count) * bar_max_width as f64).max(3.0);
            
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(label_width, 16.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| { ui.monospace(labels[i]); }
                );
                
                let (rect, _) = ui.allocate_exact_size(
                    egui::vec2(bar_width as f32, 14.0),
                    egui::Sense::hover()
                );
                ui.painter().rect_filled(rect, 2.0, egui::Color32::from_rgb(100, 150, 200));
                
                ui.label(format!("{}", count));
            });
        }
    }
    
    /// Render protocol pie chart (text-based visualization).
    pub fn render_protocol_pie_chart(&self, ui: &mut egui::Ui) {
        let mut protocols: Vec<_> = self.protocol_stats.protocol_counts.iter().collect();
        protocols.sort_by(|a, b| b.1.cmp(a.1));
        let total: u64 = protocols.iter().map(|(_, c)| **c).sum();
        let total = total.max(1) as f64;
        
        let chart_width = ui.available_width().min(400.0);
        
        ui.horizontal_wrapped(|ui| {
            for (protocol, count) in protocols.iter().take(8) {
                let percentage = **count as f64 / total * 100.0;
                let theme = self.protocol_chain.get_theme(protocol);
                let (r, g, b) = theme.text_color;
                let color = egui::Color32::from_rgb(
                    (r * 255.0) as u8,
                    (g * 255.0) as u8,
                    (b * 255.0) as u8,
                );
                
                let segment_width = (percentage / 100.0 * chart_width as f64) as f32;
                if segment_width > 2.0 {
                    let (rect, _) = ui.allocate_exact_size(
                        egui::vec2(segment_width, 24.0),
                        egui::Sense::hover()
                    );
                    ui.painter().rect_filled(rect, 0.0, color);
                }
            }
        });
        
        ui.add_space(8.0);
        
        // Legend
        egui::Grid::new("pie_legend").num_columns(3).show(ui, |ui| {
            for (protocol, count) in protocols.iter().take(8) {
                let percentage = **count as f64 / total * 100.0;
                let theme = self.protocol_chain.get_theme(protocol);
                let (r, g, b) = theme.text_color;
                let color = egui::Color32::from_rgb(
                    (r * 255.0) as u8,
                    (g * 255.0) as u8,
                    (b * 255.0) as u8,
                );
                
                let (rect, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
                ui.painter().rect_filled(rect, 2.0, color);
                
                ui.colored_label(color, protocol.to_string());
                ui.label(format!("{:.1}%", percentage));
                ui.end_row();
            }
        });
    }
}

