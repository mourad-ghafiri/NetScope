//! Applications view UI component - shows network usage by process.

use eframe::egui;
use crate::app::NetScope;
use crate::utils::format_bytes;

impl NetScope {
    /// Render applications view with list and details panel.
    pub fn render_applications_view(&mut self, ui: &mut egui::Ui) {
        ui.heading("Processes");
        ui.separator();
        
        // Right panel - Process details
        egui::SidePanel::right("app_details_panel")
            .default_width(300.0)
            .min_width(200.0)
            .resizable(true)
            .show_inside(ui, |ui| {
                self.render_app_details(ui);
            });
        
        // Left/center - Process table
        egui::CentralPanel::default().show_inside(ui, |ui| {
            self.render_apps_table(ui);
        });
    }
    
    /// Render process table.
    fn render_apps_table(&mut self, ui: &mut egui::Ui) {
        if self.applications.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.colored_label(
                    egui::Color32::GRAY,
                    "Start capturing to see processes..."
                );
            });
            return;
        }
        
        // Sort apps by packet count (most active first)
        let mut apps: Vec<_> = self.applications.values().collect();
        apps.sort_by(|a, b| b.packet_count.cmp(&a.packet_count));
        
        // Table header
        ui.horizontal(|ui| {
            ui.strong("Processes");
            ui.separator();
            ui.label(format!("{} processes tracked", self.applications.len()));
        });
        ui.separator();
        
        egui::ScrollArea::vertical().id_salt("apps_table").show(ui, |ui| {
            egui::Grid::new("apps_grid")
                .num_columns(6)
                .striped(true)
                .min_col_width(70.0)
                .show(ui, |ui| {
                    // Header
                    ui.strong("Process");
                    ui.strong("PID");
                    ui.strong("Packets");
                    ui.strong("Sent");
                    ui.strong("Received");
                    ui.strong("Protocols");
                    ui.end_row();
                    
                    for app in apps {
                        let pid = app.pid.unwrap_or(0);
                        let is_selected = self.selected_app == Some(pid);
                        
                        // Process name (clickable)
                        let label = egui::SelectableLabel::new(is_selected, &app.name);
                        if ui.add(label).clicked() {
                            self.selected_app = Some(pid);
                        }
                        
                        // PID
                        if pid > 0 {
                            ui.monospace(format!("{}", pid));
                        } else {
                            ui.label("-");
                        }
                        
                        // Packet count
                        ui.label(format!("{}", app.packet_count));
                        
                        // Bytes sent
                        ui.label(format_bytes(app.bytes_sent));
                        
                        // Bytes received
                        ui.label(format_bytes(app.bytes_recv));
                        
                        // Protocols
                        let protocols: Vec<_> = app.protocols.iter().take(2).cloned().collect();
                        ui.label(protocols.join(", "));
                        
                        ui.end_row();
                    }
                });
        });
    }
    
    /// Render selected process details.
    fn render_app_details(&self, ui: &mut egui::Ui) {
        ui.strong("Process Details");
        ui.separator();
        
        if let Some(selected_pid) = self.selected_app {
            if let Some(app) = self.applications.get(&selected_pid) {
                egui::Grid::new("app_details_grid")
                    .num_columns(2)
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        ui.label("Process:");
                        ui.strong(&app.name);
                        ui.end_row();
                        
                        ui.label("PID:");
                        if let Some(pid) = app.pid {
                            ui.monospace(format!("{}", pid));
                        } else {
                            ui.label("Unknown");
                        }
                        ui.end_row();
                        
                        ui.label("Packets:");
                        ui.label(format!("{}", app.packet_count));
                        ui.end_row();
                        
                        ui.label("Sent:");
                        ui.label(format_bytes(app.bytes_sent));
                        ui.end_row();
                        
                        ui.label("Received:");
                        ui.label(format_bytes(app.bytes_recv));
                        ui.end_row();
                        
                        ui.label("First Seen:");
                        ui.label(app.first_seen.format("%H:%M:%S").to_string());
                        ui.end_row();
                        
                        ui.label("Last Seen:");
                        ui.label(app.last_seen.format("%H:%M:%S").to_string());
                        ui.end_row();
                    });
                
                ui.add_space(12.0);
                ui.strong("Protocols Used:");
                ui.separator();
                for proto in &app.protocols {
                    ui.label(format!("• {}", proto));
                }
                
                ui.add_space(12.0);
                ui.strong(format!("Remote IPs ({}):", app.remote_ips.len()));
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("app_ips")
                    .max_height(150.0)
                    .show(ui, |ui| {
                        for ip in app.remote_ips.iter().take(20) {
                            ui.monospace(ip);
                        }
                        if app.remote_ips.len() > 20 {
                            ui.label(format!("... and {} more", app.remote_ips.len() - 20));
                        }
                    });
            } else {
                ui.colored_label(egui::Color32::GRAY, "Process not found");
            }
        } else {
            ui.colored_label(egui::Color32::GRAY, "Select a process from the list");
        }
    }
}
