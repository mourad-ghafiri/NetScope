//! Capture controls and filter bar UI components.

use eframe::egui;
use crate::app::NetScope;
use crate::models::ViewMode;
use crate::utils::format_bytes;
use crate::components::statistics::ProtocolStats;
use crate::filter::QueryFilter;

impl NetScope {
    /// Render capture controls (interface selector, start/stop, stats).
    pub fn render_capture_controls(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        
        // Interface selector label
        ui.label("Interface:");
        
        // Interface selector (disabled when capturing)
        let interfaces = self.get_interfaces();
        let selected_text = self.selected_interface.clone().unwrap_or_else(|| "Select interface...".to_string());
        
        ui.add_enabled_ui(!self.is_capturing, |ui| {
            egui::ComboBox::from_id_salt("interface_selector")
                .selected_text(&selected_text)
                .width(200.0)
                .show_ui(ui, |ui| {
                    for iface in interfaces {
                        let is_selected = self.selected_interface.as_ref() == Some(&iface);
                        if ui.selectable_label(is_selected, &iface).clicked() {
                            self.selected_interface = Some(iface);
                        }
                    }
                });
        });
        
        ui.add_space(8.0);
        
        // Start/Stop button with icon and white text
        let button_text = if self.is_capturing { "🛑 Stop" } else { "▶ Start" };
        let button_color = if self.is_capturing {
            egui::Color32::from_rgb(200, 80, 80)
        } else {
            egui::Color32::from_rgb(80, 180, 80)
        };
        
        let button = egui::Button::new(
            egui::RichText::new(button_text).color(egui::Color32::WHITE)
        ).fill(button_color);
        
        if ui.add_enabled(self.selected_interface.is_some(), button).clicked() {
            if self.is_capturing {
                self.stop_capture();
            } else if let Some(ref iface) = self.selected_interface {
                self.start_capture(iface.clone());
            }
        }
        
        // Pause/Resume button (only when capturing)
        if self.is_capturing {
            ui.add_space(4.0);
            let pause_text = if self.is_paused { "▶ Resume" } else { "⏸ Pause" };
            let pause_color = if self.is_paused {
                egui::Color32::from_rgb(80, 180, 80)
            } else {
                egui::Color32::from_rgb(200, 180, 80)
            };
            let pause_btn = egui::Button::new(
                egui::RichText::new(pause_text).color(egui::Color32::WHITE)
            ).fill(pause_color);
            if ui.add(pause_btn).clicked() {
                self.is_paused = !self.is_paused;
            }
        }
        
        ui.add_space(4.0);
        
        // Clear button
        if ui.add_enabled(
            !self.packets.is_empty(),
            egui::Button::new("🗑 Clear")
        ).clicked() {
            self.packets.clear();
            self.packet_layers.clear();
            self.selected_packet = None;
            self.packet_count = 0;
            self.bytes_captured = 0;
            self.protocol_stats = ProtocolStats::new();
            self.network_devices.clear();
            self.applications.clear();
        }
        
        // Export button: visible if packets exist AND (stopped OR paused)
        let can_export = !self.packets.is_empty() && (!self.is_capturing || self.is_paused);
        if can_export {
            ui.add_space(4.0);
            if ui.button("📤 Export").clicked() {
                self.export_packets_csv();
            }
        }
        
        // Import button: visible only when stopped (not capturing, not paused)
        let can_import = !self.is_capturing;
        if can_import {
            ui.add_space(4.0);
            if ui.button("📥 Import").clicked() {
                self.import_packets_csv();
            }
        }
        
        ui.add_space(16.0);
        ui.separator();
        ui.add_space(8.0);
        
        // Statistics summary
        ui.label(format!("📦 {}", self.packet_count));
        ui.add_space(8.0);
        ui.label(format!("📊 {}", format_bytes(self.bytes_captured)));
        
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // View mode buttons (right to left order = reverse display order)
            // Display order: Packets, Apps, Network, Statistics
            let packets_selected = self.view_mode == ViewMode::Packets;
            let apps_selected = self.view_mode == ViewMode::Applications;
            let network_selected = self.view_mode == ViewMode::Network;
            let stats_selected = self.view_mode == ViewMode::Statistics;
            
            // Statistics (rightmost)
            if ui.selectable_label(stats_selected, "📊 Statistics").clicked() {
                self.view_mode = ViewMode::Statistics;
            }
            // Network
            if ui.selectable_label(network_selected, "🌐 Network").clicked() {
                self.view_mode = ViewMode::Network;
            }
            // Apps
            if ui.selectable_label(apps_selected, "📱 Apps").clicked() {
                self.view_mode = ViewMode::Applications;
            }
            // Packets (leftmost)
            if ui.selectable_label(packets_selected, "📋 Packets").clicked() {
                self.view_mode = ViewMode::Packets;
            }
        });
    }
    
    /// Render the filter bar.
    pub fn render_filter_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("🔍 Filter:");
            
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.filter_query)
                    .hint_text("e.g. protocol==TCP && src==192.168.1.1")
                    .desired_width(400.0)
            );
            
            if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.apply_filter();
            }
            
            if ui.button("Apply").clicked() {
                self.apply_filter();
            }
            
            if ui.button("Clear").clicked() {
                self.filter_query.clear();
                self.active_filter = None;
                self.filter_error = None;
            }
            
            if let Some(ref error) = self.filter_error {
                ui.colored_label(egui::Color32::RED, format!("❌ {}", error));
            }
        });
    }
    
    /// Apply the current filter query.
    pub fn apply_filter(&mut self) {
        if self.filter_query.trim().is_empty() {
            self.active_filter = None;
            self.filter_error = None;
        } else {
            match QueryFilter::new(&self.filter_query) {
                Ok(filter) => {
                    self.active_filter = Some(filter);
                    self.filter_error = None;
                }
                Err(e) => {
                    self.filter_error = Some(e);
                }
            }
        }
    }
}
