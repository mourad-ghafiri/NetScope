//! Packet view UI components - packet list, details, and hex view.

use eframe::egui;
use chrono::Utc;
use crate::app::NetScope;
use crate::filter::{FilterResult, PacketFilter, SortColumn, SortDirection};


impl NetScope {
    /// Render main content (packet list + details).
    pub fn render_main_content(&mut self, ui: &mut egui::Ui) {
        // Split: left = packet list (80%), right = details (20%)
        egui::SidePanel::right("details_panel")
            .default_width(350.0)
            .min_width(250.0)
            .show_inside(ui, |ui| {
                self.render_packet_details(ui);
            });
        
        // Packet list takes remaining space
        egui::CentralPanel::default().show_inside(ui, |ui| {
            self.render_packet_list(ui);
        });
    }
    
    /// Render packet list using egui_extras table.
    pub fn render_packet_list(&mut self, ui: &mut egui::Ui) {
        use egui_extras::{TableBuilder, Column};
        
        // Get filtered indices
        let filtered_indices = self.get_filtered_indices();
        
        let table = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(50.0).at_least(40.0))   // No
            .column(Column::initial(100.0).at_least(80.0))  // Time
            .column(Column::initial(130.0).at_least(80.0))  // Source
            .column(Column::initial(130.0).at_least(80.0))  // Destination
            .column(Column::initial(80.0).at_least(50.0))   // Port
            .column(Column::initial(80.0).at_least(50.0))   // Protocol
            .column(Column::initial(60.0).at_least(40.0))   // Length
            .column(Column::remainder().at_least(100.0));   // Info
        
        table
            .header(22.0, |mut header| {
                header.col(|ui| { self.sortable_header(ui, "No", SortColumn::No); });
                header.col(|ui| { self.sortable_header(ui, "Time", SortColumn::Time); });
                header.col(|ui| { self.sortable_header(ui, "Source", SortColumn::Source); });
                header.col(|ui| { self.sortable_header(ui, "Destination", SortColumn::Destination); });
                header.col(|ui| { self.sortable_header(ui, "Port", SortColumn::Port); });
                header.col(|ui| { self.sortable_header(ui, "Protocol", SortColumn::Protocol); });
                header.col(|ui| { self.sortable_header(ui, "Length", SortColumn::Length); });
                header.col(|ui| { self.sortable_header(ui, "Info", SortColumn::Info); });
            })
            .body(|body| {
                let start_time = self.capture_start.unwrap_or_else(Utc::now);
                
                // Collect row data to avoid borrowing issues
                let row_data: Vec<_> = filtered_indices.iter().map(|&idx| {
                    let packet = &self.packets[idx];
                    let layers = &self.packet_layers[idx];
                    let is_selected = self.selected_packet == Some(idx);
                    
                    let theme = layers.last().and_then(|l| l.theme);
                    
                    // Text color from theme
                    let (text_r, text_g, text_b) = theme.map(|t| t.text_color).unwrap_or((0.8, 0.8, 0.8));
                    let text_color = egui::Color32::from_rgb(
                        (text_r * 255.0) as u8,
                        (text_g * 255.0) as u8,
                        (text_b * 255.0) as u8,
                    );
                    
                    // Background color from theme (RGBA)
                    let (bg_r, bg_g, bg_b, _bg_a) = theme.map(|t| t.background_color).unwrap_or((0.12, 0.12, 0.15, 1.0));
                    let bg_color = egui::Color32::from_rgb(
                        (bg_r * 255.0) as u8,
                        (bg_g * 255.0) as u8,
                        (bg_b * 255.0) as u8,
                    );
                    
                    let elapsed = packet.elapsed_since(start_time);
                    let packet_time = start_time + chrono::Duration::milliseconds((elapsed * 1000.0) as i64);
                    let time_str = packet_time.format("%H:%M:%S%.3f").to_string();
                    
                    (
                        idx,
                        is_selected,
                        text_color,
                        bg_color,
                        packet.id,
                        time_str,
                        packet.summary.source.clone(),
                        packet.summary.destination.clone(),
                        packet.summary.port.clone(),
                        packet.summary.protocol.clone(),
                        packet.length,
                        packet.summary.info.clone(),
                    )
                }).collect();
                
                body.rows(20.0, row_data.len(), |mut row| {
                    let row_idx = row.index();
                    let (idx, is_selected, text_color, bg_color, id, time_str, source, dest, port, protocol, length, info) = &row_data[row_idx];
                    
                    // Set row selection highlight
                    row.set_selected(*is_selected);
                    
                    // Helper to create clickable cell with proper background and text color
                    let render_cell = |ui: &mut egui::Ui, text: &str| -> bool {
                        if !*is_selected {
                            let rect = ui.available_rect_before_wrap();
                            ui.painter().rect_filled(rect, 0.0, *bg_color);
                        }
                        
                        let rich_text = egui::RichText::new(text).color(*text_color);
                        ui.add(egui::Label::new(rich_text).sense(egui::Sense::click())).clicked()
                    };
                    
                    row.col(|ui| { if render_cell(ui, &format!("{}", id)) { self.pending_selection = Some(*idx); } });
                    row.col(|ui| { if render_cell(ui, time_str) { self.pending_selection = Some(*idx); } });
                    row.col(|ui| { if render_cell(ui, source) { self.pending_selection = Some(*idx); } });
                    row.col(|ui| { if render_cell(ui, dest) { self.pending_selection = Some(*idx); } });
                    row.col(|ui| { if render_cell(ui, port) { self.pending_selection = Some(*idx); } });
                    row.col(|ui| { if render_cell(ui, protocol) { self.pending_selection = Some(*idx); } });
                    row.col(|ui| { if render_cell(ui, &format!("{}", length)) { self.pending_selection = Some(*idx); } });
                    row.col(|ui| { if render_cell(ui, info) { self.pending_selection = Some(*idx); } });
                });
            });
    }
    
    /// Render sortable header cell with visible sort indicator.
    pub fn sortable_header(&mut self, ui: &mut egui::Ui, label: &str, column: SortColumn) {
        let is_sorted = self.sort_column == column;
        let arrow = if is_sorted {
            if self.sort_direction == SortDirection::Ascending { " [^]" } else { " [v]" }
        } else { "" };
        
        let text = if is_sorted {
            egui::RichText::new(format!("{}{}", label, arrow))
                .strong()
                .color(egui::Color32::from_rgb(100, 180, 255))
        } else {
            egui::RichText::new(label)
        };
        
        if ui.add(egui::Button::new(text).frame(false)).clicked() {
            if self.sort_column == column {
                self.sort_direction = self.sort_direction.toggle();
            } else {
                self.sort_column = column;
                self.sort_direction = SortDirection::Ascending;
            }
        }
    }
    
    /// Get filtered and sorted packet indices.
    pub fn get_filtered_indices(&self) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..self.packets.len())
            .filter(|&i| {
                if let Some(ref filter) = self.active_filter {
                    matches!(filter.matches(&self.packets[i]), FilterResult::Match)
                } else {
                    true
                }
            })
            .collect();
        
        // Sort indices based on sort_column
        indices.sort_by(|&a, &b| {
            let packet_a = &self.packets[a];
            let packet_b = &self.packets[b];
            
            let cmp = match self.sort_column {
                SortColumn::No => a.cmp(&b),
                SortColumn::Time => packet_a.timestamp.cmp(&packet_b.timestamp),
                SortColumn::Source => packet_a.summary.source.cmp(&packet_b.summary.source),
                SortColumn::Destination => packet_a.summary.destination.cmp(&packet_b.summary.destination),
                SortColumn::Port => packet_a.summary.port.cmp(&packet_b.summary.port),
                SortColumn::Protocol => packet_a.summary.protocol.cmp(&packet_b.summary.protocol),
                SortColumn::Length => packet_a.length.cmp(&packet_b.length),
                SortColumn::Info => packet_a.summary.info.cmp(&packet_b.summary.info),
            };
            
            if self.sort_direction == SortDirection::Descending {
                cmp.reverse()
            } else {
                cmp
            }
        });
        
        indices
    }
    
    /// Expand layers when a packet is selected.
    pub fn expand_layers_for_packet(&mut self, idx: usize) {
        if let Some(layers) = self.packet_layers.get(idx) {
            for layer in layers {
                self.expanded_layers.insert(layer.protocol.clone());
            }
        }
    }
    
    /// Render packet details panel.
    pub fn render_packet_details(&mut self, ui: &mut egui::Ui) {
        ui.heading("📋 Packet Details");
        ui.separator();
        
        if let Some(idx) = self.selected_packet {
            if let Some(layers) = self.packet_layers.get(idx).cloned() {
                egui::ScrollArea::vertical()
                    .id_salt("details_scroll")
                    .show(ui, |ui| {
                        for layer in &layers {
                            let protocol = layer.protocol.clone();
                            let is_expanded = self.expanded_layers.contains(&protocol);
                            
                            // Get theme color
                            let theme = layer.theme;
                            let (r, g, b) = theme.map(|t| t.text_color).unwrap_or((0.8, 0.8, 0.8));
                            let color = egui::Color32::from_rgb(
                                (r * 255.0) as u8,
                                (g * 255.0) as u8,
                                (b * 255.0) as u8,
                            );
                            
                            let header = egui::CollapsingHeader::new(
                                egui::RichText::new(&protocol).color(color).strong()
                            )
                            .default_open(is_expanded)
                            .show(ui, |ui| {
                                // Show fields
                                for (key, value) in &layer.fields {
                                    ui.horizontal(|ui| {
                                        ui.label(format!("{}:", key));
                                        ui.label(format!("{:?}", value));
                                    });
                                }
                            });
                            
                            // Track expansion state
                            if header.header_response.clicked() {
                                if self.expanded_layers.contains(&protocol) {
                                    self.expanded_layers.remove(&protocol);
                                } else {
                                    self.expanded_layers.insert(protocol);
                                }
                            }
                        }
                    });
                
                ui.add_space(16.0);
                ui.separator();
                
                // Hex view
                if let Some(packet) = self.packets.get(idx) {
                    self.render_hex_view(ui, &packet.data);
                }
            }
        } else {
            ui.colored_label(
                egui::Color32::GRAY,
                "Select a packet to view details"
            );
        }
    }
    
    /// Render hex view of packet data.
    pub fn render_hex_view(&self, ui: &mut egui::Ui, data: &[u8]) {
        ui.strong("🔢 Hex View");
        
        egui::ScrollArea::vertical()
            .id_salt("hex_scroll")
            .max_height(200.0)
            .show(ui, |ui| {
                let mut hex_string = String::new();
                let mut ascii_string = String::new();
                
                for (i, chunk) in data.chunks(16).enumerate() {
                    let offset = format!("{:04x}  ", i * 16);
                    hex_string.clear();
                    ascii_string.clear();
                    
                    for byte in chunk {
                        hex_string.push_str(&format!("{:02x} ", byte));
                        ascii_string.push(if *byte >= 0x20 && *byte <= 0x7e {
                            *byte as char
                        } else {
                            '.'
                        });
                    }
                    
                    // Pad if less than 16 bytes
                    for _ in chunk.len()..16 {
                        hex_string.push_str("   ");
                    }
                    
                    ui.horizontal(|ui| {
                        ui.add(egui::Label::new(
                            egui::RichText::new(&offset)
                                .monospace()
                                .color(egui::Color32::GRAY)
                        ));
                        ui.add(egui::Label::new(
                            egui::RichText::new(&hex_string).monospace()
                        ));
                        ui.add(egui::Label::new(
                            egui::RichText::new(&ascii_string)
                                .monospace()
                                .color(egui::Color32::from_rgb(150, 200, 150))
                        ));
                    });
                }
            });
    }
}

