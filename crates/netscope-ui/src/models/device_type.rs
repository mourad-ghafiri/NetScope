//! Device type classification for network devices.

use eframe::egui;

/// Device type classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum DeviceType {
    Router,
    Gateway,
    Server,
    Laptop,
    Mobile,
    IoT,
    Printer,
    #[default]
    Unknown,
}

impl DeviceType {
    /// Get icon emoji for device type.
    pub fn icon(&self) -> &'static str {
        match self {
            DeviceType::Router => "📡",
            DeviceType::Gateway => "🌐",
            DeviceType::Server => "🖥️",
            DeviceType::Laptop => "💻",
            DeviceType::Mobile => "📱",
            DeviceType::IoT => "🔌",
            DeviceType::Printer => "🖨️",
            DeviceType::Unknown => "💻",  // Default to laptop icon instead of ?
        }
    }
    
    /// Get label for device type.
    pub fn label(&self) -> &'static str {
        match self {
            DeviceType::Router => "Router",
            DeviceType::Gateway => "Gateway",
            DeviceType::Server => "Server",
            DeviceType::Laptop => "Laptop",
            DeviceType::Mobile => "Mobile",
            DeviceType::IoT => "IoT Device",
            DeviceType::Printer => "Printer",
            DeviceType::Unknown => "Unknown",
        }
    }
    
    /// Get color for device type.
    pub fn color(&self) -> egui::Color32 {
        match self {
            DeviceType::Router => egui::Color32::from_rgb(180, 120, 220),   // Purple
            DeviceType::Gateway => egui::Color32::from_rgb(80, 200, 80),    // Green
            DeviceType::Server => egui::Color32::from_rgb(80, 160, 220),    // Blue
            DeviceType::Laptop => egui::Color32::from_rgb(100, 180, 220),   // Light blue
            DeviceType::Mobile => egui::Color32::from_rgb(200, 100, 180),   // Pink
            DeviceType::IoT => egui::Color32::from_rgb(160, 180, 100),      // Yellow-green
            DeviceType::Printer => egui::Color32::from_rgb(120, 180, 180),  // Cyan
            DeviceType::Unknown => egui::Color32::from_rgb(120, 120, 150),  // Gray-blue
        }
    }
}
