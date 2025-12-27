//! Data models for NetScope.

mod app_info;
mod device_type;
mod network_device;

pub use app_info::AppInfo;
pub use device_type::DeviceType;
pub use network_device::NetworkDevice;

/// View mode for main content area.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewMode {
    #[default]
    Packets,
    Statistics,
    Network,
    Applications,
}
