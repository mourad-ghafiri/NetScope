//! Packet capture engine for network interfaces.

use pnet::datalink::{self, Channel, Config, NetworkInterface};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::mpsc;

use crate::packet::Packet;

#[derive(Error, Debug)]
pub enum CaptureError {
    #[error("No interfaces found")]
    NoInterfaces,
    #[error("Interface not found: {0}")]
    InterfaceNotFound(String),
    #[error("Failed to create channel: {0}")]
    ChannelError(String),
    #[error("Capture already running")]
    AlreadyRunning,
}

/// Represents a network interface for capture.
#[derive(Debug, Clone)]
pub struct InterfaceInfo {
    pub name: String,
    pub description: String,
    pub is_up: bool,
    pub is_loopback: bool,
    pub mac: Option<String>,
    pub ips: Vec<String>,
    pub index: u32,
}

impl From<&NetworkInterface> for InterfaceInfo {
    fn from(iface: &NetworkInterface) -> Self {
        Self {
            name: iface.name.clone(),
            description: iface.description.clone(),
            is_up: iface.is_up(),
            is_loopback: iface.is_loopback(),
            mac: iface.mac.map(|m| m.to_string()),
            ips: iface.ips.iter().map(|ip| ip.to_string()).collect(),
            index: iface.index,
        }
    }
}

/// Capture state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureState {
    Stopped,
    Running,
    Paused,
}

/// Core capture engine for packet acquisition.
pub struct CaptureEngine {
    interfaces: Vec<NetworkInterface>,
    state: CaptureState,
    stop_flag: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
}


impl CaptureEngine {
    /// Create a new capture engine.
    pub fn new() -> Self {
        let interfaces = datalink::interfaces();
        Self {
            interfaces,
            state: CaptureState::Stopped,
            stop_flag: Arc::new(AtomicBool::new(false)),
            pause_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    /// List all available network interfaces.
    pub fn list_interfaces(&self) -> Vec<InterfaceInfo> {
        self.interfaces.iter().map(InterfaceInfo::from).collect()
    }

    /// Find interface by name.
    pub fn find_interface(&self, name: &str) -> Option<&NetworkInterface> {
        self.interfaces.iter().find(|i| i.name == name)
    }

    /// Get current capture state.
    pub fn state(&self) -> CaptureState {
        self.state
    }

    /// Start capturing on the specified interface.
    /// Returns a receiver for captured packets.
    pub fn start_capture(
        &mut self,
        interface_name: &str,
    ) -> Result<mpsc::UnboundedReceiver<Packet>, CaptureError> {
        if self.state == CaptureState::Running {
            return Err(CaptureError::AlreadyRunning);
        }

        let interface = self
            .find_interface(interface_name)
            .ok_or_else(|| CaptureError::InterfaceNotFound(interface_name.to_string()))?
            .clone();

        let (tx, rx) = mpsc::unbounded_channel();
        let stop_flag = self.stop_flag.clone();
        let pause_flag = self.pause_flag.clone();
        stop_flag.store(false, Ordering::SeqCst);
        pause_flag.store(false, Ordering::SeqCst);

        std::thread::spawn(move || {
            let config = Config {
                read_timeout: Some(std::time::Duration::from_millis(100)),
                ..Default::default()
            };

            let (_tx, mut capture_rx) = match datalink::channel(&interface, config) {
                Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
                Ok(_) => return,
                Err(_) => return,
            };

            let mut packet_id: u64 = 0;

            while !stop_flag.load(Ordering::SeqCst) {
                // Skip sending packets while paused, but keep reading
                if pause_flag.load(Ordering::SeqCst) {
                    let _ = capture_rx.next();
                    continue;
                }

                match capture_rx.next() {
                    Ok(packet_data) => {
                        packet_id += 1;
                        let packet = Packet::new(packet_id, packet_data.to_vec());
                        if tx.send(packet).is_err() {
                            break;
                        }
                    }
                    Err(_) => continue,
                }
            }
        });

        self.state = CaptureState::Running;
        Ok(rx)
    }

    /// Stop the current capture.
    pub fn stop_capture(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.pause_flag.store(false, Ordering::SeqCst);
        self.state = CaptureState::Stopped;
    }

    /// Pause the current capture.
    pub fn pause_capture(&mut self) {
        if self.state == CaptureState::Running {
            self.pause_flag.store(true, Ordering::SeqCst);
            self.state = CaptureState::Paused;
        }
    }

    /// Resume a paused capture.
    pub fn resume_capture(&mut self) {
        if self.state == CaptureState::Paused {
            self.pause_flag.store(false, Ordering::SeqCst);
            self.state = CaptureState::Running;
        }
    }
}

impl Default for CaptureEngine {
    fn default() -> Self {
        Self::new()
    }
}
