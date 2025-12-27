//! NetScope Core Library
//! 
//! Provides packet capture, protocol parsing, and data models.

pub mod capture;
pub mod packet;

pub use capture::{CaptureEngine, CaptureError, CaptureState, InterfaceInfo};
pub use packet::{Packet, PacketSummary};

