//! NetScope - Modern Network Analyzer
//!
//! A Wireshark-like network analysis tool built with Rust and egui.

mod app;
mod components;
mod filter;
mod models;
mod utils;


use app::NetScope;

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt::init();

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1400.0, 900.0])
            .with_min_inner_size([800.0, 600.0])
            .with_title("NetScope"),
        ..Default::default()
    };

    eframe::run_native(
        "NetScope",
        options,
        Box::new(|cc| Ok(Box::new(NetScope::new(cc)))),
    )
}
