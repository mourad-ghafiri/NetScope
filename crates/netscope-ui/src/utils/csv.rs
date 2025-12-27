//! CSV Export/Import utilities for NetScope packets.

use netscope_core::{Packet, PacketSummary};
use chrono::{DateTime, Utc, Local};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

/// Generate a safe filename for export.
pub fn generate_export_filename() -> String {
    let now = Local::now();
    format!("netscope_{}.csv", now.format("%Y-%m-%d_%H-%M-%S"))
}

/// Export packets to CSV format.
pub fn export_packets_to_csv(packets: &[Packet], path: &PathBuf) -> Result<usize, String> {
    let file = File::create(path).map_err(|e| format!("Failed to create file: {}", e))?;
    let mut writer = std::io::BufWriter::new(file);
    
    // Write header - include HexData for raw packet bytes
    writeln!(writer, "No,Time,Source,Destination,Port,Protocol,Length,Info,HexData")
        .map_err(|e| format!("Failed to write header: {}", e))?;
    
    // Write packets
    for (i, packet) in packets.iter().enumerate() {
        let time_str = packet.timestamp.format("%Y-%m-%d %H:%M:%S%.3f").to_string();
        
        // Escape CSV fields (handle commas and quotes)
        let source = escape_csv(&packet.summary.source);
        let destination = escape_csv(&packet.summary.destination);
        let port = escape_csv(&packet.summary.port);
        let protocol = escape_csv(&packet.summary.protocol);
        let info = escape_csv(&packet.summary.info);
        
        // Encode raw data as hex string
        let hex_data = hex_encode(&packet.data);
        
        writeln!(
            writer,
            "{},{},{},{},{},{},{},{},{}",
            i + 1,
            time_str,
            source,
            destination,
            port,
            protocol,
            packet.length,
            info,
            hex_data
        ).map_err(|e| format!("Failed to write packet: {}", e))?;
    }
    
    writer.flush().map_err(|e| format!("Failed to flush: {}", e))?;
    Ok(packets.len())
}

/// Import packets from CSV format.
pub fn import_packets_from_csv(path: &PathBuf) -> Result<Vec<Packet>, String> {
    let file = File::open(path).map_err(|e| format!("Failed to open file: {}", e))?;
    let reader = BufReader::new(file);
    let mut packets = Vec::new();
    let mut lines = reader.lines();
    
    // Skip header
    lines.next();
    
    for (line_num, line_result) in lines.enumerate() {
        let line = line_result.map_err(|e| format!("Failed to read line {}: {}", line_num + 2, e))?;
        
        if line.trim().is_empty() {
            continue;
        }
        
        match parse_csv_line(&line) {
            Ok(packet) => packets.push(packet),
            Err(e) => {
                // Skip malformed lines but log warning
                eprintln!("Warning: Skipping line {}: {}", line_num + 2, e);
            }
        }
    }
    
    Ok(packets)
}

/// Parse a CSV line into a Packet.
fn parse_csv_line(line: &str) -> Result<Packet, String> {
    let fields = parse_csv_fields(line);
    
    if fields.len() < 8 {
        return Err(format!("Expected at least 8 fields, got {}", fields.len()));
    }
    
    // Parse packet number (id)
    let id: u64 = fields[0].parse().unwrap_or(0);
    
    // Parse timestamp
    let timestamp = chrono::NaiveDateTime::parse_from_str(&fields[1], "%Y-%m-%d %H:%M:%S%.3f")
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(&fields[1], "%Y-%m-%d %H:%M:%S"))
        .map_err(|e| format!("Invalid timestamp: {}", e))?;
    
    let timestamp_utc: DateTime<Utc> = DateTime::from_naive_utc_and_offset(timestamp, Utc);
    
    // Parse length
    let length: usize = fields[6].parse().map_err(|_| "Invalid length")?;
    
    // Create summary using constructor
    let mut summary = PacketSummary::new(
        fields[2].clone(),  // source
        fields[3].clone(),  // destination
        fields[5].clone(),  // protocol
        fields[7].clone(),  // info
    );
    summary.port = fields[4].clone();
    
    // Parse hex data if present (field 8)
    let data = if fields.len() > 8 && !fields[8].is_empty() {
        hex_decode(&fields[8])
    } else {
        Vec::new()
    };
    
    Ok(Packet {
        id,
        timestamp: timestamp_utc,
        length,
        data,
        summary,
    })
}

/// Encode bytes to hex string.
fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Decode hex string to bytes.
fn hex_decode(hex: &str) -> Vec<u8> {
    let hex = hex.trim();
    if hex.is_empty() {
        return Vec::new();
    }
    
    (0..hex.len())
        .step_by(2)
        .filter_map(|i| {
            if i + 2 <= hex.len() {
                u8::from_str_radix(&hex[i..i + 2], 16).ok()
            } else {
                None
            }
        })
        .collect()
}

/// Escape a string for CSV output.
fn escape_csv(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Parse CSV fields handling quoted values.
fn parse_csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    
    while let Some(c) = chars.next() {
        match c {
            '"' if !in_quotes => {
                in_quotes = true;
            }
            '"' if in_quotes => {
                // Check for escaped quote
                if chars.peek() == Some(&'"') {
                    current.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            }
            ',' if !in_quotes => {
                fields.push(current.clone());
                current.clear();
            }
            _ => {
                current.push(c);
            }
        }
    }
    fields.push(current);
    
    fields
}
