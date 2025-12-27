<p align="center">
  <img src="logo.png" alt="NetScope Logo" width="200"/>
</p>

<h1 align="center">NetScope</h1>

<p align="center">
  <b>A Modern, Cross-Platform Network Packet Analyzer</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/rust-1.70+-orange.svg" alt="Rust">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-blue.svg" alt="Platform">
  <img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License">
</p>

---

## 📋 Overview

**NetScope** is a powerful, modern network packet analyzer built with Rust. It provides real-time packet capture, protocol dissection, and network visualization in a sleek, native GUI interface.

### ✨ Key Features

- **🔌 Plugin-Based Protocol System** - Supports 30+ network protocols with an extensible plugin architecture
- **📊 Multiple Views** - Packets, Applications, Network Topology, and Statistics views
- **🔍 Advanced Filtering** - Wireshark-like filter syntax for precise packet analysis
- **📁 Import/Export** - Save and load captures as CSV files with full packet data
- **🖥️ Cross-Platform** - Native support for Windows, macOS, and Linux
- **⚡ High Performance** - Built in Rust for speed and memory safety

---

## 📸 Screenshots

### Packets View
Capture and analyze network packets in real-time with detailed protocol dissection.

![Packets View](screenshots/packets.png)

### Applications View
Monitor network activity grouped by applications and processes.

![Applications View](screenshots/apps.png)

### Network View
Visualize your network topology with interactive device connections.

![Network View](screenshots/network.png)

### Statistics View
View protocol distribution, top endpoints, and capture statistics.

![Statistics View](screenshots/statistics.png)

---

## 🔌 Supported Protocols

NetScope supports **30+ protocols** through its plugin system:

| Layer | Protocols |
|-------|-----------|
| **Link** | Ethernet, ARP |
| **Network** | IPv4, IPv6, ICMP, IGMP |
| **Transport** | TCP, UDP, SCTP |
| **Session** | TLS, SSH, WireGuard, NordLynx, OpenVPN, QUIC, RDP, SOCKS |
| **Application** | DNS, DHCP, HTTP, FTP, SMTP, NTP, SNMP, SIP, MQTT, IMAP, POP3, LDAP, Telnet |

---

## 🚀 Installation

### Prerequisites

1. **Install Rust** (1.70 or later)

   **macOS / Linux:**
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   source $HOME/.cargo/env
   ```

   **Windows:**
   Download and run the installer from [rustup.rs](https://rustup.rs)

2. **Install Build Dependencies**

   **macOS:**
   ```bash
   xcode-select --install
   ```

   **Linux (Ubuntu/Debian):**
   ```bash
   sudo apt update
   sudo apt install build-essential libpcap-dev libgtk-3-dev
   ```

   **Linux (Fedora):**
   ```bash
   sudo dnf install gcc libpcap-devel gtk3-devel
   ```

   **Windows:**
   - Install [Npcap](https://npcap.com/) (required for packet capture)
   - Install Visual Studio Build Tools with C++ workload

### Build from Source

```bash
# Clone the repository
git clone https://github.com/yourusername/netscope.git
cd netscope

# Build in release mode
cargo build --release

# The binary will be at: target/release/netscope
```

---

## 🎯 Usage

### Running NetScope

> ⚠️ **Important:** NetScope requires **administrator/root privileges** to capture network packets.

**macOS / Linux:**
```bash
sudo ./target/release/netscope
```

**Windows (Run as Administrator):**
```cmd
# Right-click Command Prompt → "Run as Administrator"
.\target\release\netscope.exe
```

### Basic Workflow

1. **Select Interface** - Choose a network interface from the dropdown
2. **Start Capture** - Click the **Start** button to begin capturing packets
3. **Apply Filters** - Use the filter bar to focus on specific traffic
4. **Analyze** - Switch between views to analyze different aspects of your network
5. **Export** - Save your capture to CSV for later analysis

---

## 🔍 Filter Syntax

NetScope supports a powerful filter syntax similar to Wireshark:

### Field Filters

| Field | Aliases | Example |
|-------|---------|---------|
| `protocol` | `proto` | `protocol==TCP` |
| `source` | `src`, `ip.src` | `src==192.168.1.1` |
| `destination` | `dst`, `ip.dst` | `dst==8.8.8.8` |
| `ip` | `addr`, `host` | `ip==192.168.1.1` (matches src or dst) |
| `port` | `tcp.port` | `port==443` (matches src or dst) |
| `srcport` | `sport` | `srcport==51820` |
| `dstport` | `dport` | `dstport==80` |
| `length` | `len` | `length>1000` |
| `info` | - | `info contains "GET"` |

### Operators

| Operator | Description | Example |
|----------|-------------|---------|
| `==` | Equals | `port==443` |
| `!=` | Not equals | `protocol!=ARP` |
| `>` | Greater than | `length>500` |
| `<` | Less than | `length<100` |
| `>=` | Greater or equal | `length>=1000` |
| `<=` | Less or equal | `port<=1024` |
| `contains` | Contains substring | `info contains "DNS"` |

### Logical Operators

| Operator | Description | Example |
|----------|-------------|---------|
| `&&` | AND | `tcp && port==443` |
| `\|\|` | OR | `dns \|\| http` |
| `!` | NOT | `!arp` |
| `()` | Grouping | `(dns \|\| http) && dst==8.8.8.8` |

### Quick Examples

```
# Show only TCP traffic
protocol==tcp

# Show traffic on port 443
port==443

# Show DNS or HTTP traffic
protocol==dns || protocol==http

# Show large packets from a specific IP
src==192.168.1.100 && length>1000

# Exclude ARP and ICMP
protocol!=arp && protocol!=icmp

# Show WireGuard VPN traffic
protocol==WireGuard
```

---

## 📁 Import/Export

### Export Packets

1. **Pause or Stop** the capture
2. Click **📤 Export** button
3. Choose location and filename (default: `netscope_YYYY-MM-DD_HH-MM-SS.csv`)
4. The export includes all packet data including raw hex bytes

> 💡 **Tip:** If a filter is active, only filtered packets will be exported.

### Import Packets

1. **Stop** the capture (import is only available when stopped)
2. Click **📥 Import** button
3. Select a previously exported CSV file
4. All packets will be loaded with full protocol dissection

---

## 📊 Views

### 📋 Packets View
- Real-time packet list with color-coded protocols
- Click any packet to see detailed dissection
- Hex view of raw packet data
- Sortable columns (Time, Source, Destination, Protocol, Length, Info)

### 📱 Applications View
- Network activity grouped by application/process
- See which apps are using the network
- Connection and bandwidth statistics per app

### 🌐 Network View
- Visual topology of your network
- Local devices, gateway, and external servers
- Click devices to see their connection details
- Real-time connection visualization

### 📈 Statistics View
- Protocol distribution charts
- Top talkers (most active endpoints)
- Packet and byte counters
- Capture session statistics

---

## ⌨️ Controls

| Button | Description |
|--------|-------------|
| **▶ Start** | Begin packet capture on selected interface |
| **🛑 Stop** | Stop the current capture |
| **⏸ Pause** | Temporarily pause capture (resume with ▶) |
| **🗑 Clear** | Clear all captured packets |
| **📤 Export** | Export packets to CSV file |
| **📥 Import** | Import packets from CSV file |

---

## 🏗️ Project Structure

```
netscope/
├── crates/
│   ├── netscope-core/       # Core packet capture engine
│   ├── netscope-plugins/    # Protocol dissector plugins
│   └── netscope-ui/         # GUI application (eframe/egui)
├── screenshots/             # Application screenshots
├── logo.png                 # Application logo
├── Cargo.toml              # Workspace configuration
└── README.md               # This file
```

---

## 🔧 Development

### Building for Development

```bash
# Debug build (faster compilation, slower runtime)
cargo build

# Run in development mode
sudo cargo run
```

### Adding a New Protocol Plugin

1. Create a new file in `crates/netscope-plugins/src/`
2. Implement the `ProtocolPlugin` trait
3. Register using `crate::register_plugin!(YourPlugin);`
4. Add module declaration in `lib.rs`

Example plugin structure:
```rust
use crate::plugin::{ProtocolPlugin, DissectResult, ProtocolTheme, ProtocolLayer, DissectContext};

#[derive(Default)]
pub struct MyProtocolPlugin;

crate::register_plugin!(MyProtocolPlugin);

impl ProtocolPlugin for MyProtocolPlugin {
    fn name(&self) -> &'static str { "MyProtocol" }
    fn layer(&self) -> ProtocolLayer { ProtocolLayer::Application }
    
    fn can_dissect(&self, data: &[u8], ctx: &DissectContext) -> bool {
        // Detection logic
    }
    
    fn dissect(&self, data: &[u8], ctx: &DissectContext) -> Option<DissectResult> {
        // Dissection logic
    }
    
    fn theme(&self) -> ProtocolTheme {
        ProtocolTheme::new((0.8, 0.6, 0.2), (0.3, 0.2, 0.1, 0.3))
    }
}
```

---

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgments

- Built with [Rust](https://www.rust-lang.org/)
- GUI powered by [egui](https://github.com/emilk/egui) and [eframe](https://github.com/emilk/egui/tree/master/crates/eframe)
- Packet capture via [pcap](https://github.com/rust-pcap/pcap)

---

<p align="center">
  Made with ❤️ and 🦀
</p>
