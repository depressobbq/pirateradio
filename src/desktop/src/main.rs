//! Pirate Radio Desktop — Self-Contained Native Transceiver Status Window & System Tray
//!
//! Runs the sovereign `pirate-radio` P2P node daemon in-process on a background Tokio
//! runtime (single self-contained executable on Windows & Linux AppImage with zero
//! console window), displays live PWR / TX / RX / MESH / RADIO blinkenlights, real-time
//! throughput sparkline graphs, network health metrics, live public server pool & peer
//! roster, vault filesystem usage, dedicated transport layer configuration panels,
//! launches Swarm Spaces / App Portal / Vault Storage in the user's regular browser,
//! and collapses cleanly to the native system tray.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(unix)]
mod tray_linux;
#[cfg(windows)]
mod tray_win;

use eframe::egui;
use serde::Deserialize;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub enum TrayEvent {
    ShowWindow,
    OpenSpaces,
    OpenPortal,
    OpenStorage,
    Quit,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct PeerHealthItem {
    #[serde(default)]
    addr: String,
    #[serde(default)]
    score: i32,
    #[serde(default)]
    fail_count: u32,
    #[serde(default)]
    is_public_relay: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct PublicPoolItem {
    #[serde(default)]
    handle: String,
    #[serde(default)]
    public_addr: String,
    #[serde(default)]
    is_gateway: bool,
    #[serde(default)]
    spaces_count: usize,
    #[serde(default)]
    connected: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct TransportItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    bandwidth: String,
    #[serde(default)]
    mtu: usize,
    #[serde(default)]
    active: bool,
    #[serde(default)]
    encrypted: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct BtDeviceItem {
    #[serde(default)]
    name: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    paired: bool,
    #[serde(default)]
    connected: bool,
    #[serde(default)]
    serial_port: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct BtScanResponse {
    #[serde(default)]
    available: bool,
    #[serde(default)]
    adapter_summary: String,
    #[serde(default)]
    devices: Vec<BtDeviceItem>,
    #[serde(default)]
    hint: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct AudioSinkItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct AudioSinksResponse {
    #[serde(default)]
    sinks: Vec<AudioSinkItem>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct NodeTelemetry {
    #[serde(default)]
    version: String,
    #[serde(default)]
    signed_in: bool,
    #[serde(default)]
    handle: String,
    #[serde(default)]
    is_linked_device: bool,
    #[serde(default)]
    device_name: Option<String>,
    #[serde(default)]
    peer_count: usize,
    #[serde(default)]
    mesh_endpoint: String,
    #[serde(default)]
    invite_addr: String,
    #[serde(default)]
    tx_frames: u64,
    #[serde(default)]
    rx_frames: u64,
    #[serde(default)]
    tx_bytes: u64,
    #[serde(default)]
    rx_bytes: u64,
    #[serde(default)]
    tx_active: bool,
    #[serde(default)]
    rx_active: bool,
    #[serde(default)]
    health_score: u32,
    #[serde(default)]
    health_status: String,
    #[serde(default)]
    connected_peers: Vec<PeerHealthItem>,
    #[serde(default)]
    public_pool: Vec<PublicPoolItem>,
    #[serde(default)]
    active_transports: Vec<TransportItem>,
    #[serde(default)]
    preferred_chunk_kb: usize,
    #[serde(default)]
    vault_used_bytes: u64,
    #[serde(default)]
    vault_max_bytes: u64,
    #[serde(default)]
    block_count: usize,
    #[serde(default)]
    pns_claim_count: usize,
    #[serde(default)]
    secondary_transports: usize,
    #[serde(default)]
    uptime_secs: u64,
    #[serde(default)]
    pending_pair_requests: usize,
    #[serde(default)]
    voice_active_users: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Overview,
    PoolAndPeers,
    Transports,
}

fn resolve_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("PirateRadio");
        }
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("pirate_radio_data")
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("pirate-radio");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".local/share/pirate-radio");
        }
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("pirate_radio_data")
    }
}

fn seed_config_if_missing(data_dir: &PathBuf) {
    let _ = std::fs::create_dir_all(data_dir);
    let cfg_dest = data_dir.join("config.toml");
    if !cfg_dest.exists() {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                for candidate in [
                    dir.join("config.toml"),
                    dir.join("../share/pirate-radio/config.toml"),
                ] {
                    if candidate.is_file() {
                        let _ = std::fs::copy(&candidate, &cfg_dest);
                        break;
                    }
                }
            }
        }
    }
}

fn spawn_embedded_node(
    data_dir: PathBuf,
    extra_args: Vec<String>,
    err_slot: Arc<Mutex<Option<String>>>,
) {
    seed_config_if_missing(&data_dir);
    std::thread::spawn(move || {
        if let Err(e) = std::env::set_current_dir(&data_dir) {
            if let Ok(mut slot) = err_slot.lock() {
                *slot = Some(format!(
                    "Failed to enter data dir '{}': {}",
                    data_dir.display(),
                    e
                ));
            }
            return;
        }
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                if let Ok(mut slot) = err_slot.lock() {
                    *slot = Some(format!("Failed to start async runtime: {}", e));
                }
                return;
            }
        };
        let mut args = vec!["pirate-radio".to_string()];
        args.extend(extra_args);
        if let Err(e) = rt.block_on(pirate_radio::run_node(args, true)) {
            if let Ok(mut slot) = err_slot.lock() {
                *slot = Some(format!("Node runtime stopped: {}", e));
            }
        }
    });
}

fn http_get_telemetry(port: u16) -> Option<NodeTelemetry> {
    let addr = format!("127.0.0.1:{}", port);
    let mut stream =
        TcpStream::connect_timeout(&addr.parse().ok()?, Duration::from_millis(350)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));
    let req = format!(
        "GET /api/node/telemetry HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        port
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::with_capacity(4096);
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let body = text.split("\r\n\r\n").nth(1)?;
    serde_json::from_str::<NodeTelemetry>(body).ok()
}

fn http_get_json(port: u16, path: &str, timeout_secs: u64) -> Result<serde_json::Value, String> {
    let addr = format!("127.0.0.1:{}", port);
    let sock_addr = addr.parse().map_err(|e| format!("Invalid address: {}", e))?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(2))
        .map_err(|e| format!("Node unreachable: {}", e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(timeout_secs)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        path, port
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Write failed: {}", e))?;
    let mut raw = Vec::with_capacity(4096);
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("{}");
    serde_json::from_str::<serde_json::Value>(body)
        .map_err(|_| format!("Unexpected response: {}", body.trim()))
}

fn http_post_json(port: u16, path: &str, json_body: &str) -> Result<serde_json::Value, String> {
    let addr = format!("127.0.0.1:{}", port);
    let sock_addr = addr.parse().map_err(|e| format!("Invalid address: {}", e))?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(2))
        .map_err(|e| format!("Node unreachable: {}", e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path,
        port,
        port,
        json_body.len(),
        json_body
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Write failed: {}", e))?;
    let mut raw = Vec::with_capacity(2048);
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("{}");
    serde_json::from_str::<serde_json::Value>(body)
        .map_err(|_| format!("Unexpected response: {}", body.trim()))
}

fn http_post_shutdown(port: u16) {
    let _ = http_post_json(port, "/api/node/shutdown", "{}");
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

fn format_rate(kbps: f32) -> String {
    if kbps >= 1024.0 {
        format!("{:.2} MB/s", kbps / 1024.0)
    } else if kbps >= 10.0 {
        format!("{:.1} KB/s", kbps)
    } else {
        format!("{:.2} KB/s", kbps)
    }
}

fn format_uptime(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}

fn build_window_icon() -> egui::IconData {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    let cx = 15.5_f32;
    let cy = 16.5_f32;
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let px = if dist <= 15.0 {
                if dist <= 4.2 {
                    [35, 165, 90, 255]
                } else if (dist - 8.2).abs() <= 1.3 {
                    [88, 101, 242, 255]
                } else if (dist - 12.2).abs() <= 1.1 {
                    [240, 178, 50, 255]
                } else {
                    [20, 23, 34, 255]
                }
            } else {
                [0, 0, 0, 0]
            };
            let idx = (y * size + x) * 4;
            rgba[idx..idx + 4].copy_from_slice(&px);
        }
    }
    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

struct DesktopApp {
    http_port: u16,
    data_dir: PathBuf,
    telemetry: Arc<Mutex<Option<NodeTelemetry>>>,
    node_error: Arc<Mutex<Option<String>>>,
    tray_rx: Receiver<TrayEvent>,
    tray_available: Arc<AtomicBool>,
    tray_started: bool,
    embedded_node_started: bool,
    hidden_to_tray: bool,
    quitting: bool,
    active_tab: ActiveTab,
    last_tx_frames: u64,
    last_rx_frames: u64,
    last_tx_bytes: u64,
    last_rx_bytes: u64,
    last_sample_at: Instant,
    tx_flash_until: Instant,
    rx_flash_until: Instant,
    tx_rate_kbps: f32,
    rx_rate_kbps: f32,
    tx_history: VecDeque<f32>,
    rx_history: VecDeque<f32>,
    status_toast: Option<(String, Instant)>,

    // Interactive peer join input
    join_peer_input: String,

    // Per-transport form states (dedicated cards, zero cramped dropdown)
    mesh_target: String,
    kiss_target: String,
    kiss_mtu: String,
    kiss_high_bw: bool,
    modem_target: String,
    modem_dial_mode: bool,
    modem_number: String,
    modem_mtu: String,
    bt_target: String,
    bt_mtu: String,
    bt_show_manual: bool,
    bt_scan_result: Arc<Mutex<Option<BtScanResponse>>>,
    bt_scanning: Arc<AtomicBool>,
    pipe_cmd: String,
    pipe_mtu: String,
    pipe_high_bw: bool,
    acoustic_baud_1200: bool,
    acoustic_route: String,
    acoustic_sink_id: String,
    acoustic_pipe_target: String,
    acoustic_passphrase: String,
    audio_sinks: Arc<Mutex<Vec<AudioSinkItem>>>,
    audio_sinks_loaded: bool,
    action_result: Arc<Mutex<Option<String>>>,
}

impl DesktopApp {
    fn new(http_port: u16, extra_args: Vec<String>) -> Self {
        let data_dir = resolve_data_dir();
        let telemetry = Arc::new(Mutex::new(None));
        let node_error = Arc::new(Mutex::new(None));
        let tray_available = Arc::new(AtomicBool::new(false));
        let (_dummy_tx, tray_rx) = mpsc::channel();

        // Check if an external node is already listening; otherwise launch our in-process node!
        let mut embedded_node_started = false;
        if let Some(t) = http_get_telemetry(http_port) {
            *telemetry.lock().unwrap() = Some(t);
        } else {
            spawn_embedded_node(data_dir.clone(), extra_args, Arc::clone(&node_error));
            embedded_node_started = true;
        }

        // Background telemetry poller (500ms) for smooth LED blinking & throughput graphs
        let tel_bg = Arc::clone(&telemetry);
        std::thread::spawn(move || loop {
            if let Some(t) = http_get_telemetry(http_port) {
                if let Ok(mut guard) = tel_bg.lock() {
                    *guard = Some(t);
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        });

        let now = Instant::now();
        let mut tx_history = VecDeque::with_capacity(60);
        let mut rx_history = VecDeque::with_capacity(60);
        for _ in 0..60 {
            tx_history.push_back(0.0);
            rx_history.push_back(0.0);
        }

        Self {
            http_port,
            data_dir,
            telemetry,
            node_error,
            tray_rx,
            tray_available,
            tray_started: false,
            embedded_node_started,
            hidden_to_tray: false,
            quitting: false,
            active_tab: ActiveTab::Overview,
            last_tx_frames: 0,
            last_rx_frames: 0,
            last_tx_bytes: 0,
            last_rx_bytes: 0,
            last_sample_at: now,
            tx_flash_until: now,
            rx_flash_until: now,
            tx_rate_kbps: 0.0,
            rx_rate_kbps: 0.0,
            tx_history,
            rx_history,
            status_toast: None,
            join_peer_input: String::new(),
            mesh_target: "192.168.1.40:4403".to_string(),
            kiss_target: if cfg!(windows) {
                "COM3".to_string()
            } else {
                "/dev/ttyUSB0".to_string()
            },
            kiss_mtu: "220".to_string(),
            kiss_high_bw: false,
            modem_target: "127.0.0.1:2323".to_string(),
            modem_dial_mode: true,
            modem_number: "555-0199".to_string(),
            modem_mtu: "256".to_string(),
            bt_target: if cfg!(windows) {
                "COM5".to_string()
            } else {
                "/dev/rfcomm0".to_string()
            },
            bt_mtu: "512".to_string(),
            bt_show_manual: false,
            bt_scan_result: Arc::new(Mutex::new(None)),
            bt_scanning: Arc::new(AtomicBool::new(false)),
            pipe_cmd: "./my_radio_plugin.py".to_string(),
            pipe_mtu: "256".to_string(),
            pipe_high_bw: false,
            acoustic_baud_1200: true,
            acoustic_route: "system_audio".to_string(),
            acoustic_sink_id: String::new(),
            acoustic_pipe_target: "/tmp/pirate-radio-bell202.wav".to_string(),
            acoustic_passphrase: String::new(),
            audio_sinks: Arc::new(Mutex::new(vec![AudioSinkItem {
                id: String::new(),
                name: "System Default Audio Output".to_string(),
            }])),
            audio_sinks_loaded: false,
            action_result: Arc::new(Mutex::new(None)),
        }
    }

    fn trigger_bt_scan(&mut self, active_scan: bool) {
        if self.bt_scanning.swap(true, Ordering::SeqCst) {
            return;
        }
        let port = self.http_port;
        let out_slot = Arc::clone(&self.bt_scan_result);
        let flag = Arc::clone(&self.bt_scanning);
        let toast_slot = Arc::clone(&self.action_result);
        let path = if active_scan {
            "/api/transports/bluetooth/scan?active=1"
        } else {
            "/api/transports/bluetooth/scan"
        };
        self.status_toast = Some((
            if active_scan {
                "Scanning for nearby Bluetooth devices (3s)...".to_string()
            } else {
                "Discovering paired Bluetooth devices...".to_string()
            },
            Instant::now(),
        ));
        std::thread::spawn(move || {
            match http_get_json(port, path, 10)
                .and_then(|v| serde_json::from_value::<BtScanResponse>(v).map_err(|e| e.to_string()))
            {
                Ok(res) => {
                    let count = res.devices.len();
                    if let Ok(mut g) = out_slot.lock() {
                        *g = Some(res);
                    }
                    if let Ok(mut t) = toast_slot.lock() {
                        *t = Some(format!("Bluetooth scan complete: {} device(s) found.", count));
                    }
                }
                Err(e) => {
                    if let Ok(mut t) = toast_slot.lock() {
                        *t = Some(format!("Bluetooth scan error: {}", e));
                    }
                }
            }
            flag.store(false, Ordering::SeqCst);
        });
    }

    fn trigger_refresh_audio_sinks(&mut self) {
        let port = self.http_port;
        let out_slot = Arc::clone(&self.audio_sinks);
        std::thread::spawn(move || {
            if let Ok(v) = http_get_json(port, "/api/transports/audio/sinks", 5) {
                if let Ok(resp) = serde_json::from_value::<AudioSinksResponse>(v) {
                    if !resp.sinks.is_empty() {
                        if let Ok(mut g) = out_slot.lock() {
                            *g = resp.sinks;
                        }
                    }
                }
            }
        });
    }

    fn ensure_tray_started(&mut self, ctx: &egui::Context) {
        if self.tray_started {
            return;
        }
        self.tray_started = true;
        let (tx, rx) = mpsc::channel();
        self.tray_rx = rx;
        let ctx_clone = ctx.clone();
        let wakeup: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            ctx_clone.request_repaint();
        });
        let avail = Arc::clone(&self.tray_available);

        #[cfg(unix)]
        tray_linux::spawn_tray(tx, wakeup, avail);
        #[cfg(windows)]
        tray_win::spawn_tray(tx, wakeup, avail);
    }

    fn trigger_post_action(&mut self, path: &'static str, body: serde_json::Value, ok_prefix: String) {
        let port = self.http_port;
        let slot = Arc::clone(&self.action_result);
        let payload = body.to_string();
        self.status_toast = Some(("Sending request to node...".to_string(), Instant::now()));
        std::thread::spawn(move || {
            let msg = match http_post_json(port, path, &payload) {
                Ok(val) => {
                    if val.get("success").and_then(|v| v.as_bool()) == Some(true) {
                        ok_prefix
                    } else {
                        let err = val
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Request rejected");
                        format!("Error: {}", err)
                    }
                }
                Err(e) => format!("Error: {}", e),
            };
            if let Ok(mut g) = slot.lock() {
                *g = Some(msg);
            }
        });
    }

    fn shutdown_and_quit(&mut self, ctx: &egui::Context) {
        self.quitting = true;
        if !self.embedded_node_started {
            http_post_shutdown(self.http_port);
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        if self.embedded_node_started {
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_millis(120));
                std::process::exit(0);
            });
        }
    }

    fn collapse_to_tray(&mut self, ctx: &egui::Context) {
        if self.tray_available.load(Ordering::Relaxed) {
            self.hidden_to_tray = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
    }

    fn show_from_tray(&mut self, ctx: &egui::Context) {
        self.hidden_to_tray = false;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    fn paint_led(
        ui: &mut egui::Ui,
        label: &str,
        sub: &str,
        color: egui::Color32,
        lit: bool,
    ) {
        ui.vertical_centered(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
            let center = rect.center();
            let painter = ui.painter();
            painter.circle_filled(center, 13.0, egui::Color32::from_rgb(16, 18, 25));
            painter.circle_stroke(
                center,
                13.0,
                egui::Stroke::new(1.5_f32, egui::Color32::from_rgb(52, 57, 72)),
            );
            if lit {
                let glow = egui::Color32::from_rgba_unmultiplied(
                    color.r(),
                    color.g(),
                    color.b(),
                    65,
                );
                painter.circle_filled(center, 11.5, glow);
                painter.circle_filled(center, 7.0, color);
                painter.circle_filled(
                    center + egui::vec2(-2.0, -2.0),
                    2.0,
                    egui::Color32::from_rgba_unmultiplied(255, 255, 255, 195),
                );
            } else {
                let dim = egui::Color32::from_rgb(color.r() / 5, color.g() / 5, color.b() / 5);
                painter.circle_filled(center, 7.0, dim);
            }
            ui.add_space(2.0);
            ui.label(
                egui::RichText::new(label)
                    .strong()
                    .size(10.5)
                    .color(egui::Color32::from_rgb(225, 229, 238)),
            );
            ui.label(
                egui::RichText::new(sub)
                    .size(9.5)
                    .color(egui::Color32::from_rgb(148, 155, 164)),
            );
        });
    }

    fn paint_throughput_graph(&self, ui: &mut egui::Ui) {
        let desired = egui::vec2(ui.available_width(), 82.0);
        let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
        let painter = ui.painter();

        painter.rect_filled(rect, 8.0, egui::Color32::from_rgb(16, 19, 27));
        painter.rect_stroke(
            rect,
            8.0,
            egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(42, 47, 62)),
        );

        let max_val = self
            .tx_history
            .iter()
            .chain(self.rx_history.iter())
            .copied()
            .fold(1.0_f32, f32::max);

        // Subtle horizontal grid lines
        for frac in [0.25_f32, 0.5_f32, 0.75_f32] {
            let y = rect.bottom() - rect.height() * frac;
            painter.line_segment(
                [egui::pos2(rect.left() + 4.0, y), egui::pos2(rect.right() - 4.0, y)],
                egui::Stroke::new(0.6_f32, egui::Color32::from_rgb(33, 38, 50)),
            );
        }

        let draw_series = |hist: &VecDeque<f32>, col: egui::Color32| {
            if hist.len() < 2 {
                return;
            }
            let n = (hist.len() - 1) as f32;
            let pts: Vec<egui::Pos2> = hist
                .iter()
                .enumerate()
                .map(|(i, &v)| {
                    let x = rect.left() + 6.0 + (rect.width() - 12.0) * (i as f32 / n);
                    let norm = (v / max_val).clamp(0.0, 1.0);
                    let y = rect.bottom() - 6.0 - (rect.height() - 18.0) * norm;
                    egui::pos2(x, y)
                })
                .collect();
            painter.add(egui::Shape::line(pts, egui::Stroke::new(1.8_f32, col)));
        };

        draw_series(&self.rx_history, egui::Color32::from_rgb(245, 185, 66));
        draw_series(&self.tx_history, egui::Color32::from_rgb(56, 189, 248));

        painter.text(
            egui::pos2(rect.left() + 8.0, rect.top() + 5.0),
            egui::Align2::LEFT_TOP,
            format!("Peak: {}", format_rate(max_val)),
            egui::FontId::proportional(9.5),
            egui::Color32::from_rgb(138, 146, 160),
        );
        painter.text(
            egui::pos2(rect.right() - 8.0, rect.top() + 5.0),
            egui::Align2::RIGHT_TOP,
            "■ TX   ■ RX",
            egui::FontId::proportional(9.5),
            egui::Color32::from_rgb(165, 180, 210),
        );
    }

    fn render_overview_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, tel_opt: &Option<NodeTelemetry>, err_opt: &Option<String>) {
        // LIVE NETWORK THROUGHPUT & HEALTH CARD
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(27, 30, 40))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
            .rounding(12.0)
            .inner_margin(egui::Margin::same(12.0))
            .show(ui, |ui| {
                let (health_status, health_score, tx_b, rx_b, chunk_kb, voice_u) = tel_opt
                    .as_ref()
                    .map(|t| {
                        (
                            t.health_status.as_str(),
                            t.health_score,
                            t.tx_bytes,
                            t.rx_bytes,
                            if t.preferred_chunk_kb > 0 {
                                t.preferred_chunk_kb
                            } else {
                                512
                            },
                            t.voice_active_users,
                        )
                    })
                    .unwrap_or(("STARTING", 0, 0, 0, 512, 0));

                let health_col = match health_status {
                    "EXCELLENT" => egui::Color32::from_rgb(35, 209, 114),
                    "GOOD" => egui::Color32::from_rgb(56, 189, 248),
                    "DEGRADED" => egui::Color32::from_rgb(245, 185, 66),
                    _ => egui::Color32::from_rgb(148, 155, 164),
                };

                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("NETWORK THROUGHPUT & LINK HEALTH")
                            .size(10.5)
                            .strong()
                            .color(egui::Color32::from_rgb(148, 155, 164)),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "{} ({}%)",
                                health_status, health_score
                            ))
                            .strong()
                            .size(10.5)
                            .color(health_col),
                        );
                    });
                });
                ui.add_space(6.0);
                self.paint_throughput_graph(ui);
                ui.add_space(8.0);

                ui.columns(4, |cols| {
                    cols[0].vertical(|ui| {
                        ui.label(egui::RichText::new("TX RATE").size(9.0).color(egui::Color32::from_rgb(148, 155, 164)));
                        ui.label(egui::RichText::new(format_rate(self.tx_rate_kbps)).strong().size(12.0).color(egui::Color32::from_rgb(56, 189, 248)));
                        ui.label(egui::RichText::new(format!("Tot: {}", format_bytes(tx_b))).size(9.5).color(egui::Color32::from_rgb(148, 155, 164)));
                    });
                    cols[1].vertical(|ui| {
                        ui.label(egui::RichText::new("RX RATE").size(9.0).color(egui::Color32::from_rgb(148, 155, 164)));
                        ui.label(egui::RichText::new(format_rate(self.rx_rate_kbps)).strong().size(12.0).color(egui::Color32::from_rgb(245, 185, 66)));
                        ui.label(egui::RichText::new(format!("Tot: {}", format_bytes(rx_b))).size(9.5).color(egui::Color32::from_rgb(148, 155, 164)));
                    });
                    cols[2].vertical(|ui| {
                        ui.label(egui::RichText::new("SWARM CHUNKS").size(9.0).color(egui::Color32::from_rgb(148, 155, 164)));
                        ui.label(egui::RichText::new(format!("{} KiB", chunk_kb)).strong().size(12.0).color(egui::Color32::from_rgb(139, 243, 179)));
                        ui.label(egui::RichText::new(if chunk_kb <= 8 { "Low-BW Hybrid" } else { "Broadband" }).size(9.5).color(egui::Color32::from_rgb(148, 155, 164)));
                    });
                    cols[3].vertical(|ui| {
                        ui.label(egui::RichText::new("VOICE CALLS").size(9.0).color(egui::Color32::from_rgb(148, 155, 164)));
                        ui.label(egui::RichText::new(format!("{} active", voice_u)).strong().size(12.0).color(egui::Color32::WHITE));
                        ui.label(egui::RichText::new("WebRTC + DTX").size(9.5).color(egui::Color32::from_rgb(148, 155, 164)));
                    });
                });
            });

        ui.add_space(8.0);

        // ACTIVE MESH & IDENTITY CARD
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(27, 30, 40))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
            .rounding(12.0)
            .inner_margin(egui::Margin::same(12.0))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("ACTIVE MESH & SOVEREIGN IDENTITY")
                        .size(10.5)
                        .strong()
                        .color(egui::Color32::from_rgb(148, 155, 164)),
                );
                ui.add_space(6.0);

                if let Some(ref t) = tel_opt {
                    let id_str = if !t.signed_in {
                        "Awaiting Onboarding / Sign-In in Browser".to_string()
                    } else if t.is_linked_device {
                        format!(
                            "@{} (Linked: {})",
                            t.handle,
                            t.device_name.as_deref().unwrap_or("Device")
                        )
                    } else {
                        format!("@{} (Primary Root)", t.handle)
                    };
                    let mesh_display = if !t.mesh_endpoint.is_empty() {
                        t.mesh_endpoint.clone()
                    } else {
                        t.invite_addr.clone()
                    };
                    let pool_connected = t.public_pool.iter().filter(|p| p.connected).count();

                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Identity:").color(egui::Color32::from_rgb(148, 155, 164)));
                        ui.label(egui::RichText::new(id_str).strong().color(egui::Color32::WHITE));
                    });
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Active Mesh Server:").color(egui::Color32::from_rgb(148, 155, 164)));
                        ui.label(
                            egui::RichText::new(format!("{} (PRX1 Encrypted)", mesh_display))
                                .monospace()
                                .color(egui::Color32::from_rgb(139, 243, 179)),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Public Server Pool:").color(egui::Color32::from_rgb(148, 155, 164)));
                        ui.label(
                            egui::RichText::new(format!(
                                "{}/{} pool server(s) connected · {} total peer(s) · {} PNS domains",
                                pool_connected,
                                t.public_pool.len(),
                                t.peer_count,
                                t.pns_claim_count
                            ))
                            .color(egui::Color32::from_rgb(219, 222, 225)),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Local Web Gateway:").color(egui::Color32::from_rgb(148, 155, 164)));
                        ui.label(
                            egui::RichText::new(format!("http://127.0.0.1:{}/", self.http_port))
                                .monospace()
                                .color(egui::Color32::from_rgb(165, 180, 252)),
                        );
                    });
                    if t.pending_pair_requests > 0 {
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "🔔 {} pending device pairing request(s) — open Swarm Spaces to approve",
                                t.pending_pair_requests
                            ))
                            .strong()
                            .size(11.5)
                            .color(egui::Color32::from_rgb(248, 212, 134)),
                        );
                    }
                } else if let Some(ref err) = err_opt {
                    ui.label(egui::RichText::new(err).color(egui::Color32::from_rgb(255, 156, 158)));
                } else {
                    ui.label(
                        egui::RichText::new("Starting embedded Pirate Radio node runtime...")
                            .color(egui::Color32::from_rgb(248, 212, 134)),
                    );
                }
            });

        ui.add_space(8.0);

        // VAULT FILESYSTEM USAGE CARD
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(27, 30, 40))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
            .rounding(12.0)
            .inner_margin(egui::Margin::same(12.0))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("VAULT FILESYSTEM USAGE")
                        .size(10.5)
                        .strong()
                        .color(egui::Color32::from_rgb(148, 155, 164)),
                );
                ui.add_space(6.0);
                let used = tel_opt.as_ref().map(|t| t.vault_used_bytes).unwrap_or(0);
                let max_b = tel_opt
                    .as_ref()
                    .map(|t| t.vault_max_bytes)
                    .filter(|&m| m > 0)
                    .unwrap_or(1024 * 1024 * 1024);
                let blocks = tel_opt.as_ref().map(|t| t.block_count).unwrap_or(0);
                let ratio = (used as f32 / max_b as f32).clamp(0.0, 1.0);

                ui.add(
                    egui::ProgressBar::new(ratio)
                        .desired_height(13.0)
                        .fill(egui::Color32::from_rgb(88, 101, 242))
                        .text(format!(
                            "{} / {} ({:.1}%)",
                            format_bytes(used),
                            format_bytes(max_b),
                            ratio * 100.0
                        )),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "{} BLAKE3 block(s) · Data Dir: {}",
                            blocks,
                            self.data_dir.display()
                        ))
                        .size(10.5)
                        .color(egui::Color32::from_rgb(148, 155, 164)),
                    );
                });
            });

        ui.add_space(10.0);

        // BROWSER LAUNCHERS
        let primary_btn = egui::Button::new(
            egui::RichText::new("🌐 Open Swarm Spaces in Browser")
                .strong()
                .size(13.0)
                .color(egui::Color32::WHITE),
        )
        .fill(egui::Color32::from_rgb(88, 101, 242))
        .min_size(egui::vec2(ui.available_width(), 36.0));
        if ui.add(primary_btn).clicked() {
            open_in_browser(&format!("http://127.0.0.1:{}/", self.http_port));
        }

        ui.add_space(6.0);
        ui.columns(3, |cols| {
            if cols[0]
                .add(
                    egui::Button::new("🧭 App Portal")
                        .fill(egui::Color32::from_rgb(43, 47, 60))
                        .min_size(egui::vec2(cols[0].available_width(), 30.0)),
                )
                .clicked()
            {
                open_in_browser(&format!("http://127.0.0.1:{}/portal", self.http_port));
            }
            if cols[1]
                .add(
                    egui::Button::new("💾 Vault Storage")
                        .fill(egui::Color32::from_rgb(43, 47, 60))
                        .min_size(egui::vec2(cols[1].available_width(), 30.0)),
                )
                .clicked()
            {
                open_in_browser(&format!("http://127.0.0.1:{}/storage", self.http_port));
            }
            if cols[2]
                .add(
                    egui::Button::new("📋 Copy Invite")
                        .fill(egui::Color32::from_rgb(43, 47, 60))
                        .min_size(egui::vec2(cols[2].available_width(), 30.0)),
                )
                .clicked()
            {
                if let Some(ref t) = tel_opt {
                    let target = if !t.mesh_endpoint.is_empty() && !t.mesh_endpoint.contains(' ') {
                        t.mesh_endpoint.clone()
                    } else {
                        t.invite_addr.clone()
                    };
                    let inv = format!("pirate://{}", target);
                    ctx.copy_text(inv.clone());
                    self.status_toast = Some((format!("Copied invite: {}", inv), Instant::now()));
                }
            }
        });
    }

    fn render_pool_and_peers_tab(&mut self, ui: &mut egui::Ui, tel_opt: &Option<NodeTelemetry>) {
        // QUICK JOIN PEER OR PUBLIC SERVER
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(27, 30, 40))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
            .rounding(12.0)
            .inner_margin(egui::Margin::same(12.0))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("JOIN PEER OR PUBLIC RELAY SERVER")
                        .size(10.5)
                        .strong()
                        .color(egui::Color32::from_rgb(148, 155, 164)),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.join_peer_input)
                            .hint_text("e.g. 157.245.173.170:9001 or pirate://seed.example:9001")
                            .desired_width(ui.available_width() - 95.0),
                    );
                    if ui
                        .add(
                            egui::Button::new("🔗 Connect")
                                .fill(egui::Color32::from_rgb(35, 165, 90)),
                        )
                        .clicked()
                    {
                        let spec = self.join_peer_input.trim().to_string();
                        if !spec.is_empty() {
                            self.trigger_post_action(
                                "/api/network/connect",
                                serde_json::json!({ "address": spec }),
                                format!("Connected to {}", spec),
                            );
                            self.join_peer_input.clear();
                        }
                    }
                });
            });

        ui.add_space(8.0);

        // PUBLIC SERVER POOL LIST
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(27, 30, 40))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
            .rounding(12.0)
            .inner_margin(egui::Margin::same(12.0))
            .show(ui, |ui| {
                let pool = tel_opt
                    .as_ref()
                    .map(|t| t.public_pool.as_slice())
                    .unwrap_or(&[]);
                ui.label(
                    egui::RichText::new(format!("PUBLIC SERVER POOL ({})", pool.len()))
                        .size(10.5)
                        .strong()
                        .color(egui::Color32::from_rgb(148, 155, 164)),
                );
                ui.add_space(6.0);
                if pool.is_empty() {
                    ui.label(
                        egui::RichText::new(
                            "No public servers cached yet — discovering via public_seeds.json & peer gossip...",
                        )
                        .size(11.0)
                        .color(egui::Color32::from_rgb(148, 155, 164)),
                    );
                } else {
                    for srv in pool {
                        ui.horizontal(|ui| {
                            let (badge, col) = if srv.connected {
                                ("● CONNECTED", egui::Color32::from_rgb(35, 209, 114))
                            } else {
                                ("○ STANDBY", egui::Color32::from_rgb(148, 155, 164))
                            };
                            ui.label(egui::RichText::new(badge).strong().size(10.5).color(col));
                            ui.label(
                                egui::RichText::new(&srv.public_addr)
                                    .monospace()
                                    .strong()
                                    .color(egui::Color32::WHITE),
                            );
                            ui.label(
                                egui::RichText::new(format!(
                                    "({} · {} space(s){})",
                                    srv.handle,
                                    srv.spaces_count,
                                    if srv.is_gateway { " · Relay" } else { "" }
                                ))
                                .size(10.5)
                                .color(egui::Color32::from_rgb(148, 155, 164)),
                            );
                            if !srv.connected && ui.small_button("Connect").clicked() {
                                let addr = srv.public_addr.clone();
                                self.trigger_post_action(
                                    "/api/network/connect",
                                    serde_json::json!({ "address": addr }),
                                    format!("Connected to pool server {}", addr),
                                );
                            }
                        });
                    }
                }
            });

        ui.add_space(8.0);

        // CONNECTED PEERS & DHT HEALTH SCORES
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(27, 30, 40))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
            .rounding(12.0)
            .inner_margin(egui::Margin::same(12.0))
            .show(ui, |ui| {
                let peers = tel_opt
                    .as_ref()
                    .map(|t| t.connected_peers.as_slice())
                    .unwrap_or(&[]);
                ui.label(
                    egui::RichText::new(format!("ACTIVE MESH PEERS & LINK HEALTH ({})", peers.len()))
                        .size(10.5)
                        .strong()
                        .color(egui::Color32::from_rgb(148, 155, 164)),
                );
                ui.add_space(6.0);
                if peers.is_empty() {
                    ui.label(
                        egui::RichText::new("Searching LAN & public relay pool for peers...")
                            .size(11.0)
                            .color(egui::Color32::from_rgb(248, 212, 134)),
                    );
                } else {
                    for p in peers {
                        ui.horizontal(|ui| {
                            let tag = if p.is_public_relay { "POOL RELAY" } else { "MESH PEER" };
                            let tag_col = if p.is_public_relay {
                                egui::Color32::from_rgb(139, 92, 246)
                            } else {
                                egui::Color32::from_rgb(56, 189, 248)
                            };
                            ui.label(egui::RichText::new(tag).strong().size(9.5).color(tag_col));
                            ui.label(egui::RichText::new(&p.addr).monospace().color(egui::Color32::WHITE));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let sc_col = if p.score >= 75 {
                                    egui::Color32::from_rgb(35, 209, 114)
                                } else if p.score >= 45 {
                                    egui::Color32::from_rgb(245, 185, 66)
                                } else {
                                    egui::Color32::from_rgb(242, 63, 66)
                                };
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Health {}/100 (fails: {})",
                                        p.score, p.fail_count
                                    ))
                                    .size(10.5)
                                    .color(sc_col),
                                );
                            });
                        });
                    }
                }
            });
    }

    fn render_transports_tab(&mut self, ui: &mut egui::Ui, tel_opt: &Option<NodeTelemetry>) {
        // ACTIVE SECONDARY TRANSPORTS SUMMARY
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(27, 30, 40))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
            .rounding(12.0)
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                let list = tel_opt
                    .as_ref()
                    .map(|t| t.active_transports.as_slice())
                    .unwrap_or(&[]);
                ui.label(
                    egui::RichText::new(format!("ATTACHED RADIO / MODEM / PLUGIN LINKS ({})", list.len()))
                        .size(10.5)
                        .strong()
                        .color(egui::Color32::from_rgb(148, 155, 164)),
                );
                ui.add_space(4.0);
                if list.is_empty() {
                    ui.label(
                        egui::RichText::new(
                            "Encrypted TCP Mesh (PRX1 X25519+AEAD) and Sneakernet (.radio) are active. Every secondary link uses mandatory PRLP-v2 AEAD encryption (zero plaintext on wire).",
                        )
                        .size(10.5)
                        .color(egui::Color32::from_rgb(148, 155, 164)),
                    );
                } else {
                    for tr in list {
                        ui.horizontal(|ui| {
                            let dot = if tr.active { "●" } else { "○" };
                            ui.label(egui::RichText::new(dot).color(egui::Color32::from_rgb(35, 209, 114)));
                            ui.label(egui::RichText::new(&tr.kind).strong().color(egui::Color32::WHITE));
                            ui.label(egui::RichText::new(&tr.target).monospace().color(egui::Color32::from_rgb(165, 180, 252)));
                            let enc_badge = if tr.encrypted { "🔒 AEAD" } else { "⚠ CHECK" };
                            ui.label(
                                egui::RichText::new(format!("{} · MTU {}B · {}-bw", enc_badge, tr.mtu, tr.bandwidth))
                                    .size(10.0)
                                    .color(egui::Color32::from_rgb(139, 243, 179)),
                            );
                            if !tr.id.is_empty() {
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button("Detach").clicked() {
                                        let id = tr.id.clone();
                                        let kind = tr.kind.clone();
                                        self.trigger_post_action(
                                            "/api/transports/detach",
                                            serde_json::json!({ "id": id }),
                                            format!("Detached {}", kind),
                                        );
                                    }
                                });
                            }
                        });
                    }
                }
            });

        ui.add_space(8.0);

        // CARD 1: MESHTASTIC LORA MESH
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(24, 27, 36))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
            .rounding(10.0)
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                ui.label(egui::RichText::new("📡 Meshtastic LoRa Mesh (Native 0x94 0xC3 / PRIVATE_APP)").strong().size(12.0).color(egui::Color32::WHITE));
                ui.label(egui::RichText::new("Connect to a Wi-Fi/TCP Meshtastic radio node (default port 4403, safe 200B LoRa MTU).").size(10.0).color(egui::Color32::from_rgb(148, 155, 164)));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Node Host:Port:");
                    ui.add(egui::TextEdit::singleline(&mut self.mesh_target).desired_width(210.0));
                    if ui.add(egui::Button::new("Attach Meshtastic").fill(egui::Color32::from_rgb(88, 101, 242))).clicked() {
                        let target = self.mesh_target.trim().to_string();
                        if !target.is_empty() {
                            self.trigger_post_action(
                                "/api/transports/attach",
                                serde_json::json!({ "kind": "meshtastic", "target": target }),
                                format!("Attached Meshtastic at {}", target),
                            );
                        }
                    }
                });
            });

        ui.add_space(6.0);

        // CARD 2: KISS TNC / LORA RNODE / RETICULUM / SERIAL
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(24, 27, 36))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
            .rounding(10.0)
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                ui.label(egui::RichText::new("📻 KISS TNC / LoRa RNode / AX.25 Packet Radio / Serial").strong().size(12.0).color(egui::Color32::WHITE));
                ui.label(egui::RichText::new("Attach Direwolf TCP (127.0.0.1:8001) or USB/Serial RNode/TNC (/dev/ttyUSB0 or COM3).").size(10.0).color(egui::Color32::from_rgb(148, 155, 164)));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Device/TCP:");
                    ui.add(egui::TextEdit::singleline(&mut self.kiss_target).desired_width(175.0));
                    ui.label("MTU:");
                    ui.add(egui::TextEdit::singleline(&mut self.kiss_mtu).desired_width(52.0));
                    ui.checkbox(&mut self.kiss_high_bw, "High-BW");
                    if ui.add(egui::Button::new("Attach KISS").fill(egui::Color32::from_rgb(88, 101, 242))).clicked() {
                        let target = self.kiss_target.trim().to_string();
                        let mtu = self.kiss_mtu.trim().parse::<usize>().unwrap_or(220);
                        let bw = if self.kiss_high_bw { "high" } else { "low" };
                        if !target.is_empty() {
                            self.trigger_post_action(
                                "/api/transports/attach",
                                serde_json::json!({ "kind": "kiss", "target": target, "mtu": mtu, "bandwidth": bw }),
                                format!("Attached KISS/RNode on {}", target),
                            );
                        }
                    }
                });
            });

        ui.add_space(6.0);

        // CARD 3: HAYES AT DIAL-UP POTS MODEM
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(24, 27, 36))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
            .rounding(10.0)
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                ui.label(egui::RichText::new("☎️ Hayes AT Dial-Up POTS Modem (ATDT / RING → ATA)").strong().size(12.0).color(egui::Color32::WHITE));
                ui.label(egui::RichText::new("Establish direct encrypted PRLP links over landline telephone / ser2net / tcpser modems.").size(10.0).color(egui::Color32::from_rgb(148, 155, 164)));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Modem Bridge:");
                    ui.add(egui::TextEdit::singleline(&mut self.modem_target).desired_width(150.0));
                    ui.label("MTU:");
                    ui.add(egui::TextEdit::singleline(&mut self.modem_mtu).desired_width(52.0));
                    ui.radio_value(&mut self.modem_dial_mode, true, "Dial (ATDT)");
                    ui.radio_value(&mut self.modem_dial_mode, false, "Answer (ATA)");
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if self.modem_dial_mode {
                        ui.label("Phone #:");
                        ui.add(egui::TextEdit::singleline(&mut self.modem_number).desired_width(160.0));
                    } else {
                        ui.label(egui::RichText::new("Waiting for incoming RING -> auto ATA answer").size(10.5).color(egui::Color32::from_rgb(248, 212, 134)));
                    }
                    if ui.add(egui::Button::new("Attach Modem").fill(egui::Color32::from_rgb(88, 101, 242))).clicked() {
                        let target = self.modem_target.trim().to_string();
                        let mtu = self.modem_mtu.trim().parse::<usize>().unwrap_or(256);
                        if !target.is_empty() {
                            let body = if self.modem_dial_mode {
                                serde_json::json!({ "kind": "modem", "target": target, "dial_number": self.modem_number.trim(), "mtu": mtu })
                            } else {
                                serde_json::json!({ "kind": "modem", "target": target, "auto_answer": true, "mtu": mtu })
                            };
                            self.trigger_post_action(
                                "/api/transports/attach",
                                body,
                                format!("Attached Hayes Modem on {}", target),
                            );
                        }
                    }
                });
            });

        ui.add_space(6.0);

        // CARD 4: INTERACTIVE BLUETOOTH RFCOMM (NO MANUAL PORT TYPING!)
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(24, 27, 36))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
            .rounding(10.0)
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                let is_scanning = self.bt_scanning.load(Ordering::Relaxed);
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("📶 Bluetooth RFCOMM Mesh (Interactive Auto-Engage · AEAD Encrypted)").strong().size(12.0).color(egui::Color32::WHITE));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add_enabled(!is_scanning, egui::Button::new("Active Scan (3s)")).clicked() {
                            self.trigger_bt_scan(true);
                        }
                        if ui.add_enabled(!is_scanning, egui::Button::new("🔍 Scan Paired").fill(egui::Color32::from_rgb(88, 101, 242))).clicked() {
                            self.trigger_bt_scan(false);
                        }
                    });
                });
                ui.label(egui::RichText::new("Scan paired/nearby Bluetooth devices and click Engage — no manual /dev/rfcomm0 or COM string needed.").size(10.0).color(egui::Color32::from_rgb(148, 155, 164)));

                let scan_snapshot = self.bt_scan_result.lock().ok().and_then(|g| g.clone());
                if let Some(scan) = scan_snapshot {
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(format!("{} — {}", scan.adapter_summary, scan.hint))
                            .size(10.0)
                            .color(if scan.available {
                                egui::Color32::from_rgb(139, 243, 179)
                            } else {
                                egui::Color32::from_rgb(248, 212, 134)
                            }),
                    );
                    for dev in scan.devices {
                        ui.add_space(3.0);
                        ui.horizontal(|ui| {
                            let badge = if dev.connected { "🟢" } else if dev.paired { "🔵" } else { "⚪" };
                            ui.label(badge);
                            ui.label(egui::RichText::new(&dev.name).strong().size(11.0).color(egui::Color32::WHITE));
                            if !dev.address.is_empty() {
                                ui.label(egui::RichText::new(&dev.address).monospace().size(10.0).color(egui::Color32::from_rgb(148, 155, 164)));
                            }
                            if let Some(ref sp) = dev.serial_port {
                                ui.label(egui::RichText::new(sp).monospace().size(10.0).color(egui::Color32::from_rgb(139, 243, 179)));
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.add(egui::Button::new("Engage").fill(egui::Color32::from_rgb(35, 165, 90))).clicked() {
                                    let mtu = self.bt_mtu.trim().parse::<usize>().unwrap_or(512);
                                    let body = serde_json::json!({
                                        "address": if dev.address.is_empty() { serde_json::Value::Null } else { serde_json::json!(dev.address) },
                                        "name": dev.name,
                                        "serial_port": dev.serial_port,
                                        "mtu": mtu,
                                    });
                                    self.trigger_post_action(
                                        "/api/transports/bluetooth/engage",
                                        body,
                                        format!("Engaged Bluetooth peer '{}'", dev.name),
                                    );
                                }
                            });
                        });
                    }
                }

                ui.add_space(4.0);
                ui.checkbox(&mut self.bt_show_manual, "Show manual RFCOMM/COM port override");
                if self.bt_show_manual {
                    ui.horizontal(|ui| {
                        ui.label("Port:");
                        ui.add(egui::TextEdit::singleline(&mut self.bt_target).desired_width(160.0));
                        ui.label("MTU:");
                        ui.add(egui::TextEdit::singleline(&mut self.bt_mtu).desired_width(52.0));
                        if ui.button("Attach Manual Port").clicked() {
                            let target = self.bt_target.trim().to_string();
                            let mtu = self.bt_mtu.trim().parse::<usize>().unwrap_or(512);
                            if !target.is_empty() {
                                self.trigger_post_action(
                                    "/api/transports/attach",
                                    serde_json::json!({ "kind": "bluetooth", "target": target, "mtu": mtu }),
                                    format!("Attached Bluetooth RFCOMM on {}", target),
                                );
                            }
                        }
                    });
                }
            });

        ui.add_space(6.0);

        // CARD 5: CUSTOM PIPE PLUGIN
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(24, 27, 36))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
            .rounding(10.0)
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                ui.label(egui::RichText::new("🔌 External pipe:// Transport Plugin (stdin/stdout AEAD KISS/PRLP)").strong().size(12.0).color(egui::Color32::WHITE));
                ui.horizontal(|ui| {
                    ui.label("Command:");
                    ui.add(egui::TextEdit::singleline(&mut self.pipe_cmd).desired_width(185.0));
                    ui.label("MTU:");
                    ui.add(egui::TextEdit::singleline(&mut self.pipe_mtu).desired_width(52.0));
                    ui.checkbox(&mut self.pipe_high_bw, "High-BW");
                    if ui.add(egui::Button::new("Spawn Plugin").fill(egui::Color32::from_rgb(88, 101, 242))).clicked() {
                        let cmd = self.pipe_cmd.trim().to_string();
                        let mtu = self.pipe_mtu.trim().parse::<usize>().unwrap_or(256);
                        let bw = if self.pipe_high_bw { "high" } else { "low" };
                        if !cmd.is_empty() {
                            self.trigger_post_action(
                                "/api/transports/attach",
                                serde_json::json!({ "kind": "pipe", "target": cmd, "mtu": mtu, "bandwidth": bw }),
                                format!("Spawned pipe plugin '{}'", cmd),
                            );
                        }
                    }
                });
            });

        ui.add_space(6.0);

        // CARD 6: LIVE ACTIVATABLE BELL 202 ACOUSTIC VOICE-MODEM + AUDIO ROUTING
        if !self.audio_sinks_loaded {
            self.audio_sinks_loaded = true;
            self.trigger_refresh_audio_sinks();
        }
        let acoustic_active = tel_opt
            .as_ref()
            .map(|t| t.active_transports.iter().any(|x| x.id == "acoustic_bell202"))
            .unwrap_or(false);
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(24, 27, 36))
            .stroke(egui::Stroke::new(
                1.0_f32,
                if acoustic_active {
                    egui::Color32::from_rgb(35, 165, 90)
                } else {
                    egui::Color32::from_rgb(130, 100, 38)
                },
            ))
            .rounding(10.0)
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("🔊 Bell 202 Voice-Modem (AEAD AFSK · Live Audio Routing)")
                            .strong()
                            .size(12.0)
                            .color(egui::Color32::from_rgb(248, 212, 134)),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (lbl, col) = if acoustic_active {
                            ("● ACTIVE", egui::Color32::from_rgb(35, 209, 114))
                        } else {
                            ("○ STANDBY", egui::Color32::from_rgb(148, 155, 164))
                        };
                        ui.label(egui::RichText::new(lbl).strong().size(10.5).color(col));
                    });
                });
                ui.label(
                    egui::RichText::new(
                        "Activate as a live AEAD-encrypted audio transport and choose where to hear or pipe the 1200/2200 Hz tones.",
                    )
                    .size(10.0)
                    .color(egui::Color32::from_rgb(148, 155, 164)),
                );
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label("Route:");
                    ui.radio_value(&mut self.acoustic_route, "system_audio".to_string(), "OS Speakers / Sink");
                    ui.radio_value(&mut self.acoustic_route, "browser".to_string(), "Browser WebAudio");
                    ui.radio_value(&mut self.acoustic_route, "file_pipe".to_string(), "File / FIFO / Pipe");
                    ui.radio_value(&mut self.acoustic_route, "loopback".to_string(), "DSP Loopback");
                });
                ui.add_space(3.0);
                if self.acoustic_route == "system_audio" {
                    let sinks = self.audio_sinks.lock().map(|g| g.clone()).unwrap_or_default();
                    let current_name = sinks
                        .iter()
                        .find(|s| s.id == self.acoustic_sink_id)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| "System Default Audio Output".to_string());
                    ui.horizontal(|ui| {
                        ui.label("Output Sink:");
                        egui::ComboBox::from_id_salt("acoustic_sink_combo")
                            .width(280.0)
                            .selected_text(current_name)
                            .show_ui(ui, |ui| {
                                for s in &sinks {
                                    ui.selectable_value(&mut self.acoustic_sink_id, s.id.clone(), &s.name);
                                }
                            });
                        if ui.small_button("🔄").clicked() {
                            self.trigger_refresh_audio_sinks();
                        }
                    });
                } else if self.acoustic_route == "file_pipe" {
                    ui.horizontal(|ui| {
                        ui.label("File / |Cmd:");
                        ui.add(egui::TextEdit::singleline(&mut self.acoustic_pipe_target).desired_width(300.0));
                    });
                }
                ui.add_space(3.0);
                ui.horizontal(|ui| {
                    ui.label("Baud:");
                    ui.radio_value(&mut self.acoustic_baud_1200, true, "1200");
                    ui.radio_value(&mut self.acoustic_baud_1200, false, "300");
                    ui.label("Link Passphrase (opt):");
                    ui.add(egui::TextEdit::singleline(&mut self.acoustic_passphrase).password(true).desired_width(145.0));
                });
                ui.add_space(5.0);
                ui.horizontal_wrapped(|ui| {
                    let baud_val = if self.acoustic_baud_1200 { 1200u32 } else { 300u32 };
                    let target_val = match self.acoustic_route.as_str() {
                        "system_audio" => self.acoustic_sink_id.clone(),
                        "file_pipe" => self.acoustic_pipe_target.clone(),
                        _ => String::new(),
                    };
                    if ui
                        .add(
                            egui::Button::new(if acoustic_active {
                                "Update & Keep Active"
                            } else {
                                "⚡ Activate Voice-Modem"
                            })
                            .fill(egui::Color32::from_rgb(35, 165, 90)),
                        )
                        .clicked()
                    {
                        self.trigger_post_action(
                            "/api/transports/acoustic/activate",
                            serde_json::json!({
                                "baud": baud_val,
                                "route": self.acoustic_route,
                                "target": if target_val.is_empty() { serde_json::Value::Null } else { serde_json::json!(target_val) },
                                "passphrase": if self.acoustic_passphrase.trim().is_empty() { serde_json::Value::Null } else { serde_json::json!(self.acoustic_passphrase.trim()) },
                            }),
                            format!("Bell 202 Voice-Modem ACTIVE ({} baud, {})", baud_val, self.acoustic_route),
                        );
                    }
                    if acoustic_active && ui.button("⏹ Deactivate").clicked() {
                        self.trigger_post_action(
                            "/api/transports/acoustic/deactivate",
                            serde_json::json!({}),
                            "Bell 202 Voice-Modem deactivated".to_string(),
                        );
                    }
                    if ui.button("🔊 Test Burst").clicked() {
                        self.trigger_post_action(
                            "/api/transports/acoustic/test-burst",
                            serde_json::json!({
                                "baud": baud_val,
                                "route": self.acoustic_route,
                                "target": if target_val.is_empty() { serde_json::Value::Null } else { serde_json::json!(target_val) },
                                "loopback": true,
                            }),
                            format!("Encrypted Bell 202 test burst sent ({} baud, {}) — loopback verified!", baud_val, self.acoustic_route),
                        );
                    }
                    if ui.add(egui::Button::new("Browser Audio Deck ➔").fill(egui::Color32::from_rgb(56, 62, 82))).clicked() {
                        open_in_browser(&format!("http://127.0.0.1:{}/#transports", self.http_port));
                    }
                });
            });
    }
}

impl eframe::App for DesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.ensure_tray_started(ctx);

        // Drain async action toast results
        if let Ok(mut slot) = self.action_result.lock() {
            if let Some(msg) = slot.take() {
                self.status_toast = Some((msg, Instant::now()));
            }
        }

        // Drain native system tray events
        while let Ok(evt) = self.tray_rx.try_recv() {
            match evt {
                TrayEvent::ShowWindow => self.show_from_tray(ctx),
                TrayEvent::OpenSpaces => {
                    open_in_browser(&format!("http://127.0.0.1:{}/", self.http_port));
                }
                TrayEvent::OpenPortal => {
                    open_in_browser(&format!("http://127.0.0.1:{}/portal", self.http_port));
                }
                TrayEvent::OpenStorage => {
                    open_in_browser(&format!("http://127.0.0.1:{}/storage", self.http_port));
                }
                TrayEvent::Quit => {
                    self.shutdown_and_quit(ctx);
                    return;
                }
            }
        }

        // Clicking X collapses to system tray cleanly when tray is available
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting {
            if self.tray_available.load(Ordering::Relaxed) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.collapse_to_tray(ctx);
                return;
            } else {
                self.shutdown_and_quit(ctx);
                return;
            }
        }

        ctx.request_repaint_after(Duration::from_millis(250));

        let tel_opt = self.telemetry.lock().ok().and_then(|g| g.clone());
        let err_opt = self.node_error.lock().ok().and_then(|g| g.clone());
        let now = Instant::now();

        if let Some(ref t) = tel_opt {
            if t.tx_frames > self.last_tx_frames || t.tx_active {
                self.tx_flash_until = now + Duration::from_millis(700);
            }
            if t.rx_frames > self.last_rx_frames || t.rx_active {
                self.rx_flash_until = now + Duration::from_millis(700);
            }
            let elapsed = now.duration_since(self.last_sample_at).as_secs_f32();
            if elapsed >= 1.0 {
                let d_tx = t.tx_bytes.saturating_sub(self.last_tx_bytes) as f32;
                let d_rx = t.rx_bytes.saturating_sub(self.last_rx_bytes) as f32;
                // Ignore initial jump on first sample
                if self.last_tx_bytes > 0 || self.last_rx_bytes > 0 {
                    self.tx_rate_kbps = (d_tx / 1024.0) / elapsed;
                    self.rx_rate_kbps = (d_rx / 1024.0) / elapsed;
                }
                if self.tx_history.len() >= 60 {
                    self.tx_history.pop_front();
                }
                if self.rx_history.len() >= 60 {
                    self.rx_history.pop_front();
                }
                self.tx_history.push_back(self.tx_rate_kbps);
                self.rx_history.push_back(self.rx_rate_kbps);
                self.last_tx_bytes = t.tx_bytes;
                self.last_rx_bytes = t.rx_bytes;
                self.last_sample_at = now;
            }
            self.last_tx_frames = t.tx_frames;
            self.last_rx_frames = t.rx_frames;
        }

        let online = tel_opt.is_some();
        let tx_lit = online && now < self.tx_flash_until;
        let rx_lit = online && now < self.rx_flash_until;
        let tray_ok = self.tray_available.load(Ordering::Relaxed);

        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = egui::Color32::from_rgb(19, 21, 28);
        visuals.widgets.noninteractive.bg_fill = egui::Color32::from_rgb(28, 31, 41);
        ctx.set_visuals(visuals);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(19, 21, 28))
                    .inner_margin(egui::Margin::same(14.0)),
            )
            .show(ctx, |ui| {
                // HEADER
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new("🏴‍☠️ PIRATE RADIO")
                                .strong()
                                .size(19.0)
                                .color(egui::Color32::WHITE),
                        );
                        let ver = tel_opt
                            .as_ref()
                            .map(|t| t.version.as_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or(env!("CARGO_PKG_VERSION"));
                        ui.label(
                            egui::RichText::new(format!(
                                "Sovereign P2P Transceiver v{} · Self-Contained Node",
                                ver
                            ))
                            .size(11.0)
                            .color(egui::Color32::from_rgb(148, 155, 164)),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (badge_txt, badge_col) = match tel_opt.as_ref() {
                            Some(t) if t.health_status == "EXCELLENT" => (
                                format!("● ONLINE · EXCELLENT ({}%)", t.health_score),
                                egui::Color32::from_rgb(35, 196, 108),
                            ),
                            Some(t) if t.health_status == "GOOD" => (
                                format!("● ONLINE · GOOD ({}%)", t.health_score),
                                egui::Color32::from_rgb(56, 189, 248),
                            ),
                            Some(t) if t.health_status == "DEGRADED" => (
                                format!("◐ DEGRADED ({}%)", t.health_score),
                                egui::Color32::from_rgb(240, 178, 50),
                            ),
                            Some(_) => (
                                "◐ ONLINE · SEARCHING".to_string(),
                                egui::Color32::from_rgb(240, 178, 50),
                            ),
                            None => (
                                "◌ STARTING NODE".to_string(),
                                egui::Color32::from_rgb(240, 178, 50),
                            ),
                        };
                        egui::Frame::none()
                            .fill(egui::Color32::from_rgb(28, 32, 44))
                            .stroke(egui::Stroke::new(1.0_f32, badge_col))
                            .rounding(99.0)
                            .inner_margin(egui::Margin::symmetric(10.0, 4.0))
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(badge_txt)
                                        .strong()
                                        .size(10.5)
                                        .color(badge_col),
                                );
                            });
                    });
                });

                ui.add_space(10.0);

                // 5-LED HARDWARE BLINKENLIGHTS CHASSIS
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(27, 30, 40))
                    .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
                    .rounding(12.0)
                    .inner_margin(egui::Margin::symmetric(10.0, 10.0))
                    .show(ui, |ui| {
                        let tx_cnt = tel_opt.as_ref().map(|t| t.tx_frames).unwrap_or(0);
                        let rx_cnt = tel_opt.as_ref().map(|t| t.rx_frames).unwrap_or(0);
                        let peers = tel_opt.as_ref().map(|t| t.peer_count).unwrap_or(0);
                        let radios = tel_opt.as_ref().map(|t| t.secondary_transports).unwrap_or(0);
                        let up = tel_opt
                            .as_ref()
                            .map(|t| format_uptime(t.uptime_secs))
                            .unwrap_or_else(|| "00:00:00".to_string());

                        ui.columns(5, |cols| {
                            Self::paint_led(
                                &mut cols[0],
                                "PWR",
                                &up,
                                egui::Color32::from_rgb(35, 209, 114),
                                online,
                            );
                            Self::paint_led(
                                &mut cols[1],
                                "TX",
                                &format!("{} frm", tx_cnt),
                                egui::Color32::from_rgb(56, 189, 248),
                                tx_lit,
                            );
                            Self::paint_led(
                                &mut cols[2],
                                "RX",
                                &format!("{} frm", rx_cnt),
                                egui::Color32::from_rgb(245, 185, 66),
                                rx_lit,
                            );
                            Self::paint_led(
                                &mut cols[3],
                                "MESH",
                                &format!("{} peers", peers),
                                egui::Color32::from_rgb(139, 92, 246),
                                peers > 0,
                            );
                            Self::paint_led(
                                &mut cols[4],
                                "RADIO",
                                &format!("{} link", radios),
                                egui::Color32::from_rgb(20, 184, 166),
                                radios > 0,
                            );
                        });
                    });

                ui.add_space(10.0);

                // TAB BAR
                ui.columns(3, |cols| {
                    let tab_btn = |ui: &mut egui::Ui, active: bool, label: &str| {
                        let fill = if active {
                            egui::Color32::from_rgb(88, 101, 242)
                        } else {
                            egui::Color32::from_rgb(34, 38, 50)
                        };
                        ui.add(
                            egui::Button::new(
                                egui::RichText::new(label)
                                    .strong()
                                    .size(11.5)
                                    .color(egui::Color32::WHITE),
                            )
                            .fill(fill)
                            .min_size(egui::vec2(ui.available_width(), 28.0)),
                        )
                        .clicked()
                    };
                    if tab_btn(&mut cols[0], self.active_tab == ActiveTab::Overview, "📊 Overview & Health") {
                        self.active_tab = ActiveTab::Overview;
                    }
                    let pool_n = tel_opt.as_ref().map(|t| t.public_pool.len()).unwrap_or(0);
                    if tab_btn(
                        &mut cols[1],
                        self.active_tab == ActiveTab::PoolAndPeers,
                        &format!("🌐 Server Pool ({})", pool_n),
                    ) {
                        self.active_tab = ActiveTab::PoolAndPeers;
                    }
                    if tab_btn(&mut cols[2], self.active_tab == ActiveTab::Transports, "📡 Transports & Radios") {
                        self.active_tab = ActiveTab::Transports;
                    }
                });

                ui.add_space(8.0);

                // SCROLLABLE TAB CONTENT
                egui::ScrollArea::vertical()
                    .max_height((ui.available_height() - 62.0).max(200.0))
                    .show(ui, |ui| match self.active_tab {
                        ActiveTab::Overview => self.render_overview_tab(ui, ctx, &tel_opt, &err_opt),
                        ActiveTab::PoolAndPeers => self.render_pool_and_peers_tab(ui, &tel_opt),
                        ActiveTab::Transports => self.render_transports_tab(ui, &tel_opt),
                    });

                ui.add_space(8.0);

                // BOTTOM WINDOW CONTROLS
                ui.columns(2, |cols| {
                    let tray_label = if tray_ok {
                        "⬇ Collapse to System Tray"
                    } else {
                        "⬇ Minimize Window"
                    };
                    if cols[0]
                        .add(
                            egui::Button::new(tray_label)
                                .fill(egui::Color32::from_rgb(35, 39, 51))
                                .min_size(egui::vec2(cols[0].available_width(), 30.0)),
                        )
                        .clicked()
                    {
                        self.collapse_to_tray(ctx);
                    }
                    if cols[1]
                        .add(
                            egui::Button::new(
                                egui::RichText::new("⏻ Stop Node & Quit")
                                    .color(egui::Color32::from_rgb(255, 178, 180)),
                            )
                            .fill(egui::Color32::from_rgb(76, 30, 36))
                            .min_size(egui::vec2(cols[1].available_width(), 30.0)),
                        )
                        .clicked()
                    {
                        self.shutdown_and_quit(ctx);
                    }
                });

                if let Some((ref msg, ts)) = self.status_toast {
                    if now.duration_since(ts) < Duration::from_secs(4) {
                        ui.add_space(4.0);
                        ui.centered_and_justified(|ui| {
                            ui.label(
                                egui::RichText::new(msg)
                                    .size(11.0)
                                    .color(egui::Color32::from_rgb(139, 243, 179)),
                            );
                        });
                    }
                }
            });
    }
}

fn parse_port_from_args(args: &[String]) -> u16 {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--port" {
            if let Some(val) = args.get(i + 1) {
                if let Ok(p) = val.parse::<u16>() {
                    return p;
                }
            }
        }
        i += 1;
    }
    8080
}

fn main() -> eframe::Result<()> {
    let extra_args: Vec<String> = std::env::args().skip(1).collect();
    let http_port = parse_port_from_args(&extra_args);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Pirate Radio — Sovereign P2P Transceiver")
            .with_inner_size([630.0, 680.0])
            .with_min_inner_size([540.0, 560.0])
            .with_resizable(true)
            .with_icon(build_window_icon()),
        ..Default::default()
    };

    eframe::run_native(
        "Pirate Radio",
        options,
        Box::new(move |_cc| Ok(Box::new(DesktopApp::new(http_port, extra_args)))),
    )
}
