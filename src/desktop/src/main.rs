//! Pirate Radio Desktop — Native Blinkenlights Status Window & System Tray
//!
//! Lightweight hardware-transceiver status monitor for desktop users (Linux AppImage &
//! Windows `.exe`). Supervises the local `pirate-radio` P2P node daemon, displays live
//! PWR / TX / RX / MESH blinkenlights, peer & filesystem vault telemetry, launches
//! Swarm Spaces / App Portal / Storage in the user's regular web browser, and collapses
//! cleanly to the native system tray.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(unix)]
mod tray_linux;
#[cfg(windows)]
mod tray_win;

use eframe::egui;
use serde::Deserialize;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub enum TrayEvent {
    ShowWindow,
    OpenSpaces,
    OpenPortal,
    OpenStorage,
    Quit,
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
    tcp_addr: String,
    #[serde(default)]
    invite_addr: String,
    #[serde(default)]
    tx_frames: u64,
    #[serde(default)]
    rx_frames: u64,
    #[serde(default)]
    tx_active: bool,
    #[serde(default)]
    rx_active: bool,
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
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }
}

fn find_node_binary() -> PathBuf {
    let bin_name = if cfg!(windows) {
        "pirate-radio.exe"
    } else {
        "pirate-radio"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    PathBuf::from(bin_name)
}

fn spawn_pirate_node(data_dir: &PathBuf, extra_args: &[String]) -> Result<Child, String> {
    let _ = std::fs::create_dir_all(data_dir);

    // Seed default config.toml if packaged next to binary and not yet in data_dir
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

    let bin = find_node_binary();
    let mut cmd = Command::new(&bin);
    cmd.current_dir(data_dir)
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd.spawn()
        .map_err(|e| format!("Failed to start '{}': {}", bin.display(), e))
}

fn http_get_telemetry(port: u16) -> Option<NodeTelemetry> {
    let addr = format!("127.0.0.1:{}", port);
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().ok()?,
        Duration::from_millis(350),
    )
    .ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let req = format!(
        "GET /api/node/telemetry HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        port
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::with_capacity(2048);
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let (_, body) = text.split_once("\r\n\r\n")?;
    serde_json::from_str::<NodeTelemetry>(body.trim()).ok()
}

fn http_request_shutdown(port: u16) {
    let addr = format!("127.0.0.1:{}", port);
    if let Ok(sa) = addr.parse() {
        if let Ok(mut stream) = TcpStream::connect_timeout(&sa, Duration::from_millis(400)) {
            let req = format!(
                "POST /api/node/shutdown HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                port
            );
            let _ = stream.write_all(req.as_bytes());
        }
    }
}

fn open_in_browser(url: &str) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = Command::new("cmd")
            .args(["/C", "start", "", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn format_bytes(b: u64) -> String {
    if b >= 1_073_741_824 {
        format!("{:.2} GB", b as f64 / 1_073_741_824.0)
    } else if b >= 1_048_576 {
        format!("{:.1} MB", b as f64 / 1_048_576.0)
    } else if b >= 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else {
        format!("{} B", b)
    }
}

fn format_uptime(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}

fn build_window_icon() -> egui::IconData {
    let w = 32u32;
    let h = 32u32;
    let mut rgba = Vec::with_capacity((w * h * 4) as usize);
    let cx = 15.5_f32;
    let cy = 16.5_f32;
    for y in 0..h {
        for x in 0..w {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let px = if dist <= 15.0 {
                if dist <= 4.2 {
                    [35u8, 196, 108, 255]
                } else if (dist - 9.0).abs() <= 1.6 {
                    [88, 101, 242, 255]
                } else if y < 8 && dx.abs() <= 2.0 {
                    [240, 178, 50, 255]
                } else {
                    [22, 25, 36, 255]
                }
            } else {
                [0, 0, 0, 0]
            };
            rgba.extend_from_slice(&px);
        }
    }
    egui::IconData {
        rgba,
        width: w,
        height: h,
    }
}

struct SharedState {
    telemetry: Option<NodeTelemetry>,
    last_error: Option<String>,
    last_tx_count: u64,
    last_rx_count: u64,
    tx_flash_until: Option<Instant>,
    rx_flash_until: Option<Instant>,
}

struct PirateDesktopApp {
    http_port: u16,
    data_dir: PathBuf,
    shared: Arc<Mutex<SharedState>>,
    child: Arc<Mutex<Option<Child>>>,
    tray_rx: Receiver<TrayEvent>,
    tray_available: Arc<AtomicBool>,
    quitting: bool,
    status_toast: Option<(String, Instant)>,
}

impl PirateDesktopApp {
    fn shutdown_node(&mut self) {
        self.quitting = true;
        http_request_shutdown(self.http_port);
        if let Ok(mut guard) = self.child.lock() {
            if let Some(ref mut ch) = *guard {
                let _ = ch.kill();
                let _ = ch.wait();
            }
            *guard = None;
        }
    }

    fn paint_led(
        ui: &mut egui::Ui,
        label: &str,
        sub: &str,
        color: egui::Color32,
        lit: bool,
    ) {
        ui.vertical_centered(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(34.0, 34.0), egui::Sense::hover());
            let center = rect.center();
            let painter = ui.painter();
            // Outer bezel
            painter.circle_filled(center, 15.0, egui::Color32::from_rgb(16, 18, 25));
            painter.circle_stroke(
                center,
                15.0,
                egui::Stroke::new(1.5_f32, egui::Color32::from_rgb(52, 57, 72)),
            );
            if lit {
                // Soft glow halo
                let glow = egui::Color32::from_rgba_unmultiplied(
                    color.r(),
                    color.g(),
                    color.b(),
                    65,
                );
                painter.circle_filled(center, 13.0, glow);
                painter.circle_filled(center, 8.0, color);
                // Specular highlight dot
                painter.circle_filled(
                    center + egui::vec2(-2.2, -2.2),
                    2.2,
                    egui::Color32::from_rgba_unmultiplied(255, 255, 255, 180),
                );
            } else {
                let dim = egui::Color32::from_rgb(
                    (color.r() as u16 / 5) as u8 + 14,
                    (color.g() as u16 / 5) as u8 + 16,
                    (color.b() as u16 / 5) as u8 + 20,
                );
                painter.circle_filled(center, 8.0, dim);
            }
            ui.add_space(3.0);
            ui.label(
                egui::RichText::new(label)
                    .strong()
                    .size(11.0)
                    .color(egui::Color32::from_rgb(230, 234, 242)),
            );
            ui.label(
                egui::RichText::new(sub)
                    .size(10.0)
                    .color(egui::Color32::from_rgb(148, 155, 164)),
            );
        });
    }
}

impl Drop for PirateDesktopApp {
    fn drop(&mut self) {
        self.shutdown_node();
    }
}

impl eframe::App for PirateDesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // 1. Drain tray commands
        while let Ok(evt) = self.tray_rx.try_recv() {
            match evt {
                TrayEvent::ShowWindow => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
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
                    self.shutdown_node();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    return;
                }
            }
        }

        // 2. Intercept window 'X' close button -> collapse to system tray when tray is active
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting {
            if self.tray_available.load(Ordering::Relaxed) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                return;
            } else {
                self.shutdown_node();
            }
        }

        // Smooth 4 Hz refresh for crisp live blinkenlights
        ctx.request_repaint_after(Duration::from_millis(250));

        let (tel_opt, err_opt, tx_lit, rx_lit) = {
            let g = self.shared.lock().unwrap();
            let now = Instant::now();
            let tx_l = g.tx_flash_until.map(|t| now < t).unwrap_or(false)
                || g.telemetry.as_ref().map(|t| t.tx_active).unwrap_or(false);
            let rx_l = g.rx_flash_until.map(|t| now < t).unwrap_or(false)
                || g.telemetry.as_ref().map(|t| t.rx_active).unwrap_or(false);
            (g.telemetry.clone(), g.last_error.clone(), tx_l, rx_l)
        };

        let online = tel_opt.is_some();
        let tray_ok = self.tray_available.load(Ordering::Relaxed);

        let panel_frame = egui::Frame::none()
            .fill(egui::Color32::from_rgb(20, 22, 30))
            .inner_margin(egui::Margin::same(16.0));

        egui::CentralPanel::default()
            .frame(panel_frame)
            .show(ctx, |ui| {
                // HEADER
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new("PIRATE RADIO NODE")
                                .size(19.0)
                                .strong()
                                .color(egui::Color32::WHITE),
                        );
                        let ver = tel_opt
                            .as_ref()
                            .map(|t| t.version.as_str())
                            .filter(|v| !v.is_empty())
                            .unwrap_or(env!("CARGO_PKG_VERSION"));
                        ui.label(
                            egui::RichText::new(format!(
                                "Sovereign P2P Transceiver · v{}",
                                ver
                            ))
                            .size(11.5)
                            .color(egui::Color32::from_rgb(148, 155, 164)),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (badge_txt, badge_col) = if online {
                            ("● ONLINE", egui::Color32::from_rgb(35, 196, 108))
                        } else {
                            ("◌ STARTING", egui::Color32::from_rgb(240, 178, 50))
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
                                        .size(11.0)
                                        .color(badge_col),
                                );
                            });
                    });
                });

                ui.add_space(12.0);

                // BLINKENLIGHTS CHASSIS
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(27, 30, 40))
                    .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
                    .rounding(12.0)
                    .inner_margin(egui::Margin::symmetric(14.0, 12.0))
                    .show(ui, |ui| {
                        let tx_cnt = tel_opt.as_ref().map(|t| t.tx_frames).unwrap_or(0);
                        let rx_cnt = tel_opt.as_ref().map(|t| t.rx_frames).unwrap_or(0);
                        let peers = tel_opt.as_ref().map(|t| t.peer_count).unwrap_or(0);
                        let up = tel_opt
                            .as_ref()
                            .map(|t| format_uptime(t.uptime_secs))
                            .unwrap_or_else(|| "00:00:00".to_string());

                        ui.columns(4, |cols| {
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
                        });
                    });

                ui.add_space(10.0);

                // NETWORK & IDENTITY TELEMETRY CARD
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(27, 30, 40))
                    .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(46, 51, 66)))
                    .rounding(12.0)
                    .inner_margin(egui::Margin::same(12.0))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new("NETWORK & IDENTITY")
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
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("Identity:").color(egui::Color32::from_rgb(148, 155, 164)));
                                ui.label(egui::RichText::new(id_str).strong().color(egui::Color32::WHITE));
                            });
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("Gateway:").color(egui::Color32::from_rgb(148, 155, 164)));
                                ui.label(
                                    egui::RichText::new(format!("http://127.0.0.1:{}/", self.http_port))
                                        .monospace()
                                        .color(egui::Color32::from_rgb(165, 180, 252)),
                                );
                            });
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("Encrypted Mesh:").color(egui::Color32::from_rgb(148, 155, 164)));
                                ui.label(
                                    egui::RichText::new(format!("{} (PRX1 Full-Duplex)", t.tcp_addr))
                                        .monospace()
                                        .color(egui::Color32::from_rgb(139, 243, 179)),
                                );
                            });
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("Swarm:").color(egui::Color32::from_rgb(148, 155, 164)));
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{} peer(s) · {} PNS domains · {} radio/modem link(s)",
                                        t.peer_count, t.pns_claim_count, t.secondary_transports
                                    ))
                                    .color(egui::Color32::from_rgb(219, 222, 225)),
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
                            ui.label(
                                egui::RichText::new(err)
                                    .color(egui::Color32::from_rgb(255, 156, 158)),
                            );
                        } else {
                            ui.label(
                                egui::RichText::new("Starting local Pirate Radio node daemon...")
                                    .color(egui::Color32::from_rgb(248, 212, 134)),
                            );
                        }
                    });

                ui.add_space(10.0);

                // FILESYSTEM & VAULT STORAGE CARD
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

                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "{} / {} ({:.1}%)",
                                    format_bytes(used),
                                    format_bytes(max_b),
                                    ratio * 100.0
                                ))
                                .strong()
                                .color(egui::Color32::WHITE),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    egui::RichText::new(format!("{} BLAKE3 blocks", blocks))
                                        .size(11.5)
                                        .color(egui::Color32::from_rgb(148, 155, 164)),
                                );
                            });
                        });
                        ui.add_space(4.0);
                        ui.add(
                            egui::ProgressBar::new(ratio)
                                .desired_height(8.0)
                                .fill(egui::Color32::from_rgb(88, 101, 242)),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(format!("Data Dir: {}", self.data_dir.display()))
                                .size(10.5)
                                .monospace()
                                .color(egui::Color32::from_rgb(125, 132, 144)),
                        );
                    });

                ui.add_space(12.0);

                // ACTION BUTTONS (LAUNCH IN USER'S REGULAR WEB BROWSER)
                let primary_btn = egui::Button::new(
                    egui::RichText::new("⚡  Open Swarm Spaces in Browser")
                        .size(14.5)
                        .strong()
                        .color(egui::Color32::WHITE),
                )
                .fill(egui::Color32::from_rgb(88, 101, 242))
                .rounding(8.0)
                .min_size(egui::vec2(ui.available_width(), 38.0));

                if ui.add(primary_btn).clicked() {
                    open_in_browser(&format!("http://127.0.0.1:{}/", self.http_port));
                }

                ui.add_space(8.0);
                ui.columns(3, |cols| {
                    if cols[0]
                        .add(
                            egui::Button::new("🌐 App Portal")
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
                            let inv = format!("pirate://{}", t.invite_addr);
                            ctx.copy_text(inv.clone());
                            self.status_toast =
                                Some((format!("Copied invite: {}", inv), Instant::now()));
                        }
                    }
                });

                ui.add_space(10.0);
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
                        if tray_ok {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                        } else {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                        }
                    }
                    if cols[1]
                        .add(
                            egui::Button::new(
                                egui::RichText::new("⏻ Stop Node & Quit")
                                    .color(egui::Color32::from_rgb(255, 165, 168)),
                            )
                            .fill(egui::Color32::from_rgb(64, 28, 34))
                            .min_size(egui::vec2(cols[1].available_width(), 30.0)),
                        )
                        .clicked()
                    {
                        self.shutdown_node();
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });

                if let Some((ref msg, ts)) = self.status_toast {
                    if ts.elapsed() < Duration::from_secs(4) {
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(msg)
                                .size(11.5)
                                .color(egui::Color32::from_rgb(139, 243, 179)),
                        );
                    }
                }
            });
    }
}

fn parse_http_port(args: &[String]) -> u16 {
    for i in 0..args.len() {
        if args[i] == "--port" && i + 1 < args.len() {
            if let Ok(p) = args[i + 1].parse::<u16>() {
                return p;
            }
        }
    }
    8080
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let http_port = parse_http_port(&args);
    let data_dir = resolve_data_dir();

    let shared = Arc::new(Mutex::new(SharedState {
        telemetry: None,
        last_error: None,
        last_tx_count: 0,
        last_rx_count: 0,
        tx_flash_until: None,
        rx_flash_until: None,
    }));

    // Start the local pirate-radio daemon if not already running on http_port
    let child_arc: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
    if http_get_telemetry(http_port).is_none() {
        match spawn_pirate_node(&data_dir, &args) {
            Ok(ch) => {
                *child_arc.lock().unwrap() = Some(ch);
            }
            Err(e) => {
                shared.lock().unwrap().last_error = Some(e);
            }
        }
    }

    // Background telemetry poller (updates blinkenlight flash timers every 500ms)
    let shared_poller = Arc::clone(&shared);
    std::thread::spawn(move || loop {
        if let Some(tel) = http_get_telemetry(http_port) {
            let mut g = shared_poller.lock().unwrap();
            let now = Instant::now();
            if tel.tx_frames > g.last_tx_count || tel.tx_active {
                g.tx_flash_until = Some(now + Duration::from_millis(750));
            }
            if tel.rx_frames > g.last_rx_count || tel.rx_active {
                g.rx_flash_until = Some(now + Duration::from_millis(750));
            }
            g.last_tx_count = tel.tx_frames;
            g.last_rx_count = tel.rx_frames;
            g.telemetry = Some(tel);
            g.last_error = None;
        }
        std::thread::sleep(Duration::from_millis(500));
    });

    let (tray_tx, tray_rx) = mpsc::channel::<TrayEvent>();
    let tray_available = Arc::new(AtomicBool::new(false));
    let tray_avail_clone = Arc::clone(&tray_available);

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([470.0, 505.0])
            .with_min_inner_size([430.0, 460.0])
            .with_title("Pirate Radio — Sovereign Node Monitor")
            .with_icon(build_window_icon()),
        ..Default::default()
    };

    eframe::run_native(
        "Pirate Radio",
        options,
        Box::new(move |cc| {
            // Configure sleek dark visual palette
            cc.egui_ctx.set_visuals(egui::Visuals::dark());

            // Start native OS system tray (pure-Rust D-Bus SNI on Linux / Win32 Shell_NotifyIconW on Windows)
            let ctx_wakeup = cc.egui_ctx.clone();
            let wakeup: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                ctx_wakeup.request_repaint();
            });
            #[cfg(unix)]
            tray_linux::spawn_tray(tray_tx, wakeup, tray_avail_clone);
            #[cfg(windows)]
            tray_win::spawn_tray(tray_tx, wakeup, tray_avail_clone);

            Ok(Box::new(PirateDesktopApp {
                http_port,
                data_dir,
                shared,
                child: child_arc,
                tray_rx,
                tray_available,
                quitting: false,
                status_toast: None,
            }))
        }),
    )
}
