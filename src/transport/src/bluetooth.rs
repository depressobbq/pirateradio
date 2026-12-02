//! Cross-Platform Interactive Bluetooth Discovery & RFCOMM/SPP Engagement
//!
//! Lets users discover nearby/paired Bluetooth devices and engage a Pirate Radio
//! AEAD-encrypted Bluetooth RFCOMM link with one click—without ever typing raw
//! `/dev/rfcomm0` or `COM5` strings by hand.

use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Serialize)]
pub struct BluetoothDeviceInfo {
    pub name: String,
    pub address: String,
    pub paired: bool,
    pub connected: bool,
    pub serial_port: Option<String>,
    pub ready: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BluetoothScanResult {
    pub available: bool,
    pub adapter_summary: String,
    pub devices: Vec<BluetoothDeviceInfo>,
    pub serial_ports: Vec<String>,
    pub hint: String,
}

/// Validates a standard colon-separated Bluetooth MAC address (`AA:BB:CC:DD:EE:FF`).
pub fn is_valid_bt_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.trim().split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Parses `bluetoothctl devices` output lines (`Device AA:BB:CC:DD:EE:FF Friendly Name`).
pub fn parse_bluetoothctl_devices(stdout: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Device ") {
            let mut parts = rest.splitn(2, ' ');
            if let Some(mac) = parts.next() {
                if is_valid_bt_mac(mac) {
                    let name = parts.next().unwrap_or(mac).trim().to_string();
                    out.push((mac.to_uppercase(), if name.is_empty() { mac.to_uppercase() } else { name }));
                }
            }
        }
    }
    out
}

/// Parses `rfcomm -a` output lines (`rfcomm0: AA:BB:CC:DD:EE:FF channel 1 clean`)
/// into `(mac_uppercase -> "/dev/rfcommN")`.
pub fn parse_rfcomm_bindings(stdout: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some((dev_part, rest)) = trimmed.split_once(':') {
            let dev = dev_part.trim();
            if dev.starts_with("rfcomm") {
                for tok in rest.split_whitespace() {
                    if is_valid_bt_mac(tok) {
                        map.insert(tok.to_uppercase(), format!("/dev/{}", dev));
                        break;
                    }
                }
            }
        }
    }
    map
}

/// Extracts a `COMx` token from a Windows PnP device name such as
/// `"Standard Serial over Bluetooth link (COM5)"`.
pub fn extract_windows_com_port(text: &str) -> Option<String> {
    let upper = text.to_uppercase();
    let bytes = upper.as_bytes();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        if &bytes[i..i + 3] == b"COM" && bytes[i + 3].is_ascii_digit() {
            let mut end = i + 4;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            return Some(upper[i..end].to_string());
        }
        i += 1;
    }
    None
}

/// Discovers Bluetooth adapters, paired/nearby devices, and ready RFCOMM / Bluetooth SPP serial ports.
pub fn scan_bluetooth_devices(active_scan: bool) -> BluetoothScanResult {
    #[cfg(target_os = "linux")]
    {
        scan_bluetooth_linux(active_scan)
    }

    #[cfg(target_os = "windows")]
    {
        let _ = active_scan;
        scan_bluetooth_windows()
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = active_scan;
        BluetoothScanResult {
            available: false,
            adapter_summary: "Unsupported platform for automatic Bluetooth scan".to_string(),
            devices: Vec::new(),
            serial_ports: Vec::new(),
            hint: "Pair your Bluetooth serial device in OS settings and select its serial port.".to_string(),
        }
    }
}

#[cfg(target_os = "linux")]
fn run_cmd_stdout(prog: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(prog).args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn scan_bluetooth_linux(active_scan: bool) -> BluetoothScanResult {
    let mut adapters = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/bluetooth") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("hci") {
                adapters.push(name);
            }
        }
    }
    adapters.sort();

    let mut serial_ports = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/dev") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("rfcomm") {
                serial_ports.push(format!("/dev/{}", name));
            }
        }
    }
    serial_ports.sort();

    let rfcomm_map = run_cmd_stdout("rfcomm", &["-a"])
        .map(|s| parse_rfcomm_bindings(&s))
        .unwrap_or_default();

    if active_scan {
        let _ = std::process::Command::new("bluetoothctl")
            .args(["--timeout", "3", "scan", "on"])
            .output();
    }

    let paired_set: HashSet<String> = run_cmd_stdout("bluetoothctl", &["devices", "Paired"])
        .map(|s| {
            parse_bluetoothctl_devices(&s)
                .into_iter()
                .map(|(m, _)| m)
                .collect()
        })
        .unwrap_or_default();

    let connected_set: HashSet<String> = run_cmd_stdout("bluetoothctl", &["devices", "Connected"])
        .map(|s| {
            parse_bluetoothctl_devices(&s)
                .into_iter()
                .map(|(m, _)| m)
                .collect()
        })
        .unwrap_or_default();

    let mut device_map: BTreeMap<String, BluetoothDeviceInfo> = BTreeMap::new();
    if let Some(all_out) = run_cmd_stdout("bluetoothctl", &["devices"]) {
        for (mac, name) in parse_bluetoothctl_devices(&all_out) {
            let bound_port = rfcomm_map.get(&mac).cloned();
            let paired = paired_set.contains(&mac);
            let connected = connected_set.contains(&mac);
            let ready = bound_port.is_some() || paired;
            device_map.insert(
                mac.clone(),
                BluetoothDeviceInfo {
                    name,
                    address: mac,
                    paired,
                    connected,
                    serial_port: bound_port,
                    ready,
                },
            );
        }
    }

    // Also include any active /dev/rfcomm* bound ports whose MAC wasn't listed by bluetoothctl
    for (mac, port) in &rfcomm_map {
        device_map.entry(mac.clone()).or_insert_with(|| BluetoothDeviceInfo {
            name: format!("RFCOMM Peer ({})", port),
            address: mac.clone(),
            paired: true,
            connected: true,
            serial_port: Some(port.clone()),
            ready: true,
        });
    }

    // If bare /dev/rfcommN ports exist without rfcomm -a output, surface them directly
    let mapped_ports: HashSet<String> = device_map
        .values()
        .filter_map(|d| d.serial_port.clone())
        .collect();
    for port in &serial_ports {
        if !mapped_ports.contains(port) {
            device_map.insert(
                port.clone(),
                BluetoothDeviceInfo {
                    name: format!("Bluetooth Serial ({})", port),
                    address: String::new(),
                    paired: true,
                    connected: true,
                    serial_port: Some(port.clone()),
                    ready: true,
                },
            );
        }
    }

    let available = !adapters.is_empty() || !serial_ports.is_empty();
    let adapter_summary = if !adapters.is_empty() {
        format!("Adapter(s): {}", adapters.join(", "))
    } else if !serial_ports.is_empty() {
        format!("Ready serial ports: {}", serial_ports.join(", "))
    } else {
        "No Bluetooth adapter detected".to_string()
    };

    let devices: Vec<BluetoothDeviceInfo> = device_map.into_values().collect();
    let hint = if !available {
        "No local Bluetooth controller found. Plug in a USB Bluetooth adapter or enable Bluetooth."
            .to_string()
    } else if devices.is_empty() {
        "Click 'Active Scan (3s)' or pair a peer device in your OS Bluetooth settings, then click Engage."
            .to_string()
    } else {
        "Click 'Engage' on any device below to automatically bind & start an AEAD-encrypted RFCOMM link."
            .to_string()
    };

    BluetoothScanResult {
        available,
        adapter_summary,
        devices,
        serial_ports,
        hint,
    }
}

#[cfg(target_os = "windows")]
fn scan_bluetooth_windows() -> BluetoothScanResult {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let ps = r#"
$items = Get-CimInstance Win32_PnPEntity | Where-Object {
    ($_.PNPClass -eq 'Bluetooth' -or $_.DeviceID -like 'BTHENUM*' -or ($_.Name -like '*Bluetooth*' -and $_.Name -like '*COM*'))
} | Select-Object Name, Status, DeviceID
foreach ($i in $items) {
    $n = ($i.Name -replace '[\r\n|]', ' ').Trim()
    $s = ($i.Status -replace '[\r\n|]', ' ').Trim()
    $d = ($i.DeviceID -replace '[\r\n|]', ' ').Trim()
    if ($n) { Write-Output "$n|$s|$d" }
}
"#;

    let mut devices = Vec::new();
    let mut serial_ports = Vec::new();
    let mut seen = HashSet::new();

    if let Ok(out) = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                let cols: Vec<&str> = line.split('|').collect();
                if cols.len() < 3 {
                    continue;
                }
                let name = cols[0].trim().to_string();
                let status = cols[1].trim().to_uppercase();
                let dev_id = cols[2].trim().to_string();
                if name.is_empty() || name.contains("Enumerator") || name.contains("RFCOMM Protocol TDI") {
                    continue;
                }
                let com = extract_windows_com_port(&name);
                if let Some(ref c) = com {
                    if !serial_ports.contains(c) {
                        serial_ports.push(c.clone());
                    }
                }
                // Extract 12-hex MAC from BTHENUM device IDs if present
                let mac = extract_bthenum_mac(&dev_id).unwrap_or_default();
                let key = if !com.is_none() {
                    format!("port:{}", com.as_deref().unwrap_or(""))
                } else if !mac.is_empty() {
                    format!("mac:{}", mac)
                } else {
                    format!("name:{}", name)
                };
                if !seen.insert(key) {
                    continue;
                }
                devices.push(BluetoothDeviceInfo {
                    name,
                    address: mac,
                    paired: true,
                    connected: status == "OK",
                    ready: com.is_some(),
                    serial_port: com,
                });
            }
        }
    }

    let available = !devices.is_empty() || !serial_ports.is_empty();
    let adapter_summary = if !serial_ports.is_empty() {
        format!("Windows Bluetooth SPP Ports: {}", serial_ports.join(", "))
    } else if available {
        format!("{} paired Bluetooth device(s) detected", devices.len())
    } else {
        "No paired Bluetooth SPP devices found".to_string()
    };
    let hint = if !serial_ports.is_empty() {
        "Click 'Engage' on any Bluetooth SPP port to start an AEAD-encrypted link automatically."
            .to_string()
    } else {
        "Pair the remote device in Windows Bluetooth Settings -> More Bluetooth Settings -> COM Ports, then click Scan."
            .to_string()
    };

    BluetoothScanResult {
        available,
        adapter_summary,
        devices,
        serial_ports,
        hint,
    }
}

#[cfg(any(target_os = "windows", test))]
pub fn extract_bthenum_mac(device_id: &str) -> Option<String> {
    // Windows BTHENUM device IDs often look like BTHENUM\DEV_AABBCCDDEEFF\... or ...&AABBCCDDEEFF_C00000000
    for seg in device_id.split(['\\', '&', '_', '#']) {
        if seg.len() == 12 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
            let up = seg.to_uppercase();
            if up == "000000000000" {
                continue;
            }
            return Some(format!(
                "{}:{}:{}:{}:{}:{}",
                &up[0..2],
                &up[2..4],
                &up[4..6],
                &up[6..8],
                &up[8..10],
                &up[10..12]
            ));
        }
    }
    None
}

/// Resolves or automatically binds a ready Bluetooth RFCOMM/SPP serial path for one-click
/// engagement so users never have to type `/dev/rfcomm0` or `COM5` manually.
pub fn resolve_bluetooth_serial_port(
    address: Option<&str>,
    serial_port: Option<&str>,
    rfcomm_channel: u8,
) -> Result<String, String> {
    if let Some(port) = serial_port.map(str::trim).filter(|s| !s.is_empty()) {
        #[cfg(target_os = "windows")]
        {
            if port.to_uppercase().starts_with("COM") && !port.starts_with(r"\\.\") {
                return Ok(format!(r"\\.\{}", port.to_uppercase()));
            }
        }
        return Ok(port.to_string());
    }

    let mac = address
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_uppercase);

    #[cfg(target_os = "linux")]
    {
        let Some(mac_addr) = mac else {
            // Auto-pick first existing /dev/rfcommN if available
            let scan = scan_bluetooth_linux(false);
            if let Some(first) = scan.serial_ports.first() {
                return Ok(first.clone());
            }
            return Err("Select a discovered Bluetooth device first (click Scan).".to_string());
        };
        if !is_valid_bt_mac(&mac_addr) {
            return Err(format!("Invalid Bluetooth MAC address: {}", mac_addr));
        }

        // 1. Reuse an already-bound /dev/rfcommN for this MAC
        if let Some(rf_out) = run_cmd_stdout("rfcomm", &["-a"]) {
            let map = parse_rfcomm_bindings(&rf_out);
            if let Some(existing) = map.get(&mac_addr) {
                return Ok(existing.clone());
            }
        }

        // 2. Ask bluetoothctl to trust & connect (best-effort)
        let _ = std::process::Command::new("bluetoothctl")
            .args(["trust", &mac_addr])
            .output();
        let _ = std::process::Command::new("bluetoothctl")
            .args(["connect", &mac_addr])
            .output();

        // 3. Find first free rfcomm device index and attempt `rfcomm bind <idx> <mac> <ch>`
        let free_idx = (0u8..16)
            .find(|i| !std::path::Path::new(&format!("/dev/rfcomm{}", i)).exists())
            .unwrap_or(0);
        let ch = rfcomm_channel.max(1);
        let bind_res = std::process::Command::new("rfcomm")
            .args(["bind", &free_idx.to_string(), &mac_addr, &ch.to_string()])
            .output();

        let dev_path = format!("/dev/rfcomm{}", free_idx);
        if std::path::Path::new(&dev_path).exists() {
            return Ok(dev_path);
        }

        let err_detail = match bind_res {
            Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_string(),
            Err(e) => e.to_string(),
        };
        Err(format!(
            "Could not auto-bind {} ({}). Run once: sudo rfcomm bind {} {} {} (then click Engage again).",
            mac_addr,
            if err_detail.is_empty() { "permission required" } else { &err_detail },
            free_idx,
            mac_addr,
            ch
        ))
    }

    #[cfg(target_os = "windows")]
    {
        let _ = rfcomm_channel;
        let scan = scan_bluetooth_windows();
        if let Some(ref mac_addr) = mac {
            if let Some(dev) = scan
                .devices
                .iter()
                .find(|d| d.address.eq_ignore_ascii_case(mac_addr) && d.serial_port.is_some())
            {
                let p = dev.serial_port.as_deref().unwrap();
                return Ok(format!(r"\\.\{}", p.to_uppercase()));
            }
        }
        if let Some(first) = scan.serial_ports.first() {
            return Ok(format!(r"\\.\{}", first.to_uppercase()));
        }
        Err("No Windows Bluetooth SPP COM port found yet. Pair the peer in Windows Bluetooth Settings -> COM Ports, then click Scan.".to_string())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (mac, rfcomm_channel);
        Err("Automatic Bluetooth RFCOMM engagement is supported on Linux and Windows.".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bluetoothctl_rfcomm_and_windows_com() {
        let bt_out = "\
Device AA:BB:CC:DD:EE:FF Pirate LoRa Handset
Device 11:22:33:44:55:66 Deck Node
Not a device line
";
        let devs = parse_bluetoothctl_devices(bt_out);
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0].0, "AA:BB:CC:DD:EE:FF");
        assert_eq!(devs[0].1, "Pirate LoRa Handset");

        let rf_out = "rfcomm0: AA:BB:CC:DD:EE:FF channel 1 clean\n";
        let map = parse_rfcomm_bindings(rf_out);
        assert_eq!(
            map.get("AA:BB:CC:DD:EE:FF").map(String::as_str),
            Some("/dev/rfcomm0")
        );

        assert_eq!(
            extract_windows_com_port("Standard Serial over Bluetooth link (COM12)"),
            Some("COM12".to_string())
        );
        assert_eq!(
            extract_bthenum_mac(r"BTHENUM\DEV_AABBCCDDEEFF\8&12345&0&BLUETOOTHDEVICE_AABBCCDDEEFF"),
            Some("AA:BB:CC:DD:EE:FF".to_string())
        );
    }
}
