//! Pure-Rust Linux System Tray via D-Bus `org.kde.StatusNotifierItem` + `com.canonical.dbusmenu`
//!
//! Zero C `libdbus`, zero GTK3, zero AppIndicator shared libraries needed — works across
//! KDE Plasma 6, GNOME (AppIndicator), Waybar/Sway, XFCE, Cinnamon, and Cosmic on both
//! Wayland and X11.

use crate::TrayEvent;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use zbus::zvariant::{OwnedValue, Value};

/// Generates a crisp 24x24 ARGB32 network-byte-order Pirate Radio emblem pixmap for StatusNotifierItem.
fn build_argb32_icon() -> (i32, i32, Vec<u8>) {
    let w = 24i32;
    let h = 24i32;
    let mut data = Vec::with_capacity((w * h * 4) as usize);
    let cx = 11.5_f32;
    let cy = 12.5_f32;
    for y in 0..h {
        for x in 0..w {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            // Outer rounded dark badge
            let (a, r, g, b) = if dist <= 11.2 {
                if dist <= 3.3 {
                    // Bright emerald core LED
                    (255u8, 35u8, 196u8, 108u8)
                } else if (dist - 6.8).abs() <= 1.25 {
                    // Brand indigo radio wave ring
                    (255, 88, 101, 242)
                } else if y < 6 && dx.abs() <= 1.6 {
                    // Gold antenna tip
                    (255, 240, 178, 50)
                } else {
                    // Deep slate transceiver chassis
                    (245, 22, 25, 36)
                }
            } else {
                (0, 0, 0, 0)
            };
            data.extend_from_slice(&[a, r, g, b]);
        }
    }
    (w, h, data)
}

struct StatusNotifierItem {
    tx: Sender<TrayEvent>,
    wakeup: Arc<dyn Fn() + Send + Sync>,
    icon_pixmap: Vec<(i32, i32, Vec<u8>)>,
}

#[zbus::interface(name = "org.kde.StatusNotifierItem")]
impl StatusNotifierItem {
    #[zbus(property)]
    fn category(&self) -> &'static str {
        "Communications"
    }

    #[zbus(property)]
    fn id(&self) -> &'static str {
        "pirate-radio-desktop"
    }

    #[zbus(property)]
    fn title(&self) -> &'static str {
        "Pirate Radio Node"
    }

    #[zbus(property)]
    fn status(&self) -> &'static str {
        "Active"
    }

    #[zbus(property)]
    fn icon_name(&self) -> &'static str {
        ""
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> Vec<(i32, i32, Vec<u8>)> {
        self.icon_pixmap.clone()
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn menu(&self) -> zbus::zvariant::OwnedObjectPath {
        zbus::zvariant::ObjectPath::try_from("/MenuBar")
            .unwrap()
            .into()
    }

    fn activate(&self, _x: i32, _y: i32) {
        let _ = self.tx.send(TrayEvent::ShowWindow);
        (self.wakeup)();
    }

    fn secondary_activate(&self, _x: i32, _y: i32) {
        let _ = self.tx.send(TrayEvent::OpenSpaces);
        (self.wakeup)();
    }

    fn context_menu(&self, _x: i32, _y: i32) {
        let _ = self.tx.send(TrayEvent::ShowWindow);
        (self.wakeup)();
    }

    fn scroll(&self, _delta: i32, _orientation: &str) {}
}

struct DbusMenu {
    tx: Sender<TrayEvent>,
    wakeup: Arc<dyn Fn() + Send + Sync>,
}

type MenuItemTuple = (i32, HashMap<String, OwnedValue>, Vec<OwnedValue>);

fn make_menu_leaf(id: i32, label: &str) -> OwnedValue {
    let mut props: HashMap<String, OwnedValue> = HashMap::new();
    props.insert(
        "label".to_string(),
        Value::from(label.to_string()).try_into().unwrap(),
    );
    props.insert("enabled".to_string(), Value::from(true).try_into().unwrap());
    props.insert("visible".to_string(), Value::from(true).try_into().unwrap());
    let tuple: MenuItemTuple = (id, props, Vec::new());
    Value::from(tuple).try_into().unwrap()
}

fn make_menu_sep(id: i32) -> OwnedValue {
    let mut props: HashMap<String, OwnedValue> = HashMap::new();
    props.insert(
        "type".to_string(),
        Value::from("separator".to_string()).try_into().unwrap(),
    );
    props.insert("visible".to_string(), Value::from(true).try_into().unwrap());
    let tuple: MenuItemTuple = (id, props, Vec::new());
    Value::from(tuple).try_into().unwrap()
}

#[zbus::interface(name = "com.canonical.dbusmenu")]
impl DbusMenu {
    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn status(&self) -> &'static str {
        "normal"
    }

    fn get_layout(
        &self,
        _parent_id: i32,
        _recursion_depth: i32,
        _property_names: Vec<String>,
    ) -> (u32, MenuItemTuple) {
        let mut root_props: HashMap<String, OwnedValue> = HashMap::new();
        root_props.insert(
            "children-display".to_string(),
            Value::from("submenu".to_string()).try_into().unwrap(),
        );
        let children = vec![
            make_menu_leaf(1, "Show Status Window"),
            make_menu_sep(2),
            make_menu_leaf(3, "Open Swarm Spaces"),
            make_menu_leaf(4, "Open App Portal"),
            make_menu_leaf(5, "Vault Storage & Sneakernet"),
            make_menu_sep(6),
            make_menu_leaf(7, "Stop Node & Quit"),
        ];
        (1, (0, root_props, children))
    }

    fn get_group_properties(
        &self,
        _ids: Vec<i32>,
        _property_names: Vec<String>,
    ) -> Vec<(i32, HashMap<String, OwnedValue>)> {
        Vec::new()
    }

    fn event(&self, id: i32, event_id: &str, _data: Value<'_>, _timestamp: u32) {
        if event_id != "clicked" {
            return;
        }
        let evt = match id {
            1 => Some(TrayEvent::ShowWindow),
            3 => Some(TrayEvent::OpenSpaces),
            4 => Some(TrayEvent::OpenPortal),
            5 => Some(TrayEvent::OpenStorage),
            7 => Some(TrayEvent::Quit),
            _ => None,
        };
        if let Some(e) = evt {
            let _ = self.tx.send(e);
            (self.wakeup)();
        }
    }

    fn about_to_show(&self, _id: i32) -> bool {
        false
    }
}

/// Starts the pure-Rust Linux StatusNotifierItem tray on a background thread.
/// Sets `tray_available = true` if a desktop tray watcher accepted registration.
pub fn spawn_tray(
    tx: Sender<TrayEvent>,
    wakeup: Arc<dyn Fn() + Send + Sync>,
    tray_available: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };

        rt.block_on(async move {
            let service_name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
            let sni = StatusNotifierItem {
                tx: tx.clone(),
                wakeup: Arc::clone(&wakeup),
                icon_pixmap: vec![build_argb32_icon()],
            };
            let menu = DbusMenu { tx, wakeup };

            let Ok(conn) = zbus::ConnectionBuilder::session()
                .and_then(|b| b.name(service_name.as_str()))
                .and_then(|b| b.serve_at("/StatusNotifierItem", sni))
                .and_then(|b| b.serve_at("/MenuBar", menu))
                .map_err(|_| ())
            else {
                return;
            };
            let Ok(connection) = conn.build().await else {
                return;
            };

            // Register with desktop StatusNotifierWatcher (KDE Plasma, Waybar, GNOME AppIndicator, XFCE)
            if let Ok(proxy) = zbus::Proxy::new(
                &connection,
                "org.kde.StatusNotifierWatcher",
                "/StatusNotifierWatcher",
                "org.kde.StatusNotifierWatcher",
            )
            .await
            {
                if proxy
                    .call_method("RegisterStatusNotifierItem", &(service_name.as_str(),))
                    .await
                    .is_ok()
                {
                    tray_available.store(true, Ordering::Relaxed);
                }
            }

            // Keep D-Bus connection alive for the lifetime of the app
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            }
        });
    });
}
