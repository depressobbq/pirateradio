//! Pure Win32 System Tray (`Shell_NotifyIconW`) for Windows Desktop
//!
//! Zero external DLLs — uses only standard Windows OS libraries (`user32.dll`, `shell32.dll`).

#![allow(unsafe_code)]

use crate::TrayEvent;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DispatchMessageW,
    GetCursorPos, GetMessageW, LoadIconW, RegisterClassW, SetForegroundWindow, TrackPopupMenu,
    TranslateMessage, CW_USEDEFAULT, IDI_APPLICATION, MF_SEPARATOR, MF_STRING, MSG,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK,
    WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
};

const WM_TRAY_ICON: u32 = WM_APP + 1;
const CMD_SHOW: usize = 1001;
const CMD_SPACES: usize = 1002;
const CMD_PORTAL: usize = 1003;
const CMD_STORAGE: usize = 1004;
const CMD_QUIT: usize = 1005;

struct TrayBridge {
    tx: Sender<TrayEvent>,
    wakeup: Arc<dyn Fn() + Send + Sync>,
}

static TRAY_BRIDGE: OnceLock<TrayBridge> = OnceLock::new();

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn emit(evt: TrayEvent) {
    if let Some(b) = TRAY_BRIDGE.get() {
        let _ = b.tx.send(evt);
        (b.wakeup)();
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAY_ICON => {
            let event_code = (lparam & 0xFFFF) as u32;
            if event_code == WM_LBUTTONUP || event_code == WM_LBUTTONDBLCLK {
                emit(TrayEvent::ShowWindow);
            } else if event_code == WM_RBUTTONUP {
                let menu = CreatePopupMenu();
                if menu != 0 {
                    let s_show = to_wide("Show Status Window");
                    let s_spaces = to_wide("Open Swarm Spaces");
                    let s_portal = to_wide("Open App Portal");
                    let s_storage = to_wide("Vault Storage & Sneakernet");
                    let s_quit = to_wide("Stop Node & Quit");

                    AppendMenuW(menu, MF_STRING, CMD_SHOW, s_show.as_ptr());
                    AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
                    AppendMenuW(menu, MF_STRING, CMD_SPACES, s_spaces.as_ptr());
                    AppendMenuW(menu, MF_STRING, CMD_PORTAL, s_portal.as_ptr());
                    AppendMenuW(menu, MF_STRING, CMD_STORAGE, s_storage.as_ptr());
                    AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
                    AppendMenuW(menu, MF_STRING, CMD_QUIT, s_quit.as_ptr());

                    let mut pt = POINT { x: 0, y: 0 };
                    GetCursorPos(&mut pt);
                    SetForegroundWindow(hwnd);
                    TrackPopupMenu(
                        menu,
                        TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                        pt.x,
                        pt.y,
                        0,
                        hwnd,
                        std::ptr::null(),
                    );
                    DestroyMenu(menu);
                }
            }
            0
        }
        WM_COMMAND => {
            match wparam & 0xFFFF {
                CMD_SHOW => emit(TrayEvent::ShowWindow),
                CMD_SPACES => emit(TrayEvent::OpenSpaces),
                CMD_PORTAL => emit(TrayEvent::OpenPortal),
                CMD_STORAGE => emit(TrayEvent::OpenStorage),
                CMD_QUIT => emit(TrayEvent::Quit),
                _ => {}
            }
            0
        }
        WM_DESTROY => 0,
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn spawn_tray(
    tx: Sender<TrayEvent>,
    wakeup: Arc<dyn Fn() + Send + Sync>,
    tray_available: Arc<AtomicBool>,
) {
    let _ = TRAY_BRIDGE.set(TrayBridge { tx, wakeup });

    std::thread::spawn(move || unsafe {
        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_name = to_wide("PirateRadioTrayWindowClass");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(tray_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: 0,
            hCursor: 0,
            hbrBackground: 0,
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let title = to_wide("Pirate Radio Tray");
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            0,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            0,
            0,
            hinstance,
            std::ptr::null(),
        );
        if hwnd == 0 {
            return;
        }

        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_ICON;
        nid.hIcon = LoadIconW(0, IDI_APPLICATION);
        let tip = to_wide("Pirate Radio Sovereign Node");
        for (i, &ch) in tip.iter().take(127).enumerate() {
            nid.szTip[i] = ch;
        }

        if Shell_NotifyIconW(NIM_ADD, &nid) != 0 {
            tray_available.store(true, Ordering::Relaxed);
        }

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    });
}
