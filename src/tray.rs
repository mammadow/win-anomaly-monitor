//! System tray icon and notifications (`Shell_NotifyIconW`) for `resmon run --tray`.

#![allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]

use crate::sampler::mono_now;
use crate::update;
use crate::winapi::{self, BOOL, DWORD, HANDLE, HWND};
use std::collections::VecDeque;
use std::ffi::{c_void, OsStr};
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};

const WM_NULL: u32 = 0x0000;
const WM_DESTROY: u32 = 0x0002;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ENDSESSION: u32 = 0x0016;
const WM_COMMAND: u32 = 0x0111;
const WM_USER: u32 = 0x0400;
const WM_TRAYICON: u32 = WM_USER + 1;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_LBUTTONDBLCLK: u32 = 0x0203;

const NIM_ADD: DWORD = 0x00000000;
const NIM_MODIFY: DWORD = 0x00000001;
const NIM_DELETE: DWORD = 0x00000002;
const NIF_MESSAGE: DWORD = 0x00000001;
const NIF_ICON: DWORD = 0x00000002;
const NIF_TIP: DWORD = 0x00000004;
const NIF_INFO: DWORD = 0x00000010;
const NIIF_INFO: DWORD = 0x00000001;
const NIIF_WARNING: DWORD = 0x00000002;
const NIIF_ERROR: DWORD = 0x00000003;

const IDI_APPLICATION: *const u16 = 32512 as *const u16;
const IMAGE_ICON: u32 = 1;
const LR_DEFAULTCOLOR: u32 = 0x0000_0000;
const LR_SHARED: u32 = 0x0000_8000;
const SM_CXICON: i32 = 11;
const SM_CYICON: i32 = 12;
const SM_CXSMICON: i32 = 49;
const SM_CYSMICON: i32 = 50;
const MF_STRING: u32 = 0x00000000;
const MF_GRAYED: u32 = 0x0000_0001;
const MF_UNCHECKED: u32 = 0x0000_0000;
const MF_CHECKED: u32 = 0x0000_0008;
const MF_SEPARATOR: u32 = 0x00000800;
const TPM_BOTTOMALIGN: u32 = 0x0020;
const TPM_LEFTALIGN: u32 = 0x0000;
const TPM_RETURNCMD: u32 = 0x0100;
const TPM_NONOTIFY: u32 = 0x0080;

const QS_ALLINPUT: DWORD = 0x04FF;
const MWMO_INPUTAVAILABLE: DWORD = 0x0004;

const ICON_RETRY_SEC: f64 = 2.0;
/// How often the tray thread looks around when nobody wakes it.
const IDLE_WAIT_MS: DWORD = 1000;
/// Between two notifications in a row.
const BALLOON_WAIT_MS: DWORD = 100;

const CMD_OPEN_TOP: usize = 1001;
const CMD_EXPLAIN_LATEST: usize = 1002;
const CMD_PAUSE_1H: usize = 1003;
const CMD_EXIT: usize = 1004;
const CMD_CHECK_UPDATE: usize = 1006;
const CMD_AUTO_UPDATE: usize = 1007;

const MB_YESNO: u32 = 0x0000_0004;
const MB_ICONERROR: u32 = 0x0000_0010;
const MB_ICONQUESTION: u32 = 0x0000_0020;
const MB_ICONINFORMATION: u32 = 0x0000_0040;
const MB_SETFOREGROUND: u32 = 0x0001_0000;
const IDYES: i32 = 6;
const CMD_TOGGLE_NOTIFY: usize = 1005;

#[repr(C)]
struct POINT {
    x: i32,
    y: i32,
}

#[repr(C)]
struct MSG {
    hwnd: HWND,
    message: u32,
    wParam: usize,
    lParam: isize,
    time: DWORD,
    pt: POINT,
}

#[repr(C)]
struct WNDCLASSEXW {
    cbSize: u32,
    style: u32,
    lpfnWndProc: unsafe extern "system" fn(HWND, u32, usize, isize) -> isize,
    cbClsExtra: i32,
    cbWndExtra: i32,
    hInstance: HANDLE,
    hIcon: HANDLE,
    hCursor: HANDLE,
    hbrBackground: HANDLE,
    lpszMenuName: *const u16,
    lpszClassName: *const u16,
    hIconSm: HANDLE,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct NOTIFYICONDATAW {
    cbSize: DWORD,
    hWnd: HWND,
    uID: u32,
    uFlags: u32,
    uCallbackMessage: u32,
    hIcon: HANDLE,
    szTip: [u16; 128],
    dwState: DWORD,
    dwStateMask: DWORD,
    szInfo: [u16; 256],
    uTimeoutOrVersion: u32,
    szInfoTitle: [u16; 64],
    dwInfoFlags: DWORD,
    guidItem: [u8; 16],
    hBalloonIcon: HANDLE,
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassExW(lpwcx: *const WNDCLASSEXW) -> u16;
    fn RegisterWindowMessageW(lpString: *const u16) -> u32;
    fn CreateWindowExW(
        dwExStyle: DWORD,
        lpClassName: *const u16,
        lpWindowName: *const u16,
        dwStyle: DWORD,
        X: i32,
        Y: i32,
        nWidth: i32,
        nHeight: i32,
        hWndParent: HWND,
        hMenu: HANDLE,
        hInstance: HANDLE,
        lpParam: *mut c_void,
    ) -> HWND;
    fn DefWindowProcW(hWnd: HWND, Msg: u32, wParam: usize, lParam: isize) -> isize;
    fn PeekMessageW(
        lpMsg: *mut MSG,
        hWnd: HWND,
        wMsgFilterMin: u32,
        wMsgFilterMax: u32,
        wRemoveMsg: u32,
    ) -> BOOL;
    fn PostMessageW(hWnd: HWND, Msg: u32, wParam: usize, lParam: isize) -> BOOL;
    fn MsgWaitForMultipleObjectsEx(
        nCount: DWORD,
        pHandles: *const HANDLE,
        dwMilliseconds: DWORD,
        dwWakeMask: DWORD,
        dwFlags: DWORD,
    ) -> DWORD;
    fn TranslateMessage(lpMsg: *const MSG) -> BOOL;
    fn DispatchMessageW(lpMsg: *const MSG) -> isize;
    fn DestroyWindow(hWnd: HWND) -> BOOL;
    fn LoadIconW(hInstance: HANDLE, lpIconName: *const u16) -> HANDLE;
    fn LoadImageW(
        hInst: HANDLE,
        name: *const u16,
        r#type: u32,
        cx: i32,
        cy: i32,
        fuLoad: u32,
    ) -> HANDLE;
    fn GetSystemMetrics(nIndex: i32) -> i32;
    fn CreatePopupMenu() -> HANDLE;
    fn AppendMenuW(hMenu: HANDLE, uFlags: u32, uIDNewItem: usize, lpNewItem: *const u16) -> BOOL;
    fn TrackPopupMenu(
        hMenu: HANDLE,
        uFlags: u32,
        x: i32,
        y: i32,
        nReserved: i32,
        hWnd: HWND,
        prcRect: *const c_void,
    ) -> BOOL;
    fn DestroyMenu(hMenu: HANDLE) -> BOOL;
    fn GetCursorPos(lpPoint: *mut POINT) -> BOOL;
    fn SetForegroundWindow(hWnd: HWND) -> BOOL;
    fn MessageBoxW(hWnd: HWND, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn Shell_NotifyIconW(dwMessage: DWORD, lpData: *mut NOTIFYICONDATAW) -> BOOL;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> HANDLE;
}

unsafe fn load_app_icon(small: bool) -> HANDLE {
    let hmod = GetModuleHandleW(null());
    if !hmod.is_null() {
        let (cx, cy) = if small {
            (
                GetSystemMetrics(SM_CXSMICON).max(16),
                GetSystemMetrics(SM_CYSMICON).max(16),
            )
        } else {
            (
                GetSystemMetrics(SM_CXICON).max(32),
                GetSystemMetrics(SM_CYICON).max(32),
            )
        };
        let sized = LoadImageW(
            hmod,
            std::ptr::without_provenance::<u16>(1),
            IMAGE_ICON,
            cx,
            cy,
            LR_DEFAULTCOLOR | LR_SHARED,
        );
        if !sized.is_null() {
            return sized;
        }
        let icon = LoadIconW(hmod, std::ptr::without_provenance::<u16>(1));
        if !icon.is_null() {
            return icon;
        }
    }
    LoadIconW(null_mut(), IDI_APPLICATION)
}

pub struct TrayController {
    stop: Arc<AtomicBool>,
    tooltip: Arc<Mutex<String>>,
    pause_until: Arc<Mutex<f64>>,
    notify_enabled: Arc<AtomicBool>,
    notify_changed: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TrayController {
    pub fn start(stop: Arc<AtomicBool>, initial_notify_enabled: bool) -> Self {
        let tooltip = Arc::new(Mutex::new(format!("resmon {}: starting", crate::VERSION)));
        let pause_until = Arc::new(Mutex::new(0.0f64));
        let notify_enabled = Arc::new(AtomicBool::new(initial_notify_enabled));
        let notify_changed = Arc::new(AtomicBool::new(false));

        let stop_c = Arc::clone(&stop);
        let tip_c = Arc::clone(&tooltip);
        let pause_c = Arc::clone(&pause_until);
        let notify_c = Arc::clone(&notify_enabled);
        let changed_c = Arc::clone(&notify_changed);

        let handle = thread::Builder::new()
            .name("tray-ui".to_string())
            .spawn(move || {
                tray_thread_main(stop_c, tip_c, pause_c, notify_c, changed_c);
            })
            .ok();

        Self {
            stop,
            tooltip,
            pause_until,
            notify_enabled,
            notify_changed,
            handle,
        }
    }

    pub fn set_tooltip(&self, text: &str) {
        if let Ok(mut g) = self.tooltip.lock() {
            if *g == text {
                return;
            }
            *g = text.to_string();
        }
        wake_tray();
    }

    pub fn paused_until(&self) -> f64 {
        self.pause_until.lock().map(|g| *g).unwrap_or(0.0)
    }

    pub fn notifications_enabled(&self) -> bool {
        self.notify_enabled.load(Ordering::Relaxed)
    }

    pub fn set_notifications_enabled(&self, enabled: bool) {
        self.notify_enabled.store(enabled, Ordering::SeqCst);
        if !enabled {
            clear_pending_balloons();
        }
    }

    pub fn take_notify_changed(&self) -> bool {
        self.notify_changed.swap(false, Ordering::SeqCst)
    }

    pub fn close(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        wake_tray();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for TrayController {
    fn drop(&mut self) {
        self.close();
    }
}

struct TrayActionState {
    stop: Arc<AtomicBool>,
    pause_until: Arc<Mutex<f64>>,
    notify_enabled: Arc<AtomicBool>,
    notify_changed: Arc<AtomicBool>,
}

static TRAY_STATE: Mutex<Option<TrayActionState>> = Mutex::new(None);

/// Window of the tray thread, null without one.
static TRAY_WINDOW: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

/// Let the tray thread look for something new right away.
fn wake_tray() {
    let hwnd = TRAY_WINDOW.load(Ordering::SeqCst);
    if !hwnd.is_null() {
        unsafe { PostMessageW(hwnd, WM_NULL, 0, 0) };
    }
}

/// Id of the "TaskbarCreated" broadcast. Explorer sends it when it (re)starts, at which point
/// every tray icon is gone and has to be added again.
static TASKBAR_CREATED_MSG: AtomicU32 = AtomicU32::new(0);
static ICON_LOST: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    if msg != 0 && msg == TASKBAR_CREATED_MSG.load(Ordering::Relaxed) {
        ICON_LOST.store(true, Ordering::SeqCst);
        return 0;
    } else if msg == WM_TRAYICON {
        let event = (lparam as u32) & 0xFFFF;
        if event == WM_RBUTTONUP {
            show_context_menu(hwnd);
            return 0;
        } else if event == WM_LBUTTONDBLCLK {
            spawn_cli_window(&["top"]);
            return 0;
        }
    } else if msg == WM_COMMAND {
        handle_menu_command(wparam & 0xFFFF);
        return 0;
    } else if msg == WM_QUERYENDSESSION {
        return 1;
    } else if msg == WM_ENDSESSION {
        if wparam != 0 {
            if let Ok(guard) = TRAY_STATE.lock() {
                if let Some(ref st) = *guard {
                    st.stop.store(true, Ordering::SeqCst);
                }
            }
            // The process is ended once this returns.
            winapi::wait_for_shutdown(winapi::SHUTDOWN_WAIT);
        }
        return 0;
    } else if msg == WM_DESTROY {
        return 0;
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

unsafe fn show_context_menu(hwnd: HWND) {
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }
    let (enabled, pause_rem_min) = TRAY_STATE
        .lock()
        .ok()
        .and_then(|guard| {
            guard.as_ref().map(|st| {
                let en = st.notify_enabled.load(Ordering::Relaxed);
                let pu = st.pause_until.lock().map(|p| *p).unwrap_or(0.0);
                let rem = (pu - mono_now()).max(0.0);
                let min = if rem > 0.0 {
                    (rem / 60.0).ceil() as u64
                } else {
                    0
                };
                (en, min)
            })
        })
        .unwrap_or((true, 0));

    let add_item = |id: usize, flags: u32, label: &str| {
        let wide: Vec<u16> = format!("{}\0", label).encode_utf16().collect();
        let _ = AppendMenuW(menu, flags, id, wide.as_ptr());
    };
    add_item(CMD_OPEN_TOP, MF_STRING, "Live Dashboard (resmon top)");
    add_item(CMD_EXPLAIN_LATEST, MF_STRING, "Explain Latest Event");
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, null());
    add_item(
        CMD_TOGGLE_NOTIFY,
        MF_STRING | if enabled { MF_CHECKED } else { MF_UNCHECKED },
        "Notifications",
    );
    if !enabled {
        add_item(CMD_PAUSE_1H, MF_STRING | MF_GRAYED, "Pause Alerts (1 hour)");
    } else if pause_rem_min > 0 {
        add_item(
            CMD_PAUSE_1H,
            MF_STRING,
            &format!("Resume Alerts (paused {} min)", pause_rem_min),
        );
    } else {
        add_item(CMD_PAUSE_1H, MF_STRING, "Pause Alerts (1 hour)");
    }
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, null());
    if update::is_busy() {
        add_item(
            CMD_CHECK_UPDATE,
            MF_STRING | MF_GRAYED,
            "Checking for Updates...",
        );
    } else {
        add_item(CMD_CHECK_UPDATE, MF_STRING, "Check for Updates...");
    }
    add_item(
        CMD_AUTO_UPDATE,
        MF_STRING
            | if update::auto_enabled() {
                MF_CHECKED
            } else {
                MF_UNCHECKED
            },
        "Install Updates Automatically",
    );
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, null());
    add_item(CMD_EXIT, MF_STRING, "Stop Monitor");

    let mut pt = POINT { x: 0, y: 0 };
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        menu,
        TPM_BOTTOMALIGN | TPM_LEFTALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
        pt.x,
        pt.y,
        0,
        hwnd,
        null(),
    );
    let _ = DestroyMenu(menu);
    if cmd > 0 {
        handle_menu_command(cmd as usize);
    }
}

fn handle_menu_command(cmd: usize) {
    match cmd {
        CMD_OPEN_TOP => spawn_cli_window(&["top"]),
        CMD_EXPLAIN_LATEST => spawn_cli_window(&["explain", "--wait"]),
        CMD_TOGGLE_NOTIFY => {
            if let Ok(guard) = TRAY_STATE.lock() {
                if let Some(ref st) = *guard {
                    let next = !st.notify_enabled.load(Ordering::SeqCst);
                    st.notify_enabled.store(next, Ordering::SeqCst);
                    if let Ok(mut p) = st.pause_until.lock() {
                        *p = 0.0;
                    }
                    if !next {
                        clear_pending_balloons();
                    }
                    st.notify_changed.store(true, Ordering::SeqCst);
                }
            }
        }
        CMD_PAUSE_1H => {
            if let Ok(guard) = TRAY_STATE.lock() {
                if let Some(ref st) = *guard {
                    if !st.notify_enabled.load(Ordering::Relaxed) {
                        return;
                    }
                    if let Ok(mut p) = st.pause_until.lock() {
                        if *p > mono_now() {
                            *p = 0.0;
                        } else {
                            *p = mono_now() + 3600.0;
                            clear_pending_balloons();
                        }
                    }
                }
            }
        }
        CMD_CHECK_UPDATE => {
            let stop = TRAY_STATE
                .lock()
                .ok()
                .and_then(|guard| guard.as_ref().map(|st| Arc::clone(&st.stop)));
            if let Some(stop) = stop {
                let _ = thread::Builder::new()
                    .name("update".to_string())
                    .spawn(move || check_for_update(&stop));
            }
        }
        CMD_AUTO_UPDATE => update::toggle_auto(),
        CMD_EXIT => {
            if let Ok(guard) = TRAY_STATE.lock() {
                if let Some(ref st) = *guard {
                    st.stop.store(true, Ordering::SeqCst);
                }
            }
        }
        _ => {}
    }
}

fn message_box(text: &str, style: u32) -> i32 {
    let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let title: Vec<u16> = "resmon\0".encode_utf16().collect();
    unsafe {
        MessageBoxW(
            null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            style | MB_SETFOREGROUND,
        )
    }
}

/// "Check for Updates..." in the tray menu: look, ask, install, restart.
fn check_for_update(stop: &AtomicBool) {
    let Some(_busy) = update::Busy::start() else {
        return;
    };
    let release = match update::latest_release() {
        Ok(r) => r,
        Err(e) => {
            message_box(
                &format!("Could not check for updates: {}.", e),
                MB_ICONERROR,
            );
            return;
        }
    };
    if !release.is_newer() {
        message_box(
            &format!("resmon {} is up to date.", crate::VERSION),
            MB_ICONINFORMATION,
        );
        return;
    }
    let question = format!(
        "Version {} is available. You have {}.\n\n{}\n\nInstall it now? The monitor restarts and keeps its data and settings.",
        release.version,
        crate::VERSION,
        release.summary
    );
    if message_box(&question, MB_YESNO | MB_ICONQUESTION) != IDYES {
        return;
    }
    show_balloon_notification(
        "resmon",
        &format!(
            "Downloading version {}. The monitor restarts when it is ready.",
            release.version
        ),
        "info",
    );
    match update::program_dir().and_then(|dir| update::install(&release, &dir)) {
        Ok(()) => update::request_restart(stop, true),
        Err(e) => {
            message_box(
                &format!(
                    "Version {} was not installed: {}.\n\nNothing was changed. You can also download it from {}",
                    release.version, e, release.page
                ),
                MB_ICONERROR,
            );
        }
    }
}

fn resolve_cli_exe() -> Option<std::path::PathBuf> {
    let cur = std::env::current_exe().ok()?;
    let cli = cur.with_file_name("resmon.exe");
    if cli.exists() {
        Some(cli)
    } else {
        Some(cur)
    }
}

/// The `--config` this monitor was started with.
static CONFIG_ARG: OnceLock<PathBuf> = OnceLock::new();

/// Have the windows opened from the menu use this configuration too.
pub fn use_config(path: &Path) {
    let _ = CONFIG_ARG.set(path.to_path_buf());
}

fn spawn_cli_window(args: &[&str]) {
    let Some(exe) = resolve_cli_exe() else {
        return;
    };
    let mut all: Vec<&OsStr> = Vec::new();
    if let Some(config) = CONFIG_ARG.get() {
        all.extend([OsStr::new("--config"), config.as_os_str()]);
    }
    all.extend(args.iter().map(OsStr::new));
    if let Err(e) = winapi::start_in_own_window(&exe, &all, true) {
        show_balloon_notification(
            "resmon",
            &format!("The window could not be opened: {}", e),
            "warning",
        );
    }
}

struct TrayBalloon {
    title: String,
    body: String,
    severity: String,
}

static TRAY_ACTIVE: AtomicBool = AtomicBool::new(false);
static PENDING_BALLOONS: Mutex<VecDeque<TrayBalloon>> = Mutex::new(VecDeque::new());

fn clear_pending_balloons() {
    if let Ok(mut q) = PENDING_BALLOONS.lock() {
        q.clear();
    }
}

/// Show a Windows notification through the tray icon, or a short-lived one without a tray.
pub fn show_balloon_notification(title: &str, body: &str, severity: &str) {
    if TRAY_ACTIVE.load(Ordering::Relaxed) {
        if let Ok(mut q) = PENDING_BALLOONS.lock() {
            if q.len() < 16 {
                q.push_back(TrayBalloon {
                    title: title.to_string(),
                    body: body.to_string(),
                    severity: severity.to_string(),
                });
                drop(q);
                wake_tray();
                return;
            }
        }
    }
    let t = title.to_string();
    let b = body.to_string();
    let s = severity.to_string();
    let _ = thread::Builder::new()
        .name("win32-notify".to_string())
        .spawn(move || unsafe {
            let cls_name: Vec<u16> = "ResmonEphemeralNotifyCls\0".encode_utf16().collect();
            let wc = WNDCLASSEXW {
                cbSize: size_of::<WNDCLASSEXW>() as u32,
                style: 0,
                lpfnWndProc: DefWindowProcW,
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: GetModuleHandleW(null()),
                hIcon: load_app_icon(false),
                hCursor: null_mut(),
                hbrBackground: null_mut(),
                lpszMenuName: null(),
                lpszClassName: cls_name.as_ptr(),
                hIconSm: load_app_icon(true),
            };
            let _ = RegisterClassExW(&wc);
            let hwnd = CreateWindowExW(
                0,
                cls_name.as_ptr(),
                cls_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            if hwnd.is_null() {
                return;
            }
            let mut nid: NOTIFYICONDATAW = zeroed();
            nid.cbSize = size_of::<NOTIFYICONDATAW>() as DWORD;
            nid.hWnd = hwnd;
            nid.uID = 2;
            nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO;
            nid.hIcon = load_app_icon(true);
            fill_wide(&mut nid.szTip, "resmon");
            apply_balloon_fields(&mut nid, &t, &b, &s);
            let _ = Shell_NotifyIconW(NIM_ADD, &mut nid);
            thread::sleep(std::time::Duration::from_secs(6));
            let _ = Shell_NotifyIconW(NIM_DELETE, &mut nid);
            let _ = DestroyWindow(hwnd);
        });
}

fn fill_wide<const N: usize>(buf: &mut [u16; N], text: &str) {
    buf.fill(0);
    if N <= 1 {
        return;
    }
    let mut len = 0usize;
    for ch in text.chars() {
        let needed = ch.len_utf16();
        if len + needed >= N {
            break;
        }
        let mut tmp = [0u16; 2];
        let encoded = ch.encode_utf16(&mut tmp);
        for &u in &*encoded {
            buf[len] = u;
            len += 1;
        }
    }
}

fn apply_balloon_fields(nid: &mut NOTIFYICONDATAW, title: &str, body: &str, severity: &str) {
    fill_wide(&mut nid.szInfoTitle, title);
    fill_wide(&mut nid.szInfo, body);
    nid.dwInfoFlags = match severity {
        "critical" => NIIF_ERROR,
        "warning" => NIIF_WARNING,
        _ => NIIF_INFO,
    };
}

fn tray_thread_main(
    stop: Arc<AtomicBool>,
    tooltip: Arc<Mutex<String>>,
    pause_until: Arc<Mutex<f64>>,
    notify_enabled: Arc<AtomicBool>,
    notify_changed: Arc<AtomicBool>,
) {
    if let Ok(mut guard) = TRAY_STATE.lock() {
        *guard = Some(TrayActionState {
            stop: Arc::clone(&stop),
            pause_until,
            notify_enabled,
            notify_changed,
        });
    }

    unsafe {
        let created: Vec<u16> = "TaskbarCreated\0".encode_utf16().collect();
        TASKBAR_CREATED_MSG.store(RegisterWindowMessageW(created.as_ptr()), Ordering::SeqCst);

        let cls_name: Vec<u16> = "ResmonTrayWndClass\0".encode_utf16().collect();
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: tray_wnd_proc,
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: GetModuleHandleW(null()),
            hIcon: load_app_icon(false),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: cls_name.as_ptr(),
            hIconSm: load_app_icon(true),
        };
        let _ = RegisterClassExW(&wc);

        let hwnd = CreateWindowExW(
            0,
            cls_name.as_ptr(),
            cls_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
        );
        if hwnd.is_null() {
            return;
        }
        TRAY_WINDOW.store(hwnd, Ordering::SeqCst);

        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as DWORD;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAYICON;
        nid.hIcon = load_app_icon(true);
        fill_wide(&mut nid.szTip, "resmon");
        // At logon the taskbar may not exist yet: keep trying until the icon is in place.
        let mut icon_added = Shell_NotifyIconW(NIM_ADD, &mut nid) != 0;
        let mut next_add = mono_now() + ICON_RETRY_SEC;
        TRAY_ACTIVE.store(true, Ordering::SeqCst);

        let mut last_tip = String::new();
        let mut msg: MSG = zeroed();
        let wait = |ms: DWORD| {
            MsgWaitForMultipleObjectsEx(0, null(), ms, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        };

        while !stop.load(Ordering::SeqCst) {
            while PeekMessageW(&mut msg, null_mut(), 0, 0, 1) != 0 {
                let _ = TranslateMessage(&msg);
                let _ = DispatchMessageW(&msg);
            }
            if ICON_LOST.swap(false, Ordering::SeqCst) {
                // The broadcast also follows a change of display scaling, where the icon still
                // exists and adding it a second time would fail.
                let _ = Shell_NotifyIconW(NIM_DELETE, &mut nid);
                icon_added = false;
                next_add = 0.0;
            }
            if !icon_added {
                if mono_now() >= next_add {
                    icon_added = Shell_NotifyIconW(NIM_ADD, &mut nid) != 0;
                    next_add = mono_now() + ICON_RETRY_SEC;
                }
                if !icon_added {
                    wait(IDLE_WAIT_MS);
                    continue;
                }
            }
            let mut wait_ms = IDLE_WAIT_MS;
            if let Ok(mut q) = PENDING_BALLOONS.lock() {
                if let Some(balloon) = q.pop_front() {
                    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_INFO;
                    apply_balloon_fields(
                        &mut nid,
                        &balloon.title,
                        &balloon.body,
                        &balloon.severity,
                    );
                    let _ = Shell_NotifyIconW(NIM_MODIFY, &mut nid);
                    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                }
                if !q.is_empty() {
                    wait_ms = BALLOON_WAIT_MS;
                }
            }
            if let Ok(g) = tooltip.lock() {
                if *g != last_tip {
                    last_tip = g.clone();
                    fill_wide(&mut nid.szTip, &last_tip);
                    let _ = Shell_NotifyIconW(NIM_MODIFY, &mut nid);
                }
            }
            wait(wait_ms);
        }

        TRAY_ACTIVE.store(false, Ordering::SeqCst);
        TRAY_WINDOW.store(null_mut(), Ordering::SeqCst);
        let _ = Shell_NotifyIconW(NIM_DELETE, &mut nid);
        let _ = DestroyWindow(hwnd);
    }
}
