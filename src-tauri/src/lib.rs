//! GemiChain Tauri shell: tray, window, commands.
//! Setup pipeline lives in `pipeline.rs`; pure logic in onelatch-core.

mod pipeline;

use tauri::{
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager, WindowEvent,
};
use tauri_plugin_autostart::ManagerExt as _;

#[tauri::command]
fn masked_url(state: tauri::State<'_, pipeline::Shared>) -> String {
    state
        .lock()
        .unwrap()
        .url
        .as_deref()
        .map(onelatch_core::mask_url)
        .unwrap_or_default()
}

#[tauri::command]
async fn start_setup(
    app: tauri::AppHandle,
    state: tauri::State<'_, pipeline::Shared>,
    folder: String,
    read_only: bool,
) -> Result<(), String> {
    pipeline::run(app, state.inner().clone(), folder, read_only).await
}

#[tauri::command]
fn copy_again(
    app: tauri::AppHandle,
    state: tauri::State<'_, pipeline::Shared>,
) -> Result<(), String> {
    use tauri_plugin_clipboard_manager::ClipboardExt;
    let url = state.lock().unwrap().url.clone();
    match url {
        Some(url) => app
            .clipboard()
            .write_text(url)
            .map_err(|e| e.to_string()),
        None => Err("not connected yet".into()),
    }
}

#[tauri::command]
fn open_gemini(browser: String, profile: Option<String>) -> Result<(), String> {
    let url = onelatch_core::GEMINI_DEVMODE_URL;
    let candidates: &[&str] = match browser.as_str() {
        "chrome" => &[r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                      r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"],
        "edge" => &[r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"],
        "firefox" => &[r"C:\Program Files\Mozilla Firefox\firefox.exe"],
        "brave" => &[r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"],
        _ => &[],
    };
    for exe in candidates {
        if std::path::Path::new(exe).exists() {
            let mut cmd = std::process::Command::new(exe);
            if browser == "chrome" {
                match &profile {
                    Some(dir) if !dir.is_empty() => { cmd.arg(format!("--profile-directory={dir}")); }
                    _ => { cmd.arg("--profile-picker"); }
                }
            }
            return cmd.arg(url).spawn().map(|_| ()).map_err(|e| e.to_string());
        }
    }
    tauri_plugin_opener::open_url(url, None::<&str>).map_err(|e| e.to_string())
}

fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = c.len();
        let v = ((c[0] as u32) << 16) | ((*c.get(1).unwrap_or(&0) as u32) << 8) | (*c.get(2).unwrap_or(&0) as u32);
        out.push(T[(v >> 18) as usize & 63] as char);
        out.push(T[(v >> 12) as usize & 63] as char);
        out.push(if n > 1 { T[(v >> 6) as usize & 63] as char } else { '=' });
        out.push(if n > 2 { T[v as usize & 63] as char } else { '=' });
    }
    out
}

#[tauri::command]
fn chrome_profiles() -> Vec<(String, String, String, String)> {
    // Read profile names from Chrome's Local State (name only, no data).
    let mut out = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let path = format!(r"{local}\Google\Chrome\User Data\Local State");
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(cache) = json["profile"]["info_cache"].as_object() {
                    for (dir, info) in cache {
                        let name = info["name"].as_str().unwrap_or(dir).to_string();
                        // Profile thumbnail, if Chrome saved one locally.
                        let mut avatar = String::new();
                        let pic = info["gaia_picture_file_name"].as_str().unwrap_or("");
                        let candidates = [
                            format!(r"{local}\Google\Chrome\User Data\{dir}\{pic}"),
                            format!(r"{local}\Google\Chrome\User Data\{dir}\Google Profile Picture.png"),
                        ];
                        for cand in candidates {
                            if let Ok(bytes) = std::fs::read(&cand) {
                                if bytes.len() < 300_000 {
                                    avatar = format!("data:image/png;base64,{}", b64(&bytes));
                                }
                                break;
                            }
                        }
                        let email = info["user_name"].as_str().unwrap_or("").to_string();
                        out.push((dir.clone(), name, avatar, email));
                    }
                }
            }
        }
    }
    if out.len() <= 1 {
        // Fallback: scan the User Data folder for profile directories.
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let base = format!(r"{local}\Google\Chrome\User Data");
            if let Ok(entries) = std::fs::read_dir(&base) {
                for e in entries.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if name == "Default" || name.starts_with("Profile ") {
                        if !out.iter().any(|(d, _, _, _)| d == &name) {
                            out.push((name.clone(), name, String::new(), String::new()));
                        }
                    }
                }
            }
        }
    }
    out.sort();
    out
}

#[tauri::command]
fn window_minimize(window: tauri::Window) {
    let _ = window.minimize();
}

#[tauri::command]
fn window_hide(window: tauri::Window) {
    // Close tucks GemiChain into the tray; Quit lives in the tray menu.
    let _ = window.hide();
}

#[tauri::command]
fn doctor(state: tauri::State<'_, pipeline::Shared>) -> Vec<(String, bool, String)> {
    pipeline::doctor(&state)
}

#[tauri::command]
async fn check_update() -> String {
    // Notify-only update check against the official GitHub releases.
    let current = env!("CARGO_PKG_VERSION");
    let client = reqwest::Client::new();
    let resp = client
        .get("https://api.github.com/repos/vahidvl/GemiChain/releases/latest")
        .header("User-Agent", "GemiChain")
        .send().await;
    if let Ok(resp) = resp {
        if let Ok(json) = resp.json::<serde_json::Value>().await {
            if let Some(tag) = json["tag_name"].as_str() {
                let latest = tag.trim_start_matches('v');
                if latest != current {
                    return format!("GemiChain v{latest} is available on GitHub");
                }
                return "You have the latest version".into();
            }
        }
    }
    "Could not check for updates".into()
}

#[tauri::command]
fn rotate_key(state: tauri::State<'_, pipeline::Shared>) {
    pipeline::rotate_key(&state);
}

#[tauri::command]
fn stop_gateway(state: tauri::State<'_, pipeline::Shared>) {
    pipeline::stop(&state);
}

pub fn run() {
    let shared = pipeline::Shared::default();
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--tray"]),
        ))
        .manage(shared)
        .invoke_handler(tauri::generate_handler![
            start_setup,
            copy_again,
            masked_url,
            open_gemini,
            chrome_profiles,
            stop_gateway,
            doctor,
            rotate_key,
            check_update,
            window_minimize,
            window_hide
        ])
        .setup(|app| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.set_size(tauri::LogicalSize::new(520.0, 920.0));
            }
            // ---- system tray: tooltip, menu, click-to-open ----
            let open = MenuItem::with_id(app, "open", "Open GemiChain", true, None::<&str>)?;
            let copy = MenuItem::with_id(app, "copy", "Copy private link", true, None::<&str>)?;
            let gemini = MenuItem::with_id(app, "gemini", "Open Gemini", true, None::<&str>)?;
            let restart = MenuItem::with_id(app, "restart", "Restart", true, None::<&str>)?;
            let stop = MenuItem::with_id(app, "stop", "Stop", true, None::<&str>)?;
            let autostart_on = app.autolaunch().is_enabled().unwrap_or(false);
            let autostart = CheckMenuItem::with_id(
                app, "autostart", "Run at startup", true, autostart_on, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[
                &open, &copy, &gemini, &restart, &stop,
                &PredefinedMenuItem::separator(app)?,
                &autostart,
                &PredefinedMenuItem::separator(app)?,
                &quit,
            ])?;
            let handle = app.handle().clone();
            TrayIconBuilder::with_id("gemichain-tray")
                .icon(app.default_window_icon().cloned().expect("window icon"))
                .tooltip("GemiChain — not connected yet")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "open" => show_main(app),
                    "copy" => {
                        let state = app.state::<pipeline::Shared>();
                        let _ = copy_again(app.clone(), state);
                    }
                    "gemini" => {
                        let _ = tauri_plugin_opener::open_url(
                            onelatch_core::GEMINI_DEVMODE_URL, None::<&str>);
                    }
                    "restart" => {
                        show_main(app);
                        let _ = app.emit("onelatch://restart", ());
                    }
                    "stop" => {
                        let state = app.state::<pipeline::Shared>();
                        pipeline::stop(&state);
                        let _ = app.emit("onelatch://stopped", ());
                    }
                    "autostart" => {
                        let launcher = app.autolaunch();
                        if launcher.is_enabled().unwrap_or(false) {
                            let _ = launcher.disable();
                        } else {
                            let _ = launcher.enable();
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main(tray.app_handle());
                    }
                })
                .build(app)?;
            let _ = handle;

            // Started from autostart: stay in the tray, no window popup.
            if std::env::args().any(|a| a == "--tray") {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window tucks GemiChain into the tray.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running GemiChain");
}

fn show_main(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.set_focus();
    }
}

use tauri::Emitter as _;
