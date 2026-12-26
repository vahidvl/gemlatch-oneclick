//! Setup pipeline: verified GemLatch download → Tailscale → hardened
//! gateway on 127.0.0.1 → Funnel → clipboard URL → Gemini.
//! Emits `onelatch://stage` {key,state} and `onelatch://toast`
//! {text,kind} events for the guided UI. The full URL is kept in
//! memory only — never logged, never written to disk.

use onelatch_core::*;
use serde::Serialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter};

#[derive(Default)]
pub struct Inner {
    pub url: Option<String>,
    pub folder: Option<String>,
    gateway: Option<Child>,
}
pub type Shared = Arc<Mutex<Inner>>;

#[derive(Serialize, Clone)]
struct Stage {
    key: &'static str,
    state: &'static str, // active | done | error
}

#[derive(Serialize, Clone)]
struct Toast {
    text: String,
    kind: &'static str, // success | notice | error
}

fn stage(app: &AppHandle, key: &'static str, state: &'static str) {
    let _ = app.emit("onelatch://stage", Stage { key, state });
}

fn toast(app: &AppHandle, text: impl Into<String>, kind: &'static str) {
    let _ = app.emit("onelatch://toast", Toast { text: text.into(), kind });
}

fn home() -> PathBuf {
    std::env::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

fn run_cmd(args: &[String]) -> (bool, String) {
    match Command::new(&args[0]).args(&args[1..]).output() {
        Ok(out) => (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        ),
        Err(e) => (false, e.to_string()),
    }
}

fn tailscale_bin() -> String {
    // Windows installer does not always add tailscale to PATH.
    for cand in [
        r"C:\Program Files\Tailscale\tailscale.exe",
        r"C:\Program Files (x86)\Tailscale\tailscale.exe",
        "/usr/bin/tailscale",
        "/usr/local/bin/tailscale",
        "/opt/homebrew/bin/tailscale",
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    ] {
        if Path::new(cand).exists() {
            return cand.to_string();
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let cand = format!(r"{local}\Programs\Tailscale\tailscale.exe");
        if Path::new(&cand).exists() {
            return cand;
        }
    }
    "tailscale".to_string()
}

fn log_line(dir: &Path, msg: &str) {
    use std::io::Write;
    // Secret-free by construction, and redacted again here so a key
    // can never reach disk even if a caller passes raw tool output.
    let msg = redact_secrets(msg);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("gemichain.log")) {
        let _ = writeln!(f, "{msg}");
    }
}

/// Lock the persistent key file down to the current user. The file is
/// created by the gateway with default (inherited) permissions; on a
/// shared PC another local account could read it and reuse the private
/// link. Best-effort: a failure is logged (boolean only, never the key
/// or its contents) and never blocks Connect.
fn restrict_key_file(dir: &Path, key_file: &Path) {
    if !key_file.exists() {
        return;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let domain = std::env::var("USERDOMAIN").unwrap_or_default();
        let user = std::env::var("USERNAME").unwrap_or_default();
        let ok = icacls_restrict_args(key_file, &domain, &user)
            .map(|args| {
                Command::new("icacls")
                    .args(&args)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(0x08000000)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        log_line(dir, &format!("key_file_acl_restricted={ok}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ok = std::fs::set_permissions(key_file, std::fs::Permissions::from_mode(0o600))
            .is_ok();
        log_line(dir, &format!("key_file_acl_restricted={ok}"));
    }
}

fn tailscale_present() -> bool {
    Command::new(tailscale_bin())
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn tailscale_status() -> String {
    run_cmd(&[tailscale_bin(), "status".into(), "--json".into()]).1
}

fn tailscale_logged_in() -> bool {
    parse_backend_state(&tailscale_status()).as_deref() == Some("Running")
}

async fn download_gemlatch(app_dir: &Path, plat: &Platform) -> Result<PathBuf, String> {
    std::fs::create_dir_all(app_dir).map_err(|e| e.to_string())?;
    // Fast path: a verified gateway checked recently is reused, so
    // Connect does not re-download GemLatch every time.
    let exe_cached = app_dir.join(plat.binary_name);
    let stamp = app_dir.join("gemlatch.checked");
    if exe_cached.exists() {
        if let Ok(meta) = std::fs::metadata(&stamp) {
            if let Ok(age) = meta.modified().and_then(|t| t.elapsed().map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, "clock"))) {
                // Freshness is not trust: the cached binary must still
                // match the hash recorded at verified-download time.
                let trusted = std::fs::read_to_string(&stamp)
                    .ok()
                    .zip(std::fs::read(&exe_cached).ok())
                    .map(|(text, bytes)| cache_is_trusted(&text, &bytes))
                    .unwrap_or(false);
                if age.as_secs() < 6 * 3600 && trusted {
                    return Ok(exe_cached);
                }
            }
        }
    }
    let client = reqwest::Client::builder()
        .user_agent("onelatch")
        .build()
        .map_err(|e| e.to_string())?;
    let release: serde_json::Value = client
        .get(GEMLATCH_RELEASES_API)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    let assets: Vec<(String, String)> = release["assets"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    Some((
                        x["name"].as_str()?.to_string(),
                        x["browser_download_url"].as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let names: Vec<String> = assets.iter().map(|a| a.0.clone()).collect();
    let archive_name = pick_asset(&names, plat)
        .ok_or("official release archive for this platform not found")?;
    let sums_name = names
        .iter()
        .find(|n| n.contains("SHA256SUMS"))
        .ok_or("SHA256SUMS.txt not found in release")?
        .clone();
    let url_of = |name: &str| {
        assets
            .iter()
            .find(|a| a.0 == name)
            .map(|a| a.1.clone())
            .unwrap()
    };
    for name in [&archive_name, &sums_name] {
        if !is_official_download_url(&url_of(name)) {
            return Err("release asset URL is not an official GemLatch download".into());
        }
    }
    // Size caps are checked from Content-Length before the body is
    // buffered, so an oversized response cannot exhaust memory first.
    let archive_resp = client
        .get(url_of(&archive_name))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if archive_resp.content_length().map(|n| n > 200 * 1024 * 1024).unwrap_or(false) {
        return Err("release archive is implausibly large — refusing it".into());
    }
    let blob = archive_resp.bytes().await.map_err(|e| e.to_string())?;
    let sums_resp = client
        .get(url_of(&sums_name))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if sums_resp.content_length().map(|n| n > 1024 * 1024).unwrap_or(false) {
        return Err("SHA256SUMS.txt is implausibly large — refusing it".into());
    }
    let sums_text = sums_resp.text().await.map_err(|e| e.to_string())?;
    if blob.len() > 200 * 1024 * 1024 || sums_text.len() > 1024 * 1024 {
        return Err("release download is implausibly large — refusing it".into());
    }
    let sums = parse_sha256sums(&sums_text);
    let expected = sums
        .get(&archive_name)
        .ok_or("archive not listed in SHA256SUMS.txt")?;
    if !verify_sha256(&blob, expected) {
        return Err("SHA256 verification FAILED — refusing to run an unverified binary".into());
    }
    let exe = app_dir.join(plat.binary_name);
    extract_binary(&blob, &archive_name, plat.binary_name, &exe)?;
    // Record the extracted binary's hash so the cache fast path can
    // re-verify it instead of trusting a fresh timestamp alone.
    if let Ok(exe_bytes) = std::fs::read(&exe) {
        let _ = std::fs::write(
            app_dir.join("gemlatch.checked"),
            cache_stamp(release["tag_name"].as_str().unwrap_or(""), &exe_bytes),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755));
    }
    Ok(exe)
}

/// Decompressed gateway binaries are tens of MB; anything far larger
/// inside a (hash-verified but still untrusted-size) archive is refused
/// before it is buffered, so a zip/tar bomb cannot exhaust memory/disk.
const MAX_BINARY_BYTES: u64 = 500 * 1024 * 1024;

fn install_extracted(data: &[u8], dest: &Path) -> Result<(), String> {
    let tmp = dest.with_extension("new");
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    // A failed replace must be loud: silently keeping the old binary
    // would run a stale gateway while the cache stamp claims the new
    // release. (On Windows this usually means the old gateway is
    // still running and locking the file.)
    std::fs::rename(&tmp, dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("could not replace the gateway binary ({e}) — close any running gateway and press Connect again")
    })
}

fn extract_binary(blob: &[u8], archive: &str, binary: &str, dest: &Path) -> Result<(), String> {
    if archive.to_lowercase().ends_with(".zip") {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(blob.to_vec()))
            .map_err(|e| e.to_string())?;
        for i in 0..zip.len() {
            let mut entry = zip.by_index(i).map_err(|e| e.to_string())?;
            if Path::new(entry.name()).file_name().map(|n| n == binary).unwrap_or(false) {
                if entry.size() > MAX_BINARY_BYTES {
                    return Err("gateway binary inside archive is implausibly large — refusing it".into());
                }
                let mut data = Vec::new();
                entry.read_to_end(&mut data).map_err(|e| e.to_string())?;
                if data.len() as u64 > MAX_BINARY_BYTES {
                    return Err("gateway binary inside archive is implausibly large — refusing it".into());
                }
                return install_extracted(&data, dest);
            }
        }
    } else {
        let gz = flate2::read::GzDecoder::new(blob);
        let mut tar = tar::Archive::new(gz);
        for entry in tar.entries().map_err(|e| e.to_string())? {
            let mut entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path().map_err(|e| e.to_string())?.into_owned();
            if path.file_name().map(|n| n == binary).unwrap_or(false) {
                if entry.header().size().unwrap_or(0) > MAX_BINARY_BYTES {
                    return Err("gateway binary inside archive is implausibly large — refusing it".into());
                }
                let mut data = Vec::new();
                entry.read_to_end(&mut data).map_err(|e| e.to_string())?;
                if data.len() as u64 > MAX_BINARY_BYTES {
                    return Err("gateway binary inside archive is implausibly large — refusing it".into());
                }
                return install_extracted(&data, dest);
            }
        }
    }
    Err(format!("{binary} not found inside {archive}"))
}

pub async fn run(app: AppHandle, shared: Shared, folder: String, read_only: bool) -> Result<(), String> {
    let plat = current_platform();
    let dir = app_dir(&home(), &plat);
    let runtime = dir.join("runtime");
    std::fs::create_dir_all(&runtime).map_err(|e| e.to_string())?;
    {
        let mut inner = shared.lock().unwrap();
        inner.folder = Some(folder.clone());
    }

    // 1 · verified download
    stage(&app, "download", "active");
    let exe = download_gemlatch(&dir, &plat).await.map_err(|e| {
        stage(&app, "download", "error");
        toast(&app, e.clone(), "error");
        e
    })?;
    stage(&app, "download", "done");

    // 2 · Tailscale (install if we can; sign-in is the user's click)
    stage(&app, "tailscale", "active");
    if !tailscale_present() {
        match &plat.tailscale_install {
            Some(cmd) => {
                run_cmd(cmd);
                if !tailscale_present() {
                    toast(&app, plat.tailscale_instruction, "error");
                    return Err(plat.tailscale_instruction.into());
                }
            }
            None => {
                toast(&app, plat.tailscale_instruction, "error");
                return Err(plat.tailscale_instruction.into());
            }
        }
    }
    log_line(&dir, &format!(
        "tailscale present={} backend_state={}",
        tailscale_present(),
        parse_backend_state(&tailscale_status()).unwrap_or_else(|| "unknown".into())));
    if !tailscale_logged_in() {
        // `up` reconnects a stopped client and opens the browser only
        // when sign-in is actually needed.
        // Returning users: `tailscale up` reconnects in the background,
        // no window. Only if the backend is stuck (NoState after a
        // restart) do we start the GUI, and first-time users (no account
        // yet) get the sign-up page opened for them.
        {
            let mut cmd = Command::new(tailscale_bin());
            cmd.arg("up").stdout(Stdio::null()).stderr(Stdio::null());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
            }
            let _ = cmd.spawn();
        }
        std::thread::sleep(std::time::Duration::from_secs(4));
        if !tailscale_logged_in() {
            let status = tailscale_status();
            if status.contains("NeedsLogin") || status.contains("NoState") {
                let bin = tailscale_bin();
                if let Some(dir) = Path::new(&bin).parent() {
                    let gui = dir.join("tailscale-ipn.exe");
                    if gui.exists() {
                        // Start it hidden: returning users should never
                        // see the Tailscale window on their monitor.
                        #[cfg(windows)]
                        {
                            use std::os::windows::process::CommandExt;
                            let _ = Command::new("powershell")
                                .args(["-NoProfile", "-Command",
                                    &format!("Start-Process -WindowStyle Hidden '{}'", gui.display())])
                                .stdout(Stdio::null()).stderr(Stdio::null())
                                .creation_flags(0x08000000)
                                .spawn();
                        }
                        #[cfg(not(windows))]
                        { let _ = Command::new(gui).spawn(); }
                    }
                }
                if status.contains("NeedsLogin") {
                    let _ = tauri_plugin_opener::open_url(
                        "https://login.tailscale.com/start", None::<&str>);
                }
            }
        }
        toast(&app, "Sign in to Tailscale in your browser", "notice");
        for _ in 0..120 {
            tokio_sleep(2000).await;
            if tailscale_logged_in() {
                break;
            }
        }
        if !tailscale_logged_in() {
            return Err("Tailscale sign-in did not finish".into());
        }
    }
    // Login done: close the Tailscale window, keep only its tray icon.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-Command",
                "Get-Process tailscale-ipn -ErrorAction SilentlyContinue | ForEach-Object { $_.CloseMainWindow() | Out-Null }"])
            .stdout(Stdio::null()).stderr(Stdio::null())
            .creation_flags(0x08000000)
            .spawn();
    }
    stage(&app, "tailscale", "done");

    // 3 · hardened gateway, loopback only
    stage(&app, "gateway", "active");
    let allowlist = dir.join("allowlist.toml");
    std::fs::write(&allowlist, hardened_allowlist(if read_only { Some(&[]) } else { None })).map_err(|e| e.to_string())?;
    let key_file = dir.join("secret.key"); // persistent: stable link across runs
    let old_key = runtime.join("secret.key");
    if !key_file.exists() && old_key.exists() {
        let _ = std::fs::copy(&old_key, &key_file);
    }
    // Returning users: tighten the existing key file before the gateway
    // (running as this same user) opens it.
    restrict_key_file(&dir, &key_file);
    if let Some(mut old) = shared.lock().unwrap().gateway.take() {
        let _ = old.kill();
    }
    // A gateway from an earlier GemiChain run may still hold the port;
    // stop it so Connect never fails with "port already in use".
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Kill only the process listening on our port, and only if it
        // really is a GemLatch gateway: `taskkill /IM` would also kill
        // unrelated GemLatch instances (e.g. a manual run on another
        // folder/port), and an unrelated app holding the port must be
        // reported, not killed.
        if let Some(name) = exe.file_name().and_then(|n| n.to_str()) {
            let netstat = Command::new("netstat")
                .args(["-ano", "-p", "TCP"])
                .creation_flags(0x08000000)
                .output();
            if let Ok(out) = netstat {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut killed = false;
                for pid in parse_netstat_listening_pids(&text, DEFAULT_PORT) {
                    let listing = Command::new("tasklist")
                        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
                        .creation_flags(0x08000000)
                        .output();
                    let is_gateway = listing
                        .map(|o| String::from_utf8_lossy(&o.stdout)
                            .to_lowercase()
                            .contains(&name.to_lowercase()))
                        .unwrap_or(false);
                    if is_gateway {
                        let _ = Command::new("taskkill")
                            .args(["/PID", &pid.to_string(), "/F"])
                            .stdout(Stdio::null()).stderr(Stdio::null())
                            .creation_flags(0x08000000)
                            .status();
                        killed = true;
                    }
                }
                if killed {
                    std::thread::sleep(std::time::Duration::from_millis(600));
                }
            }
        }
    }
    let args = gateway_args(&exe, Path::new(&folder), &allowlist, &key_file, DEFAULT_PORT);
    let mut cmd = Command::new(&args[0]);
    cmd.args(&args[1..]).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let mut child = cmd.spawn()
        .map_err(|e| e.to_string())?;
    // A gateway that exits at once (port busy, bad config) must not be
    // reported as connected with a stale key file.
    std::thread::sleep(std::time::Duration::from_millis(1500));
    if let Ok(Some(status)) = child.try_wait() {
        stage(&app, "gateway", "error");
        let msg = format!(
            "gateway exited immediately ({status}) — is port {DEFAULT_PORT} already in use?");
        toast(&app, msg.clone(), "error");
        return Err(msg);
    }
    shared.lock().unwrap().gateway = Some(child);
    stage(&app, "gateway", "done");

    // 4 · Funnel (first time: open the approval page, user clicks Approve)
    stage(&app, "funnel", "active");
    let mut fargs = funnel_args(DEFAULT_PORT); fargs[0] = tailscale_bin();
    let mut fcmd = Command::new(&fargs[0]);
    fcmd.args(&fargs[1..]).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        fcmd.creation_flags(0x08000000);
    }
    let out = match fcmd.spawn() {
        Ok(mut child) => {
            for _ in 0..10 {
                if child.try_wait().ok().flatten().is_some() { break; }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
                "funnel command timed out, polling status".to_string()
            } else {
                match child.wait_with_output() {
                    Ok(o) => format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
                    Err(e) => e.to_string(),
                }
            }
        }
        Err(e) => e.to_string(),
    };
    log_line(&dir, &format!(
        "funnel host_found={} enable_url_found={}",
        parse_funnel_host(&out).is_some(),
        parse_enable_url(&out).is_some()));
    let mut host = parse_funnel_host(&out);
    if host.is_none() {
        if let Some(url) = parse_enable_url(&out) {
            let _ = tauri_plugin_opener::open_url(url, None::<&str>);
            toast(&app, "Approve Funnel in your browser", "notice");
        }
        for _ in 0..60 {
            tokio_sleep(2000).await;
            let (_, status) = run_cmd(&[
                tailscale_bin(), "funnel".into(), "status".into()]);
            host = parse_funnel_host(&status);
            if host.is_some() {
                break;
            }
        }
    }
    let host = host.ok_or("Funnel did not come up")?;
    stage(&app, "funnel", "done");

    // 5 · URL to clipboard (masked in UI), Gemini opened for the paste
    let mut key = String::new();
    for _ in 0..20 {
        if let Ok(k) = std::fs::read_to_string(&key_file) {
            if !k.trim().is_empty() { key = k; break; }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    if key.trim().is_empty() {
        return Err("gateway did not create its key — try Connect again".into());
    }
    // First run: the gateway has just created the key file with
    // inherited permissions — lock it to this user now.
    restrict_key_file(&dir, &key_file);
    let key = key
        .trim()
        .to_string();
    let url = build_mcp_url(&host, &key)?;
    {
        use tauri_plugin_clipboard_manager::ClipboardExt;
        app.clipboard()
            .write_text(url.clone())
            .map_err(|e| e.to_string())?;
    }
    shared.lock().unwrap().url = Some(url);
    stage(&app, "gemini", "active");
    let _ = app.emit("onelatch://pick-browser", ());
    toast(&app, "✓ Connected — link copied, paste it into Gemini", "success");
    update_tray_tooltip(&app, &folder);
    Ok(())
}

fn update_tray_tooltip(app: &AppHandle, folder: &str) {
    if let Some(tray) = app.tray_by_id("gemichain-tray") {
        let name = Path::new(folder)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| folder.to_string());
        let _ = tray.set_tooltip(Some(format!(
            "GemiChain — connected · Safe mode\nFolder: {name}")));
    }
}

pub fn stop(shared: &Shared) {
    run_cmd(&[
        tailscale_bin(), "funnel".into(),
        "--https=443".into(), "off".into(),
    ]);
    let mut inner = shared.lock().unwrap();
    if let Some(mut child) = inner.gateway.take() {
        let _ = child.kill();
    }
    inner.url = None;
}

async fn tokio_sleep(ms: u64) {
    // Avoid a tokio dependency: Tauri runs commands on its async runtime;
    // a short blocking sleep on a worker is acceptable here because the
    // polling loops above are the only await points.
    std::thread::sleep(std::time::Duration::from_millis(ms));
}

use tauri::Manager as _;

/// Doctor: plain-language health checks. Never includes the key or full URL.
pub fn doctor(shared: &Shared) -> Vec<(String, bool, String)> {
    let mut out = Vec::new();
    let plat = current_platform();
    let dir = app_dir(&home(), &plat);
    let gw = dir.join(plat.binary_name);
    out.push(("Gateway downloaded".into(), gw.exists(),
        if gw.exists() { "GemLatch is on this computer".into() }
        else { "Press Connect and GemiChain will download it".into() }));
    let port_open = std::net::TcpStream::connect_timeout(
        &"127.0.0.1:3006".parse().unwrap(), std::time::Duration::from_millis(400)).is_ok();
    out.push(("Gateway running".into(), port_open,
        if port_open { "Listening on this computer only".into() }
        else { "Not running — press Connect".into() }));
    let ts = tailscale_bin();
    let (_, status) = run_cmd(&[ts.clone(), "status".into(), "--json".into()]);
    // Same tolerant parser as the connect path — a fixed-string match
    // here once read a stopped client as connected.
    let running = parse_backend_state(&status).as_deref() == Some("Running");
    out.push(("Tailscale connected".into(), running,
        if running { "Signed in and online".into() }
        else { "Open Tailscale and sign in, then press Connect".into() }));
    let (_, funnel) = run_cmd(&[ts, "funnel".into(), "status".into()]);
    let funnel_on = funnel.contains("443") && funnel.contains("3006");
    out.push(("Private link online".into(), funnel_on,
        if funnel_on { "Gemini can reach your folder through the link".into() }
        else { "The link is off — press Connect to turn it on".into() }));
    let inner = shared.lock().unwrap();
    let has_url = inner.url.is_some();
    out.push(("Link ready to paste".into(), has_url,
        if has_url { "Use Copy again, then paste in Gemini".into() }
        else { "Connect first, then the link is copied for you".into() }));
    out
}

/// Key rotation: delete the persistent key so the next Connect creates a
/// fresh private link and the old one stops working.
pub fn rotate_key(shared: &Shared) {
    stop(shared);
    let plat = current_platform();
    let dir = app_dir(&home(), &plat);
    let _ = std::fs::remove_file(dir.join("secret.key"));
    let _ = std::fs::remove_file(dir.join("runtime").join("secret.key"));
}
