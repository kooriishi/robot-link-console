//! Debugging tools (v0.9): live log streams, file transfer, saved commands, port forwarding,
//! clock sync, resource sampling, peripherals, processes and a small ROS 2 view.

use crate::model::Target;
use crate::ssh;
use crate::state::AppState;
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{LazyLock, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, State};
use uuid::Uuid;

static STREAMS: LazyLock<Mutex<HashMap<String, Child>>> = LazyLock::new(Default::default);
static FORWARDS: LazyLock<Mutex<Vec<Forward>>> = LazyLock::new(Default::default);

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamEvent {
    id: String,
    data: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamExit {
    id: String,
    message: Option<String>,
}

/// Background commands need the shared SSH connection (terminal login or RoboLink key).
fn prepare(state: &AppState, target: &Target) -> Result<(), String> {
    ssh::ensure_pinned(state, target)?;
    if target.key_login && state.identity_file.is_file() && !ssh::master_alive(state, target) {
        ssh::key_login(state, target);
    }
    Ok(())
}

fn ssh_command(state: &AppState, target: &Target) -> Command {
    let mut cmd = Command::new("ssh");
    cmd.args(ssh::ssh_args(state, target, false, true));
    cmd.arg(ssh::ssh_destination(target));
    cmd
}

/// A remote path the user typed: absolute, or relative to the home directory (`~/…`).
pub fn remote_path(path: &str) -> Result<String, String> {
    let path = path.trim();
    if path.is_empty() || path.len() > 1024 || path.contains(['\n', '\r', '\0']) {
        return Err("路径无效".into());
    }
    if path == "~" {
        return Ok("\"$HOME\"".into());
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return Ok(format!("\"$HOME\"/{}", ssh::shell_quote(rest)));
    }
    if !path.starts_with('/') {
        return Err("请填写绝对路径（以 / 开头）或 ~/ 开头的路径".into());
    }
    Ok(ssh::shell_quote(path))
}

fn valid_unit(unit: &str) -> bool {
    !unit.is_empty()
        && unit.len() <= 128
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'-' | b':'))
}

/// What the user typed in the journal box: a unit name, or a pasted command such as
/// `journalctl --user -u robot-voice.service`. Returns (user scope, unit).
fn parse_journal_arg(arg: &str, user: bool) -> Result<(bool, String), String> {
    let mut user = user;
    let mut unit = String::new();
    let mut tokens = arg.split_whitespace().peekable();
    while let Some(token) = tokens.next() {
        match token {
            "journalctl" | "sudo" | "-f" | "--follow" | "--no-pager" | "-e" | "-x" => {}
            "--user" => user = true,
            "--system" => user = false,
            "-u" | "--unit" => unit = tokens.next().unwrap_or_default().to_string(),
            "--user-unit" => {
                user = true;
                unit = tokens.next().unwrap_or_default().to_string();
            }
            "-n" | "--lines" | "-o" | "--output" | "-p" | "--priority" => {
                tokens.next();
            }
            t if t.starts_with("--unit=") => unit = t["--unit=".len()..].to_string(),
            t if t.starts_with("--user-unit=") => {
                user = true;
                unit = t["--user-unit=".len()..].to_string();
            }
            t if t.starts_with('-') => return Err(format!("不支持的 journalctl 参数：{t}")),
            t => unit = t.to_string(),
        }
    }
    if !unit.is_empty() && !valid_unit(&unit) {
        return Err("服务名无效".into());
    }
    Ok((user, unit))
}

/// User services (`systemctl --user`) log under `_SYSTEMD_USER_UNIT`. `--user-unit=` also matches
/// systemd's own start/stop lines but filters on the caller's UID, so under sudo the fields are
/// matched directly. Without a unit, `--user` reads the user's own journal.
fn journal_command(arg: &str, user: bool, lines: u32, sudo: bool) -> Result<String, String> {
    let (user, unit) = parse_journal_arg(arg, user)?;
    let base = format!("exec journalctl -f -n {lines} --no-pager -o short-iso");
    let q = ssh::shell_quote(&unit);
    Ok(match (user, unit.is_empty(), sudo) {
        (false, true, _) => base,
        (false, false, _) => format!("{base} -u {q}"),
        (true, true, _) => format!("{base} --user"),
        (true, false, false) => format!("{base} --user-unit={q}"),
        (true, false, true) => format!(
            "{base} _SYSTEMD_USER_UNIT={unit} + USER_UNIT={unit} + UNIT={unit}"
        ),
    })
}

fn emit_stream(app: &AppHandle, id: &str, data: &[u8]) {
    let _ = app.emit(
        "stream-data",
        StreamEvent {
            id: id.to_string(),
            data: String::from_utf8_lossy(data).to_string(),
        },
    );
}

/// Follows a log on the robot: `file` (tail -F), `journal` (journalctl -f, optional unit) or
/// `dmesg` (dmesg -w). Output arrives as `stream-data` events; `stream-exit` when it ends.
#[tauri::command(async)]
pub fn stream_start(
    app: AppHandle,
    state: State<'_, AppState>,
    target_id: String,
    kind: String,
    arg: String,
    lines: Option<u32>,
    sudo_password: Option<String>,
) -> Result<String, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    prepare(&state, &target)?;
    let lines = lines.unwrap_or(300).clamp(10, 5000);
    let command = match kind.as_str() {
        "file" => format!("exec tail -n {lines} -F -- {}", remote_path(&arg)?),
        "journal" | "journal-user" => {
            journal_command(&arg, kind == "journal-user", lines, sudo_password.is_some())?
        }
        "dmesg" => "exec dmesg -w -T".into(),
        _ => return Err("不支持的日志来源".into()),
    };
    let mut cmd = ssh_command(&state, &target);
    let password = sudo_password.filter(|p| !p.is_empty());
    if let Some(p) = &password {
        if p.len() > 512 || p.contains(['\n', '\r', '\0']) {
            return Err("sudo 密码无效".into());
        }
        cmd.arg(format!(
            "sudo -S -k -p '' sh -c {}",
            ssh::shell_quote(&command)
        ));
    } else {
        cmd.arg(format!("sh -c {}", ssh::shell_quote(&command)));
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("启动 SSH 失败：{e}"))?;
    if let (Some(p), Some(stdin)) = (&password, child.stdin.as_mut()) {
        let _ = stdin.write_all(format!("{p}\n").as_bytes());
    }
    let id = Uuid::new_v4().to_string();
    let mut stdout = child.stdout.take().ok_or("无法读取输出")?;
    let mut stderr = child.stderr.take().ok_or("无法读取输出")?;
    STREAMS
        .lock()
        .map_err(|_| "状态锁不可用")?
        .insert(id.clone(), child);
    let (app_out, id_out) = (app.clone(), id.clone());
    let reader = thread::spawn(move || {
        let mut buf = [0u8; 8192];
        let mut carry: Vec<u8> = Vec::new();
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 {
                break;
            }
            carry.extend_from_slice(&buf[..n]);
            // Only whole UTF-8 sequences go out, so Chinese text is never split.
            let cut = match std::str::from_utf8(&carry) {
                Ok(_) => carry.len(),
                Err(e) if e.error_len().is_none() => e.valid_up_to(),
                Err(_) => carry.len(),
            };
            if cut > 0 {
                emit_stream(&app_out, &id_out, &carry[..cut]);
                carry.drain(..cut);
            }
        }
        if !carry.is_empty() {
            emit_stream(&app_out, &id_out, &carry);
        }
    });
    let (app_err, id_err) = (app.clone(), id.clone());
    thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        let _ = reader.join();
        let child = STREAMS.lock().ok().and_then(|mut s| s.remove(&id_err));
        if let Some(mut child) = child {
            let _ = child.wait();
        }
        let text = text.trim();
        let message = if text.contains("incorrect password") || text.contains("Sorry, try again") {
            Some(format!("{}sudo 密码不正确", ssh::SUDO_MARK))
        } else if ssh::looks_like_permission_error(text) {
            Some(format!(
                "{}{}",
                ssh::SUDO_MARK,
                text.lines().last().unwrap_or(text)
            ))
        } else if text.is_empty() {
            None
        } else {
            Some(text.lines().rev().take(3).collect::<Vec<_>>().join(" / "))
        };
        let _ = app_err.emit(
            "stream-exit",
            StreamExit {
                id: id_err,
                message,
            },
        );
    });
    Ok(id)
}

#[tauri::command(async)]
pub fn stream_stop(id: String) -> Result<(), String> {
    if let Some(mut child) = STREAMS.lock().map_err(|_| "状态锁不可用")?.remove(&id) {
        let _ = child.kill();
        let _ = child.wait();
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteEntry {
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub modified: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDir {
    pub path: String,
    pub entries: Vec<RemoteEntry>,
}

pub fn parse_find_listing(text: &str) -> RemoteDir {
    let mut lines = text.lines();
    let path = lines.next().unwrap_or("/").trim().to_string();
    let mut entries: Vec<RemoteEntry> = lines
        .filter_map(|line| {
            let mut f = line.splitn(4, '\t');
            let kind = match f.next()? {
                "d" => "dir",
                "l" => "link",
                "f" => "file",
                _ => "other",
            };
            let size = f.next()?.parse().unwrap_or(0);
            let modified = f.next()?.parse().unwrap_or(0.0);
            let name = f.next()?.to_string();
            Some(RemoteEntry {
                name,
                kind: kind.into(),
                size,
                modified,
            })
        })
        .collect();
    entries.sort_by(|a, b| {
        (a.kind != "dir", a.name.to_lowercase()).cmp(&(b.kind != "dir", b.name.to_lowercase()))
    });
    RemoteDir { path, entries }
}

#[tauri::command(async)]
pub fn remote_list_dir(
    state: State<'_, AppState>,
    target_id: String,
    path: String,
) -> Result<RemoteDir, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let dir = remote_path(if path.trim().is_empty() { "~" } else { &path })?;
    let script = format!(
        "cd -- {dir} 2>&1 || exit 1; pwd -P; find . -mindepth 1 -maxdepth 1 -printf '%y\\t%s\\t%T@\\t%f\\n' 2>/dev/null | head -n 3000"
    );
    let output = ssh::remote_command(&state, &target, &script)?;
    Ok(parse_find_listing(&output))
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TransferProgress {
    id: String,
    done: u64,
    total: u64,
}

fn local_path(path: &str) -> Result<PathBuf, String> {
    let path = path.trim();
    let expanded = if let Some(rest) = path.strip_prefix("~/") {
        dirs::home_dir().ok_or("找不到主目录")?.join(rest)
    } else {
        PathBuf::from(path)
    };
    if !expanded.is_absolute() {
        return Err("本机路径需要是绝对路径".into());
    }
    Ok(expanded)
}

fn wait_ssh(mut child: Child, what: &str) -> Result<(), String> {
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "{what}失败：{}",
            ssh::safe_stderr(err.as_bytes()).trim()
        ))
    }
}

fn wait_tar(child: Option<Child>, what: &str) -> Result<(), String> {
    let Some(mut child) = child else { return Ok(()) };
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{what}失败：{}", err.trim()))
    }
}

/// Copies a local file (or a whole folder, via tar) into a folder on the robot.
#[tauri::command(async)]
pub fn transfer_upload(
    app: AppHandle,
    state: State<'_, AppState>,
    target_id: String,
    local: String,
    remote_dir: String,
    id: String,
) -> Result<String, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    prepare(&state, &target)?;
    let source = local_path(&local)?;
    let meta = fs::metadata(&source).map_err(|e| format!("读取 {} 失败：{e}", source.display()))?;
    let name = source
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("文件名无效")?
        .to_string();
    let dir = remote_path(&remote_dir)?;
    let mut cmd = ssh_command(&state, &target);
    if meta.is_dir() {
        cmd.arg(format!("mkdir -p -- {dir} && tar -C {dir} -xf -"));
    } else {
        // Write to a temp file first so a failed upload cannot truncate
        // the existing file on the robot.
        cmd.arg(format!(
            "mkdir -p -- {dir} && tmp={dir}/.robolink-upload-$$-{0} && trap 'rm -f -- \"$tmp\"' EXIT && cat > \"$tmp\" && mv -f -- \"$tmp\" {dir}/{0} && trap - EXIT",
            ssh::shell_quote(&name)
        ));
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("启动 SSH 失败：{e}"))?;
    let mut stdin = child.stdin.take().ok_or("无法写入")?;
    let total = if meta.is_dir() { 0 } else { meta.len() };
    let mut tar_child: Option<Child> = None;
    let mut reader: Box<dyn Read> = if meta.is_dir() {
        let parent = source.parent().unwrap_or(Path::new("/"));
        let mut tar = Command::new("tar")
            .arg("-C")
            .arg(parent)
            .arg("-cf")
            .arg("-")
            .arg(&name)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("无法打包文件夹：{e}"))?;
        let stdout = tar.stdout.take().ok_or("无法打包文件夹")?;
        tar_child = Some(tar);
        Box::new(stdout)
    } else {
        Box::new(fs::File::open(&source).map_err(|e| e.to_string())?)
    };
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0u64;
    let mut last = std::time::Instant::now();
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        stdin
            .write_all(&buf[..n])
            .map_err(|e| format!("传输中断：{e}"))?;
        done += n as u64;
        if last.elapsed() > Duration::from_millis(200) {
            let _ = app.emit(
                "transfer-progress",
                TransferProgress {
                    id: id.clone(),
                    done,
                    total,
                },
            );
            last = std::time::Instant::now();
        }
    }
    drop(stdin);
    let tar_result = wait_tar(tar_child, "打包文件夹");
    wait_ssh(child, "上传")?;
    tar_result?;
    let _ = app.emit(
        "transfer-progress",
        TransferProgress {
            id,
            done,
            total: done,
        },
    );
    Ok(format!("{}/{}", remote_dir.trim_end_matches('/'), name))
}

/// Copies a file or folder from the robot into a local folder (default ~/Downloads/RoboLink/<robot>).
#[tauri::command(async)]
pub fn transfer_download(
    app: AppHandle,
    state: State<'_, AppState>,
    target_id: String,
    remote: String,
    local_dir: Option<String>,
    id: String,
) -> Result<String, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    prepare(&state, &target)?;
    let quoted = remote_path(&remote)?;
    let name = remote
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty() && *n != "~" && *n != "." && *n != "..")
        .ok_or("请选择具体的文件或文件夹")?
        .to_string();
    let dir = match local_dir
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
    {
        Some(d) => local_path(d)?,
        None => {
            let safe: String = target
                .name
                .chars()
                .map(|c| {
                    if c.is_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            dirs::download_dir()
                .or_else(|| dirs::home_dir().map(|h| h.join("Downloads")))
                .ok_or("找不到下载目录")?
                .join("RoboLink")
                .join(safe)
        }
    };
    fs::create_dir_all(&dir).map_err(|e| format!("无法创建 {}：{e}", dir.display()))?;
    let is_dir = ssh::remote_command(
        &state,
        &target,
        &format!("[ -d {quoted} ] && echo DIR || echo FILE"),
    )?
    .contains("DIR");
    let mut cmd = ssh_command(&state, &target);
    if is_dir {
        cmd.arg(format!(
            "cd -- {quoted}/.. && tar -cf - -- {}",
            ssh::shell_quote(&name)
        ));
    } else {
        cmd.arg(format!("cat -- {quoted}"));
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("启动 SSH 失败：{e}"))?;
    let mut stdout = child.stdout.take().ok_or("无法读取")?;
    let destination = dir.join(&name);
    // Download to a temp file first so a failed transfer cannot truncate
    // an existing local file.
    let temp_destination = dir.join(format!(".{name}.robolink-download-{}", std::process::id()));
    let mut tar_child: Option<Child> = None;
    let mut writer: Box<dyn Write> = if is_dir {
        let mut tar = Command::new("tar")
            .arg("-C")
            .arg(&dir)
            .arg("-xf")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("无法解包：{e}"))?;
        let stdin = tar.stdin.take().ok_or("无法解包")?;
        tar_child = Some(tar);
        Box::new(stdin)
    } else {
        Box::new(fs::File::create(&temp_destination).map_err(|e| e.to_string())?)
    };
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0u64;
    let mut last = std::time::Instant::now();
    loop {
        let n = stdout.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        done += n as u64;
        if last.elapsed() > Duration::from_millis(200) {
            let _ = app.emit(
                "transfer-progress",
                TransferProgress {
                    id: id.clone(),
                    done,
                    total: 0,
                },
            );
            last = std::time::Instant::now();
        }
    }
    drop(writer);
    let tar_result = wait_tar(tar_child, "解包文件夹");
    if let Err(e) = wait_ssh(child, "下载") {
        if !is_dir {
            let _ = fs::remove_file(&temp_destination);
        }
        return Err(e);
    }
    if let Err(e) = tar_result {
        if !is_dir {
            let _ = fs::remove_file(&temp_destination);
        }
        return Err(e);
    }
    if !is_dir {
        fs::rename(&temp_destination, &destination).map_err(|e| {
            let _ = fs::remove_file(&temp_destination);
            format!("保存下载文件失败：{e}")
        })?;
    }
    let _ = app.emit(
        "transfer-progress",
        TransferProgress {
            id,
            done,
            total: done,
        },
    );
    Ok(destination.display().to_string())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandResult {
    pub output: String,
    pub code: Option<i32>,
    pub millis: u64,
}

pub fn split_exit_code(text: &str) -> (String, Option<i32>) {
    match text.rfind("__ROBOLINK_RC=") {
        Some(i) => {
            let code = text[i + 14..].trim().parse().ok();
            (text[..i].trim_end().to_string(), code)
        }
        None => (text.trim_end().to_string(), None),
    }
}

/// Runs one of the user's saved commands and returns its combined output and exit code.
#[tauri::command(async)]
pub fn run_saved_command(
    state: State<'_, AppState>,
    target_id: String,
    command: String,
    timeout_secs: Option<u64>,
    sudo_password: Option<String>,
) -> Result<CommandResult, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    if command.trim().is_empty() || command.len() > 8000 || command.contains('\0') {
        return Err("命令为空或太长".into());
    }
    let started = std::time::Instant::now();
    let script = format!("{{\n{command}\n}} 2>&1; echo \"__ROBOLINK_RC=$?\"");
    let output = ssh::remote_command_with(
        &state,
        &target,
        &script,
        ssh::RemoteOptions {
            sudo_password: sudo_password.as_deref().filter(|p| !p.is_empty()),
            timeout_secs: Some(timeout_secs.unwrap_or(60).clamp(5, 600)),
            ..Default::default()
        },
    )?;
    let (output, code) = split_exit_code(&output);
    Ok(CommandResult {
        output,
        code,
        millis: started.elapsed().as_millis() as u64,
    })
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Forward {
    pub target_id: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    pub active: bool,
}

fn listening_locally(port: u16) -> bool {
    let needle = format!(":{port:04X} ");
    ["/proc/net/tcp", "/proc/net/tcp6"].iter().any(|file| {
        fs::read_to_string(file)
            .map(|t| {
                t.lines().skip(1).any(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    f.len() > 3
                        && f[3] == "0A"
                        && format!("{} ", &f[1][f[1].len().saturating_sub(5)..]) == needle
                })
            })
            .unwrap_or(false)
    })
}

fn valid_forward_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn mux(state: &AppState, target: &Target, op: &str, spec: &str) -> Result<(), String> {
    let out = Command::new("ssh")
        .args(["-F", "/dev/null", "-p", &target.port.to_string(), "-S"])
        .arg(ssh::control_socket(state, target))
        .args(["-O", op, "-L", spec])
        .arg(ssh::ssh_destination(target))
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(ssh::safe_stderr(&out.stderr))
    }
}

/// Maps 127.0.0.1:<local> on this PC to <host>:<port> as seen from the robot, through the shared
/// SSH connection (`ssh -O forward`).
#[tauri::command(async)]
pub fn forward_start(
    state: State<'_, AppState>,
    target_id: String,
    local_port: u16,
    remote_host: Option<String>,
    remote_port: u16,
) -> Result<Vec<Forward>, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    prepare(&state, &target)?;
    if !ssh::master_alive(&state, &target) {
        return Err("还没有连上机器人，先点「连接机器人」".into());
    }
    if local_port < 1024 {
        return Err("本机端口请用 1024 以上".into());
    }
    if remote_port == 0 {
        return Err("机器人端口无效".into());
    }
    let host = remote_host
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "127.0.0.1".into());
    if !valid_forward_host(&host) {
        return Err("目标主机格式无效".into());
    }
    if listening_locally(local_port) {
        return Err(format!("本机端口 {local_port} 已被占用"));
    }
    mux(
        &state,
        &target,
        "forward",
        &format!("127.0.0.1:{local_port}:{host}:{remote_port}"),
    )
    .map_err(|e| format!("端口转发失败：{e}"))?;
    let mut list = FORWARDS.lock().map_err(|_| "状态锁不可用")?;
    list.retain(|f| f.local_port != local_port);
    list.push(Forward {
        target_id,
        local_port,
        remote_host: host,
        remote_port,
        active: true,
    });
    Ok(list
        .iter()
        .cloned()
        .map(|mut f| {
            f.active = listening_locally(f.local_port);
            f
        })
        .collect())
}

#[tauri::command(async)]
pub fn forward_stop(state: State<'_, AppState>, local_port: u16) -> Result<Vec<Forward>, String> {
    let mut list = FORWARDS.lock().map_err(|_| "状态锁不可用")?;
    if let Some(f) = list.iter().find(|f| f.local_port == local_port).cloned() {
        if listening_locally(local_port) {
            let target = ssh::lookup_target(&state, &f.target_id)
                .map_err(|e| format!("无法停止端口转发，记录已保留：{e}"))?;
            mux(
                &state,
                &target,
                "cancel",
                &format!(
                    "127.0.0.1:{}:{}:{}",
                    f.local_port, f.remote_host, f.remote_port
                ),
            )
            .map_err(|e| format!("无法停止端口转发，记录已保留：{e}"))?;
        }
    }
    list.retain(|f| f.local_port != local_port);
    Ok(list
        .iter()
        .cloned()
        .map(|mut f| {
            f.active = listening_locally(f.local_port);
            f
        })
        .collect())
}

#[tauri::command(async)]
pub fn forward_list() -> Result<Vec<Forward>, String> {
    let list = FORWARDS.lock().map_err(|_| "状态锁不可用")?;
    Ok(list
        .iter()
        .cloned()
        .map(|mut f| {
            f.active = listening_locally(f.local_port);
            f
        })
        .collect())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeStatus {
    pub robot_epoch: f64,
    pub local_epoch: f64,
    /// robot − PC, seconds.
    pub offset: f64,
    pub timezone: String,
    pub ntp: Option<bool>,
}

fn now_epoch() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[tauri::command(async)]
pub fn time_status(state: State<'_, AppState>, target_id: String) -> Result<TimeStatus, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let before = now_epoch();
    let out = ssh::remote_command(
        &state,
        &target,
        "date +%s.%N; date '+%Z %z'; timedatectl show -p NTPSynchronized --value 2>/dev/null || true",
    )?;
    let after = now_epoch();
    let mut lines = out.lines();
    let robot: f64 = lines
        .next()
        .and_then(|l| l.trim().parse().ok())
        .ok_or("读取机器人时间失败")?;
    let timezone = lines.next().unwrap_or("").trim().to_string();
    let ntp = lines.next().map(|l| l.trim() == "yes");
    // The robot read its clock somewhere inside the round trip; the middle is the best guess.
    let local = (before + after) / 2.0;
    Ok(TimeStatus {
        robot_epoch: robot,
        local_epoch: local,
        offset: robot - local,
        timezone,
        ntp,
    })
}

/// Sets the robot's clock to this PC's (UTC epoch, so time zones do not matter).
#[tauri::command(async)]
pub fn time_sync(
    state: State<'_, AppState>,
    target_id: String,
    sudo_password: Option<String>,
) -> Result<TimeStatus, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    // ~0.3 s to get there over a warm connection.
    let epoch = now_epoch() + 0.3;
    let script = format!(
        "date -u -s @{epoch:.3} >/dev/null 2>&1 || {{ echo 'Operation not permitted'; exit 1; }}; hwclock -w >/dev/null 2>&1 || true; echo OK"
    );
    let out = ssh::remote_command_with(
        &state,
        &target,
        &script,
        ssh::RemoteOptions {
            sudo_password: sudo_password.as_deref().filter(|p| !p.is_empty()),
            ..Default::default()
        },
    );
    match out {
        Ok(text) if text.contains("OK") => {}
        Ok(text) | Err(text) => {
            if ssh::looks_like_permission_error(&text) && !text.starts_with(ssh::SUDO_MARK) {
                return Err(format!("{}{}", ssh::SUDO_MARK, text.trim()));
            }
            return Err(text);
        }
    }
    time_status(state, target_id)
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ResourceSample {
    pub at: f64,
    pub cpu: Option<f64>,
    pub cores: Vec<f64>,
    pub mem_total_kb: u64,
    pub mem_available_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
    pub temps: Vec<(String, f64)>,
    /// Jetson GPU load, percent.
    pub gpu: Option<f64>,
    /// Interface, total rx bytes, total tx bytes.
    pub net: Vec<(String, u64, u64)>,
    pub disk_used_percent: Option<f64>,
    pub load: Option<String>,
}

const RESOURCE_SCRIPT: &str = r#"export LC_ALL=C
a=$(grep '^cpu' /proc/stat); sleep 0.5; b=$(grep '^cpu' /proc/stat)
printf '%s\n' "$a" | sed 's/^/A /'; printf '%s\n' "$b" | sed 's/^/B /'
grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo
for z in /sys/class/thermal/thermal_zone*; do [ -r "$z/temp" ] && printf 'TEMP %s %s\n' "$(cat $z/type 2>/dev/null | tr ' ' '_')" "$(cat $z/temp)"; done
for f in /sys/devices/gpu.0/load /sys/devices/platform/gpu.0/load /sys/devices/platform/17000000.ga10b/load /sys/devices/platform/17000000.gv11b/load /sys/devices/platform/bus@0/17000000.gpu/load; do [ -r "$f" ] && { printf 'GPU %s\n' "$(cat $f)"; break; }; done
awk 'NR>2 {gsub(":"," "); if ($1!="lo") print "NET",$1,$2,$10}' /proc/net/dev
df -P / | awk 'NR==2 {gsub("%","",$5); print "DISK",$5}'
printf 'LOAD %s\n' "$(cut -d' ' -f1-3 /proc/loadavg)"
"#;

pub fn parse_resource_sample(text: &str) -> ResourceSample {
    let mut sample = ResourceSample {
        at: now_epoch(),
        ..Default::default()
    };
    let mut first: HashMap<String, String> = HashMap::new();
    let mut second: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let mut parts = line.splitn(2, ' ');
        let key = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim();
        match key {
            "A" | "B" => {
                let name = rest.split_whitespace().next().unwrap_or("").to_string();
                if key == "A" {
                    first.insert(name, rest.to_string());
                } else {
                    second.push((name, rest.to_string()));
                }
            }
            "MemTotal:" => sample.mem_total_kb = kb(rest),
            "MemAvailable:" => sample.mem_available_kb = kb(rest),
            "SwapTotal:" => sample.swap_total_kb = kb(rest),
            "SwapFree:" => sample.swap_free_kb = kb(rest),
            "TEMP" => {
                let mut f = rest.split_whitespace();
                if let (Some(name), Some(v)) =
                    (f.next(), f.next().and_then(|v| v.parse::<f64>().ok()))
                {
                    let c = if v > 1000.0 { v / 1000.0 } else { v };
                    if (-40.0..150.0).contains(&c) && sample.temps.len() < 12 {
                        sample
                            .temps
                            .push((name.to_string(), (c * 10.0).round() / 10.0));
                    }
                }
            }
            "GPU" => {
                sample.gpu = rest
                    .parse::<f64>()
                    .ok()
                    .map(|v| (v / 10.0).clamp(0.0, 100.0))
            }
            "NET" => {
                let f: Vec<&str> = rest.split_whitespace().collect();
                if f.len() == 3 {
                    if let (Ok(rx), Ok(tx)) = (f[1].parse(), f[2].parse()) {
                        sample.net.push((f[0].to_string(), rx, tx));
                    }
                }
            }
            "DISK" => sample.disk_used_percent = rest.parse().ok(),
            "LOAD" => sample.load = Some(rest.to_string()),
            _ => {}
        }
    }
    for (name, b) in second {
        let Some(a) = first.get(&name) else { continue };
        let value = crate::commands::cpu_percent_from_samples(&format!("{a}|{b}"));
        if name == "cpu" {
            sample.cpu = value;
        } else if let Some(v) = value {
            sample.cores.push(v);
        }
    }
    sample
}

fn kb(text: &str) -> u64 {
    text.split_whitespace()
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

#[tauri::command(async)]
pub fn resource_sample(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<ResourceSample, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let out = ssh::remote_command(&state, &target, RESOURCE_SCRIPT)?;
    Ok(parse_resource_sample(&out))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportSection {
    pub key: String,
    pub title: String,
    pub items: Vec<ReportItem>,
    pub notes: Vec<String>,
    pub lines: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportItem {
    pub name: String,
    pub detail: String,
    /// "ok" | "warn" | "err" | "muted" | ""
    pub tone: String,
    /// Optional 0–100 value shown as a bar (disk usage).
    pub value: Option<f64>,
}

// Structured lines: `@@SEC key|title`, then `I\tname\tdetail\ttone[\tvalue]`, `N\tnote`, `L\tlog line`.
const PERIPHERALS_SCRIPT: &str = r#"export LC_ALL=C
T=$(printf '\t')
sec() { printf '@@SEC %s|%s\n' "$1" "$2"; }
item() { printf 'I\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4"; }
note() { printf 'N\t%s\n' "$1"; }
access() { if [ -r "$1" ] && [ -w "$1" ]; then echo ok; else echo warn; fi; }

sec usb 'USB 设备'
if command -v lsusb >/dev/null 2>&1; then
  lsusb 2>/dev/null | while IFS= read -r l; do
    id=$(printf '%s' "$l" | sed -n 's/.*ID \([0-9a-fA-F]\{4\}:[0-9a-fA-F]\{4\}\).*/\1/p')
    name=$(printf '%s' "$l" | sed 's/.*ID [0-9a-fA-F]\{4\}:[0-9a-fA-F]\{4\} *//')
    bus=$(printf '%s' "$l" | sed -n 's/^Bus \([0-9]*\) Device \([0-9]*\).*/\1-\2/p')
    case "$name" in *"root hub"*) continue;; esac
    tone=''; case "$name" in *[Hh][Uu][Bb]*) tone=muted;; esac
    item "${name:-未知设备}" "ID $id · 总线 $bus" "$tone"
  done
else
  for d in /sys/bus/usb/devices/*; do
    [ -f "$d/idVendor" ] || continue
    item "$(cat "$d/product" 2>/dev/null || echo 未知设备)" "ID $(cat "$d/idVendor"):$(cat "$d/idProduct")" ''
  done
  note '机器人没有 lsusb，名称可能不全（apt install usbutils）'
fi

sec serial '串口'
for d in /dev/ttyUSB* /dev/ttyACM* /dev/ttyTHS* /dev/ttyAMA* /dev/ttyCH*; do
  [ -e "$d" ] || continue
  id=''
  for l in /dev/serial/by-id/*; do [ -e "$l" ] && [ "$(readlink -f "$l")" = "$d" ] && id=$(basename "$l"); done
  grp=$(stat -c %G "$d" 2>/dev/null)
  tone=$(access "$d")
  if [ "$tone" = ok ]; then acc='可读写'; else acc="无权限，需加入 $grp 组"; fi
  item "$d" "${id:-无 by-id 名称} · $acc" "$tone"
done
n=$(ls -d /dev/ttyS[0-9]* 2>/dev/null | wc -l)
[ "$n" -gt 0 ] && note "另有 $n 个板载串口 /dev/ttyS*，未列出"

sec camera '摄像头'
for d in /dev/video*; do
  [ -e "$d" ] || continue
  n=$(basename "$d"); name=$(cat "/sys/class/video4linux/$n/name" 2>/dev/null)
  tone=$(access "$d")
  if [ "$tone" = ok ]; then acc='可访问'; else acc='无权限，需加入 video 组'; fi
  item "$d" "${name:-未知} · $acc" "$tone"
done

sec can 'CAN 总线'
for c in /sys/class/net/*; do
  [ "$(cat "$c/type" 2>/dev/null)" = 280 ] || continue
  n=$(basename "$c"); st=$(cat "$c/operstate" 2>/dev/null)
  br=$(ip -details link show "$n" 2>/dev/null | sed -n 's/.*bitrate \([0-9]*\).*/\1/p' | head -n 1)
  tone=warn; case "$st" in up|unknown) tone=ok;; esac
  item "$n" "状态 $st${br:+ · 波特率 $br}" "$tone"
done

sec bus 'I2C / SPI'
for d in /dev/i2c-*; do
  [ -e "$d" ] || continue
  n=$(basename "$d"); name=$(cat "/sys/class/i2c-dev/$n/name" 2>/dev/null)
  item "$d" "${name:-I2C 总线}" ''
done
for d in /dev/spidev*; do [ -e "$d" ] && item "$d" 'SPI 设备' ''; done

sec audio '声卡'
if [ -r /proc/asound/cards ]; then
  sed -n 's/^ *\([0-9][0-9]*\) \[\([^]]*\)\]: *\(.*\)$/\1\t\2\t\3/p' /proc/asound/cards | while IFS="$T" read -r i id desc; do
    id=$(echo $id); item "card $i · $id" "$desc" ''
  done
fi

sec net '网口'
for c in /sys/class/net/*; do
  n=$(basename "$c")
  case "$n" in lo|veth*|docker*|br-*) continue;; esac
  st=$(cat "$c/operstate" 2>/dev/null); mac=$(cat "$c/address" 2>/dev/null)
  ip4=$(ip -o -4 addr show dev "$n" 2>/dev/null | awk '{printf "%s%s", s, $4; s=" "}')
  tone=muted; [ "$st" = up ] && tone=ok
  item "$n" "$st · $mac${ip4:+ · $ip4}" "$tone"
done

sec disk '磁盘'
df -hP -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | awk 'NR>1 {print $6"\t"$2"\t"$3"\t"$5"\t"$1}' | while IFS="$T" read -r mnt size used pct dev; do
  p=${pct%\%}; tone=ok
  [ "$p" -ge 85 ] 2>/dev/null && tone=warn
  [ "$p" -ge 95 ] 2>/dev/null && tone=err
  item "$mnt" "已用 $used / $size · $dev" "$tone" "$p"
done

sec groups '用户权限组'
g=" $(id -nG) "; u=$(id -un)
for want in dialout video audio i2c gpio plugdev; do
  getent group "$want" >/dev/null 2>&1 || continue
  case "$g" in *" $want "*) item "$want" '已加入' ok;; *) item "$want" "未加入 · sudo usermod -aG $want $u（重新登录生效）" warn;; esac
done
note "当前用户 $u"

sec kernel '最近内核消息'
if dmesg >/dev/null 2>&1; then
  dmesg -T 2>/dev/null | grep -iE 'usb [0-9]|ttyUSB|ttyACM|ttyTHS|uvcvideo|video[0-9]|can[0-9]|i2c|spi[0-9]|error|fail' | tail -n 30 | sed 's/^/L\t/'
else
  note '没有权限读取 dmesg，可以在「日志查看」里选 dmesg 并用 sudo 查看'
fi
exit 0
"#;

pub fn parse_sections(text: &str) -> Vec<ReportSection> {
    text.split("@@SEC ")
        .skip(1)
        .map(|block| {
            let (head, body) = block.split_once('\n').unwrap_or((block, ""));
            let (key, title) = head.trim().split_once('|').unwrap_or(("", head.trim()));
            let mut section = ReportSection {
                key: key.to_string(),
                title: title.to_string(),
                items: Vec::new(),
                notes: Vec::new(),
                lines: Vec::new(),
            };
            for line in body.lines() {
                let mut parts = line.split('\t');
                match parts.next() {
                    Some("I") => {
                        let name = parts.next().unwrap_or_default().trim().to_string();
                        if name.is_empty() {
                            continue;
                        }
                        section.items.push(ReportItem {
                            name,
                            detail: parts.next().unwrap_or_default().trim().to_string(),
                            tone: parts.next().unwrap_or_default().trim().to_string(),
                            value: parts.next().and_then(|v| v.trim().parse().ok()),
                        });
                    }
                    Some("N") => section.notes.push(parts.collect::<Vec<_>>().join(" ")),
                    Some("L") => section.lines.push(parts.collect::<Vec<_>>().join("\t")),
                    _ => {}
                }
            }
            section
        })
        .collect()
}

#[tauri::command(async)]
pub fn peripherals_report(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<Vec<ReportSection>, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let out = ssh::remote_command_with(
        &state,
        &target,
        PERIPHERALS_SCRIPT,
        ssh::RemoteOptions {
            timeout_secs: Some(25),
            ..Default::default()
        },
    )?;
    Ok(parse_sections(&out))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessRow {
    pub pid: u32,
    pub user: String,
    pub cpu: f64,
    pub mem: f64,
    pub rss_kb: u64,
    pub elapsed_secs: u64,
    pub command: String,
    pub args: String,
}

pub fn parse_ps(text: &str) -> Vec<ProcessRow> {
    text.lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let pid = it.next()?.parse().ok()?;
            let user = it.next()?.to_string();
            let cpu = it.next()?.parse().ok()?;
            let mem = it.next()?.parse().ok()?;
            let rss_kb = it.next()?.parse().ok()?;
            let elapsed_secs = it.next()?.parse().ok()?;
            let command = it.next()?.to_string();
            let args = it.collect::<Vec<_>>().join(" ");
            Some(ProcessRow {
                pid,
                user,
                cpu,
                mem,
                rss_kb,
                elapsed_secs,
                command,
                args,
            })
        })
        .collect()
}

#[tauri::command(async)]
pub fn process_list(
    state: State<'_, AppState>,
    target_id: String,
    sort: Option<String>,
) -> Result<Vec<ProcessRow>, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let key = if sort.as_deref() == Some("mem") {
        "-rss"
    } else {
        "-pcpu"
    };
    let out = ssh::remote_command(
        &state,
        &target,
        &format!("LC_ALL=C ps -eo pid=,user=,pcpu=,pmem=,rss=,etimes=,comm=,args= --sort={key} | head -n 120"),
    )?;
    Ok(parse_ps(&out))
}

#[tauri::command(async)]
pub fn process_signal(
    state: State<'_, AppState>,
    target_id: String,
    pid: u32,
    signal: String,
    sudo_password: Option<String>,
) -> Result<(), String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let sig = match signal.as_str() {
        "TERM" | "KILL" | "INT" | "HUP" | "STOP" | "CONT" => signal,
        _ => return Err("不支持的信号".into()),
    };
    if pid <= 1 {
        return Err("不能向这个进程发送信号".into());
    }
    let out = ssh::remote_command_with(
        &state,
        &target,
        &format!("kill -s {sig} {pid} 2>&1 && echo OK"),
        ssh::RemoteOptions {
            sudo_password: sudo_password.as_deref().filter(|p| !p.is_empty()),
            ..Default::default()
        },
    )?;
    if out.contains("OK") {
        Ok(())
    } else if ssh::looks_like_permission_error(&out) {
        Err(format!("{}{}", ssh::SUDO_MARK, out.trim()))
    } else {
        Err(out.trim().to_string())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RosTopic {
    pub name: String,
    pub kind: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RosOverview {
    pub available: bool,
    pub distro: Option<String>,
    pub nodes: Vec<String>,
    pub topics: Vec<RosTopic>,
    pub note: Option<String>,
}

fn ros_prelude(domain: Option<u32>, setup: Option<&str>) -> Result<String, String> {
    let extra = match setup.map(str::trim).filter(|s| !s.is_empty()) {
        Some(path) => format!(
            ". {} >/dev/null 2>&1 || echo 'NOTE=工作空间 setup 脚本加载失败'\n",
            remote_path(path)?
        ),
        None => String::new(),
    };
    let domain = match domain {
        Some(d) if d <= 232 => format!("export ROS_DOMAIN_ID={d}\n"),
        Some(_) => return Err("ROS_DOMAIN_ID 应为 0–232".into()),
        None => String::new(),
    };
    Ok(format!(
        r#"S=''; for f in /opt/ros/*/setup.sh; do [ -r "$f" ] && S="$f"; done
[ -z "$S" ] && {{ echo 'NOROS'; exit 0; }}
. "$S" >/dev/null 2>&1
echo "DISTRO=${{ROS_DISTRO:-$(basename $(dirname "$S"))}}"
{extra}{domain}command -v ros2 >/dev/null 2>&1 || {{ echo 'NOROS2'; exit 0; }}
"#
    ))
}

#[tauri::command(async)]
pub fn ros2_overview(
    state: State<'_, AppState>,
    target_id: String,
    domain: Option<u32>,
    setup: Option<String>,
) -> Result<RosOverview, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let script = format!(
        "{}echo '@@NODES'; timeout 12 ros2 node list 2>&1 | head -n 300\necho '@@TOPICS'; timeout 12 ros2 topic list -t 2>&1 | head -n 600\n",
        ros_prelude(domain, setup.as_deref())?
    );
    let out = ssh::remote_command_with(
        &state,
        &target,
        &script,
        ssh::RemoteOptions {
            timeout_secs: Some(40),
            ..Default::default()
        },
    )?;
    Ok(parse_ros_overview(&out))
}

pub fn parse_ros_overview(out: &str) -> RosOverview {
    let mut overview = RosOverview {
        available: false,
        distro: None,
        nodes: Vec::new(),
        topics: Vec::new(),
        note: None,
    };
    if out.lines().any(|l| l.trim() == "NOROS") {
        overview.note = Some("机器人上没有找到 /opt/ros/*/setup.sh（未安装 ROS 2，或装在别处：可填工作空间 setup 路径）".into());
        return overview;
    }
    overview.distro = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("DISTRO="))
        .map(str::to_string);
    if out.lines().any(|l| l.trim() == "NOROS2") {
        overview.note = Some("找到了 ROS 环境但没有 ros2 命令（可能是 ROS 1）".into());
        return overview;
    }
    overview.available = true;
    let mut section = "";
    for line in out.lines() {
        let line = line.trim();
        if let Some(note) = line.strip_prefix("NOTE=") {
            overview.note = Some(note.to_string());
            continue;
        }
        match line {
            "@@NODES" => section = "nodes",
            "@@TOPICS" => section = "topics",
            "" => {}
            _ if section == "nodes" && line.starts_with('/') => {
                overview.nodes.push(line.to_string())
            }
            _ if section == "topics" && line.starts_with('/') => {
                let (name, kind) = line.split_once(' ').unwrap_or((line, ""));
                overview.topics.push(RosTopic {
                    name: name.to_string(),
                    kind: kind.trim().trim_matches(['[', ']']).to_string(),
                });
            }
            _ if section != "" && overview.note.is_none() && !line.starts_with('/') => {
                overview.note = Some(line.chars().take(200).collect())
            }
            _ => {}
        }
    }
    overview
}

fn valid_topic(name: &str) -> bool {
    name.starts_with('/')
        && name.len() <= 256
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'~'))
}

#[tauri::command(async)]
pub fn ros2_topic(
    state: State<'_, AppState>,
    target_id: String,
    topic: String,
    action: String,
    domain: Option<u32>,
    setup: Option<String>,
) -> Result<String, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    if !valid_topic(&topic) {
        return Err("话题名无效".into());
    }
    let t = ssh::shell_quote(&topic);
    let body = match action.as_str() {
        "echo" => format!("timeout 8 ros2 topic echo --once {t} 2>&1 | head -n 200"),
        "hz" => format!("timeout -s INT 7 ros2 topic hz {t} 2>&1 | tail -n 12"),
        "info" => format!("timeout 8 ros2 topic info -v {t} 2>&1 | head -n 120"),
        _ => return Err("不支持的操作".into()),
    };
    let out = ssh::remote_command_with(
        &state,
        &target,
        &format!("{}{body}\n", ros_prelude(domain, setup.as_deref())?),
        ssh::RemoteOptions {
            timeout_secs: Some(30),
            ..Default::default()
        },
    )?;
    let text = out
        .lines()
        .filter(|l| !l.starts_with("DISTRO="))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(if text.trim().is_empty() {
        "（8 秒内没有收到消息）".into()
    } else {
        text
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn journal_arguments() {
        use super::journal_command as j;
        assert_eq!(j("", false, 300, false).unwrap(), "exec journalctl -f -n 300 --no-pager -o short-iso");
        assert!(j("robot.service", false, 10, false).unwrap().ends_with(" -u 'robot.service'"));
        assert!(j("journalctl --user -u robot-voice.service", false, 10, false).unwrap().ends_with(" --user-unit='robot-voice.service'"));
        assert!(j("robot-voice.service", true, 10, false).unwrap().ends_with(" --user-unit='robot-voice.service'"));
        assert!(j("--user-unit=a.service", false, 10, true).unwrap().ends_with(" _SYSTEMD_USER_UNIT=a.service + USER_UNIT=a.service + UNIT=a.service"));
        assert!(j("--user", false, 10, false).unwrap().ends_with(" --user"));
        assert!(j("-u 'x;rm'", false, 10, false).is_err());
        assert!(j("--since today", false, 10, false).is_err());
    }

    use super::*;

    #[test]
    fn remote_paths_are_quoted() {
        assert_eq!(remote_path("/var/log/syslog").unwrap(), "'/var/log/syslog'");
        assert_eq!(
            remote_path("~/logs/a b.log").unwrap(),
            "\"$HOME\"/'logs/a b.log'"
        );
        assert_eq!(remote_path("~").unwrap(), "\"$HOME\"");
        assert!(remote_path("relative.log").is_err());
        assert!(remote_path("/a\nb").is_err());
        assert_eq!(remote_path("/it's").unwrap(), "'/it'\\''s'");
    }

    #[test]
    fn exit_codes_are_split() {
        let (out, code) = split_exit_code("hello\nworld\n__ROBOLINK_RC=3\n");
        assert_eq!(out, "hello\nworld");
        assert_eq!(code, Some(3));
        assert_eq!(split_exit_code("x").1, None);
    }

    #[test]
    fn resource_sample_parses() {
        let text = "A cpu  100 0 100 800 0 0 0 0 0 0\nA cpu0 50 0 50 400 0 0 0 0 0 0\nB cpu  150 0 150 900 0 0 0 0 0 0\nB cpu0 100 0 50 450 0 0 0 0 0 0\nMemTotal:  8000 kB\nMemAvailable: 6000 kB\nTEMP cpu-thermal 45500\nGPU 345\nNET eth0 1000 2000\nDISK 42\nLOAD 0.10 0.20 0.30\n";
        let s = parse_resource_sample(text);
        assert_eq!(s.cpu, Some(50.0));
        assert_eq!(s.cores, vec![50.0]);
        assert_eq!(s.mem_total_kb, 8000);
        assert_eq!(s.temps[0].1, 45.5);
        assert_eq!(s.gpu, Some(34.5));
        assert_eq!(s.net[0], ("eth0".into(), 1000, 2000));
        assert_eq!(s.disk_used_percent, Some(42.0));
    }

    #[test]
    fn ps_and_listing_parse() {
        let rows = parse_ps(
            "  123 hoson  12.5  1.0  20480  3600 python3 python3 /home/hoson/run.py --x\n",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].args, "python3 /home/hoson/run.py --x");
        let dir = parse_find_listing(
            "/home/hoson\nf\t10\t1700000000.5\tb.txt\nd\t4096\t1700000000.0\tsrc\n",
        );
        assert_eq!(dir.path, "/home/hoson");
        assert_eq!(dir.entries[0].name, "src");
        assert_eq!(dir.entries[1].size, 10);
    }

    #[test]
    fn ros_overview_parses() {
        let o = parse_ros_overview("DISTRO=humble\n@@NODES\n/talker\n@@TOPICS\n/chatter [std_msgs/msg/String]\n/rosout [rcl_interfaces/msg/Log]\n");
        assert!(o.available);
        assert_eq!(o.nodes, vec!["/talker"]);
        assert_eq!(o.topics[0].kind, "std_msgs/msg/String");
        assert!(!parse_ros_overview("NOROS\n").available);
        assert!(valid_topic("/cmd_vel"));
        assert!(!valid_topic("/a;b"));
    }

    #[test]
    fn scripts_are_valid_sh() {
        let ros = format!(
            "{}echo x",
            ros_prelude(Some(3), Some("~/ws/install/setup.sh")).unwrap()
        );
        for script in [RESOURCE_SCRIPT, PERIPHERALS_SCRIPT, ros.as_str()] {
            let ok = Command::new("sh")
                .arg("-n")
                .arg("-c")
                .arg(script)
                .status()
                .unwrap()
                .success();
            assert!(ok, "{script}");
        }
    }

    #[test]
    fn sections_parse() {
        let s = parse_sections(
            "@@SEC serial|串口\nI\t/dev/ttyUSB0\tusb-1a86 · 可读写\tok\t\nN\t另有 4 个\n@@SEC disk|磁盘\nI\t/\t已用 9G / 20G\twarn\t87\n@@SEC kernel|内核\nL\t[x] usb 1-1: new\n",
        );
        assert_eq!(s.len(), 3);
        assert_eq!((s[0].key.as_str(), s[0].title.as_str()), ("serial", "串口"));
        assert_eq!(s[0].items[0].tone, "ok");
        assert_eq!(s[0].items[0].value, None);
        assert_eq!(s[0].notes, vec!["另有 4 个"]);
        assert_eq!(s[1].items[0].value, Some(87.0));
        assert_eq!(s[2].lines, vec!["[x] usb 1-1: new"]);
    }
}
