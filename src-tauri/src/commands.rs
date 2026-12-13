use crate::model::*;
use crate::ssh;
use crate::state::AppState;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::Command;
use std::thread;
use std::time::Duration;
use tauri::{AppHandle, State};
use uuid::Uuid;

#[tauri::command(async)]
pub fn get_host_info() -> Result<HostInfo, String> {
    let hostname = command_text("hostname", &[]).unwrap_or_else(|_| "Linux 开发机".into());
    let os_release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let os = os_release
        .lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))
        .unwrap_or("Linux")
        .trim_matches('"')
        .to_string();
    let output = Command::new("ip")
        .args(["-json", "address", "show"])
        .output()
        .map_err(|e| format!("无法读取本机网卡：{e}；请安装 iproute2"))?;
    if !output.status.success() {
        return Err("iproute2 返回错误，无法读取本机网卡".into());
    }
    let rows: Vec<Value> =
        serde_json::from_slice(&output.stdout).map_err(|e| format!("解析本机网卡失败：{e}"))?;
    let mut interfaces = Vec::new();
    for row in rows {
        let Some(name) = row.get("ifname").and_then(Value::as_str) else {
            continue;
        };
        if name == "lo" {
            continue;
        }
        let sys = std::path::Path::new("/sys/class/net").join(name);
        let is_ethernet = fs::read_to_string(sys.join("type"))
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            == Some(1);
        let is_physical = sys.join("device").exists();
        let is_wireless = sys.join("wireless").exists();
        let kind = if is_ethernet && is_physical && !is_wireless {
            "有线以太网"
        } else if is_wireless {
            "Wi-Fi"
        } else {
            "其他"
        };
        let ipv4 = row
            .get("addr_info")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|a| a.get("family").and_then(Value::as_str) == Some("inet"))
            .filter_map(|a| {
                Some(format!(
                    "{}/{}",
                    a.get("local")?.as_str()?,
                    a.get("prefixlen")?.as_u64()?
                ))
            })
            .collect();
        let carrier = fs::read_to_string(sys.join("carrier"))
            .map(|v| v.trim() == "1")
            .unwrap_or(false);
        let state = row
            .get("operstate")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        interfaces.push(HostInterface {
            name: name.to_string(),
            kind: kind.to_string(),
            mac: row
                .get("address")
                .and_then(Value::as_str)
                .map(str::to_string),
            ipv4,
            carrier,
            state,
            mtu: row.get("mtu").and_then(Value::as_u64),
        });
    }
    Ok(HostInfo {
        hostname: hostname.trim().to_string(),
        os,
        interfaces,
    })
}

pub(crate) fn command_text(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[tauri::command(async)]
pub fn list_targets(state: State<'_, AppState>) -> Result<Vec<Target>, String> {
    state.load_targets()
}

#[tauri::command(async)]
pub fn save_target(state: State<'_, AppState>, draft: TargetDraft) -> Result<Target, String> {
    let name = draft.name.trim();
    if name.is_empty() || name.len() > 80 || name.chars().any(char::is_control) {
        return Err("设备名称不能为空、不能超过 80 字或包含控制字符".into());
    }
    if draft.port == 0 {
        return Err("SSH 端口必须在 1–65535 之间".into());
    }
    let host = validate_host(&draft.host)?;
    let username = validate_username(&draft.username)?;
    let id = match draft.id.as_deref().map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) if Uuid::parse_str(id).is_ok() => id.to_string(),
        Some(_) => return Err("设备 ID 无效，请重新打开编辑窗口".into()),
        None => Uuid::new_v4().to_string(),
    };
    let mut targets = state.load_targets()?;
    let previous = targets.iter().find(|t| t.id == id).cloned();
    let mut macs = previous
        .as_ref()
        .map(|t| t.macs.clone())
        .unwrap_or_default();
    if let Some(mac) = draft.mac.as_deref().and_then(normalize_mac) {
        remember_mac(&mut macs, mac);
    }
    let interface = match draft.interface.as_deref().map(str::trim) {
        Some(name) if !name.is_empty() => {
            validate_ifname(name)?;
            Some(name.to_string())
        }
        _ => previous.as_ref().and_then(|t| t.interface.clone()),
    };
    let target = Target {
        id,
        name: name.into(),
        host,
        port: draft.port,
        username,
        macs,
        interface,
        // The key was installed for one account; another login user has to enable it again.
        key_login: previous
            .as_ref()
            .is_some_and(|t| t.key_login && t.username == draft.username.trim()),
        hostname: previous.as_ref().and_then(|t| t.hostname.clone()),
        link: previous.as_ref().and_then(|t| t.link.clone()),
    };
    if targets.iter().any(|t| {
        t.id != target.id
            && t.host == target.host
            && t.port == target.port
            && t.username == target.username
    }) {
        return Err("该 SSH 目标已存在，请从设备列表中编辑或选择它".into());
    }
    if let Some(existing) = targets.iter_mut().find(|t| t.id == target.id) {
        // Edited address/login: the open SSH channel belongs to the old one.
        if existing.host != target.host
            || existing.port != target.port
            || existing.username != target.username
        {
            ssh::drop_channel(&state, existing);
        }
        *existing = target.clone();
    } else {
        targets.push(target.clone());
    }
    state.save_targets(&targets)?;
    Ok(target)
}

#[tauri::command(async)]
pub fn delete_target(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut targets = state.load_targets()?;
    let target = targets
        .iter()
        .find(|t| t.id == id)
        .cloned()
        .ok_or("找不到所选机器人")?;
    targets.retain(|t| t.id != id);
    state.save_targets(&targets)?;
    ssh::forget_host_key(&state, &target)
        .map_err(|e| format!("设备已删除，但清除主机指纹失败：{e}"))?;
    Ok(())
}

#[tauri::command(async)]
pub fn get_host_key_status(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<HostKeyStatus, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    ssh::host_key_status(&state, &target)
}

#[tauri::command(async)]
pub fn trust_host_key(
    state: State<'_, AppState>,
    target_id: String,
    fingerprint: String,
) -> Result<bool, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    ssh::trust_host_key(&state, &target, &fingerprint)?;
    // The user has just vouched for whatever answers at this address: remember its MAC so the
    // board can be found again after its IP changes.
    learn_mac(&state, &target);
    Ok(true)
}

const MAX_MACS: usize = 6;

fn remember_mac(macs: &mut Vec<String>, mac: String) -> bool {
    if macs.contains(&mac) {
        return false;
    }
    if macs.len() >= MAX_MACS {
        macs.remove(0);
    }
    macs.push(mac);
    true
}

/// Records the MAC (and host interface) currently answering for the target's address. Only called
/// when the device behind that address has been verified by its pinned SSH host key.
fn learn_mac(state: &AppState, target: &Target) {
    let Some((mac, interface)) = ssh::observed_mac(target) else {
        return;
    };
    if target.macs.contains(&mac) && target.interface.as_deref() == Some(interface.as_str()) {
        return;
    }
    let Ok(mut targets) = state.load_targets() else {
        return;
    };
    if let Some(entry) = targets.iter_mut().find(|t| t.id == target.id) {
        remember_mac(&mut entry.macs, mac);
        entry.interface = Some(interface);
        let _ = state.save_targets(&targets);
    }
}

#[tauri::command(async)]
pub fn get_channel_status(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<ChannelStatus, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let status = ssh::channel_status(&state, &target);
    if status.ready {
        learn_mac(&state, &target);
    }
    Ok(status)
}

#[tauri::command(async)]
pub fn drop_channel(state: State<'_, AppState>, target_id: String) -> Result<(), String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    ssh::drop_channel(&state, &target);
    Ok(())
}

/// Turns password-free background access on (installs RoboLink's public key over the session the
/// user has already logged in with) or off (removes it again when the board is reachable).
#[tauri::command(async)]
pub fn set_key_login(
    state: State<'_, AppState>,
    target_id: String,
    enabled: bool,
) -> Result<Target, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    if enabled {
        ssh::install_app_key(&state, &target)?;
    } else {
        let key = ssh::app_public_key(&state)
            .map_err(|e| format!("无法读取本机公钥，未关闭免密连接：{e}"))?;
        let script = format!(
            "f=\"$HOME/.ssh/authorized_keys\"; [ -f \"$f\" ] && grep -vxF {key} \"$f\" > \"$f.robolink\"; [ -f \"$f.robolink\" ] && cat \"$f.robolink\" > \"$f\"; rm -f \"$f.robolink\"",
            key = ssh::shell_quote(&key)
        );
        ssh::remote_command(&state, &target, &script)
            .map_err(|e| format!("无法从机器人移除公钥，未关闭免密连接：{e}"))?;
    }
    let mut targets = state.load_targets()?;
    let entry = targets
        .iter_mut()
        .find(|t| t.id == target.id)
        .ok_or("找不到所选机器人")?;
    entry.key_login = enabled;
    let updated = entry.clone();
    state.save_targets(&targets)?;
    if !enabled {
        ssh::drop_channel(&state, &target);
    }
    Ok(updated)
}

fn move_target(
    targets: &mut [Target],
    index: usize,
    address: Ipv4Addr,
    interface: Option<&str>,
) -> Option<TargetMove> {
    let new_host = address.to_string();
    let current = &targets[index];
    if current.host == new_host || current.host.parse::<Ipv4Addr>().is_err() {
        return None;
    }
    // Never create two entries for the same login.
    if targets.iter().enumerate().any(|(i, t)| {
        i != index && t.host == new_host && t.port == current.port && t.username == current.username
    }) {
        return None;
    }
    let entry = &mut targets[index];
    let old_host = std::mem::replace(&mut entry.host, new_host.clone());
    if let Some(interface) = interface {
        entry.interface = Some(interface.to_string());
    }
    Some(TargetMove {
        target_id: entry.id.clone(),
        name: entry.name.clone(),
        old_host,
        new_host,
        interface: entry.interface.clone(),
    })
}

/// Follows boards whose IP changed: a discovered device whose MAC belongs to a saved robot updates
/// that robot's address. The pinned host key still decides at connect time whether it is the same
/// board, so a spoofed MAC cannot get any further than a "host key changed" refusal.
fn apply_seen_devices(targets: &mut [Target], seen: &[SeenDevice]) -> Vec<TargetMove> {
    let mut moves = Vec::new();
    for index in 0..targets.len() {
        if targets[index].macs.is_empty() {
            continue;
        }
        let matches = seen
            .iter()
            .filter_map(|device| {
                let mac = normalize_mac(&device.mac)?;
                let address = device.address.parse::<Ipv4Addr>().ok()?;
                targets[index]
                    .macs
                    .contains(&mac)
                    .then_some((address, device.interface.as_str()))
            })
            .collect::<Vec<_>>();
        // Still visible at its saved address (possibly next to a second address): nothing to do.
        if matches.is_empty()
            || matches
                .iter()
                .any(|(address, _)| address.to_string() == targets[index].host)
        {
            continue;
        }
        let (address, interface) = matches[0];
        let interface = validate_ifname(interface).is_ok().then_some(interface);
        if let Some(moved) = move_target(targets, index, address, interface) {
            moves.push(moved);
        }
    }
    moves
}

/// Unprivileged "where did the board go": nudges every address of the directly connected subnets so
/// the kernel resolves them, then looks for the robot's MAC in the neighbour table.
#[tauri::command(async)]
pub fn relocate_target(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<Option<TargetMove>, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    relocate_by_ipv4(&state, &target)
}

fn relocate_by_ipv4(state: &AppState, target: &Target) -> Result<Option<TargetMove>, String> {
    if target.macs.is_empty() || target.host.parse::<Ipv4Addr>().is_err() {
        return Ok(None);
    }
    let host = get_host_info()?;
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    let _ = socket.set_nonblocking(true);
    let mut sent = 0usize;
    for interface in host
        .interfaces
        .iter()
        .filter(|item| item.carrier && item.kind != "其他")
    {
        for cidr in &interface.ipv4 {
            let Some((ip, prefix)) = cidr.split_once('/') else {
                continue;
            };
            let (Ok(ip), Ok(prefix)) = (ip.parse::<Ipv4Addr>(), prefix.parse::<u32>()) else {
                continue;
            };
            // Larger subnets (and 169.254/16) would mean tens of thousands of probes.
            if !(22..=30).contains(&prefix) {
                continue;
            }
            let mask = u32::MAX << (32 - prefix);
            let base = u32::from(ip) & mask;
            for offset in 1..(!mask) {
                let candidate = Ipv4Addr::from(base | offset);
                if candidate != ip {
                    let _ = socket.send_to(&[0], SocketAddrV4::new(candidate, 9));
                    sent += 1;
                    if sent % 64 == 0 {
                        thread::sleep(Duration::from_millis(15));
                    }
                }
            }
        }
    }
    if sent > 0 {
        thread::sleep(Duration::from_millis(1300));
    }
    let rows = Command::new("ip")
        .args(["-j", "-4", "neigh", "show"])
        .output()
        .ok()
        .and_then(|out| serde_json::from_slice::<Vec<Value>>(&out.stdout).ok())
        .unwrap_or_default();
    let seen = fresh_neighbors(&rows);
    let mut targets = state.load_targets()?;
    let moves = apply_seen_devices(&mut targets, &seen);
    if moves.is_empty() {
        return Ok(None);
    }
    state.save_targets(&targets)?;
    let Some(moved) = moves.into_iter().find(|m| m.target_id == target.id) else {
        return Ok(None);
    };
    ssh::drop_channel(state, target);
    Ok(Some(moved))
}

/// Neighbours that answered just now. STALE/DELAY entries are leftovers that prove nothing.
fn fresh_neighbors(rows: &[Value]) -> Vec<SeenDevice> {
    rows.iter()
        .filter_map(|row| {
            let reachable = row
                .get("state")
                .and_then(Value::as_array)
                .is_some_and(|states| states.iter().any(|s| s.as_str() == Some("REACHABLE")));
            reachable.then(|| {
                Some(SeenDevice {
                    address: row.get("dst")?.as_str()?.to_string(),
                    mac: row.get("lladdr")?.as_str()?.to_string(),
                    interface: row.get("dev")?.as_str()?.to_string(),
                })
            })?
        })
        .collect()
}

/// Reboots or powers off the board. The command is detached so the SSH call returns before the
/// link goes down.
#[tauri::command(async)]
pub fn power_action(
    state: State<'_, AppState>,
    target_id: String,
    action: String,
    sudo_password: Option<String>,
) -> Result<String, String> {
    let verb = match action.as_str() {
        "reboot" => "reboot",
        "poweroff" => "poweroff",
        _ => return Err("不支持的电源操作".into()),
    };
    let target = ssh::lookup_target(&state, &target_id)?;
    let detached = format!("nohup sh -c 'sleep 1; systemctl {verb}' >/dev/null 2>&1 &");
    let has_password = sudo_password.as_deref().is_some_and(|p| !p.is_empty());
    let script = if has_password {
        detached
    } else {
        format!(
            "if [ \"$(id -u)\" = 0 ]; then {detached}\nelif sudo -n true 2>/dev/null; then sudo -n sh -c {quoted}\nelse echo 'interactive authentication required' >&2; exit 1; fi",
            quoted = ssh::shell_quote(&detached)
        )
    };
    ssh::remote_command_with(&state, &target, &script, sudo_options(&sudo_password))?;
    Ok(if verb == "reboot" {
        "已让开发板重启".into()
    } else {
        "已让开发板关机".into()
    })
}

const DIAGNOSTICS_SCRIPT: &str = r#"
s() { printf '\n===== %s =====\n' "$1"; }
r() { if [ "$(id -u)" = 0 ]; then "$@"; elif sudo -n true 2>/dev/null; then sudo -n "$@"; else "$@"; fi; }
export LC_ALL=C
s "基本信息"; date; uname -a; uptime; (grep -E '^(PRETTY_NAME|VERSION)=' /etc/os-release) 2>&1
s "磁盘 df -h"; df -h 2>&1
s "内存 free -m"; free -m 2>&1
s "温度"; for z in /sys/class/thermal/thermal_zone*; do [ -r "$z/temp" ] && echo "$(cat "$z/type" 2>/dev/null): $(cat "$z/temp")"; done 2>&1
s "ip a"; ip a 2>&1
s "ip route"; ip route 2>&1
s "nmcli device"; nmcli device status 2>&1
s "nmcli connection"; nmcli -f NAME,TYPE,DEVICE,STATE connection show 2>&1
s "rfkill"; rfkill list 2>&1
s "失败的服务"; systemctl --failed --no-pager 2>&1
s "dmesg（最后 200 行）"; r dmesg 2>&1 | tail -n 200
s "journalctl -b（最后 400 行）"; r journalctl -b -n 400 --no-pager 2>&1
exit 0
"#;

/// Collects the usual "what is wrong with this board" outputs into one text file on this PC.
#[tauri::command(async)]
pub fn collect_diagnostics(
    state: State<'_, AppState>,
    target_id: String,
    sudo_password: Option<String>,
) -> Result<DiagnosticsReport, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let mut options = sudo_options(&sudo_password);
    options.timeout_secs = Some(60);
    let body = ssh::remote_command_with(&state, &target, DIAGNOSTICS_SCRIPT, options)?;
    let stamp =
        command_text("date", &["+%Y%m%d-%H%M%S-%3N"]).unwrap_or_else(|_| "report".into());
    let safe_name = target
        .name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect::<String>();
    let directory = dirs::home_dir()
        .ok_or("找不到用户主目录")?
        .join("RoboLink-diagnostics");
    fs::create_dir_all(&directory).map_err(|e| format!("无法创建诊断目录：{e}"))?;
    let path = directory.join(format!("{safe_name}-{stamp}.txt"));
    let header = format!(
        "RoboLink 诊断报告\n设备：{}（{}@{}:{}）\n",
        target.name, target.username, target.host, target.port
    );
    let contents = format!("{header}{body}");
    fs::write(&path, &contents).map_err(|e| format!("写入诊断文件失败：{e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    let preview = if contents.chars().count() > 30_000 {
        let tail = contents
            .chars()
            .skip(contents.chars().count() - 30_000)
            .collect::<String>();
        format!("…（只显示最后一部分，完整内容见文件）\n{tail}")
    } else {
        contents.clone()
    };
    Ok(DiagnosticsReport {
        path: path.display().to_string(),
        bytes: contents.len(),
        preview,
    })
}

#[tauri::command(async)]
pub fn forget_host_key(state: State<'_, AppState>, target_id: String) -> Result<(), String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    ssh::forget_host_key(&state, &target)
}

#[tauri::command(async)]
pub fn ssh_connection_ready(state: State<'_, AppState>, target_id: String) -> Result<bool, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    ssh::connection_ready(&state, &target)
}

fn trusted_network_helper() -> Result<std::path::PathBuf, String> {
    let executable = std::env::current_exe().map_err(|e| format!("无法定位 RoboLink 程序：{e}"))?;
    let helper = executable
        .parent()
        .ok_or("无法定位 RoboLink 安装目录")?
        .join("robolink-net-helper");
    let metadata = fs::symlink_metadata(&helper)
        .map_err(|_| "没有找到系统安装的网络助手。请使用 RoboLink .deb 安装包；源码开发模式不会启用本机网络修改。".to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(
            "网络助手安装路径不安全，已拒绝运行。请重新安装正式的 RoboLink .deb 候选包。".into(),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err("网络助手必须由系统包管理器安装为 root 所有且不可被普通用户改写。请重新安装 RoboLink .deb 候选包。".into());
        }
        let directory = helper.parent().ok_or("无法定位网络助手安装目录")?;
        let directory_metadata = fs::symlink_metadata(directory)
            .map_err(|e| format!("读取网络助手安装目录失败：{e}"))?;
        if directory_metadata.file_type().is_symlink()
            || !directory_metadata.is_dir()
            || directory_metadata.uid() != 0
            || directory_metadata.mode() & 0o022 != 0
        {
            return Err("网络助手所在目录不是 root 所有的受保护系统目录，已拒绝提权。".into());
        }
    }
    Ok(helper)
}

pub(crate) fn run_network_helper(arguments: &[String]) -> Result<String, String> {
    let helper = trusted_network_helper()?;
    let output = Command::new("/usr/bin/pkexec")
        .arg(helper)
        .args(arguments)
        .output()
        .map_err(|e| format!("无法打开系统授权弹窗：{e}。请确认桌面环境安装并运行了 polkit。"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(network_helper_failure(output.status.code(), &detail));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn network_helper_failure(exit_code: Option<i32>, detail: &str) -> String {
    if let Some(operation) = detail.strip_prefix("ROBOLINK_NETWORK_OPERATION: ") {
        return format!("网络操作失败（系统授权已通过）：{operation}");
    }
    let lower = detail.to_ascii_lowercase();
    let authorization_denied = [
        "not authorized",
        "authentication failed",
        "authorization failed",
        "no authentication agent",
        "authentication was dismissed",
    ]
    .iter()
    .any(|marker| lower.contains(marker));
    if exit_code == Some(126) || authorization_denied {
        return "系统授权未完成、未通过或已取消；网络操作没有执行。请在系统授权窗口完成认证后重试。".into();
    }
    if exit_code == Some(127) {
        return if detail.is_empty() {
            "系统授权代理或网络助手无法启动；网络操作没有执行。请检查桌面 PolicyKit 服务和 RoboLink 安装。".into()
        } else {
            format!("系统授权代理或网络助手无法启动；网络操作没有执行：{detail}")
        };
    }
    if !detail.is_empty() {
        return format!("网络操作失败（系统授权已通过）：{detail}");
    }
    format!(
        "网络操作失败（助手退出码 {:?}，未提供错误详情）。",
        exit_code
    )
}

#[tauri::command(async)]
pub fn get_remote_overview(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<RemoteOverview, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    // CPU usage: two /proc/stat samples 0.5 s apart (busy delta / total delta), like top's %CPU.
    let script = r#"printf 'HOST='; hostname; printf '\nUPTIME='; uptime -p 2>/dev/null || uptime; printf '\nLOAD='; awk '{print $1","$2","$3}' /proc/loadavg; printf '\nMEM='; awk '/MemTotal|MemAvailable/ {if ($1=="MemTotal:") t=$2; if ($1=="MemAvailable:") a=$2} END {printf "%s,%s\n",t,a}' /proc/meminfo; printf 'TEMP='; for f in /sys/class/thermal/thermal_zone*/temp; do if [ -r "$f" ]; then awk '{printf "%.1f\n",$1/1000; exit}' "$f"; break; fi; done; printf '\nCORES='; grep -c '^processor' /proc/cpuinfo; a=$(head -1 /proc/stat); sleep 0.5; b=$(head -1 /proc/stat); printf 'CPU=%s|%s\n' "$a" "$b""#;
    let output = ssh::remote_command(&state, &target, script)?;
    let mut map = HashMap::new();
    for line in output.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k, v.trim());
        }
    }
    let mem = map
        .get("MEM")
        .copied()
        .unwrap_or("")
        .split(',')
        .collect::<Vec<_>>();
    Ok(RemoteOverview {
        hostname: map.get("HOST").copied().unwrap_or(&target.name).to_string(),
        uptime: map.get("UPTIME").copied().unwrap_or("未知").to_string(),
        load: map.get("LOAD").copied().unwrap_or("未知").to_string(),
        memory_total_kb: mem.first().and_then(|s| s.parse().ok()),
        memory_available_kb: mem.get(1).and_then(|s| s.parse().ok()),
        temperature_c: map.get("TEMP").and_then(|s| s.parse().ok()),
        cpu_percent: map.get("CPU").and_then(|s| cpu_percent_from_samples(s)),
        cpu_cores: map.get("CORES").and_then(|s| s.parse().ok()),
    })
}

/// `cpu  user nice system idle iowait irq softirq steal …` twice, separated by `|`.
pub(crate) fn cpu_percent_from_samples(text: &str) -> Option<f64> {
    let (a, b) = text.split_once('|')?;
    let parse = |line: &str| -> Option<(u64, u64)> {
        let mut fields = line.split_whitespace();
        if !fields.next()?.starts_with("cpu") {
            return None;
        }
        let values = fields
            .take(8)
            .map(|v| v.parse::<u64>().ok())
            .collect::<Option<Vec<_>>>()?;
        if values.len() < 4 {
            return None;
        }
        let idle = values[3] + values.get(4).copied().unwrap_or(0);
        Some((values.iter().sum(), idle))
    };
    let (t1, i1) = parse(a)?;
    let (t2, i2) = parse(b)?;
    let total = t2.checked_sub(t1)?;
    if total == 0 {
        return Some(0.0);
    }
    let idle = i2.saturating_sub(i1).min(total);
    Some(((total - idle) as f64 * 1000.0 / total as f64).round() / 10.0)
}

#[tauri::command(async)]
pub fn list_services(
    state: State<'_, AppState>,
    target_id: String,
    scope: Option<String>,
) -> Result<Vec<ServiceInfo>, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let user = scope.as_deref() == Some("user");
    let script = if user {
        // An SSH login normally has the user's systemd manager; set the runtime dir explicitly for
        // boards whose sshd does not export XDG_RUNTIME_DIR.
        "export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}; systemctl --user list-units --type=service --all --no-legend --no-pager --plain; printf '\\0'; systemctl --user list-unit-files --type=service --no-legend --no-pager"
    } else {
        "systemctl list-units --type=service --all --no-legend --no-pager --plain --no-ask-password; printf '\\0'; systemctl list-unit-files --type=service --no-legend --no-pager --no-ask-password"
    };
    let output = ssh::remote_command(&state, &target, script).map_err(|e| {
        if user {
            format!(
                "读取用户服务失败（systemctl --user 需要该用户的 systemd 会话）：{}",
                e.trim_start_matches(ssh::SUDO_MARK)
            )
        } else {
            e
        }
    })?;
    let scope_name = if user { "user" } else { "system" };
    let (units, files) = output.split_once('\0').unwrap_or((&output, ""));
    let mut enabled = HashMap::new();
    for line in files.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() >= 2 {
            enabled.insert(fields[0].to_string(), fields[1].to_string());
        }
    }
    let mut services = Vec::new();
    for line in units.lines().filter(|l| !l.trim().is_empty()) {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let name = fields[0];
        if !name.ends_with(".service") {
            continue;
        }
        services.push(ServiceInfo {
            name: name.into(),
            description: if fields.len() > 4 {
                fields[4..].join(" ")
            } else {
                name.into()
            },
            active: fields[2].into(),
            sub_state: fields[3].into(),
            enabled: enabled.get(name).cloned().unwrap_or_else(|| "未知".into()),
            scope: scope_name.into(),
        });
    }
    services.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(services)
}

#[tauri::command(async)]
pub fn service_action(
    state: State<'_, AppState>,
    target_id: String,
    service: String,
    action: String,
    scope: Option<String>,
    sudo_password: Option<String>,
) -> Result<String, String> {
    validate_service_name(&service)?;
    if !["start", "stop", "restart"].contains(&action.as_str()) {
        return Err("不支持的服务操作".into());
    }
    let target = ssh::lookup_target(&state, &target_id)?;
    if scope.as_deref() == Some("user") {
        let script = format!(
            "export XDG_RUNTIME_DIR=${{XDG_RUNTIME_DIR:-/run/user/$(id -u)}}; systemctl --user {action} {service}"
        );
        ssh::remote_command(&state, &target, &script)?;
    } else {
        let script = format!("systemctl --no-ask-password {} {}", action, service);
        ssh::remote_command_with(&state, &target, &script, sudo_options(&sudo_password))?;
    }
    Ok(format!("{service} 已执行 {action}；请刷新状态确认结果"))
}

fn sudo_options(sudo_password: &Option<String>) -> ssh::RemoteOptions<'_> {
    ssh::RemoteOptions {
        sudo_password: sudo_password.as_deref().filter(|p| !p.is_empty()),
        ..Default::default()
    }
}

fn parse_nmcli(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(n) = chars.next() {
                current.push(n);
            }
        } else if c == ':' {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(c);
        }
    }
    fields.push(current);
    fields
}

fn wifi_rows(lines: &str) -> Vec<WifiNetwork> {
    lines
        .lines()
        .filter_map(|line| {
            let f = parse_nmcli(line);
            if f.len() < 4 || f[1].is_empty() {
                return None;
            }
            Some(WifiNetwork {
                in_use: f[0] == "*",
                ssid: f[1].clone(),
                signal: f[2].parse().unwrap_or(0),
                security: f[3].clone(),
            })
        })
        .collect()
}

#[tauri::command(async)]
pub fn get_remote_network(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<RemoteNetwork, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let script = "if ! command -v nmcli >/dev/null 2>&1; then printf 'UNSUPPORTED\\n'; exit 0; fi; printf 'RADIO='; nmcli -t radio wifi 2>/dev/null || true; printf '\\nDEVICES\\n'; nmcli --terse --escape yes --fields DEVICE,TYPE,STATE,CONNECTION device status 2>/dev/null || true; printf '\\nAPS\\n'; nmcli --terse --escape yes --fields IN-USE,SSID,SIGNAL,SECURITY device wifi list 2>/dev/null || true";
    let output = ssh::remote_command(&state, &target, script)?;
    if output.contains("UNSUPPORTED") {
        return Ok(RemoteNetwork {
            supported: false,
            wifi_enabled: false,
            devices: vec![],
            wifi_networks: vec![],
            note: Some("机器人未安装 NetworkManager/nmcli；没有自动改动网络。".into()),
        });
    }
    let radio = output
        .lines()
        .find_map(|l| l.strip_prefix("RADIO="))
        .unwrap_or("");
    let devices_part = output
        .split_once("DEVICES\n")
        .map(|(_, r)| r.split_once("\nAPS\n").map(|(a, _)| a).unwrap_or(r))
        .unwrap_or("");
    let aps_part = output.split_once("\nAPS\n").map(|(_, r)| r).unwrap_or("");
    let devices = devices_part
        .lines()
        .filter_map(|line| {
            let f = parse_nmcli(line);
            if f.len() < 4 {
                return None;
            }
            Some(NetworkDevice {
                device: f[0].clone(),
                kind: f[1].clone(),
                state: f[2].clone(),
                connection: f[3].clone(),
            })
        })
        .collect();
    Ok(RemoteNetwork {
        supported: true,
        wifi_enabled: radio == "enabled",
        devices,
        wifi_networks: wifi_rows(aps_part),
        note: None,
    })
}

#[tauri::command(async)]
pub fn scan_remote_wifi(
    state: State<'_, AppState>,
    target_id: String,
    sudo_password: Option<String>,
) -> Result<WifiScanResult, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    // `list --rescan yes` fails as a whole when polkit refuses the scan (common for a non-root SSH
    // user), so request the rescan separately and still return NetworkManager's cached list.
    let script = "command -v nmcli >/dev/null 2>&1 || { echo '缺少 nmcli'; exit 127; }; R=$(LC_ALL=C nmcli device wifi rescan 2>&1); if [ $? -ne 0 ]; then printf 'RESCAN_ERR %s\n' \"$(printf '%s' \"$R\" | tr '\\n' ' ' | cut -c1-300)\"; else sleep 4; fi; printf 'APS\n'; nmcli --terse --escape yes --fields IN-USE,SSID,SIGNAL,SECURITY device wifi list --rescan no";
    let output = ssh::remote_command_with(&state, &target, script, sudo_options(&sudo_password))?;
    Ok(parse_wifi_scan(&output))
}

fn parse_wifi_scan(output: &str) -> WifiScanResult {
    let (head, aps) = output.split_once("APS\n").unwrap_or(("", output));
    let error = head
        .lines()
        .find_map(|line| line.strip_prefix("RESCAN_ERR "))
        .map(str::trim)
        .filter(|e| !e.is_empty());
    let needs_sudo = error.is_some_and(ssh::looks_like_permission_error);
    let warning = error.map(|e| {
        let lower = e.to_ascii_lowercase();
        let hint = if needs_sudo {
            "机器人上的 SSH 用户没有让 NetworkManager 主动扫描的权限，输入 sudo 密码即可重新扫描。"
        } else if lower.contains("immediately") || lower.contains("not allowed") {
            "NetworkManager 刚扫描过或 Wi‑Fi 不可用，稍等几秒再试。"
        } else {
            "可到终端执行 nmcli device wifi rescan 查看详情。"
        };
        format!("重新扫描未执行（{e}），下面是缓存的结果。{hint}")
    });
    WifiScanResult {
        networks: wifi_rows(aps),
        warning,
        needs_sudo,
    }
}

/// Turns NetworkManager's Wi-Fi radio on/off. A board usually has two independent switches:
/// NetworkManager's WirelessEnabled and the rfkill soft block; also, nmcli cannot do anything when
/// NetworkManager itself is stopped. All three are handled and the resulting state is verified,
/// instead of returning success as soon as nmcli exits 0.
#[tauri::command(async)]
pub fn set_remote_wifi_radio(
    state: State<'_, AppState>,
    target_id: String,
    enabled: bool,
    sudo_password: Option<String>,
) -> Result<String, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let on_off = if enabled { "on" } else { "off" };
    let expected = if enabled { "enabled" } else { "disabled" };
    let script = format!(
        "export LC_ALL=C; command -v nmcli >/dev/null 2>&1 || {{ echo '机器人缺少 nmcli/NetworkManager'; exit 127; }}; \
         if [ {enabled} = true ]; then rfkill unblock wifi >/dev/null 2>&1 || true; fi; \
         if ! nmcli -t general status >/dev/null 2>&1; then \
           systemctl start NetworkManager >/dev/null 2>&1 || true; \
           i=0; while [ $i -lt 8 ] && ! nmcli -t general status >/dev/null 2>&1; do sleep 1; i=$((i+1)); done; \
         fi; \
         OUT=$(nmcli radio wifi {on_off} 2>&1); rc=$?; printf '%s\\n' \"$OUT\"; \
         if [ $rc -eq 0 ]; then \
           i=0; state=''; \
           while [ $i -lt 5 ]; do state=$(nmcli -t radio wifi 2>/dev/null || true); \
             [ \"$state\" = {expected} ] && break; sleep 1; i=$((i+1)); done; \
           if [ \"$state\" != {expected} ]; then \
             echo \"Wi-Fi 无线状态仍为 ${{state:-未知}}（期望 {expected}）\"; \
             command -v rfkill >/dev/null 2>&1 && rfkill list wifi 2>&1 | head -6; rc=1; \
           elif [ {enabled} = true ]; then \
             i=0; DS=''; \
             while [ $i -lt 5 ]; do \
               DS=$(nmcli -t -f DEVICE,TYPE,STATE device status 2>/dev/null | awk -F: '$2==\"wifi\"{{print $3; exit}}'); \
               case \"$DS\" in unavailable|'') sleep 1; i=$((i+1));; *) break;; esac; \
             done; \
             case \"$DS\" in \
               unavailable|unmanaged) echo \"Wi-Fi 设备状态为 $DS（无线已开启但设备不可用）\"; \
                 command -v rfkill >/dev/null 2>&1 && rfkill list wifi 2>&1 | head -6; rc=1;; \
             esac; \
           fi; \
         fi; exit $rc"
    );
    let result = ssh::remote_command_with(&state, &target, &script, sudo_options(&sudo_password));
    match result {
        Ok(output) => Ok(output.trim().to_string()),
        Err(error) => {
            let needs_root = sudo_password.as_deref().is_none_or(str::is_empty);
            // Starting NetworkManager and `rfkill unblock` both need root. The verification failures
            // below are therefore also worth one sudo retry when the first attempt ran unprivileged.
            let may_need_root = error.contains("NetworkManager is not running")
                || error.contains("无线状态仍为")
                || error.contains("设备状态为");
            if needs_root && may_need_root {
                return Err(format!("{}{}", ssh::SUDO_MARK, error));
            }
            Err(error)
        }
    }
}

/// Connects the robot to Wi-Fi without a terminal: the Wi-Fi password goes over ssh's stdin (read by
/// the remote shell), never into the local ssh argv or RoboLink's storage. A rescan is done first so
/// a network that was not in NetworkManager's cache is not reported as missing; saved profiles are
/// also tried when no password was supplied.
#[tauri::command(async)]
pub fn connect_remote_wifi(
    state: State<'_, AppState>,
    target_id: String,
    ssid: String,
    password: Option<String>,
    sudo_password: Option<String>,
) -> Result<String, String> {
    validate_wifi_ssid(&ssid)?;
    let target = ssh::lookup_target(&state, &target_id)?;
    let script = format!(
        "export LC_ALL=C; command -v nmcli >/dev/null 2>&1 || {{ echo '机器人缺少 nmcli/NetworkManager'; exit 127; }}; \
         WP=''; while IFS= read -r L; do case \"$L\" in SECRET:*) WP=${{L#SECRET:}}; break;; esac; done; \
         if ! nmcli -t general status >/dev/null 2>&1; then \
           systemctl start NetworkManager >/dev/null 2>&1 || true; \
           i=0; while [ $i -lt 8 ] && ! nmcli -t general status >/dev/null 2>&1; do sleep 1; i=$((i+1)); done; \
         fi; \
         rfkill unblock wifi >/dev/null 2>&1 || true; \
         nmcli radio wifi on >/dev/null 2>&1 || true; \
         nmcli device wifi rescan >/dev/null 2>&1 || true; sleep 3; \
         if [ -n \"$WP\" ]; then \
           OUT=$(nmcli --wait 45 device wifi connect {ssid} password \"$WP\" 2>&1); rc=$?; \
         else \
           OUT=$(nmcli --wait 45 device wifi connect {ssid} 2>&1); rc=$?; \
           if [ $rc -ne 0 ]; then \
             OUT2=$(nmcli --wait 45 connection up id {ssid} 2>&1); rc=$?; OUT=\"$OUT $OUT2\"; \
           fi; \
         fi; \
         if [ $rc -eq 0 ]; then \
           DEV=$(nmcli -t -f DEVICE,TYPE device status 2>/dev/null | awk -F: '$2==\"wifi\"{{print $1; exit}}'); \
           STATE=''; [ -n \"$DEV\" ] && STATE=$(nmcli -t -f GENERAL.STATE,IP4.ADDRESS device show \"$DEV\" 2>/dev/null | head -2 | tr '\\n' ' '); \
           printf '%s %s\\n' \"$OUT\" \"$STATE\"; \
         else printf '%s\\n' \"$OUT\"; fi; exit $rc",
        ssid = ssh::shell_quote(&ssid)
    );
    let mut options = sudo_options(&sudo_password);
    options.stdin_line = Some(password.as_deref().unwrap_or(""));
    options.timeout_secs = Some(100);
    let output = ssh::remote_command_with(&state, &target, &script, options)?;
    Ok(output.trim().to_string())
}

#[tauri::command(async)]
pub fn start_wifi_connect(
    app: AppHandle,
    state: State<'_, AppState>,
    target_id: String,
    ssid: String,
) -> Result<String, String> {
    validate_wifi_ssid(&ssid)?;
    let target = ssh::lookup_target(&state, &target_id)?;
    let command = with_sudo_retry(&format!(
        "nmcli --ask device wifi connect {}",
        ssh::shell_quote(&ssid)
    ));
    ssh::start_terminal(&app, &state, &target, Some(&command))
}

/// Runs an interactive command in the robot terminal; if it fails, offers (does not force) a retry
/// with sudo, since NetworkManager/BlueZ often refuse a non-root SSH user. The sudo password is typed
/// in the terminal and never passes through RoboLink.
fn with_sudo_retry(command: &str) -> String {
    format!(
        "{command}; rc=$?; if [ $rc -ne 0 ] && command -v sudo >/dev/null 2>&1; then printf '\\n命令失败（退出码 %s）。如果上面提示权限不足（Not authorized / Insufficient privileges / Access denied），按回车用 sudo 重试；按 Ctrl+C 结束。\\n' \"$rc\"; read _ && sudo {command}; fi"
    )
}

const BT_SCRIPT_HEAD: &str =
    "command -v bluetoothctl >/dev/null 2>&1 || { echo 'UNSUPPORTED'; exit 0; }; export LC_ALL=C; ";
// One SSH round trip: errors are kept (not sent to /dev/null) so permission problems are visible, and
// `info` is read for every device in the same call instead of one SSH command per device.
const BT_SCRIPT_TAIL: &str = "printf 'SHOW\\n'; bluetoothctl show 2>&1; printf '\\nINFO\\n'; bluetoothctl devices 2>/dev/null | awk '$1==\"Device\"{print $2}' | head -30 | while read -r m; do printf '@@DEV %s\\n' \"$m\"; bluetoothctl info \"$m\" 2>/dev/null; done";
const BT_SCAN: &str = "S=$(bluetoothctl --timeout 10 scan on 2>&1); printf 'SCAN\\n%s\\n' \"$S\" | grep -i -E 'fail|error|denied|not available|not ready' | head -3; ";

fn parse_bt_info(info: &str) -> Vec<BluetoothDevice> {
    let mut devices = Vec::new();
    for block in info.split("@@DEV ").skip(1) {
        let mut lines = block.lines();
        let mac = lines.next().unwrap_or("").trim().to_ascii_uppercase();
        if validate_mac(&mac).is_err() {
            continue;
        }
        let mut name = String::new();
        let (mut paired, mut connected, mut trusted, mut audio) = (false, false, false, false);
        for line in lines {
            let line = line.trim();
            if line.starts_with("Icon: audio")
                || line.contains("Audio Sink")
                || line.contains("Headset")
                || line.contains("Handsfree")
            {
                audio = true;
            }
            if let Some(v) = line.strip_prefix("Name: ") {
                name = v.trim().to_string();
            } else if name.is_empty() {
                if let Some(v) = line.strip_prefix("Alias: ") {
                    name = v.trim().to_string();
                }
            }
            match line {
                "Paired: yes" => paired = true,
                "Connected: yes" => connected = true,
                "Trusted: yes" => trusted = true,
                _ => {}
            }
        }
        if name.is_empty() {
            name = mac.clone();
        }
        devices.push(BluetoothDevice {
            address: mac,
            name,
            paired,
            connected,
            trusted,
            audio,
        });
    }
    devices.sort_by_key(|device| {
        (
            !device.connected,
            !device.paired,
            device.name.to_lowercase(),
        )
    });
    devices.dedup_by(|a, b| a.address == b.address);
    devices
}

/// bluetoothctl often exits 0 even when the D-Bus call failed; look at what it printed.
fn bluetoothctl_result(output: &str) -> Result<(), String> {
    let failure = output.lines().map(str::trim).find(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("failed")
            || lower.contains("org.bluez.error")
            || lower.contains("access denied")
            || lower.contains("no default controller")
            || lower.contains("not available")
    });
    match failure {
        None => Ok(()),
        Some(line) if ssh::looks_like_permission_error(line) => {
            Err(format!("{}{line}", ssh::SUDO_MARK))
        }
        Some(line) => Err(format!("蓝牙操作失败：{line}。{}", bt_problem_hint(line))),
    }
}

fn bt_problem_hint(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    if lower.contains("denied") || lower.contains("not authorized") {
        "机器人上的 SSH 用户没有访问 BlueZ 的权限：可输入 sudo 密码执行，或把该用户加入 bluetooth 组（sudo usermod -aG bluetooth $USER 后重新登录）。".into()
    } else if lower.contains("no default controller") {
        "机器人没有可用的蓝牙适配器：确认板子有蓝牙模块，并执行 sudo systemctl start bluetooth、rfkill unblock bluetooth。".into()
    } else if lower.contains("blocked") {
        "蓝牙适配器被 rfkill 软/硬阻塞：先执行 sudo rfkill unblock bluetooth；硬阻塞还需要拨动板子上的无线开关。".into()
    } else if lower.contains("waiting to connect to bluetoothd") {
        "bluetoothd 没有运行：在终端执行 sudo systemctl start bluetooth。".into()
    } else if lower.contains("not available") {
        "机器人蓝牙缓存里已经没有这个设备：BlueZ 会在扫描结束约 30 秒后清掉未配对的设备。让设备进入配对模式，再点「配对并连接」，RoboLink 会边扫描边等它出现。".into()
    } else if lower.contains("profile-unavailable") || lower.contains("profile unavailable") {
        "设备连上了但没有可用的音频协议：耳机/音箱需要机器人上该用户的 PulseAudio 或 PipeWire 正在运行（有桌面登录，或 systemctl --user start pipewire pipewire-pulse / pulseaudio）。".into()
    } else if lower.contains("authenticationfailed")
        || lower.contains("authentication failed")
        || lower.contains("authenticationrejected")
        || lower.contains("authenticationcanceled")
    {
        "配对认证失败：确认设备处于配对模式；需要输入 PIN 的设备（键盘等）请用「在终端里配对」。"
            .into()
    } else if lower.contains("page-timeout")
        || lower.contains("page timeout")
        || lower.contains("hostdown")
        || lower.contains("host is down")
    {
        "设备没有回应：确认设备已开机、在附近，且没有被其他手机或电脑连着。".into()
    } else if lower.contains("alreadyexists") || lower.contains("already exists") {
        "设备已经配对过；可以直接连接，若仍失败先移除配对再重新配对。".into()
    } else {
        "可在终端执行 bluetoothctl show 查看详情。".into()
    }
}

fn parse_bluetooth_output(output: &str) -> BluetoothSnapshot {
    if output.lines().any(|l| l.trim() == "UNSUPPORTED") {
        return BluetoothSnapshot {
            installed: false,
            available: false,
            powered: false,
            adapter: String::new(),
            devices: vec![],
            note: Some("机器人未安装 bluetoothctl（BlueZ）。".into()),
            needs_sudo: false,
        };
    }
    let scan_errors = output
        .split_once("SCAN\n")
        .map(|(_, r)| r.split_once("SHOW\n").map(|(a, _)| a).unwrap_or(r))
        .unwrap_or("")
        .trim()
        .to_string();
    let show = output
        .split_once("SHOW\n")
        .map(|(_, r)| r.split_once("\nINFO\n").map(|(a, _)| a).unwrap_or(r))
        .unwrap_or("");
    let info = output.split_once("\nINFO\n").map(|(_, r)| r).unwrap_or("");
    let adapter = show
        .lines()
        .find_map(|l| l.trim().strip_prefix("Controller "))
        .and_then(|x| x.split_whitespace().next())
        .unwrap_or("")
        .to_string();
    let powered = show.lines().any(|l| l.trim() == "Powered: yes");
    let needs_sudo =
        ssh::looks_like_permission_error(show) || ssh::looks_like_permission_error(&scan_errors);
    let note = if adapter.is_empty() {
        let detail = show
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        let detail = if detail.is_empty() {
            "bluetoothctl show 没有输出".to_string()
        } else {
            detail
        };
        Some(format!(
            "无法读取蓝牙适配器（{detail}）。{}",
            bt_problem_hint(&detail)
        ))
    } else if !scan_errors.is_empty() {
        Some(format!(
            "扫描未完成（{}）。{}",
            scan_errors.replace('\n', " "),
            bt_problem_hint(&scan_errors)
        ))
    } else {
        None
    };
    BluetoothSnapshot {
        installed: true,
        available: !adapter.is_empty(),
        powered,
        adapter,
        devices: parse_bt_info(info),
        note,
        needs_sudo,
    }
}

fn bluetooth_parts(
    state: &AppState,
    target: &Target,
    scan: bool,
    sudo_password: &Option<String>,
) -> Result<BluetoothSnapshot, String> {
    let script = format!(
        "{BT_SCRIPT_HEAD}{}{BT_SCRIPT_TAIL}",
        if scan { BT_SCAN } else { "" }
    );
    let mut options = sudo_options(sudo_password);
    options.timeout_secs = Some(25);
    let output = match ssh::remote_command_with(state, target, &script, options) {
        Ok(output) => output,
        Err(error) if error.contains("Waiting to connect to bluetoothd") => {
            // bluetoothctl blocks on D-Bus when bluetoothd is stopped. Don't hide the page: the
            // "power on" action is exactly what can start the service from the UI.
            return Ok(BluetoothSnapshot {
                installed: true,
                available: false,
                powered: false,
                adapter: String::new(),
                devices: vec![],
                note: Some(
                    "蓝牙服务 bluetoothd 没有运行；可点击“开启蓝牙”尝试启动 bluetooth.service。"
                        .into(),
                ),
                needs_sudo: true,
            });
        }
        Err(error) => return Err(error),
    };
    Ok(parse_bluetooth_output(&output))
}

#[tauri::command(async)]
pub fn get_bluetooth_snapshot(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<BluetoothSnapshot, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    bluetooth_parts(&state, &target, false, &None)
}

#[tauri::command(async)]
pub fn scan_bluetooth(
    state: State<'_, AppState>,
    target_id: String,
    sudo_password: Option<String>,
) -> Result<BluetoothSnapshot, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    bluetooth_parts(&state, &target, true, &sudo_password)
}

/// Powers the BlueZ adapter on/off and returns the refreshed snapshot from the same SSH operation.
/// A powered-off adapter is not the only reason a board cannot use Bluetooth: bluetoothd is often
/// stopped and the radio is soft-blocked by rfkill. Those two need root, so handle them here instead
/// of leaving the UI with a "cannot read adapter" dead end.
#[tauri::command(async)]
pub fn set_bluetooth_power(
    state: State<'_, AppState>,
    target_id: String,
    enabled: bool,
    sudo_password: Option<String>,
) -> Result<BluetoothSnapshot, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let power = if enabled { "on" } else { "off" };
    let prepare = if enabled {
        "rfkill unblock bluetooth >/dev/null 2>&1 || true; \
         if ! systemctl is-active --quiet bluetooth 2>/dev/null; then \
           systemctl start bluetooth >/dev/null 2>&1 || true; sleep 2; \
         fi; "
    } else {
        ""
    };
    let verify = if enabled {
        "if [ $rc -eq 0 ]; then \
           i=0; while [ $i -lt 5 ]; do \
             bluetoothctl show 2>/dev/null | grep -q 'Powered: yes' && break; \
             sleep 1; i=$((i+1)); \
           done; \
           if ! bluetoothctl show 2>/dev/null | grep -q 'Powered: yes'; then \
             echo '适配器仍未上电：请检查 rfkill、蓝牙模块和 bluetooth.service'; rc=1; \
           fi; \
         fi; "
    } else {
        ""
    };
    let script = format!(
        "export LC_ALL=C; command -v bluetoothctl >/dev/null 2>&1 || {{ echo 'UNSUPPORTED'; exit 0; }}; \
         {prepare}OUT=$(bluetoothctl power {power} 2>&1); rc=$?; printf '%s\\n' \"$OUT\"; \
         {verify}exit $rc"
    );
    let result = ssh::remote_command_with(&state, &target, &script, sudo_options(&sudo_password));
    match result {
        Ok(output) => bluetoothctl_result(&output)?,
        Err(error) => {
            let needs_root = sudo_password.as_deref().is_none_or(str::is_empty);
            // BlueZ reports missing privileges under several names depending on the version
            // (org.bluez.Error.NotAuthorized, .Failed, AccessDenied, ...). A power operation is
            // privileged, so retry once with sudo for any Bluetooth-level failure; if it still fails
            // the second time the user sees the real reason.
            let lower = error.to_ascii_lowercase();
            let service_hint = error.contains("waiting to connect to bluetoothd")
                || error.contains("not available")
                || error.contains("not authorized")
                || error.contains("仍未上电")
                || error.contains("适配器")
                || lower.contains("bluez")
                || lower.contains("bluetoothctl");
            if needs_root && service_hint && !error.starts_with(ssh::SUDO_MARK) {
                return Err(format!("{}{}", ssh::SUDO_MARK, error));
            }
            return Err(error);
        }
    }
    // Read everything back under the same privilege level; a plain snapshot may be denied and would
    // otherwise reset the page to "adapter unavailable" right after a successful power-on.
    bluetooth_parts(&state, &target, false, &sudo_password)
}

/// Pair (when needed), trust and connect in ONE bluetoothctl session that keeps discovery running
/// and has an agent registered. Separate one-shot calls failed intermittently: BlueZ forgets an
/// unpaired device ~30 s after a scan stops ("not available"), one-shot `pair` may run without an
/// agent, and an untrusted device is refused when it reconnects by itself.
fn bt_connect_script(mac: &str) -> String {
    format!(
        r#"export LC_ALL=C
command -v bluetoothctl >/dev/null 2>&1 || {{ echo 'RESULT:FAIL 机器人未安装 bluetoothctl'; exit 0; }}
M='{mac}'
D=$(mktemp -d) || exit 1
mkfifo "$D/in"
bluetoothctl < "$D/in" > "$D/out" 2>&1 &
BP=$!
exec 3> "$D/in"
say() {{ printf '%s\n' "$1" >&3; }}
info() {{ bluetoothctl info "$M" 2>/dev/null; }}
has() {{ info | grep -q "$1"; }}
fail() {{ echo "STEP:$1"; tail -n 20 "$D/out" | tr -d '\r' | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | grep -iE 'fail|error|not available|denied|not authorized' | tail -n 3; echo "RESULT:FAIL $2"; say 'scan off'; say quit; exec 3>&-; sleep 0.5; kill $BP 2>/dev/null; rm -rf "$D"; exit 0; }}
say 'agent NoInputNoOutput'
say 'default-agent'
sleep 0.5
if ! has 'Paired: yes'; then
  echo 'STEP:scan'
  say 'scan on'
  i=0; until has 'Alias:'; do i=$((i+1)); [ $i -ge 20 ] && fail scan '20 秒内没有扫描到这个设备'; sleep 1; done
  echo 'STEP:pair'
  say "pair $M"
  i=0; until has 'Paired: yes'; do
    i=$((i+1)); [ $i -ge 25 ] && fail pair '配对超时'
    grep -qiE 'Failed to pair|AuthenticationFailed|AuthenticationRejected|AuthenticationCanceled' "$D/out" && fail pair '配对失败'
    sleep 1
  done
  say 'scan off'
fi
if ! has 'Trusted: yes'; then echo 'STEP:trust'; say "trust $M"; sleep 1; fi
if ! has 'Connected: yes'; then
  echo 'STEP:connect'
  say "connect $M"
  i=0; until has 'Connected: yes'; do
    i=$((i+1)); [ $i -ge 20 ] && fail connect '连接超时'
    grep -qiE 'Failed to connect|br-connection' "$D/out" && fail connect '连接失败'
    sleep 1
  done
fi
# Some devices drop again a few seconds later when no profile is accepted (audio without a sound server).
sleep 3
has 'Connected: yes' || fail connect '连接后又断开了'
echo 'STEP:done'
echo 'RESULT:OK'
say quit; exec 3>&-; sleep 0.5; kill $BP 2>/dev/null; rm -rf "$D"
"#
    )
}

fn bt_connect_outcome(output: &str, audio: bool) -> Result<(), String> {
    if output.lines().any(|l| l.trim() == "RESULT:OK") {
        return Ok(());
    }
    let reason = output
        .lines()
        .find_map(|l| l.trim().strip_prefix("RESULT:FAIL "))
        .unwrap_or("没有完成")
        .to_string();
    let details = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("STEP:") && !l.starts_with("RESULT:"))
        .collect::<Vec<_>>()
        .join(" / ");
    if ssh::looks_like_permission_error(&details) {
        return Err(format!("{}{details}", ssh::SUDO_MARK));
    }
    let mut hint = bt_problem_hint(&details);
    if hint.starts_with("可在终端") {
        hint = match reason.as_str() {
            r if r.contains("扫描") => {
                "让设备进入配对模式（指示灯快闪），并靠近机器人后重试。".into()
            }
            r if r.contains("断开") && audio => bt_problem_hint("profile-unavailable"),
            r if r.contains("配对") => bt_problem_hint("authenticationfailed"),
            _ => bt_problem_hint(&reason),
        };
    }
    Err(format!(
        "蓝牙{reason}{}。{hint}",
        if details.is_empty() {
            String::new()
        } else {
            format!("（{details}）")
        }
    ))
}

#[tauri::command(async)]
pub fn bluetooth_action(
    app: AppHandle,
    state: State<'_, AppState>,
    target_id: String,
    address: String,
    action: String,
    audio: Option<bool>,
    sudo_password: Option<String>,
) -> Result<Option<String>, String> {
    validate_mac(&address)?;
    let target = ssh::lookup_target(&state, &target_id)?;
    let mac = address.to_ascii_uppercase();
    match action.as_str() {
        // Interactive pairing for devices that need a PIN or confirmation.
        "pair-terminal" => Ok(Some(ssh::start_terminal(
            &app,
            &state,
            &target,
            Some(&with_sudo_retry(&format!(
                "bluetoothctl --agent KeyboardDisplay pair {m} && bluetoothctl trust {m}",
                m = ssh::shell_quote(&mac)
            ))),
        )?)),
        "connect" | "pair" => {
            let mut options = sudo_options(&sudo_password);
            options.timeout_secs = Some(90);
            let output =
                ssh::remote_command_with(&state, &target, &bt_connect_script(&mac), options)?;
            bt_connect_outcome(&output, audio.unwrap_or(false))?;
            Ok(None)
        }
        "disconnect" | "remove" | "trust" => {
            let output = ssh::remote_command_with(
                &state,
                &target,
                &format!("bluetoothctl {} {} 2>&1", action, ssh::shell_quote(&mac)),
                sudo_options(&sudo_password),
            )?;
            bluetoothctl_result(&output)?;
            Ok(None)
        }
        _ => Err("不支持的蓝牙操作".into()),
    }
}

/// Everything needed to tell why Bluetooth misbehaves, in one text block.
#[tauri::command(async)]
pub fn bluetooth_diagnose(
    state: State<'_, AppState>,
    target_id: String,
    sudo_password: Option<String>,
) -> Result<String, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let script = r#"export LC_ALL=C
sec() { printf '\n===== %s =====\n' "$1"; }
sec 'rfkill'; rfkill list bluetooth 2>&1 || echo '(rfkill 不可用)'
sec 'bluetooth.service'; systemctl is-active bluetooth 2>&1; systemctl status bluetooth --no-pager -n 0 2>&1 | head -n 6
sec 'bluetoothctl show'; timeout 5 bluetoothctl show 2>&1 | head -n 20
sec '已配对设备'; timeout 5 bluetoothctl devices Paired 2>/dev/null || timeout 5 bluetoothctl paired-devices 2>&1
sec '用户与组'; id
sec '音频服务'; (pactl info 2>&1 | grep -E 'Server Name|Default Sink' ) || echo '当前用户没有可用的 PulseAudio/PipeWire（耳机/音箱需要它）'
sec 'bluetoothd 最近日志'; journalctl -u bluetooth -n 30 --no-pager 2>&1 | tail -n 30
sec 'btmgmt'; timeout 3 btmgmt info 2>&1 | head -n 12
exit 0"#;
    ssh::remote_command_with(&state, &target, script, sudo_options(&sudo_password))
}

/// Parses `pactl list sinks|sources` the way GNOME/Ubuntu Settings presents them: one entry per
/// available port, labelled "<port description> - <card description>" (e.g. "Headphones - USB Audio"),
/// falling back to the sink/source Description when it has no ports. Monitor sources are skipped.
fn parse_pactl_devices(text: &str, default: &str) -> Vec<AudioDevice> {
    let mut devices = Vec::new();
    let blocks = text
        .split('\n')
        .fold(Vec::<Vec<&str>>::new(), |mut acc, line| {
            if line.starts_with("Sink #") || line.starts_with("Source #") {
                acc.push(Vec::new());
            } else if let Some(block) = acc.last_mut() {
                block.push(line);
            }
            acc
        });
    for block in blocks {
        let field = |key: &str| {
            block
                .iter()
                .find_map(|l| l.trim().strip_prefix(key).map(|v| v.trim().to_string()))
                .unwrap_or_default()
        };
        let property = |key: &str| {
            block
                .iter()
                .find_map(|l| {
                    let (k, v) = l.trim().split_once(" = ")?;
                    (k == key).then(|| v.trim().trim_matches('"').to_string())
                })
                .unwrap_or_default()
        };
        let name = field("Name:");
        if name.is_empty() || name.ends_with(".monitor") || property("device.class") == "monitor" {
            continue;
        }
        let description = field("Description:");
        let card = property("device.description");
        let card = if card.is_empty() {
            description.clone()
        } else {
            card
        };
        let active = field("Active Port:");
        // Port lines sit between "Ports:" and the next top-level field, indented by two tabs.
        let mut ports = Vec::new();
        let mut in_ports = false;
        for line in &block {
            if line.trim_start() == "Ports:" {
                in_ports = true;
                continue;
            }
            if in_ports {
                if !line.starts_with("\t\t") {
                    break;
                }
                let entry = line.trim();
                let Some((port, rest)) = entry.split_once(": ") else {
                    continue;
                };
                if port.contains(' ') && !port.starts_with('[') {
                    continue; // a property line of the previous port, not a port
                }
                // The trailing "(type: …, priority: …, availability)" is metadata; labels may contain "(" too.
                let label = rest
                    .rfind(" (")
                    .filter(|i| rest[*i..].contains("priority"))
                    .map_or(rest, |i| &rest[..i])
                    .trim()
                    .to_string();
                let unavailable =
                    rest.contains("not available") && !rest.contains("availability unknown");
                if !unavailable || port == active {
                    ports.push((port.to_string(), label));
                }
            }
        }
        if ports.is_empty() {
            devices.push(AudioDevice {
                is_default: name == default,
                description: if description.is_empty() {
                    name.replace('_', " ")
                } else {
                    description
                },
                name,
                port: None,
            });
            continue;
        }
        for (port, label) in ports {
            devices.push(AudioDevice {
                is_default: name == default && port == active,
                description: if card.is_empty() {
                    label
                } else {
                    format!("{label} - {card}")
                },
                name: name.clone(),
                port: Some(port),
            });
        }
    }
    devices
}

fn parse_alsa_devices(text: &str, direction: &str) -> Vec<AudioDevice> {
    let mut seen = HashSet::new();
    text.lines()
        .filter_map(|line| {
            let (index, details) = line.split_once(": ")?;
            let (card, device) = index.split_once('-')?;
            let card = card.parse::<u32>().ok()?;
            let device = device.parse::<u32>().ok()?;
            let mut fields = details.split(" : ");
            let description = fields.next()?.trim();
            let has_direction = fields.any(|field| {
                field
                    .strip_prefix(direction)
                    .and_then(|count| count.split_whitespace().next())
                    .and_then(|count| count.parse::<u32>().ok())
                    .is_some_and(|count| count > 0)
            });
            if description.is_empty() || !has_direction {
                return None;
            }
            let name = format!("hw:{card},{device}");
            if !seen.insert(name.clone()) {
                return None;
            }
            Some(AudioDevice {
                name,
                description: description.to_string(),
                is_default: false,
                port: None,
            })
        })
        .collect()
}

#[tauri::command(async)]
pub fn get_audio_snapshot(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<AudioSnapshot, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let script = r#"
if command -v pactl >/dev/null 2>&1; then
  printf 'PULSE_AVAILABLE=1\n'
  printf 'SINK_DEFAULT='; pactl get-default-sink 2>/dev/null || true
  printf '\nSOURCE_DEFAULT='; pactl get-default-source 2>/dev/null || true
  printf '\nSINK_VOLUME='; pactl get-sink-volume @DEFAULT_SINK@ 2>/dev/null | grep -oE '[0-9]+%' | head -n 1 | tr -d '%' || true
  printf '\nSOURCE_VOLUME='; pactl get-source-volume @DEFAULT_SOURCE@ 2>/dev/null | grep -oE '[0-9]+%' | head -n 1 | tr -d '%' || true
  printf '\nSINKS\n'; LC_ALL=C pactl list sinks 2>/dev/null || true
  printf '\nSOURCES\n'; LC_ALL=C pactl list sources 2>/dev/null || true
else
  printf 'PULSE_AVAILABLE=0\n'
fi
printf '\nALSA_PCM\n'
if [ -r /proc/asound/pcm ]; then cat /proc/asound/pcm; else printf 'UNAVAILABLE\n'; fi
"#;
    let output = ssh::remote_command(&state, &target, script)?;
    let (pulse_output, alsa_output) = output
        .split_once("\nALSA_PCM\n")
        .unwrap_or((output.as_str(), ""));
    let pulse_available = pulse_output
        .lines()
        .any(|line| line.trim() == "PULSE_AVAILABLE=1");
    let alsa_playback = parse_alsa_devices(alsa_output, "playback");
    let alsa_capture = parse_alsa_devices(alsa_output, "capture");
    let sink_default = pulse_output
        .lines()
        .find_map(|l| l.strip_prefix("SINK_DEFAULT="))
        .unwrap_or("");
    let source_default = pulse_output
        .lines()
        .find_map(|l| l.strip_prefix("SOURCE_DEFAULT="))
        .unwrap_or("");
    let sink_volume = pulse_output
        .lines()
        .find_map(|l| l.strip_prefix("SINK_VOLUME="))
        .and_then(|v| v.parse::<u8>().ok())
        .map(|v| v.min(150));
    let source_volume = pulse_output
        .lines()
        .find_map(|l| l.strip_prefix("SOURCE_VOLUME="))
        .and_then(|v| v.parse::<u8>().ok())
        .map(|v| v.min(150));
    let sinks_part = pulse_output
        .split_once("SINKS\n")
        .map(|(_, r)| r.split_once("\nSOURCES\n").map(|(a, _)| a).unwrap_or(r))
        .unwrap_or("");
    let sources_part = pulse_output
        .split_once("\nSOURCES\n")
        .map(|(_, r)| r)
        .unwrap_or("");
    Ok(AudioSnapshot {
        available: pulse_available,
        sinks: if pulse_available {
            parse_pactl_devices(sinks_part, sink_default)
        } else {
            vec![]
        },
        sources: if pulse_available {
            parse_pactl_devices(sources_part, source_default)
        } else {
            vec![]
        },
        alsa_playback,
        alsa_capture,
        default_sink_volume: sink_volume,
        default_source_volume: source_volume,
        note: if pulse_available {
            None
        } else {
            Some("未发现可用的 PulseAudio/PipeWire pactl 接口；以下 ALSA 硬件仅供识别，不能通过此页切换默认设备或调节音量。".into())
        },
    })
}

#[tauri::command(async)]
pub fn set_audio_default(
    state: State<'_, AppState>,
    target_id: String,
    kind: String,
    device: String,
    port: Option<String>,
) -> Result<(), String> {
    if let Some(port) = &port {
        if port.is_empty() || port.len() > 256 || port.chars().any(char::is_control) {
            return Err("音频端口标识无效".into());
        }
    }
    if !["sink", "source"].contains(&kind.as_str()) {
        return Err("音频类型无效".into());
    }
    if device.is_empty()
        || device.len() > 256
        || !device.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'_'
                || b == b'-'
                || b == b'.'
                || b == b':'
                || b == b'@'
        })
    {
        return Err("音频设备标识包含不支持的字符".into());
    }
    let target = ssh::lookup_target(&state, &target_id)?;
    ssh::remote_command(
        &state,
        &target,
        &match &port {
            Some(port) => format!(
                "pactl set-default-{kind} {d} && pactl set-{kind}-port {d} {p}",
                d = ssh::shell_quote(&device),
                p = ssh::shell_quote(port)
            ),
            None => format!("pactl set-default-{kind} {}", ssh::shell_quote(&device)),
        },
    )?;
    Ok(())
}

#[tauri::command(async)]
pub fn set_audio_volume(
    state: State<'_, AppState>,
    target_id: String,
    kind: String,
    device: String,
    volume: u8,
) -> Result<(), String> {
    if !["sink", "source"].contains(&kind.as_str()) {
        return Err("音频类型无效".into());
    }
    if volume > 150 {
        return Err("音量必须在 0–150% 之间".into());
    }
    if device.is_empty()
        || device.len() > 256
        || !device.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b == b'_'
                || b == b'-'
                || b == b'.'
                || b == b':'
                || b == b'@'
        })
    {
        return Err("音频设备标识包含不支持的字符".into());
    }
    let target = ssh::lookup_target(&state, &target_id)?;
    ssh::remote_command(
        &state,
        &target,
        &format!(
            "pactl set-{kind}-volume {} {}%",
            ssh::shell_quote(&device),
            volume
        ),
    )?;
    Ok(())
}

#[tauri::command(async)]
pub fn play_test_audio(state: State<'_, AppState>, target_id: String) -> Result<(), String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    ssh::remote_command(&state, &target, "command -v speaker-test >/dev/null 2>&1 || { echo '机器人未安装 alsa-utils/speaker-test'; exit 127; }; timeout 4s speaker-test -t sine -f 440 -l 1")?;
    Ok(())
}

#[tauri::command(async)]
pub fn open_ssh_terminal(
    app: AppHandle,
    state: State<'_, AppState>,
    target_id: String,
) -> Result<String, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    ssh::start_terminal(&app, &state, &target, None)
}

#[tauri::command(async)]
pub fn send_terminal_input(
    state: State<'_, AppState>,
    session_id: String,
    data: String,
) -> Result<(), String> {
    ssh::send_terminal_input(&state, &session_id, &data)
}

#[tauri::command(async)]
pub fn resize_terminal(
    state: State<'_, AppState>,
    session_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    ssh::resize_terminal(&state, &session_id, cols, rows)
}

#[tauri::command(async)]
pub fn close_ssh_terminal(state: State<'_, AppState>, session_id: String) -> Result<(), String> {
    ssh::close_terminal(&state, &session_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_percent_uses_busy_over_total() {
        let v = cpu_percent_from_samples(
            "cpu  100 0 100 800 0 0 0 0 0 0|cpu  150 0 150 900 0 0 0 0 0 0",
        );
        assert_eq!(v, Some(50.0));
        assert_eq!(cpu_percent_from_samples("garbage"), None);
        // iowait counts as idle.
        let v = cpu_percent_from_samples("cpu 0 0 0 0 0 0 0 0|cpu 10 0 0 80 10 0 0 0");
        assert_eq!(v, Some(10.0));
    }

    #[test]
    fn bt_outcome_explains_failures() {
        assert!(bt_connect_outcome("STEP:done\nRESULT:OK\n", false).is_ok());
        let e = bt_connect_outcome("STEP:scan\nRESULT:FAIL 20 秒内没有扫描到这个设备\n", false)
            .unwrap_err();
        assert!(e.contains("配对模式"), "{e}");
        let e = bt_connect_outcome("STEP:connect\nFailed to connect: org.bluez.Error.Failed br-connection-profile-unavailable\nRESULT:FAIL 连接失败\n", true).unwrap_err();
        assert!(e.contains("PipeWire"), "{e}");
        let e = bt_connect_outcome(
            "STEP:pair\nDevice AA not available\nRESULT:FAIL 配对失败\n",
            false,
        )
        .unwrap_err();
        assert!(e.contains("缓存"), "{e}");
        let e = bt_connect_outcome("STEP:scan\nAccess denied\nRESULT:FAIL x\n", false).unwrap_err();
        assert!(e.starts_with(ssh::SUDO_MARK));
    }

    #[test]
    fn bt_connect_script_runs_against_fake_bluetoothctl() {
        let dir = std::env::temp_dir().join(format!("robolink-fakebt-{}", std::process::id()));
        let state = dir.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let fake = format!(
            r#"#!/bin/sh
S='{s}'
if [ "$1" = info ]; then
  [ -f $S/seen ] || {{ echo "Device $2 not available"; exit 1; }}
  echo "Device $2 (public)"; echo "	Alias: Fake"
  [ -f $S/paired ] && echo "	Paired: yes" || echo "	Paired: no"
  [ -f $S/trusted ] && echo "	Trusted: yes" || echo "	Trusted: no"
  [ -f $S/connected ] && echo "	Connected: yes" || echo "	Connected: no"
  exit 0
fi
while read -r cmd arg; do
  case "$cmd" in
    scan) [ "$arg" = on ] && (sleep 1; touch $S/seen) & ;;
    pair) touch $S/paired; echo 'Pairing successful';;
    trust) touch $S/trusted;;
    connect) touch $S/connected; echo 'Connection successful';;
    quit) exit 0;;
  esac
done
"#,
            s = state.display()
        );
        let bin = dir.join("bluetoothctl");
        std::fs::write(&bin, fake).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = Command::new("sh")
            .arg("-c")
            .arg(bt_connect_script("AA:BB:CC:DD:EE:FF"))
            .env("PATH", path)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            text.contains("STEP:pair") && text.contains("STEP:trust"),
            "{text}"
        );
        assert!(text.contains("RESULT:OK"), "{text}");
    }

    #[test]
    fn remote_scripts_are_valid_sh() {
        for script in [bt_connect_script("AA:BB:CC:DD:EE:FF")] {
            let ok = Command::new("sh")
                .arg("-n")
                .arg("-c")
                .arg(&script)
                .status()
                .unwrap()
                .success();
            assert!(ok, "{script}");
        }
    }

    fn robot(id: &str, host: &str, macs: &[&str]) -> Target {
        Target {
            id: id.into(),
            name: id.into(),
            host: host.into(),
            port: 22,
            username: "robot".into(),
            macs: macs.iter().map(|m| m.to_string()).collect(),
            interface: None,
            key_login: false,
            hostname: None,
            link: None,
        }
    }

    fn seen(address: &str, mac: &str) -> SeenDevice {
        SeenDevice {
            address: address.into(),
            mac: mac.into(),
            interface: "enp3s0".into(),
        }
    }

    #[test]
    fn a_known_mac_at_a_new_address_moves_the_robot() {
        let mut targets = vec![
            robot("a", "192.168.1.10", &["aa:bb:cc:00:00:01"]),
            robot("b", "192.168.1.20", &["aa:bb:cc:00:00:02"]),
            robot("c", "board.local", &["aa:bb:cc:00:00:03"]),
            robot("d", "192.168.1.40", &[]),
        ];
        let moves = apply_seen_devices(
            &mut targets,
            &[
                seen("10.42.0.57", "AA:BB:CC:00:00:01"),
                // b is still at its saved address and merely has a second one.
                seen("192.168.1.20", "aa:bb:cc:00:00:02"),
                seen("169.254.3.4", "aa:bb:cc:00:00:02"),
                // Host names are the user's choice and never rewritten.
                seen("10.42.0.99", "aa:bb:cc:00:00:03"),
            ],
        );
        assert_eq!(moves.len(), 1);
        assert_eq!(moves[0].target_id, "a");
        assert_eq!(moves[0].old_host, "192.168.1.10");
        assert_eq!(targets[0].host, "10.42.0.57");
        assert_eq!(targets[0].interface.as_deref(), Some("enp3s0"));
        assert_eq!(targets[1].host, "192.168.1.20");
        assert_eq!(targets[2].host, "board.local");
    }

    #[test]
    fn a_move_never_duplicates_another_robot() {
        let mut targets = vec![
            robot("a", "192.168.1.10", &["aa:bb:cc:00:00:01"]),
            robot("b", "192.168.1.20", &[]),
        ];
        let moves = apply_seen_devices(&mut targets, &[seen("192.168.1.20", "aa:bb:cc:00:00:01")]);
        assert!(moves.is_empty());
        assert_eq!(targets[0].host, "192.168.1.10");
    }

    #[test]
    fn only_reachable_neighbours_count_as_seen() {
        let rows: Vec<Value> = serde_json::from_str(
            r#"[{"dst":"10.0.0.2","dev":"eth0","lladdr":"aa:bb:cc:00:00:01","state":["REACHABLE"]},
                {"dst":"10.0.0.3","dev":"eth0","lladdr":"aa:bb:cc:00:00:02","state":["STALE"]},
                {"dst":"10.0.0.4","dev":"eth0","state":["FAILED"]}]"#,
        )
        .unwrap();
        let seen = fresh_neighbors(&rows);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].address, "10.0.0.2");
    }
    #[test]
    fn wifi_scan_keeps_cached_rows_when_rescan_is_refused() {
        let ok = parse_wifi_scan("APS\n*:Lab\\:Robot:80:WPA2\n:Guest:40:\n");
        assert_eq!(ok.networks.len(), 2);
        assert!(ok.warning.is_none());
        let denied = parse_wifi_scan(
            "RESCAN_ERR Error: Scanning not allowed: Not authorized to request a Wi-Fi scan.\nAPS\n:Guest:40:\n",
        );
        assert_eq!(denied.networks.len(), 1);
        assert!(denied.needs_sudo);
        let w = denied.warning.unwrap();
        assert!(w.contains("缓存") && w.contains("sudo 密码"));
        assert!(!parse_wifi_scan("RESCAN_ERR Error: Scanning not allowed immediately following previous scan.\nAPS\n").needs_sudo);
    }

    #[test]
    fn bluetooth_output_reports_permission_problems_instead_of_powered_off() {
        let denied = parse_bluetooth_output(
            "SHOW\nAccess denied: org.freedesktop.DBus.Error.AccessDenied\n\nINFO\n",
        );
        assert!(!denied.available);
        assert!(denied.note.unwrap().contains("bluetooth 组"));
        let none = parse_bluetooth_output("SHOW\nNo default controller available\n\nINFO\n");
        assert!(none.note.unwrap().contains("没有可用的蓝牙适配器"));
        let ok = parse_bluetooth_output(
            "SCAN\n\nSHOW\nController AA:BB:CC:DD:EE:FF (public)\n\tPowered: yes\n\nINFO\n@@DEV 11:22:33:44:55:66\nDevice 11:22:33:44:55:66 (public)\n\tName: Speaker\n\tPaired: yes\n\tConnected: yes\n@@DEV 77:88:99:AA:BB:CC\nDevice 77:88:99:AA:BB:CC\n\tAlias: 77-88\n\tPaired: no\n",
        );
        assert!(ok.available && ok.powered && ok.note.is_none());
        assert_eq!(ok.adapter, "AA:BB:CC:DD:EE:FF");
        assert_eq!(ok.devices.len(), 2);
        assert_eq!(ok.devices[0].name, "Speaker");
        assert!(ok.devices[0].paired && ok.devices[0].connected);
        assert!(!ok.devices[1].paired);
        let scan_failed = parse_bluetooth_output(
            "SCAN\nFailed to start discovery: org.bluez.Error.NotReady\nSHOW\nController AA:BB:CC:DD:EE:FF (public)\n\tPowered: yes\n\nINFO\n",
        );
        assert!(scan_failed.note.unwrap().contains("扫描未完成"));
    }

    #[test]
    fn wifi_password_is_only_taken_from_the_marked_line() {
        // Simulate the stdin RoboLink sends when sudo does not read its password line (NOPASSWD).
        let script = "WP=''; while IFS= read -r L; do case \"$L\" in SECRET:*) WP=${L#SECRET:}; break;; esac; done; printf '%s' \"$WP\"";
        let out = std::process::Command::new("sh")
            .args(["-c", script])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(b"sudo-pass\nSECRET:wifi pass\n")?;
                child.wait_with_output()
            })
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "wifi pass");
    }

    #[test]
    fn pactl_devices_are_labelled_like_system_settings() {
        let sinks = "Sink #47\n\tState: SUSPENDED\n\tName: alsa_output.usb-Generic_USB_Audio-00.analog-stereo\n\tDescription: USB Audio Analog Stereo\n\tProperties:\n\t\tdevice.description = \"USB Audio\"\n\t\tdevice.class = \"sound\"\n\tPorts:\n\t\tanalog-output-headphones: Headphones (type: Headphones, priority: 9900, availability unknown)\n\t\tiec958-stereo-output: Digital Output (S/PDIF) (type: SPDIF, priority: 0, availability unknown)\n\t\tanalog-output-lineout: Line Out (type: Line, priority: 9000, not available)\n\tActive Port: analog-output-headphones\n\tFormats:\n\t\tpcm\nSink #48\n\tName: bluez_output.AA_BB.1\n\tDescription: MAXHUB BM31 BT1\n\tProperties:\n\t\tdevice.description = \"MAXHUB BM31 BT1\"\n\tPorts:\n\t\theadphone-output: 耳机 (type: Headphones, priority: 0, available)\n\tActive Port: headphone-output\n";
        let devices = parse_pactl_devices(sinks, "bluez_output.AA_BB.1");
        let labels: Vec<_> = devices.iter().map(|d| d.description.as_str()).collect();
        assert_eq!(
            labels,
            [
                "Headphones - USB Audio",
                "Digital Output (S/PDIF) - USB Audio",
                "耳机 - MAXHUB BM31 BT1"
            ]
        );
        assert!(devices[2].is_default && !devices[0].is_default);
        assert_eq!(devices[1].port.as_deref(), Some("iec958-stereo-output"));
        let sources = "Source #1\n\tName: alsa_output.x.monitor\n\tDescription: Monitor of X\n\tProperties:\n\t\tdevice.class = \"monitor\"\nSource #2\n\tName: alsa_input.y\n\tDescription: Built-in Audio Analog Stereo\n";
        let inputs = parse_pactl_devices(sources, "alsa_input.y");
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].description, "Built-in Audio Analog Stereo");
        assert!(inputs[0].is_default);
    }

    #[test]
    fn sudo_retry_wraps_interactive_command_once() {
        let s = with_sudo_retry("nmcli --ask device wifi connect 'Lab'");
        assert!(s.starts_with("nmcli --ask device wifi connect 'Lab'; rc=$?"));
        assert!(s.contains("read _ && sudo nmcli --ask device wifi connect 'Lab'; fi"));
    }

    #[test]
    fn nmcli_escaped_fields_parse_without_splitting_ssid_colons() {
        let fields = parse_nmcli("*:Lab\\:Robot:80:WPA2");
        assert_eq!(fields, vec!["*", "Lab:Robot", "80", "WPA2"]);
    }

    #[test]
    fn alsa_pcm_listing_is_split_by_playback_and_capture_direction() {
        let pcm = "00-00: HDMI Audio : playback 1 : capture 0\n\
                   00-01: USB Audio : playback 0 : capture 1\n\
                   01-00: Built-in Codec : playback 1 : capture 1\n\
                   02-00: Disabled Device : playback 0 : capture 0\n\
                   malformed pcm entry";
        let playback = parse_alsa_devices(pcm, "playback");
        let capture = parse_alsa_devices(pcm, "capture");
        assert_eq!(playback.len(), 2);
        assert_eq!(playback[0].name, "hw:0,0");
        assert_eq!(playback[1].name, "hw:1,0");
        assert!(playback.iter().all(|device| !device.is_default));
        assert_eq!(capture.len(), 2);
        assert_eq!(capture[0].name, "hw:0,1");
        assert_eq!(capture[1].name, "hw:1,0");
    }
}
