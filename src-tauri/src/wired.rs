//! The one wired-link procedure RoboLink supports (v0.9):
//!
//! 1. once per PC and USB NIC: a NetworkManager profile `robolink-share-<nic>` with
//!    `ipv4.method shared` on an address the user chooses (default 192.168.77.1/24) and
//!    `autoconnect no`, so the PC hands out addresses on that cable only when asked;
//! 2. check the carrier, bring the profile up, let the board renew its lease (replug / reboot);
//! 3. find the board in the lease file / neighbour table by MAC prefix, sweeping the subnet if needed;
//! 4. log in once with the password and install RoboLink's key;
//! 5. optionally give the board a fixed address with nmcli on the board.

use crate::commands::{get_host_info, run_network_helper};
use crate::model::{normalize_mac, validate_ifname, validate_username, Target};
use crate::ssh;
use crate::state::AppState;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;
use tauri::State;
use uuid::Uuid;

pub const PROFILE_PREFIX: &str = "robolink-share-";
/// NVIDIA Jetson boards (the user's robots) use this OUI; more can be added in the UI.
pub const DEFAULT_MAC_PREFIXES: &[&str] = &["48:b0:2d"];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkPrepared {
    pub target: Target,
    pub fingerprint: Option<String>,
    /// The robot's host key differs from the one pinned for this robot earlier.
    pub changed: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkLogin {
    /// "session" (already logged in), "key" (RoboLink key) or "password".
    pub via: String,
    pub key_installed: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WiredPort {
    pub name: String,
    pub mac: Option<String>,
    pub carrier: bool,
    pub usb: bool,
    pub ipv4: Vec<String>,
    /// NetworkManager connection active on this NIC right now.
    pub connection: Option<String>,
    /// Address/prefix of RoboLink's shared profile for this NIC, when it exists.
    pub profile: Option<String>,
    pub shared_active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TakenSubnet {
    pub cidr: String,
    pub owner: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WiredEnv {
    pub nmcli: bool,
    pub nm_running: bool,
    pub dnsmasq: bool,
    pub nmap: bool,
    pub ufw_active: bool,
    pub ports: Vec<WiredPort>,
    pub taken: Vec<TakenSubnet>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WiredCandidate {
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub robot_like: bool,
    pub ssh_open: bool,
    pub source: String,
    pub known_target_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WiredFind {
    pub cidr: Option<String>,
    pub candidates: Vec<WiredCandidate>,
    /// "nmap" / "内置扫描" when the whole subnet was swept.
    pub swept: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RobotIface {
    pub device: String,
    pub cidr: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RobotNet {
    pub hostname: String,
    pub nm: bool,
    pub device: Option<String>,
    pub connection: Option<String>,
    /// NetworkManager UUID of `connection`; used for nmcli calls (names may be non-ASCII).
    pub uuid: Option<String>,
    pub method: Option<String>,
    pub cidrs: Vec<String>,
    pub gateway: Option<String>,
    pub dns: Option<String>,
    pub others: Vec<RobotIface>,
    pub active: Vec<String>,
}

pub fn profile_name(interface: &str) -> String {
    format!("{PROFILE_PREFIX}{interface}")
}

/// `nmcli -t` escapes `:` and `\` with a backslash.
fn split_terse(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut escaped = false;
    for c in line.chars() {
        if escaped {
            fields.last_mut().unwrap().push(c);
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == ':' {
            fields.push(String::new());
        } else {
            fields.last_mut().unwrap().push(c);
        }
    }
    fields
}

fn nmcli(args: &[&str]) -> Result<String, String> {
    let out = Command::new("nmcli")
        .args(args)
        .output()
        .map_err(|e| format!("无法运行 nmcli：{e}。请确认本机使用 NetworkManager。"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() {
            format!("nmcli 退出码 {:?}", out.status.code())
        } else {
            err
        })
    }
}

fn nm_permission_problem(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("insufficient privileges")
        || lower.contains("not authorized")
        || lower.contains("permission denied")
        || lower.contains("权限")
}

fn has_program(name: &str) -> bool {
    ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"]
        .iter()
        .any(|dir| Path::new(dir).join(name).is_file())
}

fn active_connections() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Ok(text) = nmcli(&["-t", "-f", "DEVICE,STATE,CONNECTION", "device", "status"]) {
        for line in text.lines() {
            let f = split_terse(line);
            if f.len() >= 3 && !f[2].is_empty() && f[1].starts_with("connected") {
                map.insert(f[0].clone(), f[2].clone());
            }
        }
    }
    map
}

fn profile_names() -> Vec<String> {
    nmcli(&["-t", "-f", "NAME", "connection", "show"])
        .map(|t| t.lines().map(|l| split_terse(l).remove(0)).collect())
        .unwrap_or_default()
}

fn profile_cidr(name: &str) -> Option<String> {
    nmcli(&["-g", "ipv4.addresses", "connection", "show", name])
        .ok()
        .and_then(|t| t.split(',').next().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
}

fn is_usb(interface: &str) -> bool {
    fs::canonicalize(Path::new("/sys/class/net").join(interface).join("device"))
        .map(|p| p.to_string_lossy().contains("/usb"))
        .unwrap_or(false)
        || interface.starts_with("enx")
}

pub fn parse_cidr(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, prefix) = text.trim().split_once('/')?;
    let ip = ip.parse::<Ipv4Addr>().ok()?;
    let prefix = prefix.parse::<u8>().ok().filter(|p| *p <= 32)?;
    Some((ip, prefix))
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

pub fn network_of(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(ip) & mask(prefix))
}

pub fn overlaps(a: Ipv4Addr, ap: u8, b: Ipv4Addr, bp: u8) -> bool {
    let p = ap.min(bp);
    u32::from(a) & mask(p) == u32::from(b) & mask(p)
}

fn is_private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

/// The PC's address on the shared cable, as the user typed it.
pub fn validate_share_cidr(text: &str) -> Result<(Ipv4Addr, u8), String> {
    let (ip, prefix) = parse_cidr(text).ok_or("网段格式应为 192.168.77.1/24")?;
    if !(16..=29).contains(&prefix) {
        return Err("前缀长度请用 /16 到 /29，一般用 /24".into());
    }
    if !is_private(ip) {
        return Err("请使用私有网段（10.x、172.16–31.x、192.168.x）".into());
    }
    let host = u32::from(ip) & !mask(prefix);
    if host == 0 || host == !mask(prefix) {
        return Err("这里要填电脑自己的地址（如 192.168.77.1），不能是网络号或广播地址".into());
    }
    Ok((ip, prefix))
}

fn taken_subnets(except: &str) -> Vec<TakenSubnet> {
    let Ok(host) = get_host_info() else {
        return Vec::new();
    };
    let mut taken = Vec::new();
    for iface in host.interfaces.iter().filter(|i| i.name != except) {
        for cidr in &iface.ipv4 {
            if let Some((ip, prefix)) = parse_cidr(cidr) {
                if ip.is_link_local() || ip.is_loopback() {
                    continue;
                }
                taken.push(TakenSubnet {
                    cidr: format!("{}/{}", network_of(ip, prefix), prefix),
                    owner: format!("本机 {}", iface.name),
                });
            }
        }
    }
    taken
}

pub fn conflict(cidr: &str, taken: &[TakenSubnet]) -> Option<String> {
    let (ip, prefix) = parse_cidr(cidr)?;
    taken.iter().find_map(|t| {
        let (net, bits) = parse_cidr(&t.cidr)?;
        overlaps(ip, prefix, net, bits)
            .then(|| format!("和 {} 的 {} 重叠，请换一个网段", t.owner, t.cidr))
    })
}

#[tauri::command(async)]
pub fn wired_env() -> Result<WiredEnv, String> {
    let host = get_host_info()?;
    let nmcli_ok = has_program("nmcli");
    let nm_running = nmcli_ok
        && nmcli(&["-t", "-f", "RUNNING", "general"])
            .map(|t| t.trim() == "running")
            .unwrap_or(false);
    let active = if nm_running {
        active_connections()
    } else {
        BTreeMap::new()
    };
    let profiles = if nm_running {
        profile_names()
    } else {
        Vec::new()
    };
    let ports = host
        .interfaces
        .iter()
        .filter(|i| i.kind == "有线以太网")
        .map(|i| {
            let name = profile_name(&i.name);
            let profile = profiles
                .iter()
                .any(|p| p == &name)
                .then(|| profile_cidr(&name).unwrap_or_default());
            let connection = active.get(&i.name).cloned();
            WiredPort {
                shared_active: connection.as_deref() == Some(name.as_str()),
                name: i.name.clone(),
                mac: i.mac.clone(),
                carrier: i.carrier,
                usb: is_usb(&i.name),
                ipv4: i.ipv4.clone(),
                connection,
                profile,
            }
        })
        .collect();
    let ufw_active = has_program("ufw")
        && fs::read_to_string("/etc/ufw/ufw.conf")
            .map(|t| {
                t.lines()
                    .any(|l| l.trim().eq_ignore_ascii_case("ENABLED=yes"))
            })
            .unwrap_or(false);
    Ok(WiredEnv {
        nmcli: nmcli_ok,
        nm_running,
        dnsmasq: Path::new("/usr/sbin/dnsmasq").is_file(),
        nmap: has_program("nmap"),
        ufw_active,
        ports,
        taken: taken_subnets(""),
    })
}

/// One-time setup: create (or change the address of) the shared profile for this NIC.
#[tauri::command(async)]
pub fn wired_setup(interface: String, cidr: String) -> Result<WiredEnv, String> {
    validate_ifname(&interface)?;
    let (ip, prefix) = validate_share_cidr(&cidr)?;
    let cidr = format!("{ip}/{prefix}");
    if let Some(problem) = conflict(&cidr, &taken_subnets(&interface)) {
        return Err(problem);
    }
    let name = profile_name(&interface);
    let exists = profile_names().iter().any(|p| p == &name);
    let result = if exists {
        nmcli(&[
            "connection",
            "modify",
            &name,
            "ipv4.method",
            "shared",
            "ipv4.addresses",
            &cidr,
        ])
    } else {
        nmcli(&[
            "connection",
            "add",
            "type",
            "ethernet",
            "ifname",
            &interface,
            "con-name",
            &name,
            "autoconnect",
            "no",
            "ipv4.method",
            "shared",
            "ipv4.addresses",
            &cidr,
        ])
    };
    match result {
        Ok(_) => {}
        Err(e) if nm_permission_problem(&e) => {
            run_network_helper(&["nm-share".into(), interface.clone(), cidr.clone()])?;
        }
        Err(e) => return Err(format!("创建共享网口配置失败：{e}")),
    }
    wired_env()
}

/// Switches the NIC to the shared profile; returns the connection that was active before.
#[tauri::command(async)]
pub fn wired_up(interface: String) -> Result<Option<String>, String> {
    validate_ifname(&interface)?;
    let name = profile_name(&interface);
    if !profile_names().iter().any(|p| p == &name) {
        return Err("这个网口还没有共享配置，请先完成「一次性准备」".into());
    }
    let carrier = fs::read_to_string(Path::new("/sys/class/net").join(&interface).join("carrier"))
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    if !carrier {
        return Err(format!(
            "{interface} 没有检测到网线（carrier=0），请检查网线两端和机器人电源"
        ));
    }
    let previous = active_connections()
        .remove(&interface)
        .filter(|c| c != &name);
    match nmcli(&["-w", "30", "connection", "up", &name]) {
        Ok(_) => {}
        Err(e) if nm_permission_problem(&e) => {
            run_network_helper(&["nm-up".into(), interface.clone()])?;
        }
        Err(e) => {
            let hint = if e.contains("dnsmasq") {
                "本机缺少 dnsmasq-base（sudo apt install dnsmasq-base）。"
            } else {
                ""
            };
            return Err(format!("启用共享配置失败：{e}{hint}"));
        }
    }
    Ok(previous)
}

#[tauri::command(async)]
pub fn wired_down(interface: String) -> Result<(), String> {
    validate_ifname(&interface)?;
    let name = profile_name(&interface);
    match nmcli(&["connection", "down", &name]) {
        Ok(_) => Ok(()),
        Err(e) if nm_permission_problem(&e) => {
            run_network_helper(&["nm-down".into(), interface]).map(|_| ())
        }
        Err(e) if e.contains("not an active") || e.contains("未激活") => Ok(()),
        Err(e) => Err(format!("停用共享配置失败：{e}")),
    }
}

#[tauri::command(async)]
pub fn wired_remove_profile(interface: String) -> Result<WiredEnv, String> {
    validate_ifname(&interface)?;
    let name = profile_name(&interface);
    match nmcli(&["connection", "delete", &name]) {
        Ok(_) => {}
        Err(e) if nm_permission_problem(&e) => {
            run_network_helper(&["nm-delete".into(), interface])?;
        }
        Err(e) => return Err(format!("删除共享配置失败：{e}")),
    }
    wired_env()
}

/// ufw's default "deny incoming" also drops DHCP and DNS on the shared NIC.
#[tauri::command(async)]
pub fn wired_allow_firewall(interface: String) -> Result<(), String> {
    validate_ifname(&interface)?;
    run_network_helper(&["ufw-allow".into(), interface]).map(|_| ())
}

fn mac_matches(mac: &str, prefixes: &[String]) -> bool {
    let mac = mac.to_ascii_lowercase().replace('-', ":");
    prefixes.iter().any(|p| {
        let p = p.trim().to_ascii_lowercase().replace('-', ":");
        !p.is_empty() && mac.starts_with(&p)
    })
}

/// dnsmasq lease lines: `<expiry> <mac> <ip> <hostname|*> <client-id|*>`.
/// Expired leases are dropped; expiry 0 means the lease never expires.
pub fn parse_leases(text: &str) -> Vec<(Ipv4Addr, String, Option<String>)> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 {
                return None;
            }
            if let Ok(expiry) = f[0].parse::<u64>() {
                if expiry != 0 && expiry < now {
                    return None;
                }
            }
            let ip = f[2].parse::<Ipv4Addr>().ok()?;
            let mac = normalize_mac(f[1])?;
            let host = (f[3] != "*").then(|| f[3].to_string());
            Some((ip, mac, host))
        })
        .collect()
}

fn neighbours(interface: &str) -> Vec<(Ipv4Addr, String)> {
    let rows = Command::new("ip")
        .args(["-j", "-4", "neigh", "show", "dev", interface])
        .output()
        .ok()
        .and_then(|o| serde_json::from_slice::<Vec<Value>>(&o.stdout).ok())
        .unwrap_or_default();
    rows.iter()
        .filter_map(|row| {
            let states = row.get("state")?.as_array()?;
            if states
                .iter()
                .any(|s| matches!(s.as_str(), Some("FAILED" | "INCOMPLETE")))
            {
                return None;
            }
            let ip = row.get("dst")?.as_str()?.parse::<Ipv4Addr>().ok()?;
            let mac = normalize_mac(row.get("lladdr")?.as_str()?)?;
            Some((ip, mac))
        })
        .collect()
}

/// Makes the kernel resolve every address of the subnet (what `nmap -sn` does as a side effect).
fn nudge_subnet(local: Ipv4Addr, prefix: u8) {
    if prefix < 22 {
        return;
    }
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return;
    };
    let _ = socket.set_nonblocking(true);
    let base = u32::from(local) & mask(prefix);
    for offset in 1..(!mask(prefix)) {
        let candidate = Ipv4Addr::from(base | offset);
        if candidate != local {
            let _ = socket.send_to(&[0], SocketAddrV4::new(candidate, 9));
            if offset % 64 == 0 {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
    thread::sleep(Duration::from_millis(1500));
}

fn ssh_open(ip: Ipv4Addr) -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::V4(SocketAddrV4::new(ip, 22)),
        Duration::from_millis(800),
    )
    .is_ok()
}

/// Looks for the board on the shared NIC: lease file, neighbour table, optional subnet sweep.
#[tauri::command(async)]
pub fn wired_find(
    state: State<'_, AppState>,
    interface: String,
    prefixes: Vec<String>,
    sweep: bool,
) -> Result<WiredFind, String> {
    validate_ifname(&interface)?;
    let prefixes = if prefixes.is_empty() {
        DEFAULT_MAC_PREFIXES.iter().map(|s| s.to_string()).collect()
    } else {
        prefixes.into_iter().take(16).collect::<Vec<_>>()
    };
    let host = get_host_info()?;
    let local = host
        .interfaces
        .iter()
        .find(|i| i.name == interface)
        .and_then(|i| i.ipv4.iter().find_map(|c| parse_cidr(c)));
    let mut swept = None;
    if sweep {
        if let Some((ip, prefix)) = local {
            let net = format!("{}/{}", network_of(ip, prefix), prefix);
            if has_program("nmap") && prefix >= 20 {
                let ok = Command::new("nmap")
                    .args(["-sn", "-n", "-T4", "--max-retries", "1", &net])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                if ok {
                    swept = Some(format!("nmap -sn {net}"));
                }
            } else if prefix >= 22 {
                nudge_subnet(ip, prefix);
                swept = Some(format!("内置扫描 {net}"));
            }
        }
    }
    let mut found: BTreeMap<Ipv4Addr, WiredCandidate> = BTreeMap::new();
    let lease_file = format!("/var/lib/NetworkManager/dnsmasq-{interface}.leases");
    for (ip, mac, hostname) in parse_leases(&fs::read_to_string(&lease_file).unwrap_or_default()) {
        found.insert(
            ip,
            WiredCandidate {
                ip: ip.to_string(),
                robot_like: mac_matches(&mac, &prefixes),
                mac: Some(mac),
                hostname,
                ssh_open: false,
                source: "DHCP 租约".into(),
                known_target_id: None,
            },
        );
    }
    for (ip, mac) in neighbours(&interface) {
        let entry = found.entry(ip).or_insert_with(|| WiredCandidate {
            ip: ip.to_string(),
            mac: None,
            hostname: None,
            robot_like: false,
            ssh_open: false,
            source: "邻居表".into(),
            known_target_id: None,
        });
        if entry.mac.is_none() {
            entry.robot_like = mac_matches(&mac, &prefixes);
            entry.mac = Some(mac);
        } else if entry.source != "邻居表" {
            entry.source = "DHCP 租约 · 邻居表".into();
        }
    }
    if let Some((ip, _)) = local {
        found.remove(&ip);
    }
    // Leases outlive the board; keep only leases inside the current subnet.
    if let Some((ip, prefix)) = local {
        found.retain(|addr, _| overlaps(*addr, prefix, ip, prefix));
    }
    let targets = state.load_targets().unwrap_or_default();
    let mut candidates: Vec<WiredCandidate> = found.into_values().collect();
    let handles: Vec<_> = candidates
        .iter()
        .map(|c| {
            let ip = c.ip.parse::<Ipv4Addr>().ok();
            thread::spawn(move || ip.map(ssh_open).unwrap_or(false))
        })
        .collect();
    for (candidate, handle) in candidates.iter_mut().zip(handles) {
        candidate.ssh_open = handle.join().unwrap_or(false);
        candidate.known_target_id = candidate.mac.as_ref().and_then(|mac| {
            targets
                .iter()
                .find(|t| t.macs.iter().any(|m| m == mac))
                .map(|t| t.id.clone())
        });
    }
    candidates.sort_by_key(|c| (!c.robot_like, !c.ssh_open, c.ip.parse::<Ipv4Addr>().ok()));
    Ok(WiredFind {
        cidr: local.map(|(ip, p)| format!("{ip}/{p}")),
        candidates,
        swept,
    })
}

pub(crate) fn save_target(state: &AppState, target: &Target) -> Result<(), String> {
    let mut targets = state.load_targets()?;
    if let Some(entry) = targets.iter_mut().find(|t| t.id == target.id) {
        *entry = target.clone();
    } else {
        targets.push(target.clone());
    }
    state.save_targets(&targets)
}

pub fn clean_hostname(value: &str) -> Option<String> {
    let name = value.trim().trim_end_matches('.');
    let name = name.strip_suffix(".local").unwrap_or(name);
    let valid = !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    valid.then(|| name.to_ascii_lowercase())
}

/// Records the board found on the cable (by MAC first) and pins its host key on first contact.
#[tauri::command(async)]
pub fn wired_prepare(
    state: State<'_, AppState>,
    interface: String,
    ip: String,
    mac: Option<String>,
    hostname: Option<String>,
    username: String,
) -> Result<LinkPrepared, String> {
    validate_ifname(&interface)?;
    let ip = ip
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| "机器人 IP 格式无效")?;
    let username = validate_username(&username)?;
    let mac = mac.as_deref().and_then(normalize_mac);
    let hostname = hostname.as_deref().and_then(clean_hostname);
    let targets = state.load_targets()?;
    let existing = mac
        .as_ref()
        .and_then(|mac| targets.iter().find(|t| t.macs.iter().any(|m| m == mac)))
        .or_else(|| {
            targets
                .iter()
                .find(|t| t.host == ip.to_string() && t.username == username)
        })
        .cloned();
    let mut target = existing.clone().unwrap_or_else(|| Target {
        id: Uuid::new_v4().to_string(),
        name: hostname.clone().unwrap_or_else(|| format!("机器人 {ip}")),
        host: String::new(),
        port: 22,
        username: username.clone(),
        macs: Vec::new(),
        interface: None,
        key_login: false,
        hostname: None,
        link: None,
    });
    if let Some(old) = &existing {
        ssh::drop_channel(&state, old);
        if old.username != username {
            target.key_login = false;
        }
    }
    target.host = ip.to_string();
    target.username = username;
    target.interface = Some(interface);
    target.link = None;
    if hostname.is_some() {
        target.hostname = hostname;
    }
    if let Some(mac) = mac {
        if !target.macs.contains(&mac) {
            target.macs.push(mac);
        }
    }
    save_target(&state, &target)?;
    let status = ssh::host_key_status(&state, &target)?;
    if status.changed {
        return Ok(LinkPrepared {
            target,
            fingerprint: status.fingerprints.first().cloned(),
            changed: true,
        });
    }
    let fingerprint = status
        .fingerprints
        .iter()
        .find(|f| f.starts_with("ssh-ed25519"))
        .or(status.fingerprints.first())
        .cloned()
        .ok_or("没有读取到机器人的 SSH 主机密钥（22 端口没有回应）")?;
    if !status.trusted {
        ssh::trust_host_key(&state, &target, &fingerprint)?;
    }
    Ok(LinkPrepared {
        target,
        fingerprint: Some(fingerprint),
        changed: false,
    })
}

/// Logs in with RoboLink's key, or once with the password and then installs the key (ssh-copy-id).
#[tauri::command(async)]
pub fn link_login(
    state: State<'_, AppState>,
    target_id: String,
    password: Option<String>,
) -> Result<LinkLogin, String> {
    let mut target = ssh::lookup_target(&state, &target_id)?;
    ssh::ensure_pinned(&state, &target)?;
    let via = if ssh::master_alive(&state, &target) {
        "session"
    } else if state.identity_file.is_file() && ssh::key_login(&state, &target) {
        "key"
    } else if let Some(password) = password.as_deref().filter(|p| !p.is_empty()) {
        ssh::password_login(&state, &target, password)?;
        "password"
    } else {
        return Err(format!(
            "{}第一次连接 {} 需要输入一次用户 {} 的登录密码，之后会改用 RoboLink 的密钥免密登录。",
            ssh::PASSWORD_MARK,
            target.name,
            target.username
        ));
    };
    let key_installed = if via == "key" {
        true
    } else {
        ssh::install_app_key(&state, &target).is_ok()
    };
    if key_installed && !target.key_login {
        target.key_login = true;
        save_target(&state, &target)?;
    }
    Ok(LinkLogin {
        via: via.into(),
        key_installed,
    })
}

fn robot_net_script(host: &str) -> String {
    format!(
        r#"export LC_ALL=C
H='{host}'
echo "HOST=$(hostname)"
dev=$(ip -o -4 addr show 2>/dev/null | awk -v h="$H" '{{split($4,a,"/"); if (a[1]==h) {{print $2; exit}}}}')
echo "DEV=$dev"
[ -n "$dev" ] && ip -o -4 addr show dev "$dev" 2>/dev/null | awk '{{print "ADDR="$4}}'
ip -o -4 addr show 2>/dev/null | awk -v d="$dev" '$2!=d && $2!="lo" {{print "OTHER="$2" "$4}}'
if command -v nmcli >/dev/null 2>&1; then
  echo NM=1
  # Connection names are often Chinese ("有线连接 1"): under LC_ALL=C nmcli prints them as "????",
  # so names are read in a UTF-8 locale and every later nmcli call uses the UUID.
  U8=C.UTF-8; locale -a 2>/dev/null | grep -qix 'c.utf-\{{0,1\}}8' || U8=en_US.UTF-8
  LC_ALL=$U8 nmcli -t -f NAME,DEVICE,TYPE connection show --active 2>/dev/null | sed 's/^/ACTIVE=/'
  u=$(nmcli -t -f UUID,DEVICE connection show --active 2>/dev/null | awk -F: -v d="$dev" '$2==d {{print $1; exit}}')
  echo "UUID=$u"
  if [ -n "$u" ]; then
    echo "CONN=$(LC_ALL=$U8 nmcli -g connection.id connection show "$u" 2>/dev/null)"
    nmcli -g ipv4.method,ipv4.addresses,ipv4.gateway,ipv4.dns connection show "$u" 2>/dev/null | awk 'NR==1{{print "METHOD="$0}} NR==2{{print "CADDR="$0}} NR==3{{print "GW="$0}} NR==4{{print "DNS="$0}}'
  fi
fi
exit 0"#
    )
}

pub fn parse_robot_net(text: &str) -> RobotNet {
    let mut net = RobotNet {
        hostname: String::new(),
        nm: false,
        device: None,
        connection: None,
        uuid: None,
        method: None,
        cidrs: Vec::new(),
        gateway: None,
        dns: None,
        others: Vec::new(),
        active: Vec::new(),
    };
    let some = |v: &str| (!v.trim().is_empty()).then(|| v.trim().to_string());
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "HOST" => net.hostname = value.trim().to_string(),
            "DEV" => net.device = some(value),
            "ADDR" => net.cidrs.push(value.trim().to_string()),
            "OTHER" => {
                if let Some((dev, cidr)) = value.trim().split_once(' ') {
                    net.others.push(RobotIface {
                        device: dev.to_string(),
                        cidr: cidr.trim().to_string(),
                    });
                }
            }
            "NM" => net.nm = true,
            "ACTIVE" => net.active.push(value.trim().replace("\\:", ":")),
            "CONN" => net.connection = some(&value.replace("\\:", ":")),
            "UUID" => net.uuid = some(value).filter(|u| is_uuid(u)),
            "METHOD" => net.method = some(value),
            "GW" => net.gateway = some(value).filter(|g| g != "--"),
            "DNS" => net.dns = some(value).filter(|g| g != "--"),
            _ => {}
        }
    }
    net
}

#[tauri::command(async)]
pub fn robot_net_info(state: State<'_, AppState>, target_id: String) -> Result<RobotNet, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let host = target
        .host
        .parse::<Ipv4Addr>()
        .map_err(|_| "这台机器人不是用 IPv4 地址连接的")?;
    let output = ssh::remote_command(&state, &target, &robot_net_script(&host.to_string()))?;
    let net = parse_robot_net(&output);
    if let Some(name) = clean_hostname(&net.hostname) {
        if target.hostname.as_deref() != Some(name.as_str()) {
            let mut updated = target.clone();
            if updated.name.starts_with("机器人 ") {
                updated.name = name.clone();
            }
            updated.hostname = Some(name);
            save_target(&state, &updated)?;
        }
    }
    Ok(net)
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value
            .bytes()
            .enumerate()
            .all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() })
}

fn valid_connection_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 96 || name.contains(['\n', '\r', '\0']) {
        return Err("连接名无效".into());
    }
    Ok(())
}

fn set_ipv4_script(quoted_connection: &str, settings: &str) -> String {
    let c = quoted_connection;
    format!(
        "nmcli connection modify {c} {settings} 2>&1 || exit 1; \
         (setsid nohup sh -c 'sleep 2; nmcli connection up \"$1\"' _ {c} </dev/null >/dev/null 2>&1 &) ; echo OK"
    )
}

/// Board-side step 4: `nmcli con mod <conn> ipv4.method manual …` (or back to DHCP), then bring the
/// connection up again in the background so the SSH command can return before the address moves.
#[tauri::command(async)]
pub fn robot_set_ipv4(
    state: State<'_, AppState>,
    target_id: String,
    connection: String,
    mode: String,
    cidr: Option<String>,
    gateway: Option<String>,
    dns: Option<String>,
    sudo_password: Option<String>,
) -> Result<Target, String> {
    let mut target = ssh::lookup_target(&state, &target_id)?;
    valid_connection_name(&connection)?;
    let c = ssh::shell_quote(&connection);
    let (settings, new_host) = match mode.as_str() {
        "manual" => {
            let cidr = cidr.ok_or("请填写固定地址")?;
            let (ip, prefix) = parse_cidr(&cidr).ok_or("地址格式应为 192.168.77.50/24")?;
            if !(8..=30).contains(&prefix) || ip.is_loopback() || ip.is_unspecified() {
                return Err("固定地址无效".into());
            }
            let gw = match gateway.as_deref().map(str::trim).filter(|g| !g.is_empty()) {
                Some(g) => g
                    .parse::<Ipv4Addr>()
                    .map_err(|_| "网关格式无效")?
                    .to_string(),
                None => String::new(),
            };
            let dns = match dns.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
                Some(d) => d
                    .split([',', ' '])
                    .filter(|x| !x.is_empty())
                    .map(|x| x.parse::<Ipv4Addr>().map(|a| a.to_string()))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| "DNS 格式无效")?
                    .join(","),
                None => String::new(),
            };
            (
                format!(
                    "ipv4.method manual ipv4.addresses {} ipv4.gateway {} ipv4.dns {}",
                    ssh::shell_quote(&format!("{ip}/{prefix}")),
                    ssh::shell_quote(&gw),
                    ssh::shell_quote(&dns)
                ),
                Some(ip.to_string()),
            )
        }
        "auto" => (
            "ipv4.method auto ipv4.addresses '' ipv4.gateway '' ipv4.dns ''".to_string(),
            None,
        ),
        _ => return Err("不支持的模式".into()),
    };
    let script = set_ipv4_script(&c, &settings);
    let output = ssh::remote_command_with(
        &state,
        &target,
        &script,
        ssh::RemoteOptions {
            sudo_password: sudo_password.as_deref(),
            ..Default::default()
        },
    )?;
    if !output.contains("OK") {
        let text = output.trim().to_string();
        if ssh::looks_like_permission_error(&text) && sudo_password.is_none() {
            return Err(format!("{}{text}", ssh::SUDO_MARK));
        }
        return Err(format!("机器人上的 nmcli 失败：{text}"));
    }
    ssh::drop_channel(&state, &target);
    if let Some(host) = new_host {
        target.host = host;
        save_target(&state, &target)?;
    }
    Ok(target)
}

/// "Connect" on a cabled robot: bring the shared profile up first when the cable is in.
#[tauri::command(async)]
pub fn wired_ensure(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<Option<String>, String> {
    let target = ssh::lookup_target(&state, &target_id)?;
    let Some(interface) = target.interface.clone() else {
        return Ok(None);
    };
    if validate_ifname(&interface).is_err() || !has_program("nmcli") {
        return Ok(None);
    }
    let name = profile_name(&interface);
    if !profile_names().iter().any(|p| p == &name) {
        return Ok(None);
    }
    let carrier = fs::read_to_string(Path::new("/sys/class/net").join(&interface).join("carrier"))
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    if !carrier || active_connections().get(&interface) == Some(&name) {
        return Ok(None);
    }
    wired_up(interface.clone())?;
    Ok(Some(format!("已在 {interface} 上启用共享配置 {name}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_cidr_rules() {
        assert!(validate_share_cidr("192.168.77.1/24").is_ok());
        assert!(validate_share_cidr("192.168.77.0/24").is_err());
        assert!(validate_share_cidr("192.168.77.255/24").is_err());
        assert!(validate_share_cidr("8.8.8.1/24").is_err());
        assert!(validate_share_cidr("10.0.0.1/8").is_err());
        assert!(validate_share_cidr("192.168.77.1").is_err());
    }

    #[test]
    fn conflicts_are_reported() {
        let taken = vec![TakenSubnet {
            cidr: "192.168.1.0/24".into(),
            owner: "本机 wlp2s0".into(),
        }];
        assert!(conflict("192.168.1.5/24", &taken).is_some());
        assert!(conflict("192.168.77.1/24", &taken).is_none());
        assert!(conflict("192.168.0.1/16", &taken).is_some());
    }

    #[test]
    fn leases_and_prefixes() {
        let leases = parse_leases(
            "4102444800 48:b0:2d:11:22:33 192.168.77.23 hoson-robot-1 01:48:b0:2d:11:22:33\n\
             0 aa:bb:cc:dd:ee:ff 192.168.77.40 * *\n\
             1000000000 48:b0:2d:99:99:99 192.168.77.99 expired *\nbroken line\n",
        );
        assert_eq!(leases.len(), 2);
        assert_eq!(leases[0].2.as_deref(), Some("hoson-robot-1"));
        assert_eq!(leases[1].2, None);
        assert!(mac_matches(&leases[0].1, &["48:B0:2D".into()]));
        assert!(!mac_matches(&leases[1].1, &["48:b0:2d".into()]));
    }

    #[test]
    fn terse_split_handles_escapes() {
        assert_eq!(
            split_terse(r"enx00e0:connected:Wired connection 1"),
            vec!["enx00e0", "connected", "Wired connection 1"]
        );
        assert_eq!(split_terse(r"a\:b:c"), vec!["a:b", "c"]);
    }

    #[test]
    fn robot_net_script_is_valid_sh() {
        let ok = Command::new("sh")
            .arg("-n")
            .arg("-c")
            .arg(robot_net_script("192.168.77.23"))
            .status()
            .unwrap()
            .success();
        assert!(ok);
    }

    #[test]
    fn set_ipv4_script_quotes_connection_names() {
        let dir = std::env::temp_dir().join(format!("robolink-fakenm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("log");
        let bin = dir.join("nmcli");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do printf '[%s]' \"$a\"; done >> '{}'; echo >> '{}'\n",
                log.display(),
                log.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = set_ipv4_script(
            &ssh::shell_quote("Wired 'one'"),
            "ipv4.method manual ipv4.addresses '192.168.77.50/24'",
        );
        let out = Command::new("sh")
            .arg("-c")
            .arg(&script)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    dir.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("OK"));
        std::thread::sleep(Duration::from_millis(2600));
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(text.contains("[connection][modify][Wired 'one'][ipv4.method][manual][ipv4.addresses][192.168.77.50/24]"), "{text}");
        assert!(text.contains("[connection][up][Wired 'one']"), "{text}");
    }

    #[test]
    fn robot_net_script_runs() {
        let script = robot_net_script("127.0.0.1");
        let out = std::process::Command::new("sh").arg("-c").arg(&script).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("HOST="), "{text}");
        assert!(String::from_utf8_lossy(&out.stderr).is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn robot_net_parses() {
        let net = parse_robot_net(
            "HOST=hoson-robot-1\nDEV=eth0\nADDR=192.168.77.23/24\nOTHER=wlan0 192.168.1.9/24\nNM=1\nACTIVE=dhcp-81:eth0:802-3-ethernet\nCONN=dhcp-81\nMETHOD=auto\nCADDR=\nGW=\nDNS=\n",
        );
        assert_eq!(net.connection.as_deref(), Some("dhcp-81"));
        assert_eq!(net.cidrs, vec!["192.168.77.23/24"]);
        assert_eq!(net.others.len(), 1);
        assert_eq!(net.method.as_deref(), Some("auto"));
        assert!(net.gateway.is_none());
        assert!(net.uuid.is_none());
        let net = parse_robot_net(
            "HOST=r\nDEV=enp4s0\nNM=1\nUUID=5f0c2a1e-9b7d-4c1a-8e2f-0123456789ab\nCONN=有线连接 7\nMETHOD=auto\n",
        );
        assert_eq!(net.uuid.as_deref(), Some("5f0c2a1e-9b7d-4c1a-8e2f-0123456789ab"));
        assert_eq!(net.connection.as_deref(), Some("有线连接 7"));
        assert!(parse_robot_net("UUID=not-a-uuid\n").uuid.is_none());
    }
}
