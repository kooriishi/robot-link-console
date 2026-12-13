//! RoboLink's privileged helper (run through pkexec with the dev.robolink.console polkit action).
//!
//! Since v0.9 it only does what an unprivileged desktop user may be refused by NetworkManager or ufw:
//! create/activate/deactivate/delete RoboLink's shared-mode profile `robolink-share-<nic>` and open
//! ufw for DHCP/DNS on that NIC. Every argument is validated; nothing else can be run.
use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;

const PROFILE_PREFIX: &str = "robolink-share-";

fn main() {
    if let Err(error) = run() {
        eprintln!("ROBOLINK_NETWORK_OPERATION: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("网络助手必须由系统授权弹窗运行。".into());
    }
    let args: Vec<String> = env::args().skip(1).collect();
    let action = args.first().map(String::as_str).unwrap_or("");
    let interface = args.get(1).ok_or("缺少网卡名")?;
    physical_ethernet(interface)?;
    let name = format!("{PROFILE_PREFIX}{interface}");
    match (action, args.len()) {
        ("nm-share", 3) => {
            let cidr = validate_share_cidr(&args[2])?;
            let exists = nmcli(&["-t", "-f", "NAME", "connection", "show"])?
                .lines()
                .any(|l| l.replace("\\:", ":") == name);
            if exists {
                nmcli(&[
                    "connection",
                    "modify",
                    &name,
                    "ipv4.method",
                    "shared",
                    "ipv4.addresses",
                    &cidr,
                ])?;
            } else {
                nmcli(&[
                    "connection",
                    "add",
                    "type",
                    "ethernet",
                    "ifname",
                    interface,
                    "con-name",
                    &name,
                    "autoconnect",
                    "no",
                    "ipv4.method",
                    "shared",
                    "ipv4.addresses",
                    &cidr,
                ])?;
            }
            Ok(())
        }
        ("nm-up", 2) => nmcli(&["-w", "30", "connection", "up", &name]).map(|_| ()),
        ("nm-down", 2) => nmcli(&["connection", "down", &name]).map(|_| ()),
        ("nm-delete", 2) => nmcli(&["connection", "delete", &name]).map(|_| ()),
        ("ufw-allow", 2) => {
            let ufw = ["/usr/sbin/ufw", "/sbin/ufw"]
                .into_iter()
                .find(|p| std::path::Path::new(p).is_file())
                .ok_or("本机没有安装 ufw")?;
            // Remove the broad rule older versions added, then open only
            // DHCP (67/udp) and DNS (53/udp) on the shared NIC.
            let _ = run_cmd(
                ufw,
                &[
                    "delete",
                    "allow",
                    "in",
                    "on",
                    interface,
                    "comment",
                    "RoboLink shared link",
                ],
            );
            for port in ["67", "53"] {
                run_cmd(
                    ufw,
                    &[
                        "allow",
                        "in",
                        "on",
                        interface,
                        "proto",
                        "udp",
                        "to",
                        "any",
                        "port",
                        port,
                        "comment",
                        "RoboLink shared link",
                    ],
                )?;
            }
            Ok(())
        }
        _ => Err("不支持的网络助手操作".into()),
    }
}

fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|e| format!("无法运行 {program}：{e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn nmcli(args: &[&str]) -> Result<String, String> {
    run_cmd("/usr/bin/nmcli", args)
}

fn validate_ifname(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 15
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err("网卡名称格式无效".into());
    }
    Ok(())
}

fn physical_ethernet(name: &str) -> Result<(), String> {
    validate_ifname(name)?;
    let root = std::path::Path::new("/sys/class/net").join(name);
    let kind = fs::read_to_string(root.join("type")).map_err(|_| format!("网卡 {name} 不存在"))?;
    if kind.trim() != "1" || !root.join("device").exists() || root.join("wireless").exists() {
        return Err(format!("{name} 不是物理有线网卡"));
    }
    Ok(())
}

fn validate_share_cidr(text: &str) -> Result<String, String> {
    let (ip, prefix) = text.split_once('/').ok_or("网段格式应为 192.168.77.1/24")?;
    let ip: Ipv4Addr = ip.parse().map_err(|_| "IPv4 地址无效")?;
    let prefix: u32 = prefix.parse().map_err(|_| "前缀长度无效")?;
    if !(16..=29).contains(&prefix) {
        return Err("前缀长度请用 /16 到 /29".into());
    }
    let o = ip.octets();
    if !(o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)) {
        return Err("请使用私有网段".into());
    }
    let mask = u32::MAX << (32 - prefix);
    let host = u32::from(ip) & !mask;
    if host == 0 || host == !mask {
        return Err("不能用网络号或广播地址".into());
    }
    Ok(format!("{ip}/{prefix}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_and_names() {
        assert_eq!(
            validate_share_cidr("192.168.77.1/24").unwrap(),
            "192.168.77.1/24"
        );
        assert!(validate_share_cidr("192.168.77.0/24").is_err());
        assert!(validate_share_cidr("1.2.3.4/24").is_err());
        assert!(validate_ifname("enx00e04c680001").is_ok());
        assert!(validate_ifname("-o").is_err());
        assert!(validate_ifname("a;b").is_err());
    }
}
