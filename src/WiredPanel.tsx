import { useEffect, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { AlertTriangle, Cable, Check, Cpu, LoaderCircle, LockKeyhole, Network, Pin, Power, RefreshCw, Search, Settings2, ShieldCheck, X } from 'lucide-react'
import { displayError, intToIp, parseCidr, PASSWORD_MARK, rawError, sameSubnet, store, type BasicTarget, type LogTone, type RunPrivileged } from './common'

type WiredPort = { name: string; mac?: string | null; carrier: boolean; usb: boolean; ipv4: string[]; connection?: string | null; profile?: string | null; sharedActive: boolean }
type TakenSubnet = { cidr: string; owner: string }
type WiredEnv = { nmcli: boolean; nmRunning: boolean; dnsmasq: boolean; nmap: boolean; ufwActive: boolean; ports: WiredPort[]; taken: TakenSubnet[] }
type Candidate = { ip: string; mac?: string | null; hostname?: string | null; robotLike: boolean; sshOpen: boolean; source: string; knownTargetId?: string | null }
type WiredFind = { cidr?: string | null; candidates: Candidate[]; swept?: string | null }
type LinkPrepared = { target: BasicTarget; fingerprint?: string | null; changed: boolean }
type LinkLogin = { via: 'session' | 'key' | 'password'; keyInstalled: boolean }
type RobotNet = { hostname: string; nm: boolean; device?: string | null; connection?: string | null; uuid?: string | null; method?: string | null; cidrs: string[]; gateway?: string | null; dns?: string | null; others: { device: string; cidr: string }[]; active: string[] }

const DEFAULT_CIDR = '192.168.77.1/24'
const DEFAULT_PREFIXES = '48:b0:2d'

// Client-side check of the subnet the user typed (the backend checks again).
export function shareCidrProblem(cidr: string, taken: TakenSubnet[]): string {
  const parsed = parseCidr(cidr)
  if (!parsed) return '格式应为 192.168.77.1/24（电脑在这条网线上的地址/前缀）'
  const [ip, p] = parsed
  if (p < 16 || p > 29) return '前缀长度请用 /16 到 /29，一般用 /24'
  const [a, b] = [ip >>> 24, (ip >>> 16) & 255]
  if (!(a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168))) return '请使用私有网段（10.x、172.16–31.x、192.168.x）'
  const host = (ip & ~(0xffffffff << (32 - p))) >>> 0
  if (host === 0 || host === (~(0xffffffff << (32 - p)) >>> 0)) return '这里填电脑自己的地址，如 192.168.77.1，不能是网络号或广播地址'
  for (const t of taken) {
    const other = parseCidr(t.cidr); if (!other) continue
    if (sameSubnet(ip, other[0], Math.min(p, other[1]))) return `和 ${t.owner} 的 ${t.cidr} 重叠，请换一个网段`
  }
  return ''
}

type Props = {
  selected?: BasicTarget
  sshReady: boolean
  active: boolean
  runPrivileged: RunPrivileged
  onLog: (text: string, tone?: LogTone) => void
  onNotify: (text: string) => void
  onConnected: (targetId: string) => Promise<void>
  onReconnectLater: (targetId: string) => void
}

export function WiredPanel({ selected, sshReady, active, runPrivileged, onLog, onNotify, onConnected, onReconnectLater }: Props) {
  const [env, setEnv] = useState<WiredEnv | null>(null)
  const [iface, setIface] = useState(() => store.get('robolink-wired-iface'))
  const [cidr, setCidr] = useState(() => store.get('robolink-share-cidr', DEFAULT_CIDR))
  const [editCidr, setEditCidr] = useState(false)
  const [prefixes, setPrefixes] = useState(() => store.get('robolink-mac-prefixes', DEFAULT_PREFIXES))
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [find, setFind] = useState<WiredFind | null>(null)
  const [searching, setSearching] = useState<{ since: number } | null>(null)
  const [pick, setPick] = useState<Candidate | null>(null)
  const [username, setUsername] = useState(() => store.get('robolink-last-user', 'hoson'))
  const [password, setPassword] = useState('')
  const [askPassword, setAskPassword] = useState(false)
  const [keyChanged, setKeyChanged] = useState(false)
  const [loggedIn, setLoggedIn] = useState<string>('')
  const [keyInstalled, setKeyInstalled] = useState<boolean | null>(null)
  const [robotNet, setRobotNet] = useState<RobotNet | null>(null)
  const [staticForm, setStaticForm] = useState({ cidr: '', viaPc: true })
  const [showSettings, setShowSettings] = useState(false)
  const stopRef = useRef(false)

  const refresh = async () => {
    try {
      const next = await invoke<WiredEnv>('wired_env')
      setEnv(next)
      setIface(current => {
        if (current && next.ports.some(p => p.name === current)) return current
        const best = next.ports.find(p => p.carrier && p.usb) ?? next.ports.find(p => p.carrier) ?? next.ports.find(p => p.usb) ?? next.ports[0]
        return best?.name ?? ''
      })
    } catch (e) { setError(displayError(e)) }
  }
  useEffect(() => { if (active) void refresh() }, [active])
  // Live carrier / profile state while the page is open.
  useEffect(() => {
    if (!active) return
    const timer = window.setInterval(() => { if (!busy) void refresh() }, 2500)
    return () => window.clearInterval(timer)
  }, [active, busy])
  useEffect(() => { if (iface) store.set('robolink-wired-iface', iface) }, [iface])
  useEffect(() => () => { stopRef.current = true }, [])

  const port = env?.ports.find(p => p.name === iface)
  const taken = (env?.taken ?? []).filter(t => t.owner !== `本机 ${iface}`)
  const problem = shareCidrProblem(cidr, taken)
  const profileReady = !!port?.profile
  const shareCidr = port?.profile || cidr
  const shareParsed = parseCidr(shareCidr)
  const prefixList = prefixes.split(/[,\s]+/).map(s => s.trim()).filter(Boolean)

  const step = async <T,>(label: string, run: () => Promise<T>): Promise<T | undefined> => {
    setBusy(label); setError('')
    try { return await run() } catch (e) { setError(displayError(e)); return undefined } finally { setBusy('') }
  }

  const createProfile = () => step('setup', async () => {
    if (problem) throw new Error(problem)
    const next = await invoke<WiredEnv>('wired_setup', { interface: iface, cidr: cidr.trim() })
    setEnv(next); setEditCidr(false); store.set('robolink-share-cidr', cidr.trim())
    onLog(`已在 ${iface} 上创建共享配置 robolink-share-${iface}（${cidr.trim()}）`, 'ok')
  })
  const enableShare = () => step('up', async () => {
    const previous = await invoke<string | null>('wired_up', { interface: iface })
    onLog(`已在 ${iface} 上启用共享配置${previous ? `（替换了原来的「${previous}」，停用后会恢复）` : ''}`, 'ok')
    await refresh()
  })
  const disableShare = () => step('down', async () => {
    await invoke('wired_down', { interface: iface })
    onLog(`已停用 ${iface} 上的共享配置`, 'warn'); await refresh()
  })
  const removeProfile = () => step('remove', async () => {
    const next = await invoke<WiredEnv>('wired_remove_profile', { interface: iface })
    setEnv(next); onLog(`已删除 robolink-share-${iface}`, 'warn')
  })
  const allowFirewall = () => step('ufw', async () => {
    await invoke('wired_allow_firewall', { interface: iface })
    onLog(`已在 ufw 放行 ${iface} 的入站流量（DHCP/DNS）`, 'ok'); onNotify('已放行防火墙')
  })

  // Polls the lease file / neighbour table for ~40 s; sweeps the subnet once after 15 s and at the end.
  const startSearch = async () => {
    if (searching) { stopRef.current = true; return }
    stopRef.current = false; setError(''); setPick(null); setFind(null)
    const since = Date.now(); setSearching({ since })
    store.set('robolink-mac-prefixes', prefixes)
    let swept = 0
    try {
      while (!stopRef.current && Date.now() - since < 40_000) {
        const elapsed = Date.now() - since
        const sweep = (swept === 0 && elapsed > 15_000) || (swept === 1 && elapsed > 32_000)
        if (sweep) swept++
        const result = await invoke<WiredFind>('wired_find', { interface: iface, prefixes: prefixList, sweep })
        if (stopRef.current) break
        setFind(result)
        const robots = result.candidates.filter(c => c.robotLike && c.sshOpen)
        if (robots.length === 1 && connectedId && robots[0].knownTargetId === connectedId) { onLog(`在 ${iface} 上找到机器人 ${robots[0].ip}，它已经连接上了`, 'ok'); break }
        if (robots.length === 1) { choose(robots[0]); onLog(`在 ${iface} 上找到机器人 ${robots[0].ip}（MAC ${robots[0].mac}）`, 'ok'); break }
        if (robots.length > 1) { onLog(`在 ${iface} 上找到 ${robots.length} 台疑似机器人，请选择`, 'ok'); break }
        await new Promise(r => window.setTimeout(r, 2000))
      }
    } catch (e) { setError(displayError(e)) }
    finally { setSearching(null) }
  }
  const choose = (c: Candidate) => { setPick(c); setAskPassword(true); setKeyChanged(false); setPassword('') }

  const login = (clearOldKey = false) => step('login', async () => {
    if (!pick) return
    if (clearOldKey && pick.knownTargetId) await invoke('forget_host_key', { targetId: pick.knownTargetId })
    const prepared = await invoke<LinkPrepared>('wired_prepare', { interface: iface, ip: pick.ip, mac: pick.mac ?? null, hostname: pick.hostname ?? null, username })
    if (prepared.changed) { setKeyChanged(true); throw new Error('这台机器人的 SSH 主机密钥和之前记录的不一样（可能重装了系统，或者是同一镜像的另一台）。确认后可以清除旧记录再连接。') }
    let result: LinkLogin
    try { result = await invoke<LinkLogin>('link_login', { targetId: prepared.target.id, password: password || null }) }
    catch (e) { if (rawError(e).startsWith(PASSWORD_MARK)) { setAskPassword(true); throw new Error(rawError(e).slice(PASSWORD_MARK.length)) } throw e }
    store.set('robolink-last-user', username); setPassword('')
    onLog(result.via === 'password' ? (result.keyInstalled ? `已用密码登录 ${prepared.target.name}，并装好了 RoboLink 公钥（之后免密）` : `已用密码登录 ${prepared.target.name}，但公钥没装上`) : `已用 RoboLink 密钥登录 ${prepared.target.name}`, result.keyInstalled ? 'ok' : 'warn')
    if (prepared.fingerprint) onLog(`机器人 SSH 主机指纹：${prepared.fingerprint}`, 'info')
    setLoggedIn(prepared.target.id); setKeyInstalled(result.keyInstalled); setPick(null); setFind(null)
    await onConnected(prepared.target.id)
    await loadRobotNet(prepared.target.id)
  })

  const loadRobotNet = async (targetId: string) => {
    try {
      const net = await invoke<RobotNet>('robot_net_info', { targetId })
      setRobotNet(net)
      setStaticForm({ cidr: net.cidrs[0] ?? '', viaPc: true })
    } catch (e) { setError(displayError(e)) }
  }
  const connectedId = selected && sshReady ? selected.id : ''
  const robotId = loggedIn && selected?.id === loggedIn && sshReady ? loggedIn : (selected && sshReady && selected.interface ? selected.id : '')
  // The robot already has a working SSH channel over this cable: no need to search again.
  const alreadyConnected = !!(selected && sshReady && (selected.id === robotId || (find?.candidates.some(c => c.knownTargetId === selected.id) ?? false)))
  useEffect(() => { setRobotNet(null) }, [robotId])

  const pcIp = shareParsed ? intToIp(shareParsed[0]) : ''
  const staticParsed = parseCidr(staticForm.cidr)
  const staticOutside = !!(staticParsed && shareParsed && !sameSubnet(staticParsed[0], shareParsed[0], Math.min(staticParsed[1], shareParsed[1])))
  const robotConflicts = robotNet && shareParsed ? robotNet.others.filter(o => { const p = parseCidr(o.cidr); return p && sameSubnet(p[0], shareParsed[0], Math.min(p[1], shareParsed[1])) }) : []
  const staticProblem = (() => {
    if (!staticParsed) return staticForm.cidr.trim() ? '固定地址格式应为 192.168.77.50/24' : ''
    const [ip, prefix] = staticParsed
    if (prefix < 16 || prefix > 29) return '前缀长度请用 /16 到 /29'
    const hostBits = ip & (~((0xffffffff << (32 - prefix)) >>> 0) >>> 0)
    if (hostBits === 0 || hostBits === ((1 << (32 - prefix)) - 1)) return '不能用网络号或广播地址'
    if (shareParsed && ip === shareParsed[0]) return '不能和电脑的共享地址相同'
    return ''
  })()
  const setRobotIpv4 = (mode: 'manual' | 'auto') => step('static', async () => {
    if (!robotId || !robotNet?.connection) return
    const conn = robotNet.connection
    const args = mode === 'manual'
      ? { cidr: staticForm.cidr.trim(), gateway: staticForm.viaPc ? pcIp : null, dns: staticForm.viaPc ? pcIp : null }
      : { cidr: null, gateway: null, dns: null }
    const updated = await runPrivileged(`修改机器人 ${conn} 的 IPv4 设置`, sudoPassword => invoke<BasicTarget>('robot_set_ipv4', { targetId: robotId, connection: robotNet.uuid || conn, mode, ...args, sudoPassword }))
    onLog(mode === 'manual' ? `已把机器人连接「${conn}」改成固定地址 ${staticForm.cidr.trim()}，几秒后自动重连` : `已把机器人连接「${conn}」改回自动获取（DHCP），稍后按 MAC 重新寻找`, 'ok')
    setRobotNet(null)
    onReconnectLater(updated.id)
  })

  const elapsed = searching ? Math.round((Date.now() - searching.since) / 1000) : 0
  const [, tick] = useState(0)
  useEffect(() => { if (!searching) return; const t = window.setInterval(() => tick(n => n + 1), 1000); return () => window.clearInterval(t) }, [searching])

  const blocked = env && (!env.nmcli || !env.nmRunning)
  const stepState = (done: boolean, current: boolean) => done ? 'done' : current ? 'running' : 'pending'
  const s1 = !!port
  const s2 = s1 && profileReady
  const s3 = s2 && !!port?.carrier && !!port?.sharedActive
  const s5 = !!robotId

  return <section className="panel detail-panel wired-panel">
    <div className="panel-heading"><div className="heading-icon cable-bg"><Cable size={18}/></div><div><h2>网线连接机器人</h2><p className="link-finder-sub">电脑在这条网线上给机器人分配地址（NetworkManager 共享模式），再按 MAC 找到它并登录。</p></div><button className="icon-button push-right" title="设置" aria-label="设置" onClick={() => setShowSettings(v => !v)}><Settings2 size={16}/></button><button className="icon-button" title="刷新" aria-label="刷新" onClick={() => void refresh()}><RefreshCw size={15}/></button></div>
    {showSettings && <div className="wired-settings"><label>机器人网卡 MAC 前缀（逗号分隔）<input value={prefixes} onChange={e => setPrefixes(e.target.value)} onBlur={() => store.set('robolink-mac-prefixes', prefixes)} placeholder="48:b0:2d" spellCheck={false}/></label><p className="small-muted">只用于标记「疑似机器人」，48:b0:2d 是 NVIDIA Jetson 的厂商前缀。</p>{profileReady && <button className="button button-subtle" onClick={() => void removeProfile()} disabled={!!busy}>删除这个网口的共享配置</button>}</div>}
    {error && <div className="inline-error" role="alert"><AlertTriangle size={15}/><span>{error}</span><button onClick={() => setError('')} aria-label="关闭"><X size={14}/></button></div>}
    {blocked && <div className="inline-error"><AlertTriangle size={15}/><span>{!env.nmcli ? '本机没有 nmcli。这个流程需要 NetworkManager（Ubuntu 桌面默认就有）。' : 'NetworkManager 没有运行：sudo systemctl start NetworkManager'}</span></div>}
    <ol className="wizard-steps wired-steps">
      <li className={`wizard-step ${stepState(s1, !s1)}`}><span className="wizard-icon">{s1 ? <Check size={14}/> : <span className="wizard-num">1</span>}</span><span className="wizard-copy"><strong>选择接机器人的网口</strong>
        {env && !env.ports.length && <small>没有检测到有线网卡。插上 USB 网卡后点右上角刷新。</small>}
        <span className="port-chips">{env?.ports.map(p => <button key={p.name} type="button" className={`port-chip ${p.name === iface ? 'selected' : ''}`} onClick={() => { setIface(p.name); setFind(null); setPick(null) }}><i className={p.carrier ? 'carrier-up' : 'carrier-down'}/><b>{p.name}</b>{p.usb && <em>USB</em>}<small>{p.carrier ? '已插线' : '未插线'}{p.mac ? ` · ${p.mac}` : ''}</small></button>)}</span>
      </span></li>
      <li className={`wizard-step ${stepState(s2, s1 && !s2)}`}><span className="wizard-icon">{s2 ? <Check size={14}/> : <span className="wizard-num">2</span>}</span><span className="wizard-copy"><strong>一次性准备：共享网段{profileReady && <span className="current-badge muted-badge">每个网口只需一次</span>}</strong>
        {profileReady && !editCidr ? <small>已创建 <code>robolink-share-{iface}</code> · 电脑地址 <b>{port?.profile}</b> · 开机不自动启用 <button className="text-button inline" onClick={() => { setCidr(port?.profile || cidr); setEditCidr(true) }}>修改网段</button></small> : s1 && <span className="share-form">
          <small>填电脑在这条网线上的地址。机器人会分到同网段的其他地址。<b>不要和机器人上其他网口（比如内部组件网络）或本机其他网络用同一个网段。</b></small>
          <span className="share-row"><input value={cidr} onChange={e => setCidr(e.target.value)} placeholder={DEFAULT_CIDR} spellCheck={false} aria-label="共享网段"/><button className="button button-primary" onClick={() => void createProfile()} disabled={!!busy || !!problem || !!blocked}>{busy === 'setup' ? <LoaderCircle className="spin-icon" size={14}/> : <Network size={14}/>}{profileReady ? '保存网段' : '创建配置'}</button>{editCidr && <button className="button button-subtle" onClick={() => setEditCidr(false)}>取消</button>}</span>
          {problem ? <small className="warn-text">{problem}</small> : <small>相当于：nmcli con add type ethernet ifname {iface} con-name robolink-share-{iface} autoconnect no ipv4.method shared ipv4.addresses {cidr.trim()}</small>}
          {taken.length > 0 && <small>本机已在用：{taken.map(t => `${t.cidr}（${t.owner.replace('本机 ', '')}）`).join('、')}</small>}
        </span>}
        {env && !env.dnsmasq && <small className="warn-text">没有找到 dnsmasq，共享模式需要它：sudo apt install dnsmasq-base</small>}
        {env?.ufwActive && s2 && <small className="warn-text">本机 ufw 防火墙已开启，可能挡住机器人领取地址。<button className="text-button inline" onClick={() => void allowFirewall()} disabled={!!busy}>放行 {iface}</button></small>}
      </span></li>
      <li className={`wizard-step ${stepState(s3, s2 && !s3)}`}><span className="wizard-icon">{s3 ? <Check size={14}/> : <span className="wizard-num">3</span>}</span><span className="wizard-copy"><strong>插好网线并启用共享</strong>
        {s2 && <small>网线：{port?.carrier ? <b className="ok-text">已连通（carrier=1）</b> : <b className="warn-text">未检测到（carrier=0），检查网线两端和机器人电源</b>}{port?.connection && !port.sharedActive ? ` · 当前配置「${port.connection}」会被暂时替换` : ''}</small>}
        {s2 && <span className="share-row">{port?.sharedActive ? <><span className="state-label state-ok"><i/>共享已启用 · {port.ipv4.join(' ')}</span><button className="button button-subtle" onClick={() => void disableShare()} disabled={!!busy}><Power size={14}/>停用</button></> : <button className="button button-primary" onClick={() => void enableShare()} disabled={!!busy || !port?.carrier}>{busy === 'up' ? <LoaderCircle className="spin-icon" size={14}/> : <Power size={14}/>}启用共享</button>}</span>}
      </span></li>
      <li className={`wizard-step ${stepState((!!find?.candidates.length || alreadyConnected) && !searching, s3 && !s5)}`}><span className="wizard-icon">{searching ? <LoaderCircle className="spin-icon" size={14}/> : alreadyConnected ? <Check size={14}/> : <span className="wizard-num">4</span>}</span><span className="wizard-copy"><strong>让机器人领取地址并找到它</strong>
        {alreadyConnected && !searching && selected && <span className="connected-note"><Check size={14}/><span>已经连接上机器人 <b>{selected.name}</b>（{selected.username}@{selected.host}），不用再寻找。换了机器人或拔插过网线，再点「重新寻找」。</span></span>}
        {s3 && !alreadyConnected && <small>先<b>拔插一次机器人那头的网线，或重启机器人</b>，再点「开始寻找」。会持续查 DHCP 租约和邻居表（MAC 前缀 {prefixList.join('、') || '未设置'}），15 秒后还没找到会扫一遍整个网段{env?.nmap ? '（nmap -sn）' : '（内置扫描，未装 nmap 也可以）'}。</small>}
        {s3 && <span className="share-row"><button className={`button ${searching || alreadyConnected ? 'button-subtle' : 'button-primary'}`} onClick={() => void startSearch()} disabled={!!busy}>{searching ? <><X size={14}/>停止（{elapsed} 秒）</> : <><Search size={14}/>{alreadyConnected ? '重新寻找' : '开始寻找'}</>}</button>{find?.swept && <small>已扫描：{find.swept}</small>}</span>}
        {find && <span className="candidate-list">{find.candidates.length ? find.candidates.map(c => <span key={c.ip} className={`candidate ${c.robotLike ? 'robot' : ''} ${pick?.ip === c.ip ? 'picked' : ''}`}><span className="link-peer-icon">{c.robotLike ? <Cpu size={16}/> : <Network size={16}/>}</span><span className="candidate-copy"><b>{c.ip}{c.robotLike && <span className="current-badge">疑似机器人</span>}{c.knownTargetId && c.knownTargetId === connectedId ? <span className="current-badge ok-badge">已连接</span> : c.knownTargetId && <span className="current-badge muted-badge">已保存</span>}</b><small>{c.hostname ?? '未知主机名'} · MAC {c.mac ?? '未知'} · {c.source} · {c.sshOpen ? 'SSH 可用' : 'SSH 未开放'}</small></span>{c.knownTargetId && c.knownTargetId === connectedId ? <span className="state-label state-ok"><i/>已连接</span> : <button className={`button ${c.robotLike ? 'button-primary' : 'button-subtle'}`} onClick={() => choose(c)} disabled={!c.sshOpen || !!busy}>连接…</button>}</span>) : <small>{searching ? '还没有发现设备，等机器人领取地址…' : '没有发现设备。确认已拔插机器人网线或重启了机器人；也可能是 ufw 挡住了 DHCP。'}</small>}</span>}
      </span></li>
      <li className={`wizard-step ${stepState(s5, !!pick)}`}><span className="wizard-icon">{s5 ? <Check size={14}/> : <span className="wizard-num">5</span>}</span><span className="wizard-copy"><strong>SSH 登录并安装公钥</strong>
        {pick && <form className="login-form" onSubmit={e => { e.preventDefault(); void login() }}>
          <small>连接 <b>{pick.ip}</b>{pick.hostname ? `（${pick.hostname}）` : ''}。第一次用密码登录，RoboLink 会把自己的公钥装到机器人上（等同 ssh-copy-id），以后免密。</small>
          <span className="share-row"><label>用户名<input value={username} onChange={e => setUsername(e.target.value)} autoComplete="off" spellCheck={false}/></label>{askPassword && <label>密码<input type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="off" placeholder="已装过公钥可留空"/></label>}<button className="button button-primary" type="submit" disabled={!!busy || !username}>{busy === 'login' ? <LoaderCircle className="spin-icon" size={14}/> : <LockKeyhole size={14}/>}登录</button><button className="button button-subtle" type="button" onClick={() => { setPick(null); setPassword('') }}>取消</button></span>
          {keyChanged && <button type="button" className="button button-danger" onClick={() => void login(true)} disabled={!!busy}>确认是同一台，清除旧指纹并连接</button>}
        </form>}
        {s5 && !pick && <small className="ok-text">已登录{selected && selected.id === robotId ? ` ${selected.name}（${selected.username}@${selected.host}）` : ''}，{keyInstalled === false ? '，但免密公钥没装上，下次仍需密码。' : '，免密密钥已就绪。'}</small>}
      </span></li>
      <li className={`wizard-step ${robotNet?.method === 'manual' ? 'done' : s5 ? 'running' : 'pending'}`}><span className="wizard-icon">{robotNet?.method === 'manual' ? <Check size={14}/> : <span className="wizard-num">6</span>}</span><span className="wizard-copy"><strong>给机器人配固定 IP<span className="current-badge muted-badge">可选 · 推荐</span></strong>
        {!s5 && <small>登录后可在这里把机器人这个网口改成固定地址，以后插上就能连。</small>}
        {s5 && !robotNet && <span className="share-row"><button className="button button-subtle" onClick={() => void step('net', () => loadRobotNet(robotId))} disabled={!!busy}>{busy === 'net' ? <LoaderCircle className="spin-icon" size={14}/> : <Search size={14}/>}读取机器人网口设置</button></span>}
        {robotNet && <span className="share-form">
          <small>机器人 <b>{robotNet.hostname}</b> · 网口 {robotNet.device ?? '未知'} · 连接「{robotNet.connection ?? '未找到'}」 · 当前{robotNet.method === 'manual' ? '固定地址' : robotNet.method === 'auto' ? '自动获取（DHCP）' : robotNet.method ?? '未知'} {robotNet.cidrs.join(' ')}</small>
          {robotNet.others.length > 0 && <small>机器人其他网口：{robotNet.others.map(o => `${o.device} ${o.cidr}`).join('、')}</small>}
          {robotConflicts.length > 0 && <small className="warn-text">注意：机器人的 {robotConflicts.map(o => `${o.device}（${o.cidr}）`).join('、')} 和共享网段 {shareCidr} 重叠，可能导致路由混乱。建议在第 2 步换一个网段。</small>}
          {!robotNet.nm ? <small className="warn-text">机器人上没有 nmcli，无法用这种方式配置固定 IP。</small> : !robotNet.connection ? <small className="warn-text">没找到这个网口对应的 NetworkManager 连接。</small> : <>
            <span className="share-row"><label>固定地址<input value={staticForm.cidr} onChange={e => setStaticForm({ ...staticForm, cidr: e.target.value })} placeholder="192.168.77.50/24" spellCheck={false}/></label><label className="check-label"><input type="checkbox" checked={staticForm.viaPc} onChange={e => setStaticForm({ ...staticForm, viaPc: e.target.checked })}/>经电脑上网（网关/DNS {pcIp || '电脑地址'}）</label></span>
            {staticProblem && <small className="warn-text">{staticProblem}</small>}
            {staticOutside && <small className="warn-text">这个地址不在电脑的共享网段 {shareCidr} 里，改完后电脑会连不上它，除非把第 2 步的网段改成同一网段。</small>}
            <small>将在机器人上执行：sudo nmcli con mod "{robotNet.connection}" ipv4.method manual ipv4.addresses {staticForm.cidr || '…'}{staticForm.viaPc ? ` ipv4.gateway ${pcIp} ipv4.dns ${pcIp}` : ''}，然后 sudo nmcli con up "{robotNet.connection}"（SSH 会断开几秒，RoboLink 会自动重连）。</small>
            <span className="share-row"><button className="button button-primary" onClick={() => void setRobotIpv4('manual')} disabled={!!busy || !parseCidr(staticForm.cidr) || !!staticProblem}>{busy === 'static' ? <LoaderCircle className="spin-icon" size={14}/> : <Pin size={14}/>}设为固定 IP</button>{robotNet.method === 'manual' && <button className="button button-subtle" onClick={() => void setRobotIpv4('auto')} disabled={!!busy}>恢复自动获取（DHCP）</button>}</span>
          </>}
        </span>}
      </span></li>
    </ol>
    <div className="subtle-callout"><ShieldCheck size={15}/><span>只改这一个网口的 NetworkManager 配置（autoconnect no，不影响其他网络）。需要管理员权限时会弹出系统授权。机器人上的改动只在第 6 步、你确认后才执行。</span></div>
  </section>
}
