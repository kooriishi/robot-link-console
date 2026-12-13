import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import type { Terminal as XTerminal } from '@xterm/xterm'
import type { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import './real-app.css'
import { DesktopPage } from './DesktopPage'
import { WiredPanel } from './WiredPanel'
import { LogViewerPage } from './LogViewerPage'
import { ToolsPage } from './ToolsPage'
import './v09.css'
import {
  Activity, AlertTriangle, ArrowUpRight, AudioLines, Bluetooth, Cable, Check,
  ChevronRight, CircleHelp, Clock3, Cpu, FileClock, Gauge, HardDrive,
  Headphones, LayoutDashboard, ListChecks, LoaderCircle, LockKeyhole, Menu,
  Mic, Monitor, Moon, Network, Play, Power, RefreshCw, Search, Server,
  Pencil, ScrollText, ShieldCheck, Stethoscope, SquareTerminal, Sun, Terminal, Trash2, Wifi, Wrench, X, Zap,
} from 'lucide-react'

type Page = 'overview' | 'network' | 'services' | 'bluetooth' | 'audio' | 'terminal' | 'desktop' | 'logview' | 'tools' | 'logs'
type LinkRecord = { linkLocal: string; pcInterface: string; robotDevice?: string | null; ipv4?: string | null; source: 'existing' | 'dhcp' | 'temporary' | 'ipv6'; tempCidr?: string | null; sshAlias?: string | null }
type Target = { id: string; name: string; host: string; port: number; username: string; macs?: string[]; interface?: string | null; keyLogin?: boolean; hostname?: string | null; link?: LinkRecord | null }
type TargetDraftState = { id: string; name: string; host: string; port: string; username: string; mac: string; interface: string }
type ChannelStatus = { pinned: boolean; ready: boolean; via: 'session' | 'key' | 'none'; keyLogin: boolean }
type TargetMove = { targetId: string; name: string; oldHost: string; newHost: string; interface?: string | null }
type DiagnosticsReport = { path: string; bytes: number; preview: string }
type Waiting = { since: number; reason: 'lost' | 'reboot' | 'poweroff' }
type HostInterface = { name: string; kind: string; mac?: string; ipv4: string[]; carrier: boolean; state: string; mtu?: number }
type HostInfo = { hostname: string; os: string; interfaces: HostInterface[] }
type HostKeyStatus = { fingerprints: string[]; pinnedFingerprints: string[]; trusted: boolean; changed: boolean; observedMac?: string | null; otherDevice?: boolean }
type RemoteOverview = { hostname: string; uptime: string; load: string; memoryTotalKb?: number; memoryAvailableKb?: number; temperatureC?: number; cpuPercent?: number | null; cpuCores?: number | null }
type Service = { name: string; description: string; active: string; subState: string; enabled: string; scope?: 'system' | 'user' }
type ServiceScope = 'system' | 'user'
type WifiNetwork = { inUse: boolean; ssid: string; signal: number; security: string }
type NetworkDevice = { device: string; kind: string; state: string; connection: string }
type RemoteNetwork = { supported: boolean; wifiEnabled: boolean; devices: NetworkDevice[]; wifiNetworks: WifiNetwork[]; note?: string }
type BluetoothDevice = { address: string; name: string; paired: boolean; connected: boolean; trusted: boolean; audio?: boolean }
type BluetoothSnapshot = { installed: boolean; available: boolean; powered: boolean; adapter: string; devices: BluetoothDevice[]; note?: string | null; needsSudo?: boolean }
type WifiScanResult = { networks: WifiNetwork[]; warning?: string | null; needsSudo?: boolean }
type AudioDevice = { name: string; description: string; isDefault: boolean; port?: string | null }
const audioKey = (d: AudioDevice) => `${d.name}#${d.port ?? ''}`
type AudioSnapshot = { available: boolean; sinks: AudioDevice[]; sources: AudioDevice[]; alsaPlayback: AudioDevice[]; alsaCapture: AudioDevice[]; defaultSinkVolume?: number; defaultSourceVolume?: number; note?: string }
type AppLog = { at: string; text: string; tone: 'ok' | 'warn' | 'info' }
type Confirm = { title: string; description: string; danger?: boolean; run: () => Promise<void> }
type TerminalEvent = { sessionId: string; data: string }

const nav: { id: Page; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'overview', label: '设备总览', icon: LayoutDashboard },
  { id: 'network', label: '网络与 Wi-Fi', icon: Network },
  { id: 'services', label: '系统服务', icon: Server },
  { id: 'bluetooth', label: '蓝牙设备', icon: Bluetooth },
  { id: 'audio', label: '音频设备', icon: AudioLines },
  { id: 'terminal', label: '终端', icon: SquareTerminal },
  { id: 'desktop', label: '桌面显示', icon: Monitor },
  { id: 'logview', label: '日志查看', icon: ScrollText },
  { id: 'tools', label: '调试工具', icon: Wrench },
  { id: 'logs', label: '诊断记录', icon: FileClock },
]
const pageInfo: Record<Page, { title: string; subtitle: string }> = {
  overview: { title: '设备总览', subtitle: '直连状态、机器人健康和常用入口。' },
  network: { title: '网络与 Wi-Fi', subtitle: '网线连接机器人，以及机器人的 Wi-Fi。' },
  services: { title: '系统服务', subtitle: '机器人 systemd 服务，启停前会确认。' },
  bluetooth: { title: '蓝牙设备', subtitle: '扫描、配对和连接机器人蓝牙设备。' },
  audio: { title: '音频设备', subtitle: '机器人的输入输出设备与音量。' },
  terminal: { title: '终端', subtitle: '连接到机器人的 SSH 终端。' },
  desktop: { title: '桌面显示', subtitle: '在本机查看并操作开发板桌面。' },
  logview: { title: '日志查看', subtitle: '实时查看机器人上的日志文件，可分屏对比，错误、警告和关键词高亮。' },
  tools: { title: '调试工具', subtitle: '资源监控、文件传输、常用命令、端口转发、进程、外设、ROS 2 和时间同步。' },
  logs: { title: '诊断记录', subtitle: '本次会话的操作记录，不含密码和终端输入。' },
}
const DANGEROUS = /(^|[^A-Za-z0-9_])(sudo|su|reboot|shutdown|poweroff|halt|rm|mkfs|dd|fdisk|parted|wipefs|systemctl\s+(stop|restart|disable|mask)|nmcli\s+(radio\s+wifi\s+off|connection\s+(down|delete))|ip\s+(addr|route|link)|iptables|nft|chmod\s+-R|chown\s+-R)(\s|$)/i
const now = () => new Date().toLocaleTimeString('zh-CN', { hour12: false })
const SUDO_MARK = '[需要sudo] '
const rawError = (e: unknown) => typeof e === 'string' ? e : e instanceof Error ? e.message : String(e)
const needsSudo = (e: unknown) => rawError(e).startsWith(SUDO_MARK)
const displayError = (e: unknown) => { const text = rawError(e); return text.startsWith(SUDO_MARK) ? `需要机器人 sudo 权限：${text.slice(SUDO_MARK.length)}` : text }
const errorHeading = (message: string) => {
  if (message.includes('网络操作失败（系统授权已通过）')) return '网络操作失败 · 授权已通过'
  if (message.includes('系统授权未完成')) return '系统授权未完成或已取消'
  if (message.includes('无法启动') || message.includes('无法打开系统授权') || message.includes('没有找到系统安装的网络助手') || message.includes('网络助手安装')) return '授权组件或网络助手未就绪'
  return '操作未完成'
}
const formatMemory = (kb?: number) => kb ? `${(kb / 1024 / 1024).toFixed(1)} GB` : '—'
// Terminal palette shared by every console-like view (see --term-* in v09.css): dark slate
// background, bright foreground and saturated ANSI colours so prompts, ls and logs stay legible.
const TERMINAL_PALETTE = {
  background: '#1e1f26', foreground: '#e8e8e8', cursor: '#f2f2f2', cursorAccent: '#1e1f26', selectionBackground: 'rgba(110, 168, 255, 0.35)',
  black: '#2e3038', red: '#ff6b6b', green: '#8ae234', yellow: '#f5c84c', blue: '#6ea8ff', magenta: '#ef6fb0', cyan: '#4fd6d6', white: '#d9d9d9',
  brightBlack: '#7d8290', brightRed: '#ff8a8a', brightGreen: '#a8f060', brightYellow: '#ffdf80', brightBlue: '#92beff', brightMagenta: '#ff92c8', brightCyan: '#7debeb', brightWhite: '#ffffff',
}
const terminalTheme = (_theme: 'dark' | 'light') => TERMINAL_PALETTE
const terminalWriterRef: { current: { sessionId: string; write: (data: string) => void; confirmDangerous: () => Promise<void>; cancelDangerous: () => Promise<void>; confirmPaste: () => Promise<void>; cancelPaste: () => Promise<void> } | null } = { current: null }
const activeTerminalRef = { current: '' }
const terminalTargetRef = { current: '' }
const openingTerminalRef = { current: false }
const terminalOutputQueue = new Map<string, string[]>()
const terminalExitQueue = new Set<string>()
const terminalEventsReadyRef: { current: Promise<void> } = { current: Promise.resolve() }

export default function RealApp() {
  const [page, setPage] = useState<Page>('overview')
  const [visitedPages, setVisitedPages] = useState<Set<Page>>(() => new Set<Page>(['overview']))
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const saved = localStorage.getItem('robolink-theme')
    const value = saved === 'light' ? 'light' : 'dark'
    document.documentElement.dataset.theme = value
    return value
  })
  const [hostInfo, setHostInfo] = useState<HostInfo | null>(null)
  const [targets, setTargets] = useState<Target[]>([])
  const [selectedId, setSelectedId] = useState(localStorage.getItem('robolink-selected-target') ?? '')
  const selected = useMemo(() => targets.find(t => t.id === selectedId), [targets, selectedId])
  const [localInterface, setLocalInterface] = useState('')
  const [remoteOverview, setRemoteOverview] = useState<RemoteOverview | null>(null)
  const [services, setServices] = useState<Service[]>([])
  const [remoteNetwork, setRemoteNetwork] = useState<RemoteNetwork | null>(null)
  const [wifiNetworks, setWifiNetworks] = useState<WifiNetwork[]>([])
  const [bluetooth, setBluetooth] = useState<BluetoothSnapshot | null>(null)
  const [audio, setAudio] = useState<AudioSnapshot | null>(null)
  const [keyStatus, setKeyStatus] = useState<HostKeyStatus | null>(null)
  const [sessionId, setSessionId] = useState('')
  const [terminalExited, setTerminalExited] = useState(false)
  const [sshReady, setSshReady] = useState(false)
  const [targetDialog, setTargetDialog] = useState(false)
  const [targetDraft, setTargetDraft] = useState<TargetDraftState>({ id: '', name: '', host: '', port: '22', username: 'robot', mac: '', interface: '' })
  // Background channel (terminal login or RoboLink key), independent of whether a terminal is open.
  const [channel, setChannel] = useState<ChannelStatus | null>(null)
  const [progress, setProgress] = useState('')
  const [waiting, setWaiting] = useState<Waiting | null>(null)
  const [recoveryKick, setRecoveryKick] = useState(0)
  const [diagnostics, setDiagnostics] = useState<DiagnosticsReport | null>(null)
  const readyRef = useRef(false)
  const expectedDropRef = useRef(0)
  const sawDownRef = useRef(false)
  const connectAfterSaveRef = useRef(false)
  const [keyDialog, setKeyDialog] = useState(false)
  const [trustChecked, setTrustChecked] = useState(false)
  const [selectedFingerprint, setSelectedFingerprint] = useState('')
  const [confirm, setConfirm] = useState<Confirm | null>(null)
  const [dangerLine, setDangerLine] = useState('')
  const [pastePreview, setPastePreview] = useState('')
  const [busy, setBusy] = useState(false)
  // Long robot-side scans track their own state so they don't grey out every other button in the app.
  const [scanning, setScanning] = useState<'' | 'wifi' | 'bluetooth'>('')
  // The robot's sudo password lives only in memory for the current SSH connection and is sent over
  // ssh's stdin (sudo -S); it is never written to disk or logs.
  const sudoPasswordRef = useRef('')
  const [sudoPrompt, setSudoPrompt] = useState<{ reason: string; error?: string; resolve: (password: string | null) => void } | null>(null)
  const [serviceScope, setServiceScope] = useState<ServiceScope>('system')
  const [wifiDialog, setWifiDialog] = useState<{ network: WifiNetwork; password: string } | null>(null)
  const [error, setError] = useState('')
  const errorRef = useRef<HTMLDivElement>(null)
  useEffect(() => { if (error) errorRef.current?.scrollIntoView({ block: 'center' }) }, [error])
  const [toast, setToast] = useState('')
  const [logs, setLogs] = useState<AppLog[]>([])
  const [mobileNav, setMobileNav] = useState(false)
  const [refreshCount, setRefreshCount] = useState(0)
  const [pageLoading, setPageLoading] = useState(false)
  // Remote page data is cached per target/page so switching pages does not re-run SSH queries every time.
  const pageLoadedAtRef = useRef<Map<string, number>>(new Map())
  const pageRefreshSeenRef = useRef(0)
  const [serviceQuery, setServiceQuery] = useState('')
  const [sourceVolume, setSourceVolume] = useState(100)
  const [sinkVolume, setSinkVolume] = useState(68)

  const log = (text: string, tone: AppLog['tone'] = 'info') => {
    setLogs(items => [{ at: now(), text, tone }, ...items].slice(0, 500))
  }
  const toastTimerRef = useRef(0)
  const notify = (text: string) => {
    setToast(text)
    window.clearTimeout(toastTimerRef.current)
    toastTimerRef.current = window.setTimeout(() => setToast(''), 3000)
  }
  const toggleTheme = () => setTheme(current => {
    const next = current === 'dark' ? 'light' : 'dark'
    document.documentElement.dataset.theme = next
    localStorage.setItem('robolink-theme', next)
    return next
  })
  const withBusy = async <T,>(action: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true); setError('')
    try { return await action() }
    catch (e) { setError(displayError(e)); return undefined }
    finally { setBusy(false) }
  }

  useEffect(() => {
    void (async () => {
      try {
        const [h, t] = await Promise.all([invoke<HostInfo>('get_host_info'), invoke<Target[]>('list_targets')])
        setHostInfo(h); setTargets(t)
        const remembered = localStorage.getItem('robolink-selected-target') ?? ''
        const chosen = t.some(x => x.id === remembered) ? remembered : t[0]?.id ?? ''
        const firstWired = h.interfaces.find(i => i.kind === '有线以太网' && i.carrier)?.name ?? h.interfaces.find(i => i.kind === '有线以太网')?.name ?? ''
        setSelectedId(chosen); setLocalInterface(t.find(x => x.id === chosen)?.interface ?? firstWired)
      } catch (e) { setError(displayError(e)) }
    })()
  }, [])

  useEffect(() => {
    if (!selectedId) { setKeyStatus(null); setRemoteOverview(null); setServices([]); return }
    let cancelled = false
    void invoke<HostKeyStatus>('get_host_key_status', { targetId: selectedId }).then(status => {
      if (!cancelled) setKeyStatus(status)
    }).catch(() => { if (!cancelled) setKeyStatus(null) })
    return () => { cancelled = true }
  }, [selectedId])

  useEffect(() => {
    if (!selectedId || !sshReady) return
    const cacheKey = `${selectedId}:${page}${page === 'services' ? `:${serviceScope}` : ''}`
    const forced = pageRefreshSeenRef.current !== refreshCount
    pageRefreshSeenRef.current = refreshCount
    if (forced) pageLoadedAtRef.current.clear()
    const loadedAt = pageLoadedAtRef.current.get(cacheKey)
    if (loadedAt && Date.now() - loadedAt < 30_000) return
    if (!['overview', 'services', 'network', 'bluetooth', 'audio'].includes(page)) return
    let cancelled = false
    const load = async () => {
      setPageLoading(true)
      try {
        if (page === 'overview') {
          const [o, s] = await Promise.all([invoke<RemoteOverview>('get_remote_overview', { targetId: selectedId }), invoke<Service[]>('list_services', { targetId: selectedId, scope: 'system' })])
          if (!cancelled) { setRemoteOverview(o); setServices(s) }
        } else if (page === 'services') {
          const data = await invoke<Service[]>('list_services', { targetId: selectedId, scope: serviceScope }); if (!cancelled) setServices(data)
        } else if (page === 'network') {
          const data = await invoke<RemoteNetwork>('get_remote_network', { targetId: selectedId }); if (!cancelled) { setRemoteNetwork(data); setWifiNetworks(data.wifiNetworks) }
        } else if (page === 'bluetooth') {
          const data = await invoke<BluetoothSnapshot>('get_bluetooth_snapshot', { targetId: selectedId }); if (!cancelled) setBluetooth(data)
        } else if (page === 'audio') {
          const data = await invoke<AudioSnapshot>('get_audio_snapshot', { targetId: selectedId }); if (!cancelled) { setAudio(data); setSinkVolume(data.defaultSinkVolume ?? 100); setSourceVolume(data.defaultSourceVolume ?? 100) }
        }
        if (!cancelled) pageLoadedAtRef.current.set(cacheKey, Date.now())
      } catch (e) { if (!cancelled) setError(displayError(e)) }
      finally { if (!cancelled) setPageLoading(false) }
    }
    void load()
    return () => { cancelled = true; setPageLoading(false) }
  }, [page, selectedId, sshReady, refreshCount, serviceScope])

  useEffect(() => { if (!sshReady) pageLoadedAtRef.current.clear() }, [sshReady])
  // CPU usage on the overview is refreshed every 3 s while it is on screen.
  useEffect(() => {
    if (page !== 'overview' || !sshReady || !selectedId) return
    let cancelled = false; let running = false
    const timer = window.setInterval(async () => {
      if (running || document.hidden) return
      running = true
      try { const o = await invoke<RemoteOverview>('get_remote_overview', { targetId: selectedId }); if (!cancelled) setRemoteOverview(o) } catch { /* shown by the page load */ }
      finally { running = false }
    }, 3000)
    return () => { cancelled = true; window.clearInterval(timer) }
  }, [page, sshReady, selectedId])

  useEffect(() => {
    localStorage.setItem('robolink-selected-target', selectedId)
  }, [selectedId])

  useEffect(() => {
    let offOutput: UnlistenFn | undefined
    let offExit: UnlistenFn | undefined
    const outputReady = listen<TerminalEvent>('terminal-output', event => {
      const id = event.payload.sessionId
      if (id === activeTerminalRef.current && terminalWriterRef.current?.sessionId === id) terminalWriterRef.current.write(event.payload.data)
      else if (id === activeTerminalRef.current || openingTerminalRef.current) {
        const queued = terminalOutputQueue.get(id) ?? []
        queued.push(event.payload.data)
        terminalOutputQueue.set(id, queued.slice(-300))
      }
    }).then(fn => { offOutput = fn })
    const exitReady = listen<TerminalEvent>('terminal-exit', event => {
      const id = event.payload.sessionId
      if (id === activeTerminalRef.current) {
        // Keep RoboLink's direct-link address when a session ends (network blip, `exit`, Wi-Fi switch):
        // removing it here made reconnecting and re-reading the host key impossible until it was re-added.
        setTerminalExited(true); terminalWriterRef.current?.write(event.payload.data)
      }
      else if (openingTerminalRef.current) terminalExitQueue.add(id)
    }).then(fn => { offExit = fn })
    terminalEventsReadyRef.current = Promise.all([outputReady, exitReady]).then(() => undefined)
    return () => { offOutput?.(); offExit?.() }
  }, [])

  const selectedRef = useRef(selected); selectedRef.current = selected
  const hostInfoRef = useRef(hostInfo); hostInfoRef.current = hostInfo
  const waitingRef = useRef(waiting); waitingRef.current = waiting
  const channelRef = useRef(channel); channelRef.current = channel
  const terminalStateRef = useRef({ sessionId, terminalExited }); terminalStateRef.current = { sessionId, terminalExited }
  const onChannelChangeRef = useRef<(status: ChannelStatus) => void>(() => {})

  useEffect(() => { setChannel(null); readyRef.current = false; setWaiting(null) }, [selectedId])
  // The channel is polled whenever a robot is selected: pages follow it, not the terminal.
  useEffect(() => {
    if (!selectedId) { setSshReady(false); return }
    let cancelled = false
    let running = false
    const poll = async () => {
      if (running) return
      running = true
      try {
        const status = await invoke<ChannelStatus>('get_channel_status', { targetId: selectedId })
        if (cancelled) return
        setChannel(status); setSshReady(status.ready)
        if (status.ready !== readyRef.current) { readyRef.current = status.ready; onChannelChangeRef.current(status) }
      } catch { /* target removed meanwhile */ }
      finally { running = false }
    }
    void poll()
    const timer = window.setInterval(() => { void poll() }, sessionId && !terminalExited && !sshReady ? 800 : 3000)
    return () => { cancelled = true; window.clearInterval(timer) }
  }, [selectedId, sessionId, terminalExited, sshReady])

  // Forget the active id before closing, so the old session's terminal-exit event cannot be taken for the new one.
  const closeActiveTerminal = async () => {
    sudoPasswordRef.current = ''
    const old = sessionId || activeTerminalRef.current
    activeTerminalRef.current = ''; terminalTargetRef.current = ''; terminalWriterRef.current = null
    if (old) { terminalOutputQueue.delete(old); terminalExitQueue.delete(old); await invoke('close_ssh_terminal', { sessionId: old }).catch(() => {}) }
  }
  const selectTarget = async (id: string) => {
    await closeActiveTerminal()
    terminalOutputQueue.delete(sessionId); terminalExitQueue.delete(sessionId); activeTerminalRef.current = ''; terminalWriterRef.current = null; setSessionId(''); setTerminalExited(false); setSshReady(false)
    pageLoadedAtRef.current.clear()
    setRemoteOverview(null); setServices([]); setRemoteNetwork(null); setBluetooth(null); setAudio(null)
    expectedDropRef.current = 0
    setSelectedId(id); setKeyStatus(null); setError(''); setPage('overview')
  }
  const refreshNow = () => { setRefreshCount(n => n + 1); void invoke<HostInfo>('get_host_info').then(setHostInfo).catch(e => setError(displayError(e))) }
  const openNewTarget = (prefill = '', port = 22, username = 'robot', mac = '', iface = '') => {
    connectAfterSaveRef.current = false
    setTargetDraft({ id: '', name: prefill ? `机器人 ${prefill}` : '', host: prefill, port: String(port), username, mac, interface: iface })
    setTargetDialog(true)
  }
  const openEditTarget = (target: Target) => {
    connectAfterSaveRef.current = false
    setTargetDraft({ id: target.id, name: target.name, host: target.host, port: String(target.port), username: target.username, mac: '', interface: target.interface ?? '' })
    setTargetDialog(true)
  }
  const saveTarget = async (e: FormEvent) => {
    e.preventDefault()
    const draft = { id: targetDraft.id || null, name: targetDraft.name, host: targetDraft.host, port: Number(targetDraft.port), username: targetDraft.username, mac: targetDraft.mac || null, interface: targetDraft.interface || null }
    const saved = await withBusy(() => invoke<Target>('save_target', { draft }))
    if (saved) {
      const latest = await invoke<Target[]>('list_targets')
      setTargets(latest); setTargetDialog(false)
      // Saving must never leave the previous robot's terminal attached to
      // the newly selected target.
      if (saved.id !== selectedId) await selectTarget(saved.id)
      else setKeyStatus(null)
      const editing = !!targetDraft.id
      log(`${editing ? '已修改' : '已保存'} SSH 目标 ${saved.name} · ${saved.username}@${saved.host}:${saved.port}`)
      if (connectAfterSaveRef.current) { connectAfterSaveRef.current = false; await connectTarget(saved) }
      else notify(editing ? `已保存 ${saved.name} 的修改` : 'SSH 目标已保存；首次连接前需核对主机指纹')
    }
  }
  const deleteTarget = (target: Target) => setConfirm({ title: `移除 ${target.name}？`, description: '将从本机删除目标配置和本应用保存的主机指纹，不会改动机器人，也不会删除系统 SSH 配置。', danger: true, run: async () => {
    if (sessionId && selectedId === target.id) { await closeActiveTerminal(); setSessionId(''); setSshReady(false) }
    await invoke('delete_target', { id: target.id }); const latest = await invoke<Target[]>('list_targets'); setTargets(latest); setSelectedId(latest[0]?.id ?? ''); setKeyStatus(null); setConfirm(null); log(`移除目标 ${target.name}`, 'warn')
  } })

  const connectTarget = async (explicit?: Target, retried = false) => {
    const target = explicit ?? selected
    if (!target) { openNewTarget(); return }
    // Already logged in (key or earlier terminal): no need to read the host key again.
    if (target.id === selectedId && readyRef.current) { await openTerminal(target); return }
    let status: HostKeyStatus | undefined
    let gone = false
    setBusy(true); setError('')
    // A robot cabled through RoboLink's shared profile: switch that NIC to it first.
    try { const note = await invoke<string | null>('wired_ensure', { targetId: target.id }); if (note) { log(note, 'ok'); await new Promise(r => window.setTimeout(r, 1500)) } }
    catch (e) { log(`启用共享网口失败：${displayError(e)}`, 'warn') }
    try { status = await invoke<HostKeyStatus>('get_host_key_status', { targetId: target.id }) }
    catch (e) { if (rawError(e).includes(ARP_GONE)) gone = true; else setError(displayError(e)) }
    finally { setBusy(false) }
    if (gone) {
      // The board is not at the saved address any more. Look for its MAC first (no authorisation needed).
      if (!retried && target.macs?.length) {
        setProgress(`${target.host} 没有回应，正在按 MAC 寻找 ${target.name}…`)
        const moved = await invoke<TargetMove | null>('relocate_target', { targetId: target.id }).catch(() => null)
        setProgress('')
        if (moved) {
          log(`${moved.name} 的地址从 ${moved.oldHost} 变为 ${moved.newHost}，已按 MAC 自动更新`, 'ok')
          const latest = await reloadTargets()
          await connectTarget(latest.find(t => t.id === target.id) ?? { ...target, host: moved.newHost }, true)
          return
        }
      }
      log(`${target.host} 没有 ARP 应答，开发板现在不在这个地址`, 'warn')
      showConfirm(`${target.host} 现在没有回应`, '网线另一端没有设备在用这个地址，机器人可能换了 IP，或者共享网口还没启用。\n\n要打开「网线连接机器人」向导重新寻找它吗？', async () => { setConfirm(null); navPage('network') })
      return
    }
    if (!status) return
    if (status.trusted && !status.changed) { setKeyStatus(status); await openTerminal(target); return }
    setKeyStatus(status); setTrustChecked(false); setSelectedFingerprint(status.fingerprints[0] ?? ''); setKeyDialog(true)
    if (status.changed) log(status.otherDevice ? `${target.host} 现在是另一台设备（MAC ${status.observedMac}），不是 ${target.name}` : `检测到 ${target.name} 的 SSH 主机密钥与已固定值不同`, 'warn')
  }
  const trustAndConnect = async () => {
    if (!selected || !keyStatus || !trustChecked || !selectedFingerprint) return
    if (keyStatus.changed) { notify('主机指纹变化需先显式清除旧 pin，再重新核对'); return }
    const result = await withBusy(() => invoke<boolean>('trust_host_key', { targetId: selected.id, fingerprint: selectedFingerprint }))
    if (!result) return
    setKeyStatus({ ...keyStatus, trusted: true, changed: false, pinnedFingerprints: [selectedFingerprint] })
    setKeyDialog(false); log(`已由用户确认并固定 ${selected.name} 的 SSH 主机密钥`, 'ok')
    void invoke<Target[]>('list_targets').then(setTargets).catch(() => {})
    await openTerminal()
  }
  const clearChangedPin = () => {
    if (!selected) return
    setConfirm({ title: '清除旧主机指纹？', description: `目标 ${selected.username}@${selected.host}:${selected.port} 的密钥发生变化。只有在已通过机器人本地控制台或可信渠道核验新指纹后，才继续。清除后仍需再次手动确认新指纹。`, danger: true, run: async () => {
      await invoke('forget_host_key', { targetId: selected.id }); const status = await invoke<HostKeyStatus>('get_host_key_status', { targetId: selected.id }); setKeyStatus(status); setTrustChecked(false); setSelectedFingerprint(status.fingerprints[0] ?? ''); setConfirm(null); log(`已清除 ${selected.name} 的旧 SSH 主机指纹，等待重新核验`, 'warn')
    } })
  }
  // `quiet` reopens the terminal in the background (auto-recovery) without switching pages.
  const openTerminal = async (explicit?: Target, quiet = false) => {
    const target = explicit ?? selected
    if (!target) return ''
    if (sessionId && !terminalExited && activeTerminalRef.current === sessionId && terminalTargetRef.current === target.id) { if (!quiet) setPage('terminal'); return sessionId }
    await closeActiveTerminal()
    await terminalEventsReadyRef.current
    openingTerminalRef.current = true
    const result = await withBusy(() => invoke<string>('open_ssh_terminal', { targetId: target.id }))
    openingTerminalRef.current = false
    if (result) { activeTerminalRef.current = result; terminalTargetRef.current = target.id; terminalWriterRef.current = null; setSessionId(result); setTerminalExited(terminalExitQueue.delete(result)); if (!quiet) setPage('terminal'); log(`已打开到 ${target.name} 的 SSH 终端`, 'ok'); return result }
    return ''
  }
  const disconnectTerminal = async () => {
    terminalWriterRef.current?.write('\r\n[已断开 SSH 会话]\r\n')
    expectedDropRef.current = Date.now() + 8000
    await closeActiveTerminal()
    setSessionId(''); setTerminalExited(false); log('已关闭 SSH 终端；本机直连地址保留，可直接重新连接')
  }

  const reloadTargets = async () => { const latest = await invoke<Target[]>('list_targets'); setTargets(latest); return latest }
  // The wired wizard logged in to a robot: make it the selected one and stay on the network page.
  const wiredConnected = async (id: string) => {
    const latest = await reloadTargets()
    const target = latest.find(t => t.id === id)
    if (id !== selectedId) await selectTarget(id)
    setPage('network'); if (target?.interface) setLocalInterface(target.interface)
    if (target) notify(`已连接 ${target.name}（${target.host}）`)
  }
  // After the robot's address changed (fixed IP / back to DHCP), wait for it and reconnect.
  const reconnectLater = (id: string) => {
    expectedDropRef.current = Date.now() + 15000
    void reloadTargets()
    sawDownRef.current = true
    setWaiting({ since: Date.now(), reason: 'reboot' })
    log('机器人网口正在切换地址，几秒后自动重连（按 MAC 跟随新地址）', 'info')
    if (id !== selectedId) void selectTarget(id)
  }
  const runInTerminal = async (command: string) => {
    if (!selected) return
    const target = selected
    const wasReady = readyRef.current && terminalTargetRef.current === target.id
    const session = await openTerminal(target)
    if (!session) { setError('终端打开失败，命令未发送'); return }
    const send = async () => {
      if (activeTerminalRef.current !== session || terminalTargetRef.current !== target.id) {
        setError('终端会话已变化，命令未发送，请重新确认')
        return
      }
      try { await invoke('send_terminal_input', { sessionId: session, data: `${command}\r` }) }
      catch (e) { setError(`命令发送失败：${displayError(e)}`) }
    }
    if (wasReady) { await send(); return }
    showConfirm('在终端运行这条命令？', `终端刚打开，请先确认已经登录到 ${target.name}，再发送：\n\n${command}`, async () => { setConfirm(null); await send() })
  }
  const offerKeyLogin = (target: Target) => setConfirm({ title: '启用免密连接？', description: `RoboLink 会把自己的公钥加到 ${target.name} 的 ~/.ssh/authorized_keys。之后各页面不再依赖终端登录，断线或重启后也能自动连回来。\n\n私钥只保存在本机；随时可以在“设备总览”里关闭。`, run: async () => {
    await invoke<Target>('set_key_login', { targetId: target.id, enabled: true }); await reloadTargets()
    setConfirm(null); log(`已为 ${target.name} 启用免密连接`, 'ok'); notify('免密连接已启用')
  } })
  const toggleKeyLogin = () => {
    if (!selected) return
    if (!selected.keyLogin) { if (!readyRef.current) { notify('请先连接并登录一次，再启用免密连接'); return } offerKeyLogin(selected); return }
    setConfirm({ title: '关闭免密连接？', description: `将从 ${selected.name} 的 authorized_keys 里移除 RoboLink 的公钥。开发板不在线或移除失败时会保持原状态并报错。之后需要在终端里登录。`, run: async () => {
      expectedDropRef.current = Date.now() + 8000
      await invoke<Target>('set_key_login', { targetId: selected.id, enabled: false }); await reloadTargets()
      setConfirm(null); log(`已关闭 ${selected.name} 的免密连接`, 'warn')
    } })
  }
  onChannelChangeRef.current = (status: ChannelStatus) => {
    const target = selectedRef.current
    if (!target) return
    if (status.ready) {
      log(status.via === 'key' ? `已用 RoboLink 密钥连上 ${target.name}` : 'SSH 认证完成', 'ok')
      void reloadTargets().catch(() => {})
      if (waitingRef.current) {
        setWaiting(null); notify(`${target.name} 已重新连上`); log(`${target.name} 已恢复连接`, 'ok')
        const terminal = terminalStateRef.current
        if (terminal.sessionId && terminal.terminalExited) void openTerminal(target, true)
      }
      const askedKey = `robolink-key-asked-${target.id}`
      if (!status.keyLogin && status.via === 'session' && !localStorage.getItem(askedKey)) {
        localStorage.setItem(askedKey, '1')
        window.setTimeout(() => { if (selectedRef.current?.id === target.id && readyRef.current) offerKeyLogin(target) }, 1500)
      }
    } else {
      sawDownRef.current = true
      if (Date.now() < expectedDropRef.current) { expectedDropRef.current = 0; return }
      if (!waitingRef.current) { log(`与 ${target.name} 的连接断开，正在等它回来`, 'warn'); setWaiting({ since: Date.now(), reason: 'lost' }) }
    }
  }

  // While waiting for the board: follow it to a new IP by MAC; the channel poll reconnects by key,
  // and without a key the terminal is reopened for a password login once the board answers again.
  useEffect(() => {
    if (!waiting || !selectedId) return
    let cancelled = false
    let running = false
    const tick = async () => {
      if (running || cancelled) return
      running = true
      try {
        if (Date.now() - waiting.since > 10 * 60_000) { setWaiting(null); log('等了 10 分钟开发板仍未回来，已停止等待', 'warn'); return }
        const moved = await invoke<TargetMove | null>('relocate_target', { targetId: selectedId }).catch(() => null)
        if (cancelled) return
        if (moved) { await reloadTargets(); log(`${moved.name} 的地址从 ${moved.oldHost} 变为 ${moved.newHost}，已按 MAC 自动更新`, 'ok') }
        if (channelRef.current?.keyLogin || readyRef.current) return
        const status = await invoke<HostKeyStatus>('get_host_key_status', { targetId: selectedId }).catch(() => null)
        if (cancelled) return
        if (!status) { sawDownRef.current = true; return }
        if (!status.trusted || !sawDownRef.current) return
        setWaiting(null); setKeyStatus(status); log('开发板已重新上线，请在终端里登录', 'ok'); notify('开发板回来了，请在终端里重新登录')
        const target = selectedRef.current
        if (target) await openTerminal(target)
      } finally { running = false }
    }
    const first = window.setTimeout(() => { void tick() }, waiting.reason === 'lost' ? 1500 : 6000)
    const timer = window.setInterval(() => { void tick() }, 5000)
    return () => { cancelled = true; window.clearTimeout(first); window.clearInterval(timer) }
  }, [waiting, selectedId, recoveryKick])

  // Cable watch: an unplugged cable ends the channel at once instead of after SSH's ~45 s timeout,
  // and plugging it back in triggers an immediate search.
  useEffect(() => {
    if (!selectedId) return
    const timer = window.setInterval(async () => {
      const next = await invoke<HostInfo>('get_host_info').catch(() => null)
      const previous = hostInfoRef.current
      if (!next || !previous) return
      if (JSON.stringify(next) !== JSON.stringify(previous)) setHostInfo(next)
      for (const iface of next.interfaces.filter(i => i.kind === '有线以太网')) {
        const before = previous.interfaces.find(i => i.name === iface.name)
        if (!before || before.carrier === iface.carrier) continue
        if (iface.carrier) { log(`网线已接上（${iface.name}）`); setRecoveryKick(n => n + 1); continue }
        log(`网线已拔出（${iface.name}）`, 'warn')
        const target = selectedRef.current
        const uses = target && (target.interface ? target.interface === iface.name : reachesVia(target.host, before))
        if (target && uses && readyRef.current) void invoke('drop_channel', { targetId: target.id }).catch(() => {})
      }
    }, 4000)
    return () => window.clearInterval(timer)
  }, [selectedId])

  const powerAction = (action: 'reboot' | 'poweroff') => {
    if (!selected) return
    const label = action === 'reboot' ? '重启' : '关机'
    showConfirm(`${label} ${selected.name}？`, action === 'reboot' ? '开发板会立即重启，所有连接都会断开。RoboLink 会等它回来并自动重新连接。' : '开发板会立即关机。重新上电后 RoboLink 会自动重新连接。', async () => {
      await runPrivileged(`${label}开发板`, sudoPassword => invoke<string>('power_action', { targetId: selected.id, action, sudoPassword }))
      sawDownRef.current = false
      setConfirm(null); setWaiting({ since: Date.now(), reason: action }); log(`已让 ${selected.name} ${label}`, 'warn')
    }, true)
  }
  const collectDiagnostics = async () => {
    if (!selected || !(await requireSession())) return
    setProgress('正在采集板端诊断信息…')
    const report = await withBusy(() => invoke<DiagnosticsReport>('collect_diagnostics', { targetId: selected.id, sudoPassword: sudoPasswordRef.current || null }))
    setProgress('')
    if (report) { setDiagnostics(report); log(`板端诊断已保存到 ${report.path}`, 'ok') }
  }
  const showConfirm = (title: string, description: string, run: () => Promise<void>, danger = false) => setConfirm({ title, description, run, danger })

  const doServiceAction = (service: Service, action: 'start' | 'stop' | 'restart') => {
    if (!selected) return
    const labels = { start: '启动', stop: '停止', restart: '重启' }
    showConfirm(`${labels[action]} ${service.name}？`, `将在机器人 ${selected.name} 上对${service.scope === 'user' ? '当前用户的 systemd --user' : ' systemd'} 服务执行 ${labels[action]}。该操作可能影响机器人功能；权限不足时会请你输入机器人的 sudo 密码。`, async () => {
      const scope = service.scope ?? 'system'
      await runPrivileged(`${labels[action]}系统服务 ${service.name}`, sudoPassword => invoke('service_action', { targetId: selected.id, service: service.name, action, scope, sudoPassword }))
      setConfirm(null); log(`${labels[action]} ${service.name}`, action === 'stop' ? 'warn' : 'ok'); setRefreshCount(n => n + 1)
    }, action !== 'start')
  }
  const toggleWifiRadio = (enabled: boolean) => {
    if (!selected) return
    showConfirm(`${enabled ? '开启' : '关闭'}机器人 Wi-Fi？`, `将在 ${selected.name} 上解除 rfkill 阻塞、必要时启动 NetworkManager，再${enabled ? '开启' : '关闭'} Wi-Fi 无线。这可能会中断 SSH；有线直连是否仍然可达取决于机器人网线和地址配置。`, async () => {
      const message = await runPrivileged(`${enabled ? '开启' : '关闭'}机器人 Wi-Fi`, sudoPassword => invoke<string>('set_remote_wifi_radio', { targetId: selected.id, enabled, sudoPassword }))
      setConfirm(null); log(`机器人 Wi-Fi 已${enabled ? '开启' : '关闭'}${message ? ` · ${message}` : ''}`, enabled ? 'ok' : 'warn'); setRefreshCount(n => n + 1)
    }, !enabled)
  }
  const askSudo = (reason: string, error?: string) => new Promise<string | null>(resolve => setSudoPrompt({ reason, error, resolve }))
  // Runs `call` without sudo (or with the remembered password); on a permission error asks for the
  // robot's sudo password and retries with it.
  const runPrivileged = async <T,>(reason: string, call: (sudoPassword?: string) => Promise<T>): Promise<T> => {
    let password = sudoPasswordRef.current || undefined
    let lastError = ''
    for (let attempt = 0; attempt < 4; attempt++) {
      try {
        const result = await call(password)
        if (password) sudoPasswordRef.current = password
        return result
      } catch (e) {
        if (!needsSudo(e)) throw e
        sudoPasswordRef.current = ''
        lastError = password ? rawError(e).slice(SUDO_MARK.length) : ''
        const entered = await askSudo(reason, lastError)
        if (!entered) throw new Error('已取消：该操作需要机器人的 sudo 密码。')
        password = entered
      }
    }
    throw new Error('sudo 密码多次不正确，已停止重试。')
  }
  // Background commands reuse the terminal's SSH login (BatchMode); without it they can only fail.
  const requireSession = async () => {
    if (sshReady) return true
    if (selected && await invoke<boolean>('ssh_connection_ready', { targetId: selected.id }).catch(() => false)) return true
    setError('还没有连上开发板。请先点击“连接机器人”并完成登录，再执行此操作。')
    return false
  }
  const withScan = async <T,>(kind: 'wifi' | 'bluetooth', action: () => Promise<T>): Promise<T | undefined> => {
    if (scanning) return undefined
    setScanning(kind); setError('')
    try { return await action() }
    catch (e) { setError(displayError(e)); log(`${kind === 'wifi' ? 'Wi-Fi' : '蓝牙'}扫描失败：${displayError(e)}`, 'warn'); return undefined }
    finally { setScanning('') }
  }
  const scanWifi = async () => {
    if (!selected || !(await requireSession())) return
    const scan = (sudoPassword?: string) => invoke<WifiScanResult>('scan_remote_wifi', { targetId: selected.id, sudoPassword })
    let result = await withScan('wifi', () => scan(sudoPasswordRef.current || undefined))
    if (result?.needsSudo) {
      const retried = await withScan('wifi', () => runPrivileged('重新扫描机器人 Wi-Fi（NetworkManager 需要管理员权限）', async sudoPassword => {
        if (!sudoPassword) throw new Error(SUDO_MARK + (result?.warning ?? '需要 sudo'))
        const again = await scan(sudoPassword)
        if (again.needsSudo) throw new Error(SUDO_MARK + 'sudo 下仍被拒绝')
        return again
      }))
      if (retried) result = retried
    }
    if (!result) return
    const rows = result.networks
    setWifiNetworks(rows); setRemoteNetwork(v => v ? { ...v, wifiNetworks: rows } : v)
    log(`机器人 Wi-Fi 扫描完成：${rows.length} 个网络`)
    if (result.warning) { log(result.warning, 'warn'); notify(result.warning) }
  }
  const connectWifi = (wifi: WifiNetwork) => {
    if (!selected) return
    setWifiDialog({ network: wifi, password: '' })
  }
  const submitWifiConnect = async (event: FormEvent) => {
    event.preventDefault()
    if (!selected || !wifiDialog) return
    if (!(await requireSession())) return
    const { network, password } = wifiDialog
    const output = await withBusy(() => runPrivileged(`连接 Wi-Fi ${network.ssid}（NetworkManager 需要管理员权限）`, sudoPassword => invoke<string>('connect_remote_wifi', { targetId: selected.id, ssid: network.ssid, password: password || null, sudoPassword })))
    if (output === undefined) return
    setWifiDialog(null)
    log(`机器人已连接 Wi-Fi：${network.ssid}${output ? ` · ${output}` : ''}`, 'ok'); notify(`机器人已连接 ${network.ssid}`)
    setRefreshCount(n => n + 1)
  }
  const scanBluetooth = async () => {
    if (!selected) return
    if (!(await requireSession())) return
    const scan = (sudoPassword?: string) => invoke<BluetoothSnapshot>('scan_bluetooth', { targetId: selected.id, sudoPassword })
    let snap = await withScan('bluetooth', () => scan(sudoPasswordRef.current || undefined))
    if (snap?.needsSudo) {
      const retried = await withScan('bluetooth', () => runPrivileged('扫描机器人蓝牙（BlueZ 需要管理员权限）', async sudoPassword => {
        if (!sudoPassword) throw new Error(SUDO_MARK + (snap?.note ?? '需要 sudo'))
        return scan(sudoPassword)
      }))
      if (retried) snap = retried
    }
    if (snap) { setBluetooth(snap); log(`蓝牙扫描完成：发现 ${snap.devices.length} 台设备`); if (snap.note) log(snap.note, 'warn') }
  }
  const toggleBluetoothPower = (enabled: boolean) => {
    if (!selected) return
    showConfirm(`${enabled ? '开启' : '关闭'}机器人蓝牙？`, `将在 ${selected.name} 上${enabled ? '解除 rfkill 阻塞、必要时启动 bluetooth.service，并' : ''}切换 BlueZ 适配器电源。${enabled ? '开启后可扫描设备。' : '关闭会断开所有已连接的蓝牙设备。'}`, async () => {
      const snap = await runPrivileged(`${enabled ? '开启' : '关闭'}机器人蓝牙`, sudoPassword => invoke<BluetoothSnapshot>('set_bluetooth_power', { targetId: selected.id, enabled, sudoPassword }))
      setBluetooth(snap); setConfirm(null); log(`机器人蓝牙适配器已${enabled ? '开启' : '关闭'}${snap.note ? ` · ${snap.note}` : ''}`, enabled ? 'ok' : 'warn')
    }, !enabled)
  }
  const bluetoothAction = async (device: BluetoothDevice, action: string) => {
    if (!selected) return
    if (action === 'diagnose') {
      if (!(await requireSession())) return
      setProgress('正在收集蓝牙诊断信息…')
      try { const text = await runPrivileged('读取蓝牙诊断信息', sudoPassword => invoke<string>('bluetooth_diagnose', { targetId: selected.id, sudoPassword })); setDiagnostics({ path: '蓝牙诊断（未保存到文件）', bytes: text.length, preview: text }) }
      catch (e) { setError(displayError(e)) } finally { setProgress('') }
      return
    }
    if (action === 'pair-terminal') {
      showConfirm(`在终端里配对 ${device.name}？`, `用于需要输入 PIN 或确认配对码的设备（键盘等）。交互显示在 SSH 终端，配对后会自动信任。`, async () => {
        await closeActiveTerminal()
        await terminalEventsReadyRef.current; openingTerminalRef.current = true
        let result: string | null
        try { result = await invoke<string | null>('bluetooth_action', { targetId: selected.id, address: device.address, action, audio: !!device.audio }) } finally { openingTerminalRef.current = false }
        setConfirm(null); if (result) { activeTerminalRef.current = result; terminalWriterRef.current = null; setSessionId(result); setTerminalExited(terminalExitQueue.delete(result)); setPage('terminal') } log(`请求蓝牙配对 ${device.name}`, 'warn')
      }, true); return
    }
    if (!(await requireSession())) return
    const labels: Record<string, string> = { connect: device.paired ? '连接' : '配对并连接', disconnect: '断开', remove: '移除配对', trust: '信任' }
    if (action === 'connect') setProgress(`正在${labels.connect} ${device.name}（最多约 60 秒）…`)
    await withBusy(async () => {
      try {
        await runPrivileged(`蓝牙${labels[action] ?? action} ${device.name}`, sudoPassword => invoke('bluetooth_action', { targetId: selected.id, address: device.address, action, audio: !!device.audio, sudoPassword }))
        log(`蓝牙设备 ${device.name}：${labels[action] ?? action}成功`, 'ok')
      } catch (e) { log(`蓝牙设备 ${device.name}：${labels[action] ?? action}失败 · ${displayError(e)}`, 'warn'); throw e }
      finally { setProgress(''); setRefreshCount(n => n + 1) }
    })
  }
  const setDefaultAudio = async (kind: 'sink' | 'source', key: string) => {
    const [device, port] = [key.slice(0, key.lastIndexOf('#')), key.slice(key.lastIndexOf('#') + 1)]
    if (!selected || !device) return
    const label = (kind === 'sink' ? audio?.sinks : audio?.sources)?.find(d => audioKey(d) === key)?.description ?? device
    await withBusy(async () => { await invoke('set_audio_default', { targetId: selected.id, kind, device, port: port || null }); log(`已设置机器人音频${kind === 'sink' ? '输出' : '输入'}：${label}`, 'ok'); setRefreshCount(n => n + 1) })
  }
  const commitAudioVolume = async (kind: 'sink' | 'source', device: string, volume: number) => {
    if (!selected) return
    await withBusy(async () => { await invoke('set_audio_volume', { targetId: selected.id, kind, device, volume }); log(`机器人音频${kind === 'sink' ? '输出' : '输入'}音量设为 ${volume}%`) })
  }
  const playTestAudio = async () => {
    if (!selected) return
    await withBusy(async () => { await invoke('play_test_audio', { targetId: selected.id }); log('已在机器人请求播放 440 Hz 测试音') })
  }
  const pinned = !!keyStatus?.trusted || !!channel?.pinned
  const visibleServices = services.filter(s => `${s.name} ${s.description}`.toLowerCase().includes(serviceQuery.toLowerCase()))
  // Pages opened programmatically (e.g. connecting jumps to the terminal) must also be mounted, or they render blank.
  useEffect(() => { setVisitedPages(pages => pages.has(page) ? pages : new Set(pages).add(page)) }, [page])
  const navPage = (id: Page) => { setVisitedPages(pages => pages.has(id) ? pages : new Set(pages).add(id)); setPage(id); setMobileNav(false); setError('') }

  return <div className="app-shell">
    <aside className={`sidebar ${mobileNav ? 'sidebar-open' : ''}`}>
      <div className="brand-row"><div className="brand-mark"><Cable size={19}/></div><div><div className="brand-name">RoboLink</div><div className="brand-caption">ROBOT DEBUG CONSOLE</div></div><button className="icon-button mobile-close" onClick={() => setMobileNav(false)} aria-label="关闭菜单"><X size={18}/></button></div>
      <div className="workspace-label">SSH 目标</div>
      <div className="target-selector">
        <select aria-label="选择机器人目标" value={selectedId} onChange={e => selectTarget(e.target.value)}><option value="">选择机器人…</option>{targets.map(t => <option value={t.id} key={t.id}>{t.name} · {t.host}</option>)}</select>
        <button className="icon-button target-add" onClick={() => openNewTarget()} title="添加 SSH 目标" aria-label="添加 SSH 目标">+</button>
      </div>
      {selected && <div className="target-summary"><span className={`target-status-dot ${sshReady ? 'online' : ''}`}/><span><strong>{selected.name}</strong><small>{selected.username}@{selected.host}:{selected.port}</small></span><button className="icon-button" title="编辑" aria-label="编辑目标" onClick={() => openEditTarget(selected)}><Pencil size={14}/></button><button className="icon-button" title="删除目标" aria-label="删除目标" onClick={() => deleteTarget(selected)}><Trash2 size={14}/></button></div>}
      <div className="nav-label">设备管理</div>
      <nav className="nav-list" aria-label="主导航">{nav.map(({ id, label, icon: Icon }) => <button key={id} className={`nav-item ${page === id ? 'active' : ''}`} onClick={() => navPage(id)}><Icon size={18}/><span>{label}</span>{id === 'services' && services.some(s => s.active !== 'active') && <span className="nav-badge">!</span>}</button>)}</nav>
      <div className="sidebar-bottom"><div className="connection-mini"><div className="connection-mini-top"><span className={`pulse-dot ${sshReady ? '' : 'offline'}`}/>{sshReady ? (channel?.via === 'key' ? '已连接 · 免密' : 'SSH 已认证') : waiting ? '等待开发板回来' : sessionId && !terminalExited ? '等待 SSH 认证' : '等待 SSH 连接'}</div><div className="connection-mini-bottom"><Cable size={13}/>{hostInfo?.hostname ?? 'Linux 开发机'} <ChevronRight size={12}/>{localInterface || '选择有线网卡'}<ChevronRight size={12}/>机器人</div></div>
        <div className="profile-row"><div className="profile-avatar">RL</div><div className="profile-copy"><strong>{hostInfo?.os ?? 'Linux 开发机'}</strong><small>本机操作 · 默认不提权</small></div><ShieldCheck size={17} className="muted"/></div></div>
    </aside>
    {mobileNav && <button className="mobile-scrim" onClick={() => setMobileNav(false)} aria-label="关闭菜单"/>}
    <button className="theme-toggle" onClick={toggleTheme} aria-label={theme === 'dark' ? '切换到浅色模式' : '切换到深色模式'} title={theme === 'dark' ? '浅色模式' : '深色模式'}>{theme === 'dark' ? <Sun size={16}/> : <Moon size={16}/>}<span>{theme === 'dark' ? '浅色' : '深色'}</span></button>
    <main className="main-area">
      <header className="topbar"><div className="topbar-left"><button className="icon-button menu-button" onClick={() => setMobileNav(true)} aria-label="打开菜单"><Menu size={19}/></button><div className="breadcrumb">RoboLink <ChevronRight size={14}/><strong>{selected?.name ?? '未选择设备'}</strong></div></div><div className="topbar-actions"><div className="secure-pill"><LockKeyhole size={13}/>{sshReady ? (channel?.via === 'key' ? '已连接 · 免密' : 'SSH 已认证') : pinned ? sessionId && !terminalExited ? '指纹已固定 · 认证中' : 'SSH 指纹已固定' : '本地会话'}</div>{selected && <button className={`button ${sshReady || (sessionId && !terminalExited) ? 'button-subtle' : 'button-primary'} connect-button`} onClick={sessionId && !terminalExited ? () => navPage('terminal') : () => { void connectTarget() }} disabled={busy}>{busy ? <LoaderCircle className="spin-icon" size={15}/> : sshReady || (sessionId && !terminalExited) ? <Terminal size={15}/> : <Cable size={15}/>}<span>{sshReady || (sessionId && !terminalExited) ? '打开终端' : '连接机器人'}</span></button>}<button className="icon-button" onClick={() => notify('默认只读本机网卡；只有经 GUI 明确确认后，才会临时配置地址或启动直连 DHCP。SSH 使用本应用的指纹 pin。')} aria-label="安全说明"><CircleHelp size={18}/></button><div className="top-avatar">RL</div></div></header>
      <div className="content-wrap">
        <div className="page-heading"><div><div className="eyebrow">LINUX HOST <span>·</span> DIRECT ETHERNET / SSH</div><h1>{pageInfo[page].title}</h1><p>{pageInfo[page].subtitle}</p></div><div className="heading-actions"><span className={`runtime-tag ${selected && sshReady ? 'live' : ''}`}><span/>{selected && sshReady ? '已连接' : '尚未连接'}</span><button className="button button-subtle" onClick={refreshNow} disabled={busy || pageLoading}>{pageLoading ? <LoaderCircle className="spin-icon" size={15}/> : <RefreshCw size={15}/>}{pageLoading ? '读取中' : '刷新'}</button></div></div>
        {error && <div className="inline-error" ref={errorRef} role="alert"><AlertTriangle size={16}/><span className="error-copy"><strong>{errorHeading(error)}</strong>{error}</span><button onClick={() => setError('')} aria-label="关闭错误"><X size={15}/></button></div>}
        {progress && <div className="inline-progress" role="status"><LoaderCircle className="spin-icon" size={16}/><span>{progress}</span></div>}
        {waiting && !progress && <div className="inline-progress" role="status"><LoaderCircle className="spin-icon" size={16}/><span>{waiting.reason === 'poweroff' ? '开发板已关机，重新上电后会自动连回' : waiting.reason === 'reboot' ? '开发板正在重启，回来后会自动连接' : '连接已断开，正在等开发板回来'} · <Elapsed since={waiting.since}/></span><button onClick={() => setWaiting(null)}>不再等待</button></div>}
        <div className="page-view" hidden={page !== 'overview'}>{visitedPages.has('overview') && <OverviewPage hostInfo={hostInfo} target={selected} trusted={pinned} connected={sshReady} remote={remoteOverview} services={services} onAdd={() => openNewTarget()} onConnect={() => { void connectTarget() }} onPage={navPage} onQuick={() => navPage('network')} onKeyLogin={toggleKeyLogin} onPower={powerAction} busy={busy}/>}</div>
        <div className="page-view" hidden={page !== 'network'}>{visitedPages.has('network') && <NetworkPage wired={<WiredPanel selected={selected} sshReady={sshReady} active={page === 'network'} runPrivileged={runPrivileged} onLog={log} onNotify={notify} onConnected={wiredConnected} onReconnectLater={reconnectLater}/>} network={remoteNetwork} wifi={wifiNetworks} onScanWifi={scanWifi} onToggleWifi={toggleWifiRadio} onConnectWifi={connectWifi} onAddHost={() => openNewTarget('', 22, localStorage.getItem('robolink-last-user') ?? 'hoson')} busy={busy} wifiScanning={scanning === 'wifi'}/>}</div>
        <div className="page-view" hidden={page !== 'logview'}>{visitedPages.has('logview') && <LogViewerPage target={selected} connected={sshReady} runPrivileged={runPrivileged}/>}</div>
        <div className="page-view" hidden={page !== 'tools'}>{visitedPages.has('tools') && <ToolsPage target={selected} connected={sshReady} active={page === 'tools'} runPrivileged={runPrivileged} onLog={log} onNotify={notify} onTerminal={command => { void runInTerminal(command) }}/>}</div>
        <div className="page-view" hidden={page !== 'services'}>{visitedPages.has('services') && <ServicesPage services={visibleServices} query={serviceQuery} setQuery={setServiceQuery} onAction={doServiceAction} busy={busy} scope={serviceScope} setScope={scope => { setServices([]); setServiceScope(scope) }} loading={pageLoading}/>}</div>
        <div className="page-view" hidden={page !== 'bluetooth'}>{visitedPages.has('bluetooth') && <BluetoothPage snapshot={bluetooth} onScan={scanBluetooth} onTogglePower={toggleBluetoothPower} onAction={bluetoothAction} busy={busy} scanning={scanning === 'bluetooth'}/>}</div>
        <div className="page-view" hidden={page !== 'audio'}>{visitedPages.has('audio') && <AudioPage snapshot={audio} sourceVolume={sourceVolume} sinkVolume={sinkVolume} setSourceVolume={setSourceVolume} setSinkVolume={setSinkVolume} onDefault={setDefaultAudio} onVolume={commitAudioVolume} onTest={playTestAudio} busy={busy}/>}</div>
        <div className="page-view" hidden={page !== 'desktop'}>{visitedPages.has('desktop') && <DesktopPage target={selected} sshReady={sshReady} active={page === 'desktop'} runPrivileged={runPrivileged} sudoPassword={() => sudoPasswordRef.current} onLog={log} onGoTerminal={() => navPage('terminal')}/>}</div>
        <div className="page-view" hidden={page !== 'terminal'}>{visitedPages.has('terminal') && <TerminalPage key={sessionId} sessionId={sessionId} exited={terminalExited} sshReady={sshReady} target={selected} theme={theme} onConnect={() => { void connectTarget() }} onDisconnect={disconnectTerminal} onRisk={setDangerLine} onPaste={setPastePreview} onError={setError}/>}</div>
        <div className="page-view" hidden={page !== 'logs'}>{visitedPages.has('logs') && <LogsPage logs={logs} onDiagnose={() => { void collectDiagnostics() }} canDiagnose={!!selected && sshReady && !busy} onClear={() => setConfirm({ title: '清空本地诊断记录？', description: '只删除 RoboLink 本机界面中的操作记录，不会影响机器人。', run: async () => { setLogs([]); setConfirm(null) } })}/>}</div>
        <footer className="footer-note"><ShieldCheck size={14}/>网线经 NetworkManager 共享网口 · SSH 使用独立 known_hosts · RoboLink v0.9.3 <span>·</span><span>{hostInfo?.os ?? 'Linux'}</span></footer>
      </div>
    </main>
    {targetDialog && <TargetDialog value={targetDraft} setValue={setTargetDraft} onClose={() => setTargetDialog(false)} onSubmit={saveTarget} busy={busy}/>}
    {keyDialog && selected && keyStatus && <HostKeyDialog target={selected} status={keyStatus} fingerprint={selectedFingerprint} setFingerprint={setSelectedFingerprint} checked={trustChecked} setChecked={setTrustChecked} onTrust={trustAndConnect} onClear={clearChangedPin} onClose={() => setKeyDialog(false)} busy={busy}/>}
    {wifiDialog && <div className="modal-backdrop"><form className="modal-card" onSubmit={submitWifiConnect}><div className="modal-title"><div><div className="section-kicker">ROBOT WI-FI · NETWORKMANAGER</div><h2>连接 {wifiDialog.network.ssid}</h2></div><button type="button" className="icon-button" onClick={() => setWifiDialog(null)} aria-label="关闭"><X size={18}/></button></div><p className="modal-intro">在机器人上执行 nmcli 连接，不切换到终端。直连网线的 SSH 走有线网段，连接 Wi-Fi 不会改变它；除非新 Wi-Fi 恰好与直连网线使用同一网段。</p>{wifiDialog.network.security ? <label className="form-field"><span>Wi-Fi 密码（{wifiDialog.network.security}）</span><input type="password" autoFocus value={wifiDialog.password} onChange={e => setWifiDialog({ ...wifiDialog, password: e.target.value })} placeholder="已保存过的网络可留空"/></label> : <p className="small-muted">开放网络，无需密码。</p>}<p className="small-muted">密码只通过 SSH 传给机器人上的 nmcli，RoboLink 不保存。若 NetworkManager 需要管理员权限，会再请你输入 sudo 密码。</p><div className="modal-actions"><button type="button" className="button button-subtle" onClick={() => setWifiDialog(null)}>取消</button><button className="button button-primary" disabled={busy}>{busy ? <LoaderCircle className="spin-icon" size={15}/> : <Wifi size={15}/>}连接</button></div></form></div>}
    {confirm && <ConfirmDialog confirm={confirm} busy={busy} onCancel={() => setConfirm(null)} onConfirm={async () => { setBusy(true); setError(''); try { await confirm.run() } catch (e) { setError(displayError(e)); setConfirm(null) } finally { setBusy(false) } }}/>}
    {sudoPrompt && <SudoDialog prompt={sudoPrompt} target={selected} onDone={password => { const p = sudoPrompt; setSudoPrompt(null); p.resolve(password) }}/>}
    {dangerLine && <ConfirmDialog confirm={{ title: '高风险终端命令', description: `目标：${selected?.username}@${selected?.host}\n命令：${dangerLine}\n\n此命令可能改变网络、服务或磁盘。确认后才会将回车发送到远端 Shell。`, danger: true, run: async () => { await terminalWriterRef.current?.confirmDangerous(); setDangerLine('') } }} onCancel={async () => { await terminalWriterRef.current?.cancelDangerous(); setDangerLine('') }} onConfirm={async () => { await terminalWriterRef.current?.confirmDangerous(); setDangerLine('') }}/>}
    {pastePreview && <ConfirmDialog confirm={{ title: '确认粘贴多行命令？', description: `目标：${selected?.username}@${selected?.host}\n\n${pastePreview.slice(0, 1600)}${pastePreview.length > 1600 ? '\n…（预览已截断）' : ''}\n\n粘贴内容可能包含多个会执行的命令。请先检查目标和每一行。`, danger: true, run: async () => { await terminalWriterRef.current?.confirmPaste(); setPastePreview('') } }} onCancel={async () => { await terminalWriterRef.current?.cancelPaste(); setPastePreview('') }} onConfirm={async () => { await terminalWriterRef.current?.confirmPaste(); setPastePreview('') }}/>}
    {diagnostics && <div className="modal-backdrop" onMouseDown={e => { if (e.target === e.currentTarget) setDiagnostics(null) }}><div className="modal-card diagnostics-modal"><div className="modal-title"><div><h2>板端诊断</h2></div><button className="icon-button" onClick={() => setDiagnostics(null)} aria-label="关闭"><X size={18}/></button></div><p className="modal-intro">已保存到 <code>{diagnostics.path}</code>（{(diagnostics.bytes / 1024).toFixed(0)} KB）</p><pre className="diagnostics-preview">{diagnostics.preview}</pre><div className="modal-actions"><button className="button button-subtle" onClick={() => { void navigator.clipboard?.writeText(diagnostics.preview).then(() => notify('已复制')) }}>复制内容</button><button className="button button-primary" onClick={() => setDiagnostics(null)}>完成</button></div></div></div>}
    {toast && <div className="toast"><Check size={16}/>{toast}</div>}
  </div>
}

// Which local NIC reaches the target: an IPv4 target inside a Wi-Fi interface's subnet is reached wirelessly.
const ipv4ToInt = (ip: string) => { const p = ip.split('.').map(Number); return p.length === 4 && p.every(n => Number.isInteger(n) && n >= 0 && n <= 255) ? ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0 : null }
const linkKind = (host: string, interfaces: HostInterface[]): 'wired' | 'wireless' => {
  const target = ipv4ToInt(host)
  if (target === null) return 'wired'
  for (const iface of interfaces) for (const cidr of iface.ipv4) {
    const [addr, bits] = cidr.split('/'); const local = ipv4ToInt(addr); const prefix = Number(bits)
    if (local === null || !(prefix >= 0 && prefix <= 32)) continue
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
    if (((local & mask) >>> 0) === ((target & mask) >>> 0)) return iface.kind === 'Wi-Fi' ? 'wireless' : 'wired'
  }
  return 'wired'
}
const ARP_GONE = '没有任何 ARP 应答'
// Whether an IPv4 host lies inside one of the interface's subnets.
const reachesVia = (host: string, iface: HostInterface) => {
  const target = ipv4ToInt(host)
  if (target === null) return false
  return iface.ipv4.some(cidr => {
    const [addr, bits] = cidr.split('/'); const local = ipv4ToInt(addr); const prefix = Number(bits)
    if (local === null || !(prefix > 0 && prefix <= 32)) return false
    const mask = (0xffffffff << (32 - prefix)) >>> 0
    return ((local & mask) >>> 0) === ((target & mask) >>> 0)
  })
}
function Elapsed({ since }: { since: number }) {
  const [, setTick] = useState(0)
  useEffect(() => { const timer = window.setInterval(() => setTick(n => n + 1), 1000); return () => window.clearInterval(timer) }, [])
  const seconds = Math.max(0, Math.round((Date.now() - since) / 1000))
  return <>{seconds < 60 ? `${seconds} 秒` : `${Math.floor(seconds / 60)} 分 ${seconds % 60} 秒`}</>
}
function OverviewPage({ hostInfo, target, trusted, connected, remote, services, onAdd, onConnect, onPage, onQuick, onKeyLogin, onPower, busy }: { hostInfo: HostInfo | null; target?: Target; trusted: boolean; connected: boolean; remote: RemoteOverview | null; services: Service[]; onAdd: () => void; onConnect: () => void; onPage: (page: Page) => void; onQuick: () => void; onKeyLogin: () => void; onPower: (action: 'reboot' | 'poweroff') => void; busy: boolean }) {
  const failed = services.filter(s => s.active !== 'active')
  const link = target ? linkKind(target.host, hostInfo?.interfaces ?? []) : 'wired'
  return <div className="dashboard-grid real-dashboard">
    <section className="main-column">
      <section className="panel connection-card real-connection"><div className="panel-heading"><div><div className="section-kicker">DIRECT ETHERNET · NO INTERMEDIARY</div><h2>{target ? `${target.name} · ${target.host}` : '添加机器人 SSH 目标'}</h2></div><span className={`connected-pill ${connected ? '' : 'not-connected'}`}><span/>{connected ? '已连接' : trusted ? '指纹已固定' : '未连接'}</span></div>
        <div className="connection-map"><div className="endpoint"><div className="endpoint-icon host"><MonitorGlyph/></div><div><strong>本机</strong><small>{hostInfo?.hostname ?? '读取中…'}</small></div></div><div className={`link-track ${connected ? 'live' : ''} ${link === 'wireless' ? 'wireless' : ''}`}><div className="link-line"/><div className="link-chip">{link === 'wireless' ? <Wifi size={14}/> : <Cable size={14}/>}{link === 'wireless' ? '无线直连' : '网线直连'}</div></div><div className="endpoint"><div className="endpoint-icon robot"><Cpu size={21}/></div><div><strong>{target?.name ?? 'Linux 机器人'}</strong><small>{target ? `${target.username}@${target.host}:${target.port}` : '未配置目标'}</small></div></div></div>
        <div className="connection-footer"><span><ShieldCheck size={14}/>{trusted ? target?.keyLogin ? '指纹已固定 · 免密已启用' : '主机指纹已固定' : '连接前需要核验 SSH 指纹'}</span><span className="footer-actions">{!connected && <button onClick={onQuick} disabled={busy}>网线连接 <Cable size={14}/></button>}<button onClick={target ? onConnect : onAdd}>{!target ? '添加 SSH 目标' : connected ? '打开终端' : '连接'} <ArrowUpRight size={14}/></button></span></div></section>
      {!target && <div className="first-run-card"><div className="first-run-icon"><Cable size={22}/></div><div><strong>添加第一台机器人</strong><p>插好网线后打开网线连接向导：电脑给机器人分配地址、按 MAC 找到它并登录。</p></div><span className="first-run-actions"><button className="button button-primary" onClick={onQuick} disabled={busy}><Cable size={15}/>网线连接</button><button className="button button-subtle" onClick={onAdd}>手动添加</button></span></div>}
      {target && !trusted && <div className="network-warning"><div className="warning-icon"><LockKeyhole size={17}/></div><div><strong>尚未验证 SSH 指纹</strong><p>可在机器人上运行 <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code> 比对。</p></div><button className="button button-subtle" onClick={onConnect}>查看指纹</button></div>}
      <div className="metric-grid real-metrics"><Metric label="系统服务" value={trusted ? `${services.filter(s => s.active === 'active').length} / ${services.length}` : '未连接'} detail={trusted && failed.length ? `${failed.length} 个异常` : ''} tone="green" icon={Server} onClick={() => onPage('services')}/><Metric label="机器人 Wi-Fi" value="查看" detail="" tone="blue" icon={Wifi} onClick={() => onPage('network')}/><Metric label="机器人蓝牙" value="查看" detail="" tone="violet" icon={Bluetooth} onClick={() => onPage('bluetooth')}/><Metric label="音频设备" value="查看" detail="" tone="amber" icon={AudioLines} onClick={() => onPage('audio')}/></div>
      <section className="panel service-panel"><div className="panel-heading"><div><div className="section-kicker">SYSTEMD</div><h2>服务概况</h2></div><button className="text-button" onClick={() => onPage('services')}>查看服务 <ChevronRight size={15}/></button></div>{!trusted ? <EmptyState text="连接后显示服务状态。"/> : services.length ? services.slice(0,5).map(s => <div className="service-row real-service-row" key={s.name}><div className="service-name-cell"><span className={`service-icon ${s.active === 'active' ? 'is-running' : 'is-stopped'}`}><Zap size={15}/></span><span><strong>{s.name}</strong><small>{s.description}</small></span></div><span className={`state-label ${s.active === 'active' ? 'state-ok' : 'state-down'}`}><i/>{s.active} · {s.subState}</span><span className="uptime-text">{s.enabled}</span></div>) : <EmptyState text="未读到 systemd 服务，或当前用户无权读取。"/>}</section>
    </section>
    <aside className="right-column"><section className="panel health-panel"><div className="panel-heading"><div><div className="section-kicker">ROBOT HEALTH</div><h2>机器人状态</h2></div><span className="small-muted">{remote ? '实时读取' : '连接后读取'}</span></div>{remote ? <div className="remote-health"><HealthRow icon={Cpu} label="主机名" value={remote.hostname} sub={remote.uptime} percent={100} color="green"/><HealthRow icon={Gauge} label="CPU 占用率" value={remote.cpuPercent != null ? `${remote.cpuPercent.toFixed(1)}%` : '—'} sub={`${remote.cpuCores ? `${remote.cpuCores} 核 · ` : ''}负载 ${remote.load.split(',')[0] ?? remote.load}`} percent={remote.cpuPercent ?? 0} color="blue"/><HealthRow icon={HardDrive} label="可用内存" value={`${formatMemory(remote.memoryAvailableKb)} / ${formatMemory(remote.memoryTotalKb)}`} sub="/proc/meminfo" percent={remote.memoryTotalKb && remote.memoryAvailableKb ? 100 - remote.memoryAvailableKb / remote.memoryTotalKb * 100 : 0} color="violet"/>{remote.temperatureC != null && <HealthRow icon={Zap} label="CPU 温度" value={`${remote.temperatureC.toFixed(1)}°C`} sub="thermal zone" percent={Math.min(100,remote.temperatureC)} color="amber"/>}</div> : <EmptyState text="连接后显示主机名、CPU 占用率和内存。"/>}<div className="health-time"><Clock3 size={13}/>{remote ? `运行时间 · ${remote.uptime}` : '未创建远端会话'}</div></section>
      <section className="panel quick-panel"><div className="panel-heading"><div><div className="section-kicker">QUICK ACCESS</div><h2>快速调试</h2></div></div><QuickAction icon={Terminal} title="打开 SSH 终端" detail={connected ? '已连接' : '需先连接'} onClick={() => onPage('terminal')}/><QuickAction icon={ListChecks} title="检查 systemd 服务" detail={trusted ? `${services.length} 项` : '连接后读取'} onClick={() => onPage('services')}/><QuickAction icon={FileClock} title="查看诊断记录" detail="本机操作历史" onClick={() => onPage('logs')}/>{target && trusted && <QuickAction icon={LockKeyhole} title="免密连接" detail={target.keyLogin ? '已启用' : '未启用'} onClick={onKeyLogin}/>}{target && connected && <><QuickAction icon={RefreshCw} title="重启开发板" detail="重启后自动连回" onClick={() => onPower('reboot')}/><QuickAction icon={Power} title="关机" detail="上电后自动连回" onClick={() => onPower('poweroff')}/></>}</section>
      <section className="safety-note"><div className="safety-icon"><ShieldCheck size={17}/></div><div><strong>安全默认值</strong><p>本机默认只读，配置需确认；host key 独立固定；不保存 SSH 或 Wi-Fi 密码。</p></div></section>
    </aside>
  </div>
}
function MonitorGlyph() { return <div className="monitor-glyph"><div/><span/></div> }
function Metric({ label, value, detail, tone, icon: Icon, onClick }: { label: string; value: string; detail: string; tone: string; icon: typeof Cpu; onClick: () => void }) { return <button className="panel metric-card" onClick={onClick}><div className={`metric-icon ${tone}`}><Icon size={18}/></div><div className="metric-label">{label}</div><div className="metric-value">{value}</div><div className="metric-detail">{detail}<ArrowUpRight size={12}/></div></button> }
function HealthRow({ icon: Icon, label, value, sub, percent, color }: { icon: typeof Cpu; label: string; value: string; sub: string; percent: number; color: string }) { return <div className="health-row"><div className="health-row-top"><span className="health-label"><Icon size={15}/>{label}</span><span className="health-value">{value}</span></div><div className="health-meter"><span className={color} style={{ width: `${Math.max(2,Math.min(100,percent))}%` }}/></div><div className="health-sub">{sub}</div></div> }
function QuickAction({ icon: Icon, title, detail, onClick }: { icon: typeof Terminal; title: string; detail: string; onClick: () => void }) { return <button className="quick-action" onClick={onClick}><span className="quick-icon blue"><Icon size={17}/></span><span><strong>{title}</strong><small>{detail}</small></span><ChevronRight size={16}/></button> }
function EmptyState({ text }: { text: string }) { return <div className="empty-state"><Activity size={17}/><span>{text}</span></div> }

function NetworkPage({ wired, network, wifi, onScanWifi, onToggleWifi, onConnectWifi, onAddHost, busy, wifiScanning }: { wired: ReactNode; network: RemoteNetwork | null; wifi: WifiNetwork[]; onScanWifi: () => void; onToggleWifi: (v: boolean) => void; onConnectWifi: (n: WifiNetwork) => void; onAddHost: () => void; busy: boolean; wifiScanning: boolean }) {
  return <div className="page-stack">
    {wired}
    <div className="manual-add-row"><span className="small-muted">机器人在局域网里、已知道 IP？</span><button className="text-button" onClick={onAddHost}>手动添加 SSH 目标 <ChevronRight size={14}/></button></div>
    <section className="panel detail-panel"><div className="panel-heading"><div className="heading-icon wifi-bg"><Wifi size={18}/></div><div><div className="section-kicker">ROBOT ONLY · NETWORKMANAGER</div><h2>机器人 Wi-Fi</h2></div>{network?.supported && <span className={`connected-pill ${network.wifiEnabled ? '' : 'not-connected'} push-right`}><span/>{network.wifiEnabled ? '无线已开启' : '无线已关闭'}</span>}</div>
      {!network ? <EmptyState text="连接机器人并固定 SSH 指纹后读取 NetworkManager 状态。"/> : !network.supported ? <EmptyState text={network.note ?? '机器人没有可用的 NetworkManager/nmcli。'}/> : <><div className="remote-device-list">{network.devices.filter(d => d.kind.toLowerCase().includes('wifi') || d.kind.toLowerCase().includes('wireless')).map(d => <InfoRow key={d.device} label={`${d.device} · ${d.kind}`} value={`${d.state}${d.connection ? ` · ${d.connection}` : ''}`}/>)}</div><div className="wifi-actions"><div className="section-kicker">AVAILABLE NETWORKS</div><div className="inline-actions"><button className="button button-subtle" onClick={onScanWifi} disabled={wifiScanning}>{wifiScanning ? <LoaderCircle className="spin-icon" size={14}/> : <RefreshCw size={14}/>}{wifiScanning ? '扫描中…' : '扫描机器人 Wi-Fi'}</button><button className="button button-subtle" onClick={() => onToggleWifi(!network.wifiEnabled)} disabled={busy}><Power size={14}/>{network.wifiEnabled ? '关闭无线…' : '开启无线…'}</button></div></div><div className="wifi-list">{wifi.map((w, i) => <div className="wifi-row real-wifi-row" key={`${w.ssid}-${i}`}><span className="wifi-small-icon"><Wifi size={16}/></span><span className="wifi-row-copy"><strong>{w.ssid || '(隐藏网络)'} {w.inUse && <span className="current-badge">当前网络</span>}</strong><small>{w.security || '开放网络'} · 信号 {w.signal}%</small></span><button className="button button-subtle" onClick={() => onConnectWifi(w)} disabled={busy}>{w.inUse ? '重新连接…' : '连接…'}</button></div>)}</div></>}
      <div className="subtle-callout"><AlertTriangle size={15}/><span>Wi-Fi 操作只在机器人执行。连接/关闭无线可能中断 SSH；需要密码时通过远端 nmcli 交互提示输入，不由 RoboLink 保存。</span></div>
    </section>
  </div>
}
function InfoRow({ label, value }: { label: string; value: string }) { return <div className="info-row"><span>{label}</span><strong>{value}</strong></div> }

function ServicesPage({ services, query, setQuery, onAction, busy, scope, setScope, loading }: { services: Service[]; query: string; setQuery: (v: string) => void; onAction: (s: Service, a: 'start'|'stop'|'restart') => void; busy: boolean; scope: ServiceScope; setScope: (s: ServiceScope) => void; loading: boolean }) {
  return <div className="page-stack"><div className="summary-strip"><span className="summary-dot ok"/><strong>{services.filter(s => s.active === 'active').length} 个运行中</strong><span className="summary-separator"/><span className="summary-dot warn"/><strong>{services.filter(s => s.active !== 'active').length} 个非运行状态</strong><span className="service-scope"><button className={`button button-subtle ${scope === 'system' ? 'active' : ''}`} onClick={() => setScope('system')} disabled={loading && scope !== 'system'}>系统服务</button><button className={`button button-subtle ${scope === 'user' ? 'active' : ''}`} onClick={() => setScope('user')} disabled={loading && scope !== 'user'}>用户服务</button></span><span className="summary-note">{scope === 'user' ? 'systemctl --user' : 'systemctl'} · 真实设备</span></div><section className="panel service-list-panel"><div className="list-toolbar"><div className="search-input"><Search size={15}/><input value={query} onChange={e => setQuery(e.target.value)} placeholder="筛选服务…" aria-label="筛选服务"/></div><span className="small-muted">{services.length} 个服务</span></div>{!services.length ? <EmptyState text="没有服务数据。请先核验 SSH 主机指纹，并确认机器人运行 systemd。"/> : services.map(service => <div className="service-detail-row" key={service.name}><div className={`service-icon ${service.active === 'active' ? 'is-running' : 'is-stopped'}`}><Zap size={16}/></div><div className="service-detail-copy"><strong>{service.name}</strong><small>{service.description}</small></div><span className={`state-label ${service.active === 'active' ? 'state-ok' : 'state-down'}`}><i/>{service.active} · {service.subState}</span><span className={`autostart ${service.enabled === 'enabled' ? 'enabled' : ''}`}>{service.enabled}</span><div className="service-action-set">{service.active === 'active' ? <button className="button button-subtle" onClick={() => onAction(service,'stop')} disabled={busy}><Power size={14}/>停止</button> : <button className="button button-subtle" onClick={() => onAction(service,'start')} disabled={busy}><Play size={14}/>启动</button>}<button className="button button-subtle" onClick={() => onAction(service,'restart')} disabled={busy}><RefreshCw size={14}/>重启</button></div></div>)}</section><div className="subtle-callout"><AlertTriangle size={16}/><span>系统服务操作先以当前 SSH 用户执行；权限不足时会弹窗请你输入机器人的 sudo 密码（只保存在内存中，断开 SSH 即清除）。用户服务（--user）无需 sudo。</span></div></div>
}

function BluetoothPage({ snapshot, onScan, onTogglePower, onAction, busy, scanning }: { snapshot: BluetoothSnapshot | null; onScan: () => void; onTogglePower: (enabled: boolean) => void; onAction: (device: BluetoothDevice, action: string) => void; busy: boolean; scanning: boolean }) {
  if (!snapshot) return <div className="page-stack"><section className="panel detail-panel"><EmptyState text="连接机器人后读取 BlueZ 状态。"/></section></div>
  if (!snapshot.installed) return <div className="page-stack"><section className="panel detail-panel"><EmptyState text={snapshot.note ?? '机器人未安装 bluetoothctl/BlueZ。'}/></section></div>
  return <div className="page-stack">
    <section className="panel detail-panel">
      <div className="panel-heading">
        <div className="heading-icon bluetooth-bg"><Bluetooth size={18}/></div>
        <div><div className="section-kicker">ROBOT RADIO · BLUEZ</div><h2>蓝牙适配器</h2></div>
        <span className={`connected-pill ${snapshot.powered ? '' : 'not-connected'}`}><span/>{snapshot.powered ? '已开启' : '已关闭'}</span>
        <div className="bt-page-actions">
          <button className="button button-subtle" onClick={() => onAction({ address: '00:00:00:00:00:00', name: '', paired: false, connected: false, trusted: false }, 'diagnose')} disabled={busy}><Stethoscope size={14}/>诊断</button>
          <button className="button button-subtle" onClick={() => onTogglePower(!snapshot.powered)} disabled={busy}><Power size={14}/>{snapshot.powered ? '关闭蓝牙…' : '开启蓝牙…'}</button>
          <button className="button button-primary" onClick={onScan} disabled={scanning || (!snapshot.powered && !snapshot.needsSudo)} title={snapshot.powered || snapshot.needsSudo ? '' : '请先开启蓝牙'}>{scanning ? <LoaderCircle className="spin-icon" size={15}/> : <Search size={15}/>}{scanning ? '扫描中…' : '扫描设备'}</button>
        </div>
      </div>
      <div className="subtle-callout"><Bluetooth size={15}/><span>适配器 {snapshot.adapter || '未识别'} · 配对和连接由机器人蓝牙控制栈处理。</span></div>
      {snapshot.note && <div className="subtle-callout"><AlertTriangle size={15}/><span>{snapshot.note}</span></div>}
    </section>
    <section className="panel detail-panel"><div className="panel-heading"><div><div className="section-kicker">NEARBY & PAIRED</div><h2>设备列表</h2></div><span className="count-pill">{snapshot.devices.length}</span></div>{snapshot.devices.length ? snapshot.devices.map(d => <div className="bluetooth-row" key={d.address}><div className={`device-avatar ${d.paired ? 'bt-device' : 'controller'}`}><Bluetooth size={18}/></div><div className="device-row-copy"><strong>{d.name}</strong><small>{d.address} · {d.paired ? '已配对' : '未配对'}{d.trusted ? ' · 已信任' : d.paired ? ' · 未信任（不会自动回连）' : ''}{d.audio ? ' · 音频设备' : ''}</small></div><span className={`state-label ${d.connected ? 'state-ok' : 'small-muted'}`}><i/>{d.connected ? '已连接' : d.paired ? '已配对' : '附近'}</span>{!d.paired ? <><button className="button button-primary" onClick={() => onAction(d,'connect')} disabled={busy}>配对并连接</button><button className="icon-button" title="在终端里配对（需要 PIN 的设备）" aria-label="终端配对" onClick={() => onAction(d,'pair-terminal')} disabled={busy}><Terminal size={14}/></button></> : d.connected ? <button className="button button-subtle" onClick={() => onAction(d,'disconnect')} disabled={busy}>断开</button> : <button className="button button-subtle" onClick={() => onAction(d,'connect')} disabled={busy}>连接</button>}<button className="icon-button" title="移除配对" aria-label="移除配对" onClick={() => onAction(d,'remove')} disabled={!d.paired || busy}><Trash2 size={15}/></button></div>) : <EmptyState text={snapshot.powered ? '尚未发现设备。点击扫描；扫描只发生在机器人蓝牙适配器上。' : '适配器已关闭，请先开启蓝牙后扫描设备。'}/>}</section>
    <div className="subtle-callout"><LockKeyhole size={16}/><span>「配对并连接」在同一个蓝牙会话里边扫描边等设备出现，然后配对、信任、连接，并确认 3 秒后仍保持连接。设备需处于配对模式；需要输入 PIN 的设备点终端图标在终端里配对。连接失败时可点「诊断」查看原因。</span></div>
  </div>
}

function AudioPage({ snapshot, sourceVolume, sinkVolume, setSourceVolume, setSinkVolume, onDefault, onVolume, onTest, busy }: { snapshot: AudioSnapshot | null; sourceVolume: number; sinkVolume: number; setSourceVolume: (n: number) => void; setSinkVolume: (n: number) => void; onDefault: (kind: 'sink' | 'source', device: string) => void; onVolume: (kind: 'sink' | 'source', device: string, volume: number) => void; onTest: () => void; busy: boolean }) {
  if (!snapshot) return <div className="page-stack"><section className="panel detail-panel"><EmptyState text="连接机器人后读取音频服务器设备。"/></section></div>
  const sinkEntry = snapshot.sinks.find(d => d.isDefault) ?? snapshot.sinks[0]
  const sourceEntry = snapshot.sources.find(d => d.isDefault) ?? snapshot.sources[0]
  // Volume is per sink/source; the selector is per port, labelled like the system settings.
  const currentSink = sinkEntry?.name ?? ''
  const currentSource = sourceEntry?.name ?? ''
  return <div className="page-stack">
    {snapshot.available ? <div className="audio-grid">
    <section className="panel audio-card">
      <div className="audio-title"><div className="heading-icon mic-bg"><Mic size={18}/></div><div><div className="section-kicker">INPUT · PULSEAUDIO / PIPEWIRE</div><h2>麦克风</h2></div></div>
      <div className="audio-device-display"><div className="audio-device-icon"><Mic size={23}/></div><div><strong>{sourceEntry?.description || '无默认输入'}</strong><small>机器人默认输入设备</small></div></div>
      <label className="field-label">输入设备</label>
      <select value={sourceEntry ? audioKey(sourceEntry) : ''} onChange={e => onDefault('source', e.target.value)} disabled={busy}><option value="">选择输入设备</option>{snapshot.sources.map(d => <option value={audioKey(d)} key={audioKey(d)}>{d.description}{d.isDefault ? ' · 当前默认' : ''}</option>)}</select>
      <div className="volume-label"><span>输入增益</span><strong>{sourceVolume}%</strong></div>
      <input className="volume-slider" type="range" min="0" max="150" value={sourceVolume} onChange={e => setSourceVolume(Number(e.target.value))} onPointerUp={() => currentSource && onVolume('source', currentSource, sourceVolume)} onKeyUp={() => currentSource && onVolume('source', currentSource, sourceVolume)} disabled={busy || !currentSource} aria-label="麦克风输入增益"/>
      <div className="audio-card-bottom"><span>通过 pactl 控制 · 不采集音频</span><button className="button button-subtle" onClick={() => notifyAudioNote()}><Activity size={14}/>输入说明</button></div>
    </section>
    <section className="panel audio-card">
      <div className="audio-title"><div className="heading-icon speaker-bg"><AudioLines size={18}/></div><div><div className="section-kicker">OUTPUT · PULSEAUDIO / PIPEWIRE</div><h2>扬声器</h2></div></div>
      <div className="audio-device-display"><div className="audio-device-icon speaker-icon"><Headphones size={23}/></div><div><strong>{sinkEntry?.description || '无默认输出'}</strong><small>机器人默认输出设备</small></div></div>
      <label className="field-label">输出设备</label>
      <select value={sinkEntry ? audioKey(sinkEntry) : ''} onChange={e => onDefault('sink', e.target.value)} disabled={busy}><option value="">选择输出设备</option>{snapshot.sinks.map(d => <option value={audioKey(d)} key={audioKey(d)}>{d.description}{d.isDefault ? ' · 当前默认' : ''}</option>)}</select>
      <div className="volume-label"><span>输出音量</span><strong>{sinkVolume}%</strong></div>
      <input className="volume-slider" type="range" min="0" max="150" value={sinkVolume} onChange={e => setSinkVolume(Number(e.target.value))} onPointerUp={() => currentSink && onVolume('sink', currentSink, sinkVolume)} onKeyUp={() => currentSink && onVolume('sink', currentSink, sinkVolume)} disabled={busy || !currentSink} aria-label="扬声器音量"/>
      <div className="audio-card-bottom"><span>测试音会在机器人扬声器播放</span><button className="button button-primary" onClick={onTest} disabled={busy || !currentSink}><Play size={14}/>播放测试音</button></div>
    </section>
    <div className="audio-footnote"><ShieldCheck size={15}/>PulseAudio/PipeWire 控件只负责切换默认设备与音量，不录音；音频服务器需在 SSH 用户可访问的会话中运行。</div>
    </div> : <section className="panel detail-panel"><EmptyState text={snapshot.note ?? '机器人没有可用的 PulseAudio/PipeWire 控制接口。'}/></section>}
    <section className="panel detail-panel alsa-panel">
      <div className="panel-heading"><div className="heading-icon speaker-bg"><AudioLines size={18}/></div><div><div className="section-kicker">ROBOT HARDWARE · ALSA</div><h2>ALSA 识别到的设备</h2></div><span className="count-pill">{snapshot.alsaPlayback.length + snapshot.alsaCapture.length}</span></div>
      <div className="subtle-callout"><Activity size={15}/><span>直接读取机器人内核提供的 /proc/asound/pcm，不依赖 PipeWire、PulseAudio 或本机音频服务。此处只枚举硬件端点；ALSA 项不能通过上方 pactl 控件切换或调节音量。</span></div>
      <div className="alsa-device-list">
        {snapshot.alsaPlayback.map(device => <div className="alsa-device-row" key={`playback-${device.name}`}><span className="audio-device-icon speaker-icon"><AudioLines size={17}/></span><div><strong>{device.name}</strong><small>{device.description}</small></div><span className="state-label">播放</span></div>)}
        {snapshot.alsaCapture.map(device => <div className="alsa-device-row" key={`capture-${device.name}`}><span className="audio-device-icon"><Mic size={17}/></span><div><strong>{device.name}</strong><small>{device.description}</small></div><span className="state-label">采集</span></div>)}
        {!snapshot.alsaPlayback.length && !snapshot.alsaCapture.length && <EmptyState text="未从 /proc/asound/pcm 识别到 ALSA 硬件端点；精简内核或未启用 ALSA 的机器人可能没有此文件。"/>}
      </div>
    </section>
  </div>
}
function notifyAudioNote() { window.alert('RoboLink 不读取或录制麦克风内容。输入设备切换通过机器人上的 pactl 完成；若服务不可访问，请检查机器人 PipeWire/PulseAudio 用户会话。') }

function TerminalPage({ sessionId, exited, sshReady, target, theme, onConnect, onDisconnect, onRisk, onPaste, onError }: { sessionId:string; exited:boolean; sshReady:boolean; target?:Target; theme:'dark'|'light'; onConnect:()=>void; onDisconnect:()=>void; onRisk:(v:string)=>void; onPaste:(v:string)=>void; onError:(v:string)=>void }) {
  const container = useRef<HTMLDivElement>(null)
  const term = useRef<XTerminal|null>(null)
  const fitAddon = useRef<FitAddon|null>(null)
  const themeRef = useRef(theme)
  const bufferRef = useRef('')
  const pendingDanger = useRef<(() => Promise<void>)|null>(null)
  const pendingPaste = useRef<(() => Promise<void>)|null>(null)
  useEffect(()=>{
    themeRef.current = theme
    if(term.current) term.current.options.theme=terminalTheme(theme)
  },[theme])
  useEffect(()=>{
    if(!sessionId || !container.current) return
    let cancelled=false
    let cleanup=()=>{}
    const initialize=async()=>{
      const [{Terminal:TerminalClass},{FitAddon:FitAddonClass}]=await Promise.all([import('@xterm/xterm'),import('@xterm/addon-fit')])
      if(cancelled || !container.current) return
      const currentTheme=terminalTheme(themeRef.current)
      const x=new TerminalClass({cursorBlink:true,convertEol:true,scrollback:4000,fontSize:14,fontFamily:'"DejaVu Sans Mono", "Ubuntu Mono", "Liberation Mono", "Noto Sans Mono CJK SC", monospace',letterSpacing:0,lineHeight:1.2,allowProposedApi:false,theme:currentTheme})
      const fit=new FitAddonClass(); x.loadAddon(fit); x.open(container.current); fit.fit(); term.current=x; fitAddon.current=fit
      void invoke('resize_terminal',{sessionId,cols:x.cols,rows:x.rows}).catch(()=>{})
      const send=async(data:string):Promise<void>=>{try{await invoke('send_terminal_input',{sessionId,data})}catch(e){onError(displayError(e))}}
      const disposable=x.onData(data=>{
        if(data.includes('\r')||data.includes('\n')) {
          const normalized=data.replace(/\r\n/g,'\n').replace(/\r/g,'\n')
          if(normalized.includes('\n')&&normalized.replace(/\n/g,'').length>0) {
            const paste=normalized.replace(/\n/g,'\r'); onPaste(paste); pendingPaste.current=async()=>{await send(paste)}; return
          }
          const command=bufferRef.current.trim()
          if(command&&DANGEROUS.test(command)) { onRisk(command); pendingDanger.current=async()=>{await send('\r')}; bufferRef.current=''; return }
          // `clear` only erases the visible screen on some boards' terminfo; also drop xterm's scrollback.
          if(command==='clear'||command==='reset') window.setTimeout(()=>x.clear(),150)
          void send(data); bufferRef.current=''; return
        }
        if(data==='\x0c') window.setTimeout(()=>x.clear(),150)
        if(data==='\x7f'||data==='\b') bufferRef.current=bufferRef.current.slice(0,-1)
        else if(data.includes('\x03')||data.includes('\x15')) bufferRef.current=''
        else if(data.startsWith('\x1b')) bufferRef.current=''
        else bufferRef.current+=data
        void send(data)
      })
      let resizeFrame=0
      let lastCols=x.cols
      let lastRows=x.rows
      const resize=()=>{
        if(resizeFrame) cancelAnimationFrame(resizeFrame)
        resizeFrame=requestAnimationFrame(()=>{
          resizeFrame=0
          if(!container.current || !container.current.clientWidth || !container.current.clientHeight) return
          try {
            fit.fit()
            if(x.cols===lastCols && x.rows===lastRows) return
            lastCols=x.cols; lastRows=x.rows
            void invoke('resize_terminal',{sessionId,cols:x.cols,rows:x.rows}).catch(()=>{})
          } catch {}
        })
      }
      const observer=new ResizeObserver(resize); observer.observe(container.current)
      terminalWriterRef.current={sessionId,write:(data:string)=>x.write(data),confirmDangerous:async()=>{await pendingDanger.current?.();pendingDanger.current=null},cancelDangerous:async()=>{await send('\x15');x.write('\r\n[已取消高风险命令]\r\n');pendingDanger.current=null},confirmPaste:async()=>{await pendingPaste.current?.();pendingPaste.current=null},cancelPaste:async()=>{x.write('\r\n[已取消多行粘贴]\r\n');pendingPaste.current=null}}
      const queued=terminalOutputQueue.get(sessionId)??[]; queued.forEach(data=>x.write(data)); terminalOutputQueue.delete(sessionId)
      cleanup=()=>{observer.disconnect();if(resizeFrame) cancelAnimationFrame(resizeFrame);disposable.dispose();x.dispose();term.current=null;fitAddon.current=null;if(terminalWriterRef.current?.sessionId===sessionId)terminalWriterRef.current=null}
    }
    void initialize().catch(e=>{cleanup();if(!cancelled)onError(`加载 SSH 终端失败：${displayError(e)}`)})
    return ()=>{cancelled=true;cleanup()}
  },[sessionId])
  return <div className="terminal-page real-terminal"><div className="terminal-toolbar"><div className="terminal-target"><span className={`terminal-dot ${exited?'offline':''}`}/><span><strong>{target?.host ?? '未选择目标'}</strong><small>{target ? `${target.username} · SSH ${target.port}` : 'SSH PTY'}</small></span><LockKeyhole size={14}/></div><div className="terminal-tools"><span className="terminal-mode"><LockKeyhole size={13}/>{!sessionId ? '未连接' : exited ? '会话结束' : sshReady ? 'SSH 已认证' : '等待 SSH 认证'}</span>{sessionId && <button className="button button-subtle" onClick={()=>{term.current?.clear();term.current?.focus()}} title="清除终端屏幕和回滚内容（不影响远端）"><Trash2 size={14}/>清屏</button>}{sessionId && <button className="button button-subtle" onClick={onDisconnect}>断开 SSH</button>}{!sessionId && <button className="button button-primary" onClick={onConnect}>连接 SSH</button>}</div></div><div className="terminal-safety"><AlertTriangle size={15}/><span>这是机器人上的真实 Shell。输入命令会立即发往 <strong>{target?.username}@{target?.host}</strong>；高风险回车与多行粘贴需要确认。远端输出按不可信文本处理。</span></div>{sessionId ? <div className="xterm-shell"><div className="xterm-host" ref={container} aria-label="SSH 终端"/></div> : <div className="terminal-disconnected"><Terminal size={24}/><strong>尚未建立 SSH 会话</strong><p>先核验 SSH 主机指纹，再启动交互式终端。密码认证提示会在终端内交互，不会存入 RoboLink。</p><button className="button button-primary" onClick={onConnect}>连接并打开终端</button></div>}<div className="terminal-bottom"><div><span className={`terminal-bottom-dot ${sessionId&&!exited?'':'offline'}`}/>目标 <strong>{target?.host ?? '—'}</strong><span className="dot-divider">·</span>用户 <strong>{target?.username ?? '—'}</strong><span className="dot-divider">·</span>不自动提权</div><span className="terminal-status-note">SSH 使用应用独立指纹文件</span></div></div>
}

function LogsPage({ logs, onClear, onDiagnose, canDiagnose }: { logs: AppLog[]; onClear:()=>void; onDiagnose:()=>void; canDiagnose:boolean }) { return <div className="page-stack"><div className="logs-toolbar list-toolbar"><span className="small-muted">{logs.length} 条本地事件 · 终端输入与密码不记录</span><span className="inline-actions"><button className="button button-primary" onClick={onDiagnose} disabled={!canDiagnose} title={canDiagnose ? '采集 journalctl、dmesg、磁盘、温度、网络等信息并保存到本机' : '连接开发板后可用'}><Activity size={14}/>采集板端诊断</button><button className="button button-subtle" onClick={onClear}><Trash2 size={14}/>清空</button></span></div><section className="panel logs-panel">{logs.length ? logs.map((l,i)=><div className="log-row" key={`${l.at}-${i}`}><span className={`log-tone ${l.tone}`}>{l.tone==='warn'?<AlertTriangle size={14}/>:l.tone==='ok'?<Check size={14}/>:<Activity size={14}/>}</span><span className="log-time">{l.at}</span><span className="log-message">{l.text}</span><span className={`log-category ${l.tone}`}>{l.tone==='warn'?'注意':l.tone==='ok'?'完成':'系统'}</span></div>) : <EmptyState text="尚无本地操作记录。"/>}</section><div className="subtle-callout"><LockKeyhole size={16}/><span>诊断日志仅记操作事件，不采集终端输入、SSH 密码、Wi-Fi 密码或麦克风内容。</span></div></div> }

function HostKeyDialog({ target, status, fingerprint, setFingerprint, checked, setChecked, onTrust, onClear, onClose, busy }: { target: Target; status: HostKeyStatus; fingerprint: string; setFingerprint: (v: string) => void; checked: boolean; setChecked: (v: boolean) => void; onTrust: () => void; onClear: () => void; onClose: () => void; busy: boolean }) {
  return <div className="modal-backdrop"><div className="modal-card hostkey-modal">
    <div className="modal-title"><div><div className="section-kicker">SSH HOST AUTHENTICITY</div><h2>{status.changed ? '主机指纹发生变化' : '核对机器人主机指纹'}</h2></div><button className="icon-button" onClick={onClose} aria-label="关闭"><X size={18}/></button></div>
    <p className="modal-intro">目标：<strong>{target.username}@{target.host}:{target.port}</strong> · 网络扫描本身无法证明身份。请通过机器人本地可信控制台或其他可信渠道核对一把密钥。</p>
    {status.changed && <div className="inline-error"><AlertTriangle size={15}/><span>{status.otherDevice ? `这个地址现在由另一台设备（MAC ${status.observedMac}）使用，不是原来的 ${target.name}。原来的开发板可能换了地址：关闭此窗口后点“一键直连”可以按 MAC 重新找到它。` : '已固定的密钥不匹配或来自旧版多密钥规则。连接已阻断；请先可信核验，再清除旧 pin 并重新固定。'}</span></div>}
    <div className="fingerprint-list"><div className="section-kicker">选择一把主机密钥并核对 SHA-256 指纹（推荐 ED25519）</div>
      {status.fingerprints.map(fp => <label className={`fingerprint-choice ${fingerprint === fp ? 'selected' : ''}`} key={fp}><input type="radio" name="host-fingerprint" value={fp} checked={fingerprint === fp} onChange={() => { setFingerprint(fp); setChecked(false) }}/><code>{fp}</code></label>)}
      {!status.fingerprints.length && <EmptyState text="未读取到主机指纹。"/>}
    </div>
    <div className="subtle-callout"><LockKeyhole size={15}/><span>可在机器人可信控制台运行 <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code>，将输出的 SHA-256 值与所选项比较。RoboLink 仅固定所选这一把密钥。</span></div>
    {status.changed && <div className="fingerprint-list old"><div className="section-kicker">之前固定的指纹</div>{status.pinnedFingerprints.map(fp => <code key={fp}>{fp}</code>)}</div>}
    <label className="confirm-check"><input type="checkbox" checked={checked} onChange={e => setChecked(e.target.checked)}/><span>我已通过可信渠道核对所选指纹，并确认它属于这台机器人。</span></label>
    <div className="modal-actions">{status.changed && <button className="button button-danger" onClick={onClear}>清除旧指纹后重新核验</button>}<button className="button button-subtle" onClick={onClose}>取消</button><button className="button button-primary" onClick={onTrust} disabled={!checked || busy || status.changed || !fingerprint || !status.fingerprints.includes(fingerprint)}>{busy ? <LoaderCircle className="spin-icon" size={15}/> : null}确认并固定所选指纹</button></div>
  </div></div>
}
function SudoDialog({ prompt, target, onDone }: { prompt: { reason: string; error?: string }; target?: Target; onDone: (password: string | null) => void }) {
  const [password, setPassword] = useState('')
  return <div className="modal-backdrop sudo-backdrop"><form className="modal-card" onSubmit={e => { e.preventDefault(); if (password) onDone(password) }}>
    <div className="modal-title"><div><div className="section-kicker">ROBOT · SUDO</div><h2>需要机器人的 sudo 密码</h2></div><button type="button" className="icon-button" onClick={() => onDone(null)} aria-label="关闭"><X size={18}/></button></div>
    <p className="modal-intro">{prompt.reason}。将在 <strong>{target ? `${target.username}@${target.host}` : '机器人'}</strong> 上用 sudo 执行这一项操作。</p>
    {prompt.error && <div className="subtle-callout"><AlertTriangle size={15}/><span>{prompt.error}</span></div>}
    <label className="form-field"><span>{target?.username ?? '当前用户'} 的 sudo 密码</span><input type="password" autoFocus autoComplete="off" value={password} onChange={e => setPassword(e.target.value)}/></label>
    <p className="small-muted">密码通过已固定指纹的 SSH 传给 sudo -S，只保存在内存中，断开 SSH 或切换设备即清除；不写入磁盘或日志。</p>
    <div className="modal-actions"><button type="button" className="button button-subtle" onClick={() => onDone(null)}>取消</button><button className="button button-primary" disabled={!password}><ShieldCheck size={15}/>授权并执行</button></div>
  </form></div>
}

function ConfirmDialog({ confirm, onCancel, onConfirm, busy = false }: { confirm:Confirm;onCancel:()=>void|Promise<void>;onConfirm:()=>void|Promise<void>;busy?:boolean }) { return <div className="modal-backdrop"><div className="modal-card confirm-modal"><div className="modal-title"><div className={`confirm-icon ${confirm.danger?'danger':''}`}>{confirm.danger?<AlertTriangle size={20}/>:<ShieldCheck size={20}/>}</div><div><div className="section-kicker">OPERATION CONFIRMATION</div><h2>{confirm.title}</h2></div></div><p className="modal-intro preserve-lines">{confirm.description}</p><div className="modal-actions"><button className="button button-subtle" onClick={onCancel} disabled={busy}>返回</button><button className={`button ${confirm.danger?'button-danger':'button-primary'}`} onClick={onConfirm} disabled={busy}>{busy ? <LoaderCircle className="spin-icon" size={15}/> : null}{confirm.danger?'确认执行':'继续'}</button></div></div></div> }


function TargetDialog({ value, setValue, onClose, onSubmit, busy }: { value: TargetDraftState; setValue: (v: TargetDraftState) => void; onClose: () => void; onSubmit: (e: FormEvent) => void; busy: boolean }) {
  return <div className="modal-backdrop" onMouseDown={e => { if (e.target === e.currentTarget) onClose() }}><form className="modal-card" onSubmit={onSubmit}>
    <div className="modal-title"><div><div className="section-kicker">SSH TARGET</div><h2>{value.id ? '编辑机器人' : '添加 Linux 机器人'}</h2></div><button type="button" className="icon-button" onClick={onClose} aria-label="关闭"><X size={18}/></button></div>
    <p className="modal-intro">目标可用机器人 IP 或主机名。密码不会保存；可使用 SSH Agent/密钥或在交互式终端输入密码。</p>
    <label>设备名称<input required maxLength={80} autoFocus value={value.name} onChange={e => setValue({ ...value, name: e.target.value })} placeholder="例如：R2 测试机器人"/></label>
    <label>机器人 IP / 主机名<input required maxLength={253} value={value.host} onChange={e => setValue({ ...value, host: e.target.value })} placeholder="192.168.7.2 或 robot-r2.local"/></label>
    <div className="form-split"><label>SSH 用户名<input required maxLength={64} value={value.username} onChange={e => setValue({ ...value, username: e.target.value })} placeholder="robot"/></label><label>SSH 端口<input required type="number" min="1" max="65535" value={value.port} onChange={e => setValue({ ...value, port: e.target.value })}/></label></div>
    {value.id && <p className="small-muted">修改 IP、用户名或端口后会断开当前连接，下次用新的地址连接。主机指纹保留，用户名不变时免密也保留。</p>}
    {value.mac && <p className="small-muted">已记录这块开发板的 MAC {value.mac}；以后它换了 IP，RoboLink 也能自动认出来。</p>}
    <div className="subtle-callout"><Cable size={15}/><span>网线直接连接开发机与机器人；RoboLink 不会擅自改动本机网络配置。</span></div>
    <div className="modal-actions"><button type="button" className="button button-subtle" onClick={onClose}>取消</button><button className="button button-primary" disabled={busy}>{busy ? <LoaderCircle className="spin-icon" size={15}/> : null}{value.id ? '保存修改' : '保存目标'}</button></div>
  </form></div>
}
