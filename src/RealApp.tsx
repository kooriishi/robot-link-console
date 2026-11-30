import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import type { Terminal as XTerminal } from '@xterm/xterm'
import type { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import './real-app.css'
import { DesktopPage } from './DesktopPage'
import {
  Activity, AlertTriangle, ArrowUpRight, AudioLines, Bluetooth, Cable, Check,
  ChevronRight, CircleHelp, Clock3, Cpu, FileClock, Gauge, HardDrive,
  Headphones, LayoutDashboard, ListChecks, LoaderCircle, LockKeyhole, Menu,
  Mic, Monitor, Moon, Network, Play, Power, RefreshCw, Search, Server,
  Pencil, ShieldCheck, Signal, SquareTerminal, Sun, Terminal, Trash2, Wifi, X, Zap,
} from 'lucide-react'

type Page = 'overview' | 'network' | 'services' | 'bluetooth' | 'audio' | 'terminal' | 'desktop' | 'logs'
type LinkRecord = { linkLocal: string; pcInterface: string; robotDevice?: string | null; ipv4?: string | null; source: 'existing' | 'dhcp' | 'temporary' | 'ipv6'; tempCidr?: string | null; sshAlias?: string | null }
type Target = { id: string; name: string; host: string; port: number; username: string; macs?: string[]; interface?: string | null; keyLogin?: boolean; hostname?: string | null; link?: LinkRecord | null }
type StepStatus = 'pending' | 'running' | 'done' | 'skip' | 'fail'
type WizardStep = { status: StepStatus; text: string }
type RobotPort = { hostname: string; device?: string | null; cidrs: string[]; nm: boolean; connection?: string | null; method?: string | null }
type ProbeResult = { port: RobotPort; plan: 'existing' | 'dhcp' | 'manual'; reason: string; avoid: string[] }
type DhcpOutcome = { cidr?: string | null; server?: string | null; reason?: string | null }
type DhcpPlan = { interface: string; suggested?: string | null; taken: { cidr: string; owner: string }[] }
type DhcpDialogState = { mode: 'wizard' | 'quick'; interface: string; cidr: string; taken: DhcpPlan['taken']; note: string; error: string; running: boolean; targetId?: string }
type TempProposal = { hostname: string; device: string; cidr: string; pcHasSubnet: boolean }
type Ipv6Fallback = { target: Target; alias?: string | null; configPath?: string | null; ssh: string; scp: string; rsync: string }
type Wizard = { targetId: string; name: string; peer: LinkPeer; steps: WizardStep[]; state: 'running' | 'failed' | 'done'; robotDevice?: string | null; avoid: string[]; result?: string; ipv6?: Ipv6Fallback }
type TempDialog = { mode: 'add' | 'undo'; targetId: string; proposal?: TempProposal; cidr: string; device: string; hostname: string; password: string; running: boolean; error: string }
const WIZARD_TITLES = ['定位机器人网卡', '读取网卡现状', '直连 DHCP', '在机器人上临时加地址', '改用 IPv6 继续', '验证并记住']
type TargetDraftState = { id: string; name: string; host: string; port: string; username: string; mac: string; interface: string }
type ChannelStatus = { pinned: boolean; ready: boolean; via: 'session' | 'key' | 'none'; keyLogin: boolean }
type TargetMove = { targetId: string; name: string; oldHost: string; newHost: string; interface?: string | null }
type AutoAddress = { interface: string; cidr: string; peer: string; existing: boolean; hostRoute?: boolean; owned: OwnedNetworkAddress[] }
type DiagnosticsReport = { path: string; bytes: number; preview: string }
type Waiting = { since: number; reason: 'lost' | 'reboot' | 'poweroff' }
type LinkPeer = { interface: string; linkLocal: string; mac?: string | null; hostname?: string | null; sshOpen: boolean; sshBanner?: string | null; isRobot: boolean; knownTargetId?: string | null }
type LinkScan = { interfaces: string[]; skipped: string[]; peers: LinkPeer[] }
type LinkPrepared = { target: Target; fingerprint?: string | null; changed: boolean }
type LinkLogin = { via: 'session' | 'key' | 'password'; keyInstalled: boolean }
type LinkDialogState = { peer: LinkPeer; username: string; password: string; askPassword: boolean; step: string; error: string; changed: boolean; running: boolean }
type HostInterface = { name: string; kind: string; mac?: string; ipv4: string[]; carrier: boolean; state: string; mtu?: number }
type HostInfo = { hostname: string; os: string; interfaces: HostInterface[] }
type DiscoveredHost = { address: string; interface: string; mac: string; port: number; portOpen: boolean; routeReady: boolean; source: string; confidence: string; arpReachable?: boolean | null; icmpReachable?: boolean | null; portChecked: boolean; ipv4?: string[]; ipv6?: string[] }
type DiscoveryOptions = { passiveArp: boolean; passiveDhcp: boolean; passiveIpv6: boolean; mdns: boolean; activeArp: boolean; icmp: boolean; tcp: boolean; ipv4LinkLocal: boolean; ipv6LinkLocal: boolean; arpSweep: boolean; arpSweepDeep: boolean }
type DiscoveryReport = { hosts: DiscoveredHost[]; skippedInterfaces: string[]; warnings: string[] }
type DhcpStatus = { interface: string; cidr: string; running: boolean; owned: boolean; message: string; id: string }
type OwnedNetworkAddress = { interface: string; cidr: string; peer: string; persistent: boolean }
type HostKeyStatus = { fingerprints: string[]; pinnedFingerprints: string[]; trusted: boolean; changed: boolean; observedMac?: string | null; otherDevice?: boolean }
type RemoteOverview = { hostname: string; uptime: string; load: string; memoryTotalKb?: number; memoryAvailableKb?: number; temperatureC?: number }
type Service = { name: string; description: string; active: string; subState: string; enabled: string; scope?: 'system' | 'user' }
type ServiceScope = 'system' | 'user'
type WifiNetwork = { inUse: boolean; ssid: string; signal: number; security: string }
type NetworkDevice = { device: string; kind: string; state: string; connection: string }
type RemoteNetwork = { supported: boolean; wifiEnabled: boolean; devices: NetworkDevice[]; wifiNetworks: WifiNetwork[]; note?: string }
type BluetoothDevice = { address: string; name: string; paired: boolean; connected: boolean; trusted: boolean }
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
  { id: 'logs', label: '诊断记录', icon: FileClock },
]
const pageInfo: Record<Page, { title: string; subtitle: string }> = {
  overview: { title: '设备总览', subtitle: '直连状态、机器人健康和常用入口。' },
  network: { title: '网络与 Wi-Fi', subtitle: '本机有线直连与机器人 Wi-Fi。' },
  services: { title: '系统服务', subtitle: '机器人 systemd 服务，启停前会确认。' },
  bluetooth: { title: '蓝牙设备', subtitle: '扫描、配对和连接机器人蓝牙设备。' },
  audio: { title: '音频设备', subtitle: '机器人的输入输出设备与音量。' },
  terminal: { title: '终端', subtitle: '连接到机器人的 SSH 终端。' },
  desktop: { title: '桌面显示', subtitle: '在本机查看并操作开发板桌面。' },
  logs: { title: '诊断记录', subtitle: '本次会话的操作记录，不含密码和终端输入。' },
}
const DANGEROUS = /(^|[^A-Za-z0-9_])(sudo|su|reboot|shutdown|poweroff|halt|rm|mkfs|dd|fdisk|parted|wipefs|systemctl\s+(stop|restart|disable|mask)|nmcli\s+(radio\s+wifi\s+off|connection\s+(down|delete))|ip\s+(addr|route|link)|iptables|nft|chmod\s+-R|chown\s+-R)(\s|$)/i
const now = () => new Date().toLocaleTimeString('zh-CN', { hour12: false })
const SUDO_MARK = '[需要sudo] '
const PASSWORD_MARK = '[需要密码] '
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
// Apple-style terminal palette: near-black #1d1d1f in both app themes so ANSI colours stay readable; Sky Link Blue cursor.
const terminalTheme = (_theme: 'dark' | 'light') => ({ background: '#1d1d1f', foreground: '#f5f5f7', cursor: '#2997ff', cursorAccent: '#1d1d1f', selectionBackground: '#2997ff55' })
const terminalWriterRef: { current: { sessionId: string; write: (data: string) => void; confirmDangerous: () => Promise<void>; cancelDangerous: () => Promise<void>; confirmPaste: () => Promise<void>; cancelPaste: () => Promise<void> } | null } = { current: null }
const activeTerminalRef = { current: '' }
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
  const [scanNic, setScanNic] = useState('')
  const [scanPort, setScanPort] = useState('22')
  const [discovered, setDiscovered] = useState<DiscoveredHost[]>([])
  const [discoveryReport, setDiscoveryReport] = useState<DiscoveryReport | null>(null)
  const defaultDiscoveryOptions: DiscoveryOptions = { passiveArp: true, passiveDhcp: true, passiveIpv6: true, mdns: true, activeArp: true, icmp: false, tcp: true, ipv4LinkLocal: true, ipv6LinkLocal: true, arpSweep: true, arpSweepDeep: true }
  const [discoveryOptions, setDiscoveryOptions] = useState<DiscoveryOptions>(() => {
    try { const saved = JSON.parse(localStorage.getItem('robolink-discovery-options') ?? '{}'); return Object.fromEntries(Object.entries(defaultDiscoveryOptions).map(([key, value]) => [key, typeof saved?.[key] === 'boolean' ? saved[key] : value])) as DiscoveryOptions } catch { return defaultDiscoveryOptions }
  })
  const [dhcpStatuses, setDhcpStatuses] = useState<DhcpStatus[] | null>(null)
  const [dhcpInterface, setDhcpInterface] = useState('')
  const [dhcpCidr, setDhcpCidr] = useState('192.168.77.1/24')
  const [ownedNetworkAddresses, setOwnedNetworkAddresses] = useState<OwnedNetworkAddress[]>([])
  const [addressDialog, setAddressDialog] = useState(false)
  const [addressDraft, setAddressDraft] = useState({ interface: '', peer: '', cidr: '', persistent: false })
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
  const [linkScan, setLinkScan] = useState<LinkScan | null>(null)
  const [linkScanning, setLinkScanning] = useState(false)
  const [linkDialog, setLinkDialog] = useState<LinkDialogState | null>(null)
  const [wizard, setWizard] = useState<Wizard | null>(null)
  const [tempDialog, setTempDialog] = useState<TempDialog | null>(null)
  const [dhcpDialog, setDhcpDialog] = useState<DhcpDialogState | null>(null)
  const dhcpConfirmRef = useRef<((cidr: string) => Promise<void>) | null>(null)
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
  const notify = (text: string) => {
    setToast(text)
    window.setTimeout(() => setToast(''), 3000)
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
        const [h, t, owned] = await Promise.all([invoke<HostInfo>('get_host_info'), invoke<Target[]>('list_targets'), invoke<OwnedNetworkAddress[]>('list_owned_network_addresses')])
        setHostInfo(h); setTargets(t)
        setOwnedNetworkAddresses(owned)
        const remembered = localStorage.getItem('robolink-selected-target') ?? ''
        const chosen = t.some(x => x.id === remembered) ? remembered : t[0]?.id ?? ''
        const firstWired = h.interfaces.find(i => i.kind === '有线以太网' && i.carrier)?.name ?? h.interfaces.find(i => i.kind === '有线以太网')?.name ?? ''
        setSelectedId(chosen); setLocalInterface(firstWired); setDhcpInterface(firstWired)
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

  useEffect(() => {
    localStorage.setItem('robolink-selected-target', selectedId)
  }, [selectedId])

  useEffect(() => { localStorage.setItem('robolink-discovery-options', JSON.stringify(discoveryOptions)) }, [discoveryOptions])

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

  useEffect(() => {
    let off: UnlistenFn | undefined
    void listen<{ targetId: string; step: number; status: StepStatus; text: string }>('link-wizard', event => {
      const { targetId, step, status, text } = event.payload
      setWizard(w => w && w.targetId === targetId ? { ...w, steps: w.steps.map((s, i) => i === step - 1 ? { status, text } : s) } : w)
    }).then(fn => { off = fn })
    return () => { off?.() }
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
    activeTerminalRef.current = ''; terminalWriterRef.current = null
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
      setTargets(latest); setSelectedId(saved.id); setTargetDialog(false); setKeyStatus(null)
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
      showConfirm(`${target.host} 现在没有回应`, '网线另一端没有设备在用这个地址，机器人可能换了 IP。\n\n要在网线上重新寻找它吗？大约 5 秒。', async () => { setConfirm(null); void findRobots(true) })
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
    if (!target) return
    if (sessionId && !terminalExited && activeTerminalRef.current === sessionId) { if (!quiet) setPage('terminal'); return }
    await closeActiveTerminal()
    await terminalEventsReadyRef.current
    openingTerminalRef.current = true
    const result = await withBusy(() => invoke<string>('open_ssh_terminal', { targetId: target.id }))
    openingTerminalRef.current = false
    if (result) { activeTerminalRef.current = result; terminalWriterRef.current = null; setSessionId(result); setTerminalExited(terminalExitQueue.delete(result)); if (!quiet) setPage('terminal'); log(`已打开到 ${target.name} 的 SSH 终端`, 'ok') }
  }
  const disconnectTerminal = async () => {
    terminalWriterRef.current?.write('\r\n[已断开 SSH 会话]\r\n')
    expectedDropRef.current = Date.now() + 8000
    await closeActiveTerminal()
    setSessionId(''); setTerminalExited(false); log('已关闭 SSH 终端；本机直连地址保留，可直接重新连接')
  }

  const reloadTargets = async () => { const latest = await invoke<Target[]>('list_targets'); setTargets(latest); return latest }
  const offerKeyLogin = (target: Target) => setConfirm({ title: '启用免密连接？', description: `RoboLink 会把自己的公钥加到 ${target.name} 的 ~/.ssh/authorized_keys。之后各页面不再依赖终端登录，断线或重启后也能自动连回来。\n\n私钥只保存在本机；随时可以在“设备总览”里关闭。`, run: async () => {
    await invoke<Target>('set_key_login', { targetId: target.id, enabled: true }); await reloadTargets()
    setConfirm(null); log(`已为 ${target.name} 启用免密连接`, 'ok'); notify('免密连接已启用')
  } })
  const toggleKeyLogin = () => {
    if (!selected) return
    if (!selected.keyLogin) { if (!readyRef.current) { notify('请先连接并登录一次，再启用免密连接'); return } offerKeyLogin(selected); return }
    setConfirm({ title: '关闭免密连接？', description: `将从 ${selected.name} 的 authorized_keys 里移除 RoboLink 的公钥（开发板不在线时只在本机关闭）。之后需要在终端里登录。`, run: async () => {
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
  const autoAddress = async (host: DiscoveredHost) => {
    const result = await invoke<AutoAddress>('auto_direct_address', { interface: host.interface, peer: host.address })
    setOwnedNetworkAddresses(result.owned)
    setDiscovered(items => items.map(item => item.interface === host.interface && item.address === host.address ? { ...item, routeReady: true } : item))
    log(result.existing ? `${result.interface} 已有到 ${result.peer} 的地址 ${result.cidr}` : result.hostRoute ? `${result.peer} 和本机其他网卡同网段，已只为它在 ${result.interface} 上加了主机路由（本机 ${result.cidr}），其他网络不受影响` : `已为 ${result.interface} 自动配置本机地址 ${result.cidr}`, 'ok')
    void invoke<HostInfo>('get_host_info').then(setHostInfo).catch(() => {})
    return result
  }
  // "配置本机 IP 后添加" on a candidate: pick the address automatically, fall back to the manual dialog.
  const prepareCandidate = async (host: DiscoveredHost) => {
    if (host.address.includes(':')) { openAddressDialog(host); return }
    setBusy(true); setError('')
    try {
      await autoAddress(host)
      if (!targets.some(t => t.host === host.address)) openNewTarget(host.address, Number(scanPort) || 22, 'sunrise', host.mac, host.interface)
      else notify('本机直连地址已配置，可以连接了')
    } catch (e) { setError(`${displayError(e)}（已打开手动配置）`); openAddressDialog(host) }
    finally { setBusy(false) }
  }
  // Starts direct DHCP on the cable, waits for the board to take an address, then looks again.
  const offerDirectDhcp = async (iface: string, title: string, why: string) => {
    let plan: DhcpPlan = { interface: iface, suggested: null, taken: [] }
    try { plan = await invoke<DhcpPlan>('dhcp_subnet_plan', { interface: iface, targetId: null, linkLocal: null, preferred: storedDhcpCidr() ?? dhcpCidr }) } catch { /* fall back to an empty list */ }
    dhcpConfirmRef.current = async cidr => {
      const statuses = await invoke<DhcpStatus[]>('start_direct_dhcp', { interface: iface, cidr })
      setDhcpStatuses(statuses); setDhcpCidr(cidr); setDhcpDialog(null); log(`已启动直连 DHCP：${iface} · ${cidr}`, 'warn')
      setBusy(true); setProgress('已启动直连 DHCP，等待开发板拿到地址…')
      window.setTimeout(() => { void quickConnect(true) }, 9000)
    }
    setDhcpDialog({ mode: 'quick', interface: iface, cidr: plan.suggested ?? dhcpCidr, taken: plan.taken, note: `${title}：${why}`, error: '', running: false })
  }
  // Robot discovery over IPv6 link-local: ping ff02::1 on every cabled wired port, name the peers
  // via mDNS, check for sshd. No IPv4, no root needed.
  const findRobots = async (auto = false) => {
    if (linkScanning) return
    setLinkScanning(true); setError('')
    if (auto) setProgress('正在网线上寻找机器人，大约 5 秒…')
    try {
      const scan = await invoke<LinkScan>('find_link_peers')
      setLinkScan(scan)
      const robots = scan.peers.filter(p => p.isRobot)
      log(`在 ${scan.interfaces.join('、') || '0 个网口'} 上发现 ${scan.peers.length} 个设备，其中机器人 ${robots.length} 台`, scan.peers.length ? 'ok' : 'info')
      if (!auto) return
      if (!scan.interfaces.length) { setError(scan.skipped.length ? `没有可用于直连的网口：${scan.skipped.join('；')}` : '没有检测到插好网线的有线网口。请检查网线两端和机器人电源。'); return }
      const choices = robots.length ? robots : scan.peers.filter(p => p.sshOpen)
      if (choices.length === 1) openLinkDialog(choices[0])
      else if (!choices.length) setError('网线上没有发现机器人。请确认机器人已开机、网口指示灯亮；如果还是不行，可以在「网络与 Wi‑Fi」页展开「IPv4 扫描」。')
      else { navPage('network'); notify(`发现 ${choices.length} 台设备，请选择要连接的机器人`) }
    } catch (e) { setError(displayError(e)) }
    finally { setLinkScanning(false); if (auto) setProgress('') }
  }
  const openLinkDialog = (peer: LinkPeer) => {
    const known = targets.find(t => t.id === peer.knownTargetId)
    const username = known?.username ?? localStorage.getItem('robolink-last-user') ?? 'hoson'
    setLinkDialog({ peer, username, password: '', askPassword: !known?.keyLogin, step: '', error: '', changed: false, running: false })
  }
  const runLinkConnect = async (clearOldKey = false) => {
    const dialog = linkDialog
    if (!dialog || dialog.running) return
    const { peer } = dialog
    const update = (patch: Partial<LinkDialogState>) => setLinkDialog(d => d ? { ...d, ...patch } : d)
    update({ running: true, error: '', step: '读取主机密钥…' })
    try {
      if (clearOldKey && peer.knownTargetId) await invoke('forget_host_key', { targetId: peer.knownTargetId })
      const prepared = await invoke<LinkPrepared>('link_prepare', { interface: peer.interface, linkLocal: peer.linkLocal, mac: peer.mac ?? null, hostname: peer.hostname ?? null, username: dialog.username })
      if (prepared.changed) { update({ running: false, step: '', changed: true, error: '这台机器人的 SSH 主机密钥和之前记录的不一样（可能重装了系统）。确认是同一台机器人后，可以清除旧记录再连接。' }); return }
      const target = prepared.target
      update({ step: '登录机器人…' })
      let login: LinkLogin
      try { login = await invoke<LinkLogin>('link_login', { targetId: target.id, password: dialog.password || null }) }
      catch (e) {
        const text = rawError(e)
        if (text.startsWith(PASSWORD_MARK)) { update({ running: false, step: '', askPassword: true, error: text.slice(PASSWORD_MARK.length) }); return }
        throw e
      }
      localStorage.setItem('robolink-last-user', dialog.username)
      if (login.via === 'password') log(login.keyInstalled ? `已用密码登录 ${target.name}，并装好免密密钥` : `已用密码登录 ${target.name}，但免密密钥没装上`, login.keyInstalled ? 'ok' : 'warn')
      setLinkDialog(null)
      await reloadTargets()
      navPage('network')
      void runWizard(target, peer)
    } catch (e) { update({ running: false, step: '', error: displayError(e) }) }
  }
  // 「获取机器人 IPv4」: steps 1–6 after the link-local login. Each backend call also reports its
  // step through the `link-wizard` event; the results decide which branch runs next.
  const setStep = (targetId: string, n: number, status: StepStatus, text: string) =>
    setWizard(w => w && w.targetId === targetId ? { ...w, steps: w.steps.map((s, i) => i === n - 1 ? { status, text } : s) } : w)
  const patchWizard = (targetId: string, patch: Partial<Wizard>) => setWizard(w => w && w.targetId === targetId ? { ...w, ...patch } : w)
  const failWizard = (targetId: string, step: number, text: string) => { setStep(targetId, step, 'fail', text); patchWizard(targetId, { state: 'failed' }); log(`获取机器人 IPv4 未完成：${text}`, 'warn') }
  const runWizard = async (target: Target, peer: LinkPeer) => {
    const id = target.id
    setWizard({ targetId: id, name: target.hostname ?? target.name, peer, steps: WIZARD_TITLES.map(() => ({ status: 'pending', text: '' })), state: 'running', avoid: [] })
    let step = 1
    try {
      const probe = await invoke<ProbeResult>('link_ipv4_probe', { targetId: id, linkLocal: peer.linkLocal })
      step = 3
      setStep(id, 1, 'done', `网线接在机器人的 ${probe.port.device ?? '网卡'}`); setStep(id, 2, 'done', probe.reason)
      patchWizard(id, { robotDevice: probe.port.device, avoid: probe.avoid })
      if (probe.plan === 'existing') {
        for (const n of [3, 4, 5]) setStep(id, n, 'skip', '已有 IPv4，不需要')
        await finishIpv4(id, probe.port.cidrs[0], 'existing', probe.avoid, probe.port.device, peer)
        return
      }
      if (probe.plan === 'dhcp') {
        const plan = await invoke<DhcpPlan>('dhcp_subnet_plan', { interface: peer.interface, targetId: id, linkLocal: peer.linkLocal, preferred: storedDhcpCidr() })
        setStep(id, 3, 'running', '等待确认直连 DHCP 网段…')
        dhcpConfirmRef.current = async cidr => {
          const dhcp = await invoke<DhcpOutcome>('link_ipv4_dhcp', { targetId: id, linkLocal: peer.linkLocal, cidr })
          setDhcpDialog(null)
          if (dhcp.cidr) {
            setStep(id, 3, 'done', `机器人通过 DHCP 拿到 ${dhcp.cidr}`)
            for (const n of [4, 5]) setStep(id, n, 'skip', '已通过 DHCP 拿到地址')
            await finishIpv4(id, dhcp.cidr, 'dhcp', probe.avoid, probe.port.device, peer)
            return
          }
          setStep(id, 3, 'fail', dhcp.reason ?? '机器人没有领取地址')
          await proposeTemp(id, peer)
        }
        setDhcpDialog({ mode: 'wizard', interface: peer.interface, cidr: plan.suggested ?? '', taken: plan.taken, note: probe.reason, error: '', running: false, targetId: id })
        return
      }
      setStep(id, 3, 'skip', '这个网口不是自动获取，跳过直连 DHCP')
      step = 4
      await proposeTemp(id, peer)
    } catch (e) { failWizard(id, step, displayError(e)) }
  }
  const proposeTemp = async (id: string, peer: LinkPeer) => {
    try {
      const proposal = await invoke<TempProposal>('link_ipv4_propose', { targetId: id, linkLocal: peer.linkLocal })
      setStep(id, 4, 'running', `等待确认：在 ${proposal.hostname} 的 ${proposal.device} 上临时添加 ${proposal.cidr}`)
      setTempDialog({ mode: 'add', targetId: id, proposal, cidr: proposal.cidr, device: proposal.device, hostname: proposal.hostname, password: '', running: false, error: '' })
    } catch (e) { failWizard(id, 4, displayError(e)) }
  }
  const storedDhcpCidr = () => { try { return localStorage.getItem('robolink-dhcp-cidr') } catch { return null } }
  const confirmDhcp = async () => {
    const d = dhcpDialog; const run = dhcpConfirmRef.current
    if (!d || d.running || !run) return
    const problem = dhcpCidrProblem(d.cidr, d.taken, d.interface)
    if (problem) { setDhcpDialog({ ...d, error: problem }); return }
    setDhcpDialog({ ...d, running: true, error: '' })
    try { localStorage.setItem('robolink-dhcp-cidr', d.cidr.trim()) } catch { /* not persisted */ }
    try { await run(d.cidr.trim()) }
    catch (e) {
      if (d.mode === 'wizard' && d.targetId) { setDhcpDialog(null); failWizard(d.targetId, 3, displayError(e)) }
      else setDhcpDialog(cur => cur ? { ...cur, running: false, error: displayError(e) } : cur)
    }
  }
  const cancelDhcp = () => {
    const d = dhcpDialog; if (!d || d.running) return
    setDhcpDialog(null); dhcpConfirmRef.current = null
    if (d.mode === 'wizard' && d.targetId) {
      const w = wizard
      setStep(d.targetId, 3, 'skip', '没有使用直连 DHCP')
      if (w) void proposeTemp(d.targetId, w.peer)
    }
  }
  const finishIpv4 = async (id: string, cidr: string, source: LinkRecord['source'], avoid: string[], robotDevice: string | null | undefined, peer: LinkPeer) => {
    const [address, bits] = cidr.split('/')
    setStep(id, 6, 'running', `为本机 ${peer.interface} 准备 ${address} 同网段地址（可能请求一次系统授权）…`)
    try {
      const added = await invoke<AutoAddress>('auto_direct_address', { interface: peer.interface, peer: address, prefix: Number(bits), avoid })
      setOwnedNetworkAddresses(added.owned)
      if (!added.existing) log(`已为 ${peer.interface} 添加 ${added.cidr}`, 'ok')
    } catch (e) { failWizard(id, 6, `本机没加上 ${address} 同网段地址：${displayError(e)}`); return }
    setStep(id, 6, 'running', `用 ssh ${address} 验证…`)
    try {
      const finished = await invoke<{ target: Target; viaIpv4: boolean; reason?: string | null }>('link_finish', { targetId: id, ipv4: cidr, source, robotDevice: robotDevice ?? null, linkLocal: peer.linkLocal })
      if (!finished.viaIpv4) { failWizard(id, 6, finished.reason ?? `经 ${address} 连不上`); return }
      const how = source === 'existing' ? '机器人已有' : source === 'dhcp' ? '直连 DHCP 分配' : '临时添加，机器人重启后失效'
      setStep(id, 6, 'done', `已用 ${address} 连上（${how}），下次直接用这个地址`)
      patchWizard(id, { state: 'done', result: address })
      await reloadTargets(); await selectTarget(id); setPage('network')
      void invoke<HostInfo>('get_host_info').then(setHostInfo).catch(() => {})
      log(`已连接 ${finished.target.name}（${address}，${how}）`, 'ok'); notify(`已连接 ${finished.target.name}（${address}）`)
    } catch (e) { failWizard(id, 6, displayError(e)) }
  }
  const confirmTemp = async () => {
    const d = tempDialog; if (!d || d.running) return
    setTempDialog({ ...d, running: true, error: '' })
    if (d.mode === 'undo') {
      try {
        await invoke<Target>('link_ipv4_temp_remove', { targetId: d.targetId, sudoPassword: d.password })
        setTempDialog(null); await reloadTargets(); await selectTarget(d.targetId); setPage('network')
        log(`已撤销 ${d.hostname} 上的临时地址 ${d.cidr}，改用 IPv6 链路本地地址`, 'ok')
        if (wizard?.targetId === d.targetId) { setStep(d.targetId, 4, 'skip', `已撤销 ${d.cidr}`); setStep(d.targetId, 6, 'skip', '已改用 IPv6 链路本地地址'); patchWizard(d.targetId, { result: undefined }) }
      } catch (e) { setTempDialog({ ...d, running: false, password: '', error: displayError(e) }) }
      return
    }
    const w = wizard
    try {
      const cidr = await invoke<string>('link_ipv4_temp_add', { targetId: d.targetId, linkLocal: w?.peer.linkLocal, device: d.device, cidr: d.cidr, sudoPassword: d.password })
      setTempDialog(null)
      setStep(d.targetId, 4, 'done', `已在 ${d.device} 上临时添加 ${cidr}（机器人重启后失效）`)
      setStep(d.targetId, 5, 'skip', '已拿到 IPv4')
      if (w) await finishIpv4(d.targetId, cidr, 'temporary', w.avoid, d.device, w.peer)
    } catch (e) {
      const text = rawError(e)
      if (text.startsWith(SUDO_MARK)) { setTempDialog({ ...d, running: false, password: '', error: text.slice(SUDO_MARK.length) }); return }
      setTempDialog(null); failWizard(d.targetId, 4, displayError(e))
    }
  }
  const cancelTemp = () => {
    const d = tempDialog; if (!d || d.running) return
    setTempDialog(null)
    if (d.mode === 'add') failWizard(d.targetId, 4, '已取消，没有改动机器人')
  }
  const useIpv6 = async () => {
    const w = wizard; if (!w) return
    patchWizard(w.targetId, { state: 'running' })
    setStep(w.targetId, 5, 'running', '改用 IPv6 链路本地地址…')
    try {
      const result = await invoke<Ipv6Fallback>('link_use_ipv6', { targetId: w.targetId, linkLocal: w.peer.linkLocal })
      setStep(w.targetId, 5, 'done', result.alias ? `改用 IPv6 链路本地地址，脚本里可以直接写 ssh ${result.alias}` : '改用 IPv6 链路本地地址')
      setStep(w.targetId, 6, 'skip', '没有 IPv4，用 IPv6 链路本地地址连接')
      patchWizard(w.targetId, { state: 'done', ipv6: result, result: undefined })
      await reloadTargets(); await selectTarget(w.targetId); setPage('network')
      log(`已连接 ${w.name}（IPv6 链路本地地址${result.alias ? `，~/.ssh/config 别名 ${result.alias}` : ''}）`, 'ok'); notify(`已连接 ${w.name}（IPv6）`)
    } catch (e) { failWizard(w.targetId, 5, displayError(e)) }
  }
  const retryWizard = async () => {
    const w = wizard; if (!w) return
    const target = (await reloadTargets()).find(t => t.id === w.targetId)
    if (target) void runWizard(target, w.peer)
  }
  const openUndoTemp = (target: Target) => {
    const link = target.link; if (!link?.tempCidr) return
    setTempDialog({ mode: 'undo', targetId: target.id, cidr: link.tempCidr, device: link.robotDevice ?? '', hostname: target.hostname ?? target.name, password: '', running: false, error: '' })
  }
  // One-click direct link: find the board, give this PC a matching address, then connect.
  const quickConnect = async (retry = false) => {
    setBusy(true); setError('')
    try {
      setProgress('检查网线…')
      const info = await invoke<HostInfo>('get_host_info'); setHostInfo(info)
      const wired = info.interfaces.filter(i => i.kind === '有线以太网' && i.carrier)
      if (!wired.length) throw new Error('没有检测到插好的网线。请检查网线两端和开发板电源后再试。')
      setProgress('正在寻找开发板，大约 10 秒（会请求一次系统授权）…')
      const port = selected?.port ?? 22
      const report = await invoke<DiscoveryReport>('discover_direct_devices', { port, interfaces: [], options: defaultDiscoveryOptions })
      setDiscoveryReport(report); setDiscovered(report.hosts)
      const ipv4 = report.hosts.filter(h => !h.address.includes(':'))
      const hosts = ipv4.filter(h => !onlyRequested(h))
      const requesting = ipv4.filter(onlyRequested)
      const moves = await invoke<TargetMove[]>('sync_targets_with_discovery', { seen: hosts.filter(h => h.mac).map(h => ({ address: h.address, mac: h.mac, interface: h.interface })) })
      for (const m of moves) log(`${m.name} 的地址从 ${m.oldHost} 变为 ${m.newHost}，已按 MAC 自动更新`, 'ok')
      const latest = await reloadTargets()
      const known = (h: DiscoveredHost) => latest.find(t => t.host === h.address)
      const pairs = hosts.map(h => ({ host: h, target: known(h) })).filter(p => p.target) as { host: DiscoveredHost; target: Target }[]
      const pick = pairs.find(p => p.target.id === selectedId) ?? (pairs.length === 1 ? pairs[0] : undefined)
      if (!pick && !hosts.length) {
        const asking = requesting[0]
        if (asking) log(`开发板（MAC ${asking.mac}）在请求地址 ${asking.address}，但还没有拿到`, 'warn')
        if (retry) throw new Error(asking ? `开发板仍在请求地址 ${asking.address}，还没有拿到新地址。请把网线拔下再插上，让它重新申请地址，然后再点一键直连。` : '仍然没有发现开发板。请确认开发板已开机、网线指示灯亮；也可以到“网络与 Wi-Fi”页手动添加它的 IP。')
        const iface = asking?.interface ?? wired[0].name
        if (asking) void offerDirectDhcp(iface, '开发板还没有 IP 地址', `开发板（MAC ${asking.mac}）正在请求 ${asking.address}，这多半是它在别的网络里用过的地址。网线这头没有 DHCP 服务回应它，所以它现在没有可连接的地址。`)
        else void offerDirectDhcp(iface, '没有发现开发板', '10 秒内没有设备应答。如果开发板是自动获取地址（DHCP），需要有人给它分配地址。')
        return
      }
      if (!pick && (pairs.length > 1 || hosts.length > 1)) { navPage('network'); notify(`发现 ${hosts.length} 台设备，请在列表里选择`); return }
      const host = pick?.host ?? hosts[0]
      if (!host.routeReady) { setProgress('正在为本机网口选择不冲突的地址…'); await autoAddress(host) }
      if (pick) {
        setProgress(`正在连接 ${pick.target.name}…`)
        if (pick.target.id !== selectedId) await selectTarget(pick.target.id)
        await connectTarget(pick.target)
      } else {
        openNewTarget(host.address, port, 'sunrise', host.mac, host.interface)
        connectAfterSaveRef.current = true
        notify(`找到开发板 ${host.address}，确认用户名后即可连接`)
      }
    } catch (e) { setError(displayError(e)) }
    finally { setBusy(false); setProgress('') }
  }
  const scanInterface = async () => {
    const requestedPort = Number(scanPort)
    if (discoveryOptions.tcp && (!Number.isInteger(requestedPort) || requestedPort < 1 || requestedPort > 65535)) { setError('TCP 探测端口必须是 1–65535 的整数'); return }
    const port = Number.isInteger(requestedPort) && requestedPort >= 1 && requestedPort <= 65535 ? requestedPort : 22
    const hasSource = discoveryOptions.arpSweep || discoveryOptions.passiveArp || discoveryOptions.passiveDhcp || discoveryOptions.passiveIpv6 || discoveryOptions.mdns || discoveryOptions.ipv4LinkLocal || discoveryOptions.ipv6LinkLocal
    if (!hasSource) { setError('至少选择一种发现来源：主动 ARP 扫描、被动监听或 IPv4/IPv6 Link-Local'); return }
    setDiscovered([]); setDiscoveryReport(null)
    const found = await withBusy(() => invoke<DiscoveryReport>('discover_direct_devices', { port, interfaces: scanNic ? [scanNic] : [], options: discoveryOptions }))
    if (found) {
      setDiscoveryReport(found); setDiscovered(found.hosts)
      const portCount = found.hosts.filter(host => host.portChecked && host.portOpen).length
      const links = [...new Set(found.hosts.map(host => host.interface))]
      log(`在 ${links.length} 张网卡发现 ${found.hosts.length} 个地址候选，TCP/${port} 已确认 ${portCount} 个`, found.hosts.length ? 'ok' : 'info')
      if (!found.hosts.length) notify('未发现候选；请确认开发板已开机、网线两端指示灯亮，或展开发现策略开启深度扫描')
    }
  }
  const openAddressDialog = (host: DiscoveredHost) => {
    if (host.address.includes(':')) { notify('IPv6 候选可直接添加为 SSH 主机；此界面不配置本机 IPv6 地址'); return }
    const parts = host.address.split('.')
    const last = parts[3] === '1' ? '2' : '1'
    const defaultAddress = host.address.startsWith('169.254.') ? `169.254.${parts[2]}.${last}/16` : `${parts.slice(0, 3).join('.')}.${last}/24`
    setAddressDraft({ interface: host.interface, peer: host.address, cidr: defaultAddress, persistent: false })
    setAddressDialog(true)
  }
  const addTemporaryAddress = async (event: FormEvent) => {
    event.preventDefault()
    const updated = await withBusy(() => invoke<OwnedNetworkAddress[]>('add_temporary_network_address', addressDraft))
    if (updated) {
      setOwnedNetworkAddresses(updated); setAddressDialog(false)
      log(`已为 ${addressDraft.interface} 配置临时地址 ${addressDraft.cidr}${addressDraft.persistent ? '（保持）' : '（保留到手动清理）'}`, 'ok')
      setDiscovered(items => items.map(host => host.interface === addressDraft.interface && host.address === addressDraft.peer ? { ...host, routeReady: true } : host))
      refreshNow()
      if (targets.some(t => t.host === addressDraft.peer)) notify('本机直连地址已配置；现在可以核验 SSH 指纹并连接')
      else { notify('本机直连地址已配置；请确认 SSH 用户名后保存目标'); openNewTarget(addressDraft.peer, Number(scanPort) || 22) }
    }
  }
  const removeOwnedAddress = async (entry: OwnedNetworkAddress) => {
    const updated = await withBusy(() => invoke<OwnedNetworkAddress[]>('remove_owned_network_address', { interface: entry.interface, cidr: entry.cidr }))
    if (updated) { setOwnedNetworkAddresses(updated); log(`已清理 RoboLink 地址 ${entry.cidr} · ${entry.interface}`, 'warn') }
  }
  const cleanupOwnedAddresses = async () => {
    const updated = await withBusy(() => invoke<OwnedNetworkAddress[]>('cleanup_owned_network_addresses'))
    if (updated) { setOwnedNetworkAddresses(updated); log('已清理所有 RoboLink 记录的本机临时地址', 'warn') }
  }
  const queryDhcpStatus = async () => {
    const status = await withBusy(() => invoke<DhcpStatus[]>('get_dhcp_status'))
    if (status) { setDhcpStatuses(status); log(`已查询直连 DHCP 服务状态：${status.length} 项`) }
  }
  const startDhcpServer = () => {
    const address = dhcpCidr.split('/')[0]
    const octets = address.split('.').map(Number)
    const privateAddress = octets.length === 4 && octets.every(n => Number.isInteger(n) && n >= 0 && n <= 255) && (octets[0] === 10 || (octets[0] === 192 && octets[1] === 168) || (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31))
    if (!dhcpInterface) { setError('请选择要直连机器人的有线网卡'); return }
    if (!privateAddress || !/^\d{1,3}(?:\.\d{1,3}){3}\/24$/.test(dhcpCidr) || octets[3] === 0 || octets[3] === 255 || (octets[3] >= 10 && octets[3] <= 200)) { setError('请输入私网 IPv4 /24，且本机地址不能落在 DHCP 地址池 .10–.200 内，例如 192.168.77.1/24'); return }
    showConfirm('启动直连 DHCP 服务？', `仅在 ${dhcpInterface} 上为直连机器人提供 DHCP。本机地址 ${dhcpCidr}，地址池 ${octets.slice(0, 3).join('.')}.10–.200。不会提供网关或 DNS，也不会共享上网；可能影响此网口已有的以太网 DHCP 设备。请确认这是专用于直连机器人的接口。`, async () => {
      const statuses = await invoke<DhcpStatus[]>('start_direct_dhcp', { interface: dhcpInterface, cidr: dhcpCidr })
      setDhcpStatuses(statuses); setConfirm(null); log(`已启动直连 DHCP：${dhcpInterface} · ${dhcpCidr}`, 'warn')
    }, true)
  }
  const stopDhcpServer = (entry: DhcpStatus) => showConfirm(`停止 ${entry.interface} 上的 DHCP？`, `停止 ${entry.id || entry.interface}（${entry.cidr}）。仅停止本应用登记的 DHCP 并移除其附加的本机地址；当前有线 SSH 可能中断。不会终止系统原有 DHCP 或删除用户原配置。`, async () => {
    const status = await invoke<DhcpStatus[]>('stop_direct_dhcp', { interface: entry.interface })
    setDhcpStatuses(status); setConfirm(null); log(`已请求停止 ${entry.interface} 上的直连 DHCP`, 'warn')
  }, true)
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
    if (action === 'pair') {
      showConfirm(`配对 ${device.name}？`, `将在机器人 ${selected.name} 上请求与 ${device.address} 配对。若 BlueZ 要求 PIN 或确认，交互会显示在 SSH 终端。`, async () => {
        await closeActiveTerminal()
        await terminalEventsReadyRef.current; openingTerminalRef.current = true
        let result: string | null
        try { result = await invoke<string | null>('bluetooth_action', { targetId: selected.id, address: device.address, action }) } finally { openingTerminalRef.current = false }
        setConfirm(null); if (result) { activeTerminalRef.current = result; terminalWriterRef.current = null; setSessionId(result); setTerminalExited(terminalExitQueue.delete(result)); setPage('terminal') } log(`请求蓝牙配对 ${device.name}`, 'warn')
      }, true); return
    }
    if (!(await requireSession())) return
    await withBusy(async () => {
      await runPrivileged(`蓝牙 ${action} ${device.name}`, sudoPassword => invoke('bluetooth_action', { targetId: selected.id, address: device.address, action, sudoPassword }))
      log(`蓝牙设备 ${device.name}：${action}`); setRefreshCount(n => n + 1)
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
  const wiredInterfaces = hostInfo?.interfaces.filter(i => i.kind === '有线以太网') ?? []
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
        <div className="page-view" hidden={page !== 'overview'}>{visitedPages.has('overview') && <OverviewPage hostInfo={hostInfo} target={selected} trusted={pinned} connected={sshReady} remote={remoteOverview} services={services} onAdd={() => openNewTarget()} onConnect={() => { void connectTarget() }} onPage={navPage} onQuick={() => { void findRobots(true) }} onKeyLogin={toggleKeyLogin} onPower={powerAction} busy={busy}/>}</div>
        <div className="page-view" hidden={page !== 'network'}>{visitedPages.has('network') && <NetworkPage hostInfo={hostInfo} interfaces={wiredInterfaces} selectedInterface={localInterface} setSelectedInterface={setLocalInterface} scanNic={scanNic} setScanNic={name => { setScanNic(name); setDiscovered([]) }} scanPort={scanPort} setScanPort={setScanPort} options={discoveryOptions} setOptions={setDiscoveryOptions} report={discoveryReport} discovered={discovered} ownedAddresses={ownedNetworkAddresses} onScan={scanInterface} onQuick={() => { void quickConnect() }} linkScan={linkScan} linkScanning={linkScanning} onFindRobots={() => { void findRobots() }} onLinkConnect={openLinkDialog} targets={targets} wizard={wizard} onRetryWizard={() => { void retryWizard() }} onUseIpv6={() => { void useIpv6() }} onCloseWizard={() => setWizard(null)} tempTarget={selected?.link?.tempCidr ? selected : null} onUndoTemp={openUndoTemp} onAddAddress={host => { void prepareCandidate(host) }} onDhcpFor={host => offerDirectDhcp(host.interface, '开发板还没有 IP 地址', `开发板（MAC ${host.mac}）正在请求 ${host.address}，但网线这头没有 DHCP 服务回应它，所以它现在没有可连接的地址。`)} onRemoveAddress={removeOwnedAddress} onCleanupAddresses={cleanupOwnedAddresses} dhcpStatuses={dhcpStatuses} dhcpInterface={dhcpInterface} setDhcpInterface={setDhcpInterface} dhcpCidr={dhcpCidr} setDhcpCidr={setDhcpCidr} onQueryDhcp={queryDhcpStatus} onStartDhcp={startDhcpServer} onStopDhcp={stopDhcpServer} network={remoteNetwork} wifi={wifiNetworks} onScanWifi={scanWifi} onToggleWifi={toggleWifiRadio} onConnectWifi={connectWifi} onAddHost={(host, port) => { const found = discovered.find(d => d.address === host); openNewTarget(host, port, 'sunrise', found?.mac ?? '', found?.interface ?? '') }} busy={busy} wifiScanning={scanning === 'wifi'}/>}</div>
        <div className="page-view" hidden={page !== 'services'}>{visitedPages.has('services') && <ServicesPage services={visibleServices} query={serviceQuery} setQuery={setServiceQuery} onAction={doServiceAction} busy={busy} scope={serviceScope} setScope={scope => { setServices([]); setServiceScope(scope) }} loading={pageLoading}/>}</div>
        <div className="page-view" hidden={page !== 'bluetooth'}>{visitedPages.has('bluetooth') && <BluetoothPage snapshot={bluetooth} onScan={scanBluetooth} onTogglePower={toggleBluetoothPower} onAction={bluetoothAction} busy={busy} scanning={scanning === 'bluetooth'}/>}</div>
        <div className="page-view" hidden={page !== 'audio'}>{visitedPages.has('audio') && <AudioPage snapshot={audio} sourceVolume={sourceVolume} sinkVolume={sinkVolume} setSourceVolume={setSourceVolume} setSinkVolume={setSinkVolume} onDefault={setDefaultAudio} onVolume={commitAudioVolume} onTest={playTestAudio} busy={busy}/>}</div>
        <div className="page-view" hidden={page !== 'desktop'}>{visitedPages.has('desktop') && <DesktopPage target={selected} sshReady={sshReady} active={page === 'desktop'} runPrivileged={runPrivileged} sudoPassword={() => sudoPasswordRef.current} onLog={log} onGoTerminal={() => navPage('terminal')}/>}</div>
        <div className="page-view" hidden={page !== 'terminal'}>{visitedPages.has('terminal') && <TerminalPage key={sessionId} sessionId={sessionId} exited={terminalExited} sshReady={sshReady} target={selected} theme={theme} onConnect={() => { void connectTarget() }} onDisconnect={disconnectTerminal} onRisk={setDangerLine} onPaste={setPastePreview} onError={setError}/>}</div>
        <div className="page-view" hidden={page !== 'logs'}>{visitedPages.has('logs') && <LogsPage logs={logs} onDiagnose={() => { void collectDiagnostics() }} canDiagnose={!!selected && sshReady && !busy} onClear={() => setConfirm({ title: '清空本地诊断记录？', description: '只删除 RoboLink 本机界面中的操作记录，不会影响机器人。', run: async () => { setLogs([]); setConfirm(null) } })}/>}</div>
        <footer className="footer-note"><ShieldCheck size={14}/>本机地址仅按需临时添加 · SSH 使用独立 known_hosts · RoboLink v0.8.5 <span>·</span><span>{hostInfo?.os ?? 'Linux'}</span></footer>
      </div>
    </main>
    {targetDialog && <TargetDialog value={targetDraft} setValue={setTargetDraft} onClose={() => setTargetDialog(false)} onSubmit={saveTarget} busy={busy}/>}
    {addressDialog && <div className="modal-backdrop"><form className="modal-card" onSubmit={addTemporaryAddress}><div className="modal-title"><div><div className="section-kicker">LOCAL DIRECT LINK · SYSTEM AUTHORIZATION</div><h2>临时配置开发机网口 IPv4</h2></div><button type="button" className="icon-button" onClick={() => setAddressDialog(false)} aria-label="关闭"><X size={18}/></button></div><p className="modal-intro">网口 <strong>{addressDraft.interface}</strong> 对应的候选设备是 <strong>{addressDraft.peer}</strong>。网络报文通常无法给出真实子网掩码；普通地址默认 <code>/24</code>，IPv4 Link-local 默认 <code>/16</code>，请按机器人说明核对。</p><label>开发机临时地址/CIDR<input required value={addressDraft.cidr} onChange={event => setAddressDraft({ ...addressDraft, cidr: event.target.value })} placeholder="例如 192.168.127.1/24" autoComplete="off"/></label><p className="small-muted">地址保留到你在“RoboLink 添加的地址”里手动清理（或电脑重启）为止；断线、断开 SSH、关闭 RoboLink 都不会删除，方便直接重连。</p><div className="subtle-callout"><ShieldCheck size={15}/><span>继续后会显示系统授权窗口。RoboLink 会先检查地址冲突和重叠路由，再只给这张有线网卡增加一个 IPv4 地址；不会改默认路由、DNS、Wi-Fi 或机器人网络设置。</span></div><div className="modal-actions"><button type="button" className="button button-subtle" onClick={() => setAddressDialog(false)}>取消</button><button className="button button-primary" type="submit" disabled={busy}>{busy ? <LoaderCircle className="spin-icon" size={15}/> : <Check size={15}/>}确认并临时添加</button></div></form></div>}
    {keyDialog && selected && keyStatus && <HostKeyDialog target={selected} status={keyStatus} fingerprint={selectedFingerprint} setFingerprint={setSelectedFingerprint} checked={trustChecked} setChecked={setTrustChecked} onTrust={trustAndConnect} onClear={clearChangedPin} onClose={() => setKeyDialog(false)} busy={busy}/>}
    {wifiDialog && <div className="modal-backdrop"><form className="modal-card" onSubmit={submitWifiConnect}><div className="modal-title"><div><div className="section-kicker">ROBOT WI-FI · NETWORKMANAGER</div><h2>连接 {wifiDialog.network.ssid}</h2></div><button type="button" className="icon-button" onClick={() => setWifiDialog(null)} aria-label="关闭"><X size={18}/></button></div><p className="modal-intro">在机器人上执行 nmcli 连接，不切换到终端。直连网线的 SSH 走有线网段，连接 Wi-Fi 不会改变它；除非新 Wi-Fi 恰好与直连网线使用同一网段。</p>{wifiDialog.network.security ? <label className="form-field"><span>Wi-Fi 密码（{wifiDialog.network.security}）</span><input type="password" autoFocus value={wifiDialog.password} onChange={e => setWifiDialog({ ...wifiDialog, password: e.target.value })} placeholder="已保存过的网络可留空"/></label> : <p className="small-muted">开放网络，无需密码。</p>}<p className="small-muted">密码只通过 SSH 传给机器人上的 nmcli，RoboLink 不保存。若 NetworkManager 需要管理员权限，会再请你输入 sudo 密码。</p><div className="modal-actions"><button type="button" className="button button-subtle" onClick={() => setWifiDialog(null)}>取消</button><button className="button button-primary" disabled={busy}>{busy ? <LoaderCircle className="spin-icon" size={15}/> : <Wifi size={15}/>}连接</button></div></form></div>}
    {confirm && <ConfirmDialog confirm={confirm} busy={busy} onCancel={() => setConfirm(null)} onConfirm={async () => { setBusy(true); setError(''); try { await confirm.run() } catch (e) { setError(displayError(e)); setConfirm(null) } finally { setBusy(false) } }}/>}
    {sudoPrompt && <SudoDialog prompt={sudoPrompt} target={selected} onDone={password => { const p = sudoPrompt; setSudoPrompt(null); p.resolve(password) }}/>}
    {dangerLine && <ConfirmDialog confirm={{ title: '高风险终端命令', description: `目标：${selected?.username}@${selected?.host}\n命令：${dangerLine}\n\n此命令可能改变网络、服务或磁盘。确认后才会将回车发送到远端 Shell。`, danger: true, run: async () => { await terminalWriterRef.current?.confirmDangerous(); setDangerLine('') } }} onCancel={async () => { await terminalWriterRef.current?.cancelDangerous(); setDangerLine('') }} onConfirm={async () => { await terminalWriterRef.current?.confirmDangerous(); setDangerLine('') }}/>}
    {pastePreview && <ConfirmDialog confirm={{ title: '确认粘贴多行命令？', description: `目标：${selected?.username}@${selected?.host}\n\n${pastePreview.slice(0, 1600)}${pastePreview.length > 1600 ? '\n…（预览已截断）' : ''}\n\n粘贴内容可能包含多个会执行的命令。请先检查目标和每一行。`, danger: true, run: async () => { await terminalWriterRef.current?.confirmPaste(); setPastePreview('') } }} onCancel={async () => { await terminalWriterRef.current?.cancelPaste(); setPastePreview('') }} onConfirm={async () => { await terminalWriterRef.current?.confirmPaste(); setPastePreview('') }}/>}
    {dhcpDialog && <DhcpSubnetDialog dialog={dhcpDialog} setDialog={setDhcpDialog} onConfirm={() => { void confirmDhcp() }} onCancel={cancelDhcp}/>}
    {tempDialog && <TempAddressDialog dialog={tempDialog} setDialog={setTempDialog} onConfirm={() => { void confirmTemp() }} onCancel={cancelTemp}/>}
    {linkDialog && <LinkConnectDialog dialog={linkDialog} setDialog={setLinkDialog} onConnect={clear => { void runLinkConnect(clear) }} onClose={() => setLinkDialog(null)}/>}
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
// A board that has no address yet still broadcasts DHCP requests naming the address it wants (often a
// lease from another network). Such a candidate is only a wish: nothing answers at that IP until a DHCP
// server on this cable hands it out.
const onlyRequested = (h: DiscoveredHost) => !h.address.includes(':') && h.source.split('、').every(part => part.includes('DHCP')) && h.arpReachable !== true && !(h.portChecked && h.portOpen)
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
        <div className="connection-footer"><span><ShieldCheck size={14}/>{trusted ? target?.keyLogin ? '指纹已固定 · 免密已启用' : '主机指纹已固定' : '连接前需要核验 SSH 指纹'}</span><span className="footer-actions">{!connected && <button onClick={onQuick} disabled={busy}>一键直连 <Zap size={14}/></button>}<button onClick={target ? onConnect : onAdd}>{!target ? '添加 SSH 目标' : connected ? '打开终端' : '连接'} <ArrowUpRight size={14}/></button></span></div></section>
      {!target && <div className="first-run-card"><div className="first-run-icon"><Cable size={22}/></div><div><strong>添加第一台机器人</strong><p>插好网线后点一键直连，会自动找到开发板并配置本机地址。</p></div><span className="first-run-actions"><button className="button button-primary" onClick={onQuick} disabled={busy}><Zap size={15}/>一键直连</button><button className="button button-subtle" onClick={onAdd}>手动添加</button></span></div>}
      {target && !trusted && <div className="network-warning"><div className="warning-icon"><LockKeyhole size={17}/></div><div><strong>尚未验证 SSH 指纹</strong><p>可在机器人上运行 <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code> 比对。</p></div><button className="button button-subtle" onClick={onConnect}>查看指纹</button></div>}
      <div className="metric-grid real-metrics"><Metric label="系统服务" value={trusted ? `${services.filter(s => s.active === 'active').length} / ${services.length}` : '未连接'} detail={trusted && failed.length ? `${failed.length} 个异常` : ''} tone="green" icon={Server} onClick={() => onPage('services')}/><Metric label="机器人 Wi-Fi" value="查看" detail="" tone="blue" icon={Wifi} onClick={() => onPage('network')}/><Metric label="机器人蓝牙" value="查看" detail="" tone="violet" icon={Bluetooth} onClick={() => onPage('bluetooth')}/><Metric label="音频设备" value="查看" detail="" tone="amber" icon={AudioLines} onClick={() => onPage('audio')}/></div>
      <section className="panel service-panel"><div className="panel-heading"><div><div className="section-kicker">SYSTEMD</div><h2>服务概况</h2></div><button className="text-button" onClick={() => onPage('services')}>查看服务 <ChevronRight size={15}/></button></div>{!trusted ? <EmptyState text="连接后显示服务状态。"/> : services.length ? services.slice(0,5).map(s => <div className="service-row real-service-row" key={s.name}><div className="service-name-cell"><span className={`service-icon ${s.active === 'active' ? 'is-running' : 'is-stopped'}`}><Zap size={15}/></span><span><strong>{s.name}</strong><small>{s.description}</small></span></div><span className={`state-label ${s.active === 'active' ? 'state-ok' : 'state-down'}`}><i/>{s.active} · {s.subState}</span><span className="uptime-text">{s.enabled}</span></div>) : <EmptyState text="未读到 systemd 服务，或当前用户无权读取。"/>}</section>
    </section>
    <aside className="right-column"><section className="panel health-panel"><div className="panel-heading"><div><div className="section-kicker">ROBOT HEALTH</div><h2>机器人状态</h2></div><span className="small-muted">{remote ? '实时读取' : '连接后读取'}</span></div>{remote ? <div className="remote-health"><HealthRow icon={Cpu} label="主机名" value={remote.hostname} sub={remote.uptime} percent={100} color="green"/><HealthRow icon={Gauge} label="系统负载" value={remote.load} sub="1 / 5 / 15 分钟" percent={Math.min(100, parseFloat(remote.load) * 25 || 0)} color="blue"/><HealthRow icon={HardDrive} label="可用内存" value={`${formatMemory(remote.memoryAvailableKb)} / ${formatMemory(remote.memoryTotalKb)}`} sub="/proc/meminfo" percent={remote.memoryTotalKb && remote.memoryAvailableKb ? 100 - remote.memoryAvailableKb / remote.memoryTotalKb * 100 : 0} color="violet"/>{remote.temperatureC != null && <HealthRow icon={Zap} label="CPU 温度" value={`${remote.temperatureC.toFixed(1)}°C`} sub="thermal zone" percent={Math.min(100,remote.temperatureC)} color="amber"/>}</div> : <EmptyState text="连接后显示主机名、负载和内存。"/>}<div className="health-time"><Clock3 size={13}/>{remote ? `运行时间 · ${remote.uptime}` : '未创建远端会话'}</div></section>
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

function NetworkPage({ hostInfo, interfaces, selectedInterface, setSelectedInterface, scanNic, setScanNic, scanPort, setScanPort, options, setOptions, report, discovered, ownedAddresses, onScan, linkScan, linkScanning, onFindRobots, onLinkConnect, targets, wizard, onRetryWizard, onUseIpv6, onCloseWizard, tempTarget, onUndoTemp, onAddAddress, onDhcpFor, onRemoveAddress, onCleanupAddresses, dhcpStatuses, dhcpInterface, setDhcpInterface, dhcpCidr, setDhcpCidr, onQueryDhcp, onStartDhcp, onStopDhcp, network, wifi, onScanWifi, onToggleWifi, onConnectWifi, onAddHost, busy, wifiScanning }: { hostInfo: HostInfo | null; interfaces: HostInterface[]; selectedInterface: string; setSelectedInterface: (v: string) => void; scanNic: string; setScanNic: (v: string) => void; scanPort: string; setScanPort: (v: string) => void; options: DiscoveryOptions; setOptions: (v: DiscoveryOptions) => void; report: DiscoveryReport | null; discovered: DiscoveredHost[]; ownedAddresses: OwnedNetworkAddress[]; onScan: () => void; onQuick: () => void; linkScan: LinkScan | null; linkScanning: boolean; onFindRobots: () => void; onLinkConnect: (peer: LinkPeer) => void; targets: Target[]; wizard: Wizard | null; onRetryWizard: () => void; onUseIpv6: () => void; onCloseWizard: () => void; tempTarget: Target | null; onUndoTemp: (t: Target) => void; onAddAddress: (host: DiscoveredHost) => void; onDhcpFor: (host: DiscoveredHost) => void; onRemoveAddress: (entry: OwnedNetworkAddress) => void; onCleanupAddresses: () => void; dhcpStatuses: DhcpStatus[] | null; dhcpInterface: string; setDhcpInterface: (v: string) => void; dhcpCidr: string; setDhcpCidr: (v: string) => void; onQueryDhcp: () => void; onStartDhcp: () => void; onStopDhcp: (entry: DhcpStatus) => void; network: RemoteNetwork | null; wifi: WifiNetwork[]; onScanWifi: () => void; onToggleWifi: (v: boolean) => void; onConnectWifi: (n: WifiNetwork) => void; onAddHost: (host?: string, port?: number) => void; busy: boolean; wifiScanning: boolean }) {
  const selectedLink = interfaces.find(i => i.name === selectedInterface)
  const setOption = (key: keyof DiscoveryOptions, checked: boolean) => setOptions({ ...options, [key]: checked })
  const toggle = (key: keyof DiscoveryOptions, title: string, description: string) => <label className="strategy-option" key={key}><input type="checkbox" checked={options[key]} onChange={e => setOption(key, e.target.checked)} disabled={busy}/><span><strong>{title}</strong><small>{description}</small></span></label>
  const sourceEnabled = options.arpSweep || options.passiveArp || options.passiveDhcp || options.passiveIpv6 || options.mdns || options.ipv4LinkLocal || options.ipv6LinkLocal
  const dhcpLinkReady = interfaces.some(i => i.name === dhcpInterface && i.carrier)
  const dhcpLabel = dhcpStatuses === null ? '默认不开启 · 状态未查询' : dhcpStatuses.some(s => s.running) ? `${dhcpStatuses.filter(s => s.running).length} 个运行中` : '已查询 · 当前无运行服务'
  const portStatus = (host: DiscoveredHost) => !host.portChecked ? 'TCP 未探测（未选择或未执行）' : host.portOpen ? `TCP/${host.port} 可达` : host.routeReady ? `已探测 TCP/${host.port}，未连接；这不代表设备离线` : `已探测 TCP/${host.port}，本机路由未指向此接口；不能据此判断设备离线`
  return <div className="page-stack">
    {wizard && <Ipv4Wizard wizard={wizard} onRetry={onRetryWizard} onUseIpv6={onUseIpv6} onClose={onCloseWizard} onUndo={tempTarget && tempTarget.id === wizard.targetId ? () => onUndoTemp(tempTarget) : undefined}/>}
    {tempTarget && (!wizard || wizard.targetId !== tempTarget.id) && <section className="panel temp-address-strip"><Clock3 size={16}/><span><strong>{tempTarget.link?.tempCidr}</strong> 是 RoboLink 临时加在 {tempTarget.hostname ?? tempTarget.name} {tempTarget.link?.robotDevice ?? ''} 上的地址<span className="current-badge muted-badge">重启失效</span></span><button className="button button-subtle push-right" onClick={() => onUndoTemp(tempTarget)}>撤销</button></section>}
    <LinkFinder scan={linkScan} scanning={linkScanning} onFind={onFindRobots} onConnect={onLinkConnect} targets={targets}/>
    <section className="panel detail-panel"><div className="panel-heading"><div className="heading-icon cable-bg"><Cable size={18}/></div><div><div className="section-kicker">LOCAL LINUX HOST · MULTI-NIC</div><h2>开发机有线网卡</h2></div><span className="small-muted push-right">{hostInfo?.hostname ?? '读取中'}</span></div>
      {!interfaces.length ? <EmptyState text="未检测到物理有线网卡。请插入网线或检查网络设备。"/> : <div className="interface-cards">{interfaces.map(i => <button type="button" className={`interface-card ${selectedInterface === i.name ? 'selected' : ''}`} key={i.name} onClick={() => setSelectedInterface(i.name)} disabled={busy}><span className="interface-card-top"><Cable size={15}/><strong>{i.name}</strong><i className={i.carrier ? 'carrier-up' : 'carrier-down'}/></span><span>{i.carrier ? '物理链路已连接' : '无物理链路'}</span><small>{i.ipv4.join(' · ') || '未配置 IPv4'}{i.mac ? ` · ${i.mac}` : ''}</small></button>)}</div>}
      <div className={`direct-link-state ${selectedLink?.carrier ? 'ready' : 'needs-setup'}`}><Cable size={16}/><div><strong>{!selectedLink ? '先选择直连接口' : !selectedLink.carrier ? '尚未检测到所选网口链路' : !selectedLink.ipv4.length ? '网线已连通；开发机网口暂时没有 IPv4 地址' : '直连接口已配置 IPv4'}</strong><p>{!selectedLink ? '选择用于本机临时地址等设置的物理以太网口；扫描网卡可以单独选择。' : !selectedLink.carrier ? '所选网口目前没有链路；检查机器人电源、网线两端。' : !selectedLink.ipv4.length ? '可被动发现候选；只有点击并确认后才会给此接口临时配置 IPv4。' : `当前网口地址：${selectedLink.ipv4.join(' · ')}。`}</p>{selectedLink?.carrier && <button className="text-button" onClick={() => onAddHost()}>我已知道机器人 IP / 主机名，手动添加 <ChevronRight size={14}/></button>}</div></div>
      <details className="legacy-scan"><summary>IPv4 扫描与直连 DHCP（备用）</summary><div className="legacy-scan-body"><div className="network-warning"><div className="warning-icon"><AlertTriangle size={18}/></div><div><strong>发现、验证与网络配置彼此独立</strong><p>扫描不会修改本机或机器人网络。网线直连时默认对常见开发板网段（含 192.168.0.0/16 与 169.254/16）发送 ARP 地址探测，即使开发板不主动发包、本机网口没有 IPv4 也能找到它；承载默认路由的接口（接了路由器/局域网）只扫描本机所在网段。</p></div></div>
      <div className="connection-steps"><strong>发现边界</strong><ol><li>主动 ARP 扫描：以 0.0.0.0 为源地址发送 ARP 探测（RFC 5227），Linux 开发板会为自己的 IP 应答，无需开发板重启或主动发包。</li><li>被动监听 ARP（包括 gratuitous/probe）、DHCP Discover/Request、IPv6 ND 与 mDNS，可作为补充，均可单独选择。</li><li>ICMP 与指定单一 TCP/SSH 端口只验证已有候选；TCP 默认端口 22，需要本机网口与开发板同网段后才能验证。</li><li>可分别选择扫描所有物理有线网口或单张网卡；此选择独立于本机地址配置网卡。</li></ol></div>
      <details className="strategy-panel"><summary>发现策略（展开说明与选择）</summary><div className="strategy-groups"><fieldset><legend>A0 · 主动 ARP 扫描（推荐）</legend>{toggle('arpSweep','常见开发板网段 ARP 扫描（默认开）','对本机网段及 192.168.1/0/127/137/55、10.42.0 等约 30 个常见 /24 发送 ARP 探测；开发板静默时也能发现。')}{toggle('arpSweepDeep','网线直连深度扫描（默认开）','额外覆盖整个 192.168.0.0/16（勾选 IPv4 Link-Local 时含 169.254/16），约 5 秒发完；承载默认路由的接口自动跳过。')}</fieldset><fieldset><legend>A · 被动发现来源</legend>{toggle('passiveArp','被动 ARP（默认开）','监听 ARP 请求、应答、gratuitous ARP 与 probe；只将可判定的设备候选列出。')}{toggle('passiveDhcp','DHCP Discover / Request（默认开）','观察 DHCP 请求及本应用的 DHCPACK 日志缓存线索；不会启动 DHCP 服务，缓存仍需复验。')}{toggle('passiveIpv6','IPv6 Neighbor Discovery（默认开）','被动观察 IPv6 ND 消息与邻居线索。')}{toggle('mdns','mDNS（默认开）','观察本链路 mDNS 报文的源 IP/MAC；不确认所有广告主机记录。')}</fieldset><fieldset><legend>B · 对候选地址主动验证</legend>{toggle('activeArp','候选地址 ARP 验证（默认开）','仅对发现得到的候选地址进行 ARP 验证，不枚举或探测任意 IPv4 段。')}{toggle('icmp','ICMP 辅助验证（默认关）','对候选地址发送 ICMP 探测；不回应不等于设备离线。')}{toggle('tcp','单一 TCP / SSH 端口（默认 22）','只对候选地址检查下方指定的一个端口；无路由或端口不通都不能证明设备离线。')}</fieldset><fieldset><legend>D · Link-Local 设备候选</legend>{toggle('ipv4LinkLocal','IPv4 Link-Local（默认开）','识别 169.254/16 范围候选；需要配置本机地址时默认建议 /16。')}{toggle('ipv6LinkLocal','IPv6 Link-Local（默认开）','读取邻居并发送受限 IPv6 全节点探测；fe80::/10 候选保留 %scope，不回应不代表离线。')}</fieldset></div><p className="strategy-footnote">至少勾选一种 A0/A 类来源或 D 类 Link-Local；B 类验证选项本身不构成发现来源。策略会保存在本机浏览器存储中。</p></details>
      <div className="scan-controls scan-controls-expanded"><label className="scan-port-field"><span>扫描接口</span><select aria-label="选择发现扫描网卡" value={scanNic} onChange={e => setScanNic(e.target.value)} disabled={busy}><option value="">全部物理有线网卡</option>{interfaces.map(i => <option key={i.name} value={i.name}>{i.name}{i.carrier ? ' · 链路已连接' : ''}</option>)}</select></label><label className="scan-port-field"><span>SSH TCP 单端口</span><input aria-label="SSH TCP 探测端口" type="number" min="1" max="65535" step="1" value={scanPort} onChange={event => setScanPort(event.target.value)} disabled={busy || !options.tcp}/></label><button className="button button-primary" onClick={onScan} disabled={busy || !interfaces.length || !sourceEnabled || (options.tcp && (!Number.isInteger(Number(scanPort)) || Number(scanPort) < 1 || Number(scanPort) > 65535))}>{busy ? <LoaderCircle className="spin-icon" size={15}/> : <Search size={15}/>}开始发现</button><span className="small-muted">主动扫描与监听约 8 秒，随后按已选策略验证候选</span></div>
      {(report?.skippedInterfaces.length || report?.warnings.length) ? <div className="report-notes">{report.skippedInterfaces.map((item, i) => <p key={`skip-${i}`}><strong>未扫描接口：</strong>{item}</p>)}{report.warnings.map((item, i) => <p key={`warn-${i}`}><strong>发现提示：</strong>{item}</p>)}</div> : null}
      {report && <div className="discovery-list"><div className="section-kicker">发现报告 · {discovered.length} 个候选</div>{discovered.length ? discovered.map((host, index) => <div className="discovered-row" key={`${host.interface}-${host.address}-${host.mac}-${index}`}><span className="wifi-small-icon"><Signal size={16}/></span><span className="discovered-copy"><strong>{host.address}</strong><small>{host.interface} · MAC {host.mac || '未报告'} · 来源 {host.source}（{host.confidence}）</small>{onlyRequested(host) && <small className="requested-note">开发板正在请求这个地址，还没有拿到；需要直连 DHCP 给它分配</small>}{(host.ipv4?.length || host.ipv6?.length) ? <small>IPv4 {host.ipv4?.join('、') || '—'} · IPv6 {host.ipv6?.join('、') || '—'}</small> : null}<small>接口路由：{host.routeReady ? '已就绪' : '未就绪/未确认'} · 主动验证：ARP {host.arpReachable == null ? '未提供结果' : host.arpReachable ? '可达' : '未回应'} · ICMP {host.icmpReachable == null ? '未探测/未提供' : host.icmpReachable ? '可达' : '未回应'} · {portStatus(host)}</small></span><div className="discovery-actions">{onlyRequested(host) ? <button className="button button-primary" onClick={() => onDhcpFor(host)} disabled={busy}>启动直连 DHCP</button> : <button className="button button-subtle" onClick={() => { if (!host.address.includes(':') && !host.routeReady) onAddAddress(host); else onAddHost(host.address, host.port) }} disabled={busy} title={!host.address.includes(':') && !host.routeReady ? '本机网口还没有与开发板同网段的地址；RoboLink 会自动挑一个不冲突的地址' : undefined}>{!host.address.includes(':') && !host.routeReady ? '自动配置本机 IP 并添加' : '添加为 SSH 主机'}</button>}</div></div>) : <EmptyState text={dhcpStatuses?.some(s => s.running) ? '没有候选地址。直连 DHCP 已在运行；若开发板仍持有其他网络的旧租约，它可能不会立即请求新地址。请重启开发板或重新插拔网线触发 DHCP，然后重新扫描。' : '没有候选地址。静态 IP 设备若未发报文，可能需要从设备资料手动添加；扫描不保证发现任意地址。'}/>}</div>}
      {discovered.some(host => !host.address.includes(':') && !onlyRequested(host)) && <div className="subtle-callout"><Activity size={15}/><span>已发现 IPv4 地址时，通常无需 DHCP；TCP 未探测或不通不代表机器人离线。</span></div>}
      <details className="dhcp-panel"><summary>直连 DHCP 服务 <span className={`dhcp-state ${dhcpStatuses === null ? '' : dhcpStatuses.some(s => s.running) ? 'active' : ''}`}>{dhcpLabel}</span></summary><div className="dhcp-content"><div className="subtle-callout"><AlertTriangle size={15}/><span>服务默认关闭且扫描不会启动它。只用于专接机器人的接口；不给网关/DNS、不共享上网。可能影响该以太网口上已有 DHCP 设备。启动前必须确认直连接口；若已发现机器人静态 IP，通常无需 DHCP。</span></div><div className="dhcp-controls"><label className="scan-port-field"><span>DHCP 有线网卡</span><select aria-label="选择直连 DHCP 网卡" value={dhcpInterface} onChange={e => setDhcpInterface(e.target.value)} disabled={busy}><option value="">选择物理有线网卡…</option>{interfaces.map(i => <option key={i.name} value={i.name}>{i.name}{i.carrier ? ' · 链路已连接' : ''}</option>)}</select></label><label className="scan-port-field dhcp-cidr"><span>本机私网 IPv4 /24（地址须避开 .10–.200）</span><input aria-label="直连 DHCP 本机 IPv4 CIDR" value={dhcpCidr} onChange={e => setDhcpCidr(e.target.value)} disabled={busy} placeholder="192.168.77.1/24"/></label><button className="button button-subtle" onClick={onQueryDhcp} disabled={busy}><RefreshCw size={14}/>查看状态</button><button className="button button-primary" onClick={onStartDhcp} disabled={busy || !dhcpLinkReady}><Play size={14}/>确认后启动…</button></div><p className="small-muted">状态未查询时不推断服务已停止。查询可识别本应用记录及遗留服务；实际 CIDR/接口约束由后端再次验证。</p>{dhcpStatuses !== null && <div className="dhcp-status-list">{dhcpStatuses.length ? dhcpStatuses.map((entry, i) => <div className="dhcp-status-row" key={`${entry.interface}-${entry.id}-${i}`}><span><strong>{entry.interface} · {entry.cidr}</strong><small>{entry.running ? '运行中' : '未运行'} · {entry.owned ? 'RoboLink 记录/管理' : '非本应用记录'}{entry.id ? ` · ${entry.id}` : ''}{entry.message ? ` · ${entry.message}` : ''}</small></span>{(entry.running || entry.owned) && <button className="button button-danger" onClick={() => onStopDhcp(entry)} disabled={busy}><Power size={14}/>{entry.running ? '停止并清理' : '清理记录'}</button>}</div>) : <EmptyState text="查询完成：未发现直连 DHCP 服务记录。"/>}</div>}</div></details>
      </div></details>
      {ownedAddresses.length > 0 && <div className="owned-addresses"><div className="owned-addresses-heading"><div><div className="section-kicker">ROBOlink OWNED · LOCAL IPv4</div><strong>RoboLink 添加的地址</strong></div><button className="button button-subtle" onClick={onCleanupAddresses} disabled={busy}><Trash2 size={14}/>全部清理</button></div>{ownedAddresses.map(entry => <div className="owned-address-row" key={`${entry.interface}-${entry.cidr}`}><span><strong>{entry.cidr}</strong><small>{entry.interface} · 对端 {entry.peer} · 保留到手动清理</small></span><button className="icon-button" title="清理此地址" aria-label={`清理 ${entry.cidr}`} onClick={() => onRemoveAddress(entry)} disabled={busy}><Trash2 size={15}/></button></div>)}</div>}
    </section>
    <section className="panel detail-panel"><div className="panel-heading"><div className="heading-icon wifi-bg"><Wifi size={18}/></div><div><div className="section-kicker">ROBOT ONLY · NETWORKMANAGER</div><h2>机器人 Wi-Fi</h2></div>{network?.supported && <span className={`connected-pill ${network.wifiEnabled ? '' : 'not-connected'} push-right`}><span/>{network.wifiEnabled ? '无线已开启' : '无线已关闭'}</span>}</div>
      {!network ? <EmptyState text="连接机器人并固定 SSH 指纹后读取 NetworkManager 状态。"/> : !network.supported ? <EmptyState text={network.note ?? '机器人没有可用的 NetworkManager/nmcli。'}/> : <><div className="remote-device-list">{network.devices.filter(d => d.kind.toLowerCase().includes('wifi') || d.kind.toLowerCase().includes('wireless')).map(d => <InfoRow key={d.device} label={`${d.device} · ${d.kind}`} value={`${d.state}${d.connection ? ` · ${d.connection}` : ''}`}/>)}</div><div className="wifi-actions"><div className="section-kicker">AVAILABLE NETWORKS</div><div className="inline-actions"><button className="button button-subtle" onClick={onScanWifi} disabled={wifiScanning}>{wifiScanning ? <LoaderCircle className="spin-icon" size={14}/> : <RefreshCw size={14}/>}{wifiScanning ? '扫描中…' : '扫描机器人 Wi-Fi'}</button><button className="button button-subtle" onClick={() => onToggleWifi(!network.wifiEnabled)} disabled={busy}><Power size={14}/>{network.wifiEnabled ? '关闭无线…' : '开启无线…'}</button></div></div><div className="wifi-list">{wifi.map((w, i) => <div className="wifi-row real-wifi-row" key={`${w.ssid}-${i}`}><span className="wifi-small-icon"><Wifi size={16}/></span><span className="wifi-row-copy"><strong>{w.ssid || '(隐藏网络)'} {w.inUse && <span className="current-badge">当前网络</span>}</strong><small>{w.security || '开放网络'} · 信号 {w.signal}%</small></span><button className="button button-subtle" onClick={() => onConnectWifi(w)} disabled={busy}>{w.inUse ? '重新连接…' : '连接…'}</button></div>)}</div></>}
      <div className="subtle-callout"><AlertTriangle size={15}/><span>Wi-Fi 操作只在机器人执行。连接/关闭无线可能中断 SSH；需要密码时通过远端 nmcli 交互提示输入，不由 RoboLink 保存。</span></div>
    </section>
  </div>
}
function LinkFinder({ scan, scanning, onFind, onConnect, targets }: { scan: LinkScan | null; scanning: boolean; onFind: () => void; onConnect: (peer: LinkPeer) => void; targets: Target[] }) {
  return <section className="panel detail-panel link-finder"><div className="panel-heading"><div className="heading-icon cable-bg"><Search size={18}/></div><div><h2>寻找机器人</h2><p className="link-finder-sub">在插着网线的网口上寻找机器人，不需要知道它的 IP，也不需要管理员权限。</p></div><button className="button button-primary push-right" onClick={onFind} disabled={scanning}>{scanning ? <LoaderCircle className="spin-icon" size={15}/> : <Search size={15}/>}{scanning ? '寻找中…' : '寻找机器人'}</button></div>
    {scan && <div className="link-peers">{scan.peers.length ? scan.peers.map(peer => {
      const known = targets.find(t => t.id === peer.knownTargetId)
      return <div className={`link-peer ${peer.isRobot ? 'robot' : ''}`} key={`${peer.interface}-${peer.linkLocal}`}><span className="link-peer-icon">{peer.isRobot ? <Cpu size={18}/> : <Network size={18}/>}</span><span className="link-peer-copy"><strong>{peer.hostname ?? '未知主机名'}{peer.isRobot && <span className="current-badge">机器人</span>}{known && <span className="current-badge muted-badge">已保存</span>}</strong><small>{peer.interface} · MAC {peer.mac ?? '未知'} · {peer.linkLocal}</small><small>{peer.sshOpen ? `SSH 可用${peer.sshBanner ? ` · ${peer.sshBanner}` : ''}` : '没有 SSH 服务'}</small></span><button className={`button ${peer.isRobot ? 'button-primary' : 'button-subtle'}`} onClick={() => onConnect(peer)} disabled={!peer.sshOpen}>连接…</button></div>
    }) : <EmptyState text={scan.interfaces.length ? `${scan.interfaces.join('、')} 上没有发现设备。请确认机器人已开机、网口指示灯亮。` : '没有插着网线的有线网口。'}/>}
    {scan.skipped.length > 0 && <p className="small-muted">未寻找：{scan.skipped.join('；')}</p>}</div>}
  </section>
}
function Ipv4Wizard({ wizard, onRetry, onUseIpv6, onClose, onUndo }: { wizard: Wizard; onRetry: () => void; onUseIpv6: () => void; onClose: () => void; onUndo?: () => void }) {
  const icon = (s: StepStatus) => s === 'done' ? <Check size={14}/> : s === 'fail' ? <X size={14}/> : s === 'running' ? <LoaderCircle className="spin-icon" size={14}/> : s === 'skip' ? <span className="wizard-dash"/> : null
  const temp = wizard.steps[3].status === 'done'
  return <section className={`panel detail-panel ipv4-wizard ${wizard.state}`}>
    <div className="panel-heading"><div className="heading-icon cable-bg"><Network size={18}/></div><div><h2>获取机器人 IPv4</h2><p className="link-finder-sub">{wizard.name} · {wizard.peer.interface}</p></div>{wizard.state !== 'running' && <button className="icon-button push-right" onClick={onClose} aria-label="关闭"><X size={16}/></button>}</div>
    <ol className="wizard-steps">{wizard.steps.map((s, i) => <li key={i} className={`wizard-step ${s.status}`}><span className="wizard-icon">{icon(s.status) ?? <span className="wizard-num">{i + 1}</span>}</span><span className="wizard-copy"><strong>{WIZARD_TITLES[i]}{i === 3 && temp && <span className="current-badge muted-badge">重启失效</span>}</strong>{s.text && <small>{s.text}</small>}</span></li>)}</ol>
    {wizard.state === 'failed' && <div className="wizard-actions"><button className="button button-subtle" onClick={onRetry}><RefreshCw size={14}/>重试</button><button className="button button-primary" onClick={onUseIpv6}>改用 IPv6 继续</button></div>}
    {wizard.state === 'done' && wizard.ipv6 && <div className="wizard-ipv6"><p className="small-muted">{wizard.ipv6.alias ? `已在 ${wizard.ipv6.configPath} 写入别名，按主机名写的脚本可以直接用：` : '可以直接用链路本地地址：'}</p><code>{wizard.ipv6.ssh}</code><code>{wizard.ipv6.scp}</code><code>{wizard.ipv6.rsync}</code><p className="small-muted">scp 和 rsync 需要给地址加方括号。</p></div>}
    {wizard.state === 'done' && temp && onUndo && <div className="wizard-actions"><button className="button button-subtle" onClick={onUndo}>撤销临时地址</button></div>}
  </section>
}
// Client-side check of the DHCP subnet the user typed (the backend checks again before starting).
function dhcpCidrProblem(cidr: string, taken: DhcpPlan['taken'], iface: string): string {
  const m = cidr.trim().match(/^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/)
  if (!m) return '网段格式应为 192.168.81.1/24'
  const ip = ipv4ToInt(m[1]); if (ip === null) return 'IPv4 地址无效'
  if (m[2] !== '24') return '直连 DHCP 只支持 /24 网段'
  const [a, b] = m[1].split('.').map(Number)
  if (!(a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168))) return '请使用私有网段（10.x、172.16–31.x、192.168.x）'
  const host = ip & 255
  if (host === 0 || host === 255 || (host >= 10 && host <= 200)) return '本机地址最后一位请用 1–9 或 201–254（10–200 留给分配给机器人）'
  for (const t of taken) {
    const [net, bits] = t.cidr.split('/'); const n = ipv4ToInt(net); const tb = Number(bits)
    if (n === null || !(tb >= 0 && tb <= 32)) continue
    const p = Math.min(24, tb); const mask = p === 0 ? 0 : (0xffffffff << (32 - p)) >>> 0
    if (((ip & mask) >>> 0) === ((n & mask) >>> 0) && t.owner !== `本机 ${iface}`) return `和 ${t.owner} 的 ${t.cidr} 重叠`
  }
  return ''
}
function DhcpSubnetDialog({ dialog, setDialog, onConfirm, onCancel }: { dialog: DhcpDialogState; setDialog: (d: DhcpDialogState) => void; onConfirm: () => void; onCancel: () => void }) {
  const problem = dialog.cidr ? dhcpCidrProblem(dialog.cidr, dialog.taken, dialog.interface) : ''
  const net = dialog.cidr.split('/')[0]?.split('.').slice(0, 3).join('.')
  return <div className="modal-backdrop"><form className="modal-card link-dialog" onSubmit={e => { e.preventDefault(); onConfirm() }}>
    <div className="modal-title"><div><h2>确认直连 DHCP 网段</h2></div><button type="button" className="icon-button" onClick={onCancel} aria-label="关闭" disabled={dialog.running}><X size={18}/></button></div>
    {dialog.note && <p className="small-muted">{dialog.note}</p>}
    <p className="temp-dialog-text">将在本机 <strong>{dialog.interface}</strong> 上启动直连 DHCP，本机使用下面的地址，机器人会分到同网段的 .10–.200。只在这张网卡上生效，不提供网关和 DNS。</p>
    <label>本机地址 / 网段<input value={dialog.cidr} onChange={e => setDialog({ ...dialog, cidr: e.target.value, error: '' })} disabled={dialog.running} placeholder="192.168.81.1/24" autoFocus spellCheck={false}/></label>
    {!problem && net && /^\d+\.\d+\.\d+$/.test(net) && <p className="small-muted">机器人将拿到 {net}.10 – {net}.200 之间的地址。</p>}
    {(dialog.error || problem) && <div className="inline-error"><AlertTriangle size={15}/><span>{dialog.error || problem}</span></div>}
    {dialog.taken.length > 0 && <div className="dhcp-taken"><span className="small-muted">正在使用的网段（不能重叠）</span>{dialog.taken.map(t => <div className="info-row" key={t.cidr}><span>{t.cidr}</span><strong>{t.owner}</strong></div>)}</div>}
    <p className="small-muted">如果这个网段会和机器人上的其他组件冲突，请改成别的网段。下次会默认用这次确认的网段。</p>
    <div className="modal-actions"><button type="button" className="button button-subtle" onClick={onCancel} disabled={dialog.running}>{dialog.mode === 'wizard' ? '不用 DHCP' : '取消'}</button><button className="button button-primary" type="submit" disabled={dialog.running || !dialog.cidr || !!problem}>{dialog.running && <LoaderCircle className="spin-icon" size={15}/>}{dialog.running ? (dialog.mode === 'wizard' ? '等待机器人领取地址…' : '启动中…') : '启动 DHCP'}</button></div>
  </form></div>
}
function TempAddressDialog({ dialog, setDialog, onConfirm, onCancel }: { dialog: TempDialog; setDialog: (d: TempDialog) => void; onConfirm: () => void; onCancel: () => void }) {
  const add = dialog.mode === 'add'
  return <div className="modal-backdrop"><form className="modal-card link-dialog" onSubmit={e => { e.preventDefault(); onConfirm() }}>
    <div className="modal-title"><div><h2>{add ? '在机器人上临时加地址？' : '撤销临时地址？'}</h2></div><button type="button" className="icon-button" onClick={onCancel} aria-label="关闭" disabled={dialog.running}><X size={18}/></button></div>
    <p className="temp-dialog-text">{add ? <>将在机器人 <strong>{dialog.hostname}</strong> 的 <strong>{dialog.device}</strong> 上临时添加 <strong>{dialog.cidr}</strong>，重启后失效，需要机器人 sudo 密码。</> : <>将从机器人 <strong>{dialog.hostname}</strong> 的 <strong>{dialog.device}</strong> 上删除 <strong>{dialog.cidr}</strong>，之后改用 IPv6 链路本地地址连接。需要机器人 sudo 密码。</>}</p>
    {add && <p className="small-muted">不改机器人的 NetworkManager 配置。{dialog.proposal?.pcHasSubnet ? '' : '本机网口也会加一个同网段地址。'}</p>}
    <label>机器人 sudo 密码<input type="password" value={dialog.password} onChange={e => setDialog({ ...dialog, password: e.target.value })} disabled={dialog.running} autoFocus required autoComplete="off"/></label>
    {dialog.error && <div className="inline-error"><AlertTriangle size={15}/><span>{dialog.error}</span></div>}
    <div className="modal-actions"><button type="button" className="button button-subtle" onClick={onCancel} disabled={dialog.running}>取消</button><button className={`button ${add ? 'button-primary' : 'button-danger'}`} type="submit" disabled={dialog.running || !dialog.password}>{dialog.running && <LoaderCircle className="spin-icon" size={15}/>}{add ? '添加' : '撤销'}</button></div>
  </form></div>
}
function LinkConnectDialog({ dialog, setDialog, onConnect, onClose }: { dialog: LinkDialogState; setDialog: (d: LinkDialogState) => void; onConnect: (clearOldKey?: boolean) => void; onClose: () => void }) {
  const { peer } = dialog
  return <div className="modal-backdrop"><form className="modal-card link-dialog" onSubmit={e => { e.preventDefault(); onConnect() }}>
    <div className="modal-title"><div><h2>连接 {peer.hostname ?? '这台设备'}？</h2></div><button type="button" className="icon-button" onClick={onClose} aria-label="关闭" disabled={dialog.running}><X size={18}/></button></div>
    <div className="link-facts"><InfoRow label="网口" value={peer.interface}/><InfoRow label="MAC" value={peer.mac ?? '未知'}/><InfoRow label="IPv6 链路本地" value={peer.linkLocal}/>{peer.sshBanner && <InfoRow label="SSH" value={peer.sshBanner}/>}</div>
    {!peer.isRobot && <div className="subtle-callout"><AlertTriangle size={15}/><span>{peer.hostname ? '主机名不是 hoson-robot- 开头。' : '没有查到主机名。'}请确认这就是要连接的机器人。</span></div>}
    <label>登录用户<input required maxLength={64} value={dialog.username} onChange={e => setDialog({ ...dialog, username: e.target.value })} disabled={dialog.running} autoComplete="off"/></label>
    {dialog.askPassword && <label>登录密码<input type="password" value={dialog.password} onChange={e => setDialog({ ...dialog, password: e.target.value })} disabled={dialog.running} placeholder="只在第一次需要，之后免密" autoFocus/></label>}
    {dialog.step && <div className="inline-progress"><LoaderCircle className="spin-icon" size={16}/><span>{dialog.step}</span></div>}
    {dialog.error && <div className="inline-error"><AlertTriangle size={15}/><span>{dialog.error}</span></div>}
    <p className="small-muted">密码只用这一次，用来把 RoboLink 的公钥加到机器人上，不会保存。连上后会一步步为这个网口拿到一个本机能直达的 IPv4。</p>
    <div className="modal-actions">{dialog.changed && <button type="button" className="button button-danger" onClick={() => onConnect(true)} disabled={dialog.running}>清除旧记录并连接</button>}<button type="button" className="button button-subtle" onClick={onClose} disabled={dialog.running}>取消</button><button className="button button-primary" type="submit" disabled={dialog.running || !dialog.username.trim() || dialog.changed}>{dialog.running ? <LoaderCircle className="spin-icon" size={15}/> : <Cable size={15}/>}连接</button></div>
  </form></div>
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
          <button className="button button-subtle" onClick={() => onTogglePower(!snapshot.powered)} disabled={busy}><Power size={14}/>{snapshot.powered ? '关闭蓝牙…' : '开启蓝牙…'}</button>
          <button className="button button-primary" onClick={onScan} disabled={scanning || (!snapshot.powered && !snapshot.needsSudo)} title={snapshot.powered || snapshot.needsSudo ? '' : '请先开启蓝牙'}>{scanning ? <LoaderCircle className="spin-icon" size={15}/> : <Search size={15}/>}{scanning ? '扫描中…' : '扫描设备'}</button>
        </div>
      </div>
      <div className="subtle-callout"><Bluetooth size={15}/><span>适配器 {snapshot.adapter || '未识别'} · 配对和连接由机器人蓝牙控制栈处理。</span></div>
      {snapshot.note && <div className="subtle-callout"><AlertTriangle size={15}/><span>{snapshot.note}</span></div>}
    </section>
    <section className="panel detail-panel"><div className="panel-heading"><div><div className="section-kicker">NEARBY & PAIRED</div><h2>设备列表</h2></div><span className="count-pill">{snapshot.devices.length}</span></div>{snapshot.devices.length ? snapshot.devices.map(d => <div className="bluetooth-row" key={d.address}><div className={`device-avatar ${d.paired ? 'bt-device' : 'controller'}`}><Bluetooth size={18}/></div><div className="device-row-copy"><strong>{d.name}</strong><small>{d.address} · {d.paired ? '已配对' : '未配对'}{d.trusted ? ' · 已信任' : ''}</small></div><span className={`state-label ${d.connected ? 'state-ok' : 'small-muted'}`}><i/>{d.connected ? '已连接' : d.paired ? '已配对' : '附近'}</span>{!d.paired ? <button className="button button-subtle" onClick={() => onAction(d,'pair')} disabled={busy}>配对…</button> : d.connected ? <button className="button button-subtle" onClick={() => onAction(d,'disconnect')} disabled={busy}>断开</button> : <button className="button button-subtle" onClick={() => onAction(d,'connect')} disabled={busy}>连接</button>}<button className="icon-button" title="移除配对" aria-label="移除配对" onClick={() => onAction(d,'remove')} disabled={!d.paired || busy}><Trash2 size={15}/></button></div>) : <EmptyState text={snapshot.powered ? '尚未发现设备。点击扫描；扫描只发生在机器人蓝牙适配器上。' : '适配器已关闭，请先开启蓝牙后扫描设备。'}/>}</section>
    <div className="subtle-callout"><LockKeyhole size={16}/><span>配对操作需再次确认；蓝牙配对可能需要 PIN/确认，提示会出现在 SSH PTY 终端中。</span></div>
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
      const x=new TerminalClass({cursorBlink:true,convertEol:true,scrollback:4000,fontSize:13,fontFamily:'"Ubuntu Mono", "Liberation Mono", "DejaVu Sans Mono", monospace',letterSpacing:-0.15,lineHeight:1.05,allowProposedApi:false,theme:currentTheme})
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
