import { useEffect, useMemo, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { getCurrentWebview } from '@tauri-apps/api/webview'
import { Activity, AlertTriangle, ArrowUp, Boxes, Camera, CircuitBoard, Clock3, Cpu, Eraser, Eye, Info, Network, Radio, ScrollText, Users, Volume2, Download, ExternalLink, File, Folder, FolderUp, Gauge, HardDrive, LoaderCircle, Play, Plug, Plus, RefreshCw, Router, Save, Square, Terminal, Thermometer, Trash2, Upload, Usb, X, Zap } from 'lucide-react'
import { displayError, formatBytes, store, type BasicTarget, type LogTone, type RunPrivileged } from './common'
import { levelOf } from './LogViewerPage'

type Tab = 'monitor' | 'files' | 'commands' | 'forward' | 'process' | 'devices' | 'ros' | 'time'
type ResourceSample = { at: number; cpu?: number | null; cores: number[]; memTotalKb: number; memAvailableKb: number; swapTotalKb: number; swapFreeKb: number; temps: [string, number][]; gpu?: number | null; net: [string, number, number][]; diskUsedPercent?: number | null; load?: string | null }
type RemoteEntry = { name: string; kind: 'dir' | 'file' | 'link' | 'other'; size: number; modified: number }
type RemoteDir = { path: string; entries: RemoteEntry[] }
type CommandResult = { output: string; code?: number | null; millis: number }
type SavedCommand = { id: string; name: string; command: string; sudo: boolean; timeout: number }
type Forward = { targetId: string; localPort: number; remoteHost: string; remotePort: number; active: boolean }
type TimeStatus = { robotEpoch: number; localEpoch: number; offset: number; timezone: string; ntp?: boolean | null }
type ReportItem = { name: string; detail: string; tone: string; value?: number | null }
type ReportSection = { key: string; title: string; items: ReportItem[]; notes: string[]; lines: string[] }
type ProcessRow = { pid: number; user: string; cpu: number; mem: number; rssKb: number; elapsedSecs: number; command: string; args: string }
type RosOverview = { available: boolean; distro?: string | null; nodes: string[]; topics: { name: string; kind: string }[]; note?: string | null }

const newId = () => `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`

const TABS: { id: Tab; label: string; icon: typeof Cpu }[] = [
  { id: 'monitor', label: '资源监控', icon: Gauge },
  { id: 'files', label: '文件传输', icon: FolderUp },
  { id: 'commands', label: '常用命令', icon: Terminal },
  { id: 'forward', label: '端口转发', icon: Router },
  { id: 'process', label: '进程', icon: Activity },
  { id: 'devices', label: '外设检查', icon: Usb },
  { id: 'ros', label: 'ROS 2', icon: Zap },
  { id: 'time', label: '时间同步', icon: Clock3 },
]

type Common = { target: BasicTarget; active: boolean; runPrivileged: RunPrivileged; onLog: (text: string, tone?: LogTone) => void; onNotify: (text: string) => void; onTerminal: (command: string) => void }

export function ToolsPage({ target, connected, active, runPrivileged, onLog, onNotify, onTerminal }: { target?: BasicTarget; connected: boolean; active: boolean; runPrivileged: RunPrivileged; onLog: (text: string, tone?: LogTone) => void; onNotify: (text: string) => void; onTerminal: (command: string) => void }) {
  const [tab, setTab] = useState<Tab>(() => store.get('robolink-tools-tab', 'monitor') as Tab)
  useEffect(() => { store.set('robolink-tools-tab', tab) }, [tab])
  const common = target ? { target, runPrivileged, onLog, onNotify, onTerminal } : null
  return <div className="page-stack tools-page">
    <div className="tools-tabs" role="tablist">{TABS.map(({ id, label, icon: Icon }) => <button key={id} role="tab" aria-selected={tab === id} className={tab === id ? 'on' : ''} onClick={() => setTab(id)}><Icon size={15}/>{label}</button>)}</div>
    {!target || !connected || !common ? <section className="panel detail-panel"><div className="empty-state"><Activity size={17}/><span>连接机器人后可使用调试工具。</span></div></section> : <>
      {tab === 'monitor' && <MonitorTab {...common} active={active}/>}
      {tab === 'files' && <FilesTab {...common} active={active}/>}
      {tab === 'commands' && <CommandsTab {...common} active={active}/>}
      {tab === 'forward' && <ForwardTab {...common} active={active}/>}
      {tab === 'process' && <ProcessTab {...common} active={active}/>}
      {tab === 'devices' && <DevicesTab {...common} active={active}/>}
      {tab === 'ros' && <RosTab {...common} active={active}/>}
      {tab === 'time' && <TimeTab {...common} active={active}/>}
    </>}
  </div>
}

function ErrorLine({ error, onClose }: { error: string; onClose: () => void }) {
  return error ? <div className="inline-error"><AlertTriangle size={14}/><span>{error}</span><button onClick={onClose} aria-label="关闭"><X size={13}/></button></div> : null
}

function Spark({ values, max = 100, className = '' }: { values: number[]; max?: number; className?: string }) {
  const w = 240, h = 48
  if (values.length < 2) return <svg className={`spark ${className}`} viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none"/>
  const top = Math.max(max, ...values)
  const pts = values.map((v, i) => `${(i / (values.length - 1)) * w},${h - (v / (top || 1)) * (h - 4) - 2}`).join(' ')
  return <svg className={`spark ${className}`} viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none"><polyline points={`0,${h} ${pts} ${w},${h}`} className="spark-fill"/><polyline points={pts} className="spark-line"/></svg>
}

function MonitorTab({ target, active }: Common & { active: boolean }) {
  const [samples, setSamples] = useState<ResourceSample[]>([])
  const [error, setError] = useState('')
  const [running, setRunning] = useState(true)
  useEffect(() => { setSamples([]) }, [target.id])
  useEffect(() => {
    if (!active || !running) return
    let cancelled = false; let busy = false
    const tick = async () => {
      if (busy) return; busy = true
      try { const s = await invoke<ResourceSample>('resource_sample', { targetId: target.id }); if (!cancelled) { setSamples(old => [...old.slice(-149), s]); setError('') } }
      catch (e) { if (!cancelled) setError(displayError(e)) }
      finally { busy = false }
    }
    void tick(); const t = window.setInterval(() => void tick(), 2000)
    return () => { cancelled = true; window.clearInterval(t) }
  }, [active, running, target.id])
  const last = samples[samples.length - 1]
  const prev = samples[samples.length - 2]
  const mem = (s: ResourceSample) => s.memTotalKb ? 100 - s.memAvailableKb / s.memTotalKb * 100 : 0
  const rates = useMemo(() => {
    if (!last || !prev) return [] as { name: string; rx: number; tx: number }[]
    const dt = Math.max(0.5, last.at - prev.at)
    return last.net.map(([name, rx, tx]) => { const p = prev.net.find(n => n[0] === name); return { name, rx: p ? Math.max(0, (rx - p[1]) / dt) : 0, tx: p ? Math.max(0, (tx - p[2]) / dt) : 0 } }).filter(r => r.rx > 0 || r.tx > 0 || !r.name.startsWith('veth') && !r.name.startsWith('docker'))
  }, [last, prev])
  const hottest = last?.temps.reduce<[string, number] | null>((a, t) => !a || t[1] > a[1] ? t : a, null)
  return <section className="panel detail-panel">
    <div className="panel-heading"><div className="heading-icon cable-bg"><Gauge size={18}/></div><div><h2>资源监控</h2><p className="link-finder-sub">每 2 秒采样一次，保留最近 5 分钟。</p></div><button className="button button-subtle push-right" onClick={() => setRunning(r => !r)}>{running ? <><Square size={13}/>暂停</> : <><Play size={13}/>继续</>}</button></div>
    <ErrorLine error={error} onClose={() => setError('')}/>
    {!last ? <div className="empty-state"><LoaderCircle className="spin-icon" size={16}/><span>读取中…</span></div> : <>
      <div className="monitor-grid">
        <div className="monitor-card"><span className="monitor-label"><Cpu size={14}/>CPU</span><strong>{last.cpu?.toFixed(1) ?? '—'}%</strong><small>{last.cores.length} 核 · 负载 {last.load ?? '—'}</small><Spark values={samples.map(s => s.cpu ?? 0)}/></div>
        <div className="monitor-card"><span className="monitor-label"><HardDrive size={14}/>内存</span><strong>{mem(last).toFixed(0)}%</strong><small>{formatBytes((last.memTotalKb - last.memAvailableKb) * 1024)} / {formatBytes(last.memTotalKb * 1024)}{last.swapTotalKb ? ` · swap ${formatBytes((last.swapTotalKb - last.swapFreeKb) * 1024)}` : ''}</small><Spark values={samples.map(mem)} className="violet"/></div>
        {last.gpu != null && <div className="monitor-card"><span className="monitor-label"><Zap size={14}/>GPU</span><strong>{last.gpu.toFixed(0)}%</strong><small>Jetson GPU 负载</small><Spark values={samples.map(s => s.gpu ?? 0)} className="green"/></div>}
        <div className="monitor-card"><span className="monitor-label"><Thermometer size={14}/>温度</span><strong>{hottest ? `${hottest[1].toFixed(1)}°C` : '—'}</strong><small>{hottest ? `最高：${hottest[0]}` : '没有温度传感器'}</small><Spark values={samples.map(s => Math.max(0, ...s.temps.map(t => t[1])))} className="amber"/></div>
      </div>
      <div className="core-bars">{last.cores.map((c, i) => <span key={i} title={`CPU${i} ${c.toFixed(0)}%`}><i style={{ height: `${Math.max(3, c)}%` }} className={c > 85 ? 'hot' : ''}/><small>{i}</small></span>)}</div>
      <div className="monitor-tables">
        <div><div className="section-kicker">温度传感器</div>{last.temps.map(([n, v]) => <div className="info-row" key={n}><span>{n}</span><strong className={v > 80 ? 'warn-text' : ''}>{v.toFixed(1)}°C</strong></div>)}{!last.temps.length && <p className="small-muted">没有 thermal zone</p>}</div>
        <div><div className="section-kicker">网络速率</div>{rates.map(r => <div className="info-row" key={r.name}><span>{r.name}</span><strong>↓ {formatBytes(r.rx)}/s · ↑ {formatBytes(r.tx)}/s</strong></div>)}<div className="info-row"><span>根分区</span><strong>{last.diskUsedPercent != null ? `已用 ${last.diskUsedPercent}%` : '—'}</strong></div></div>
      </div>
    </>}
  </section>
}

function FilesTab({ target, active, onLog, onNotify }: Common & { active: boolean }) {
  const [path, setPath] = useState(() => store.get(`robolink-files-path-${target.id}`, '~'))
  const [input, setInput] = useState(path)
  const [dir, setDir] = useState<RemoteDir | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [localPath, setLocalPath] = useState('')
  const [jobs, setJobs] = useState<{ id: string; label: string; done: number; total: number; state: 'run' | 'ok' | 'fail'; result?: string }[]>([])
  const [dragging, setDragging] = useState(false)
  const pathRef = useRef(path); pathRef.current = dir?.path ?? path

  const load = async (p: string) => {
    setLoading(true); setError('')
    try { const d = await invoke<RemoteDir>('remote_list_dir', { targetId: target.id, path: p }); setDir(d); setPath(d.path); setInput(d.path); store.set(`robolink-files-path-${target.id}`, d.path) }
    catch (e) { setError(displayError(e)) } finally { setLoading(false) }
  }
  useEffect(() => { if (active) void load(path) }, [active, target.id])
  useEffect(() => {
    let off: (() => void) | undefined; let gone = false
    void listen<{ id: string; done: number; total: number }>('transfer-progress', e => setJobs(js => js.map(j => j.id === e.payload.id ? { ...j, done: e.payload.done, total: e.payload.total || j.total } : j))).then(f => { if (gone) f(); else off = f })
    return () => { gone = true; off?.() }
  }, [])
  const upload = async (local: string) => {
    const id = newId(); const name = local.split('/').pop() || local
    const remoteDir = pathRef.current
    setJobs(js => [{ id, label: `上传 ${name} → ${remoteDir}`, done: 0, total: 0, state: 'run' as const }, ...js].slice(0, 12))
    try { const result = await invoke<string>('transfer_upload', { targetId: target.id, local, remoteDir, id }); setJobs(js => js.map(j => j.id === id ? { ...j, state: 'ok', result } : j)); onLog(`已上传 ${local} 到 ${target.name}:${result}`, 'ok'); void load(remoteDir) }
    catch (e) { setJobs(js => js.map(j => j.id === id ? { ...j, state: 'fail', result: displayError(e) } : j)) }
  }
  const download = async (entry: RemoteEntry) => {
    const id = newId(); const remote = `${(dir?.path ?? path).replace(/\/$/, '')}/${entry.name}`
    setJobs(js => [{ id, label: `下载 ${remote}`, done: 0, total: entry.kind === 'file' ? entry.size : 0, state: 'run' as const }, ...js].slice(0, 12))
    try { const result = await invoke<string>('transfer_download', { targetId: target.id, remote, localDir: store.get('robolink-download-dir') || null, id }); setJobs(js => js.map(j => j.id === id ? { ...j, state: 'ok', result } : j)); onLog(`已下载 ${remote} 到 ${result}`, 'ok'); onNotify(`已保存到 ${result}`) }
    catch (e) { setJobs(js => js.map(j => j.id === id ? { ...j, state: 'fail', result: displayError(e) } : j)) }
  }
  // Files dropped onto the window from the file manager arrive with their local paths.
  useEffect(() => {
    if (!active) return
    let off: (() => void) | undefined; let gone = false
    void getCurrentWebview().onDragDropEvent(e => {
      if (e.payload.type === 'over' || e.payload.type === 'enter') setDragging(true)
      else if (e.payload.type === 'leave') setDragging(false)
      else if (e.payload.type === 'drop') { setDragging(false); for (const p of e.payload.paths) void upload(p) }
    }).then(f => { if (gone) f(); else off = f }).catch(() => {})
    return () => { gone = true; off?.() }
  }, [active, target.id])
  const up = () => { const p = (dir?.path ?? path).replace(/\/[^/]*\/?$/, '') || '/'; void load(p) }
  return <section className={`panel detail-panel files-panel ${dragging ? 'dragging' : ''}`}>
    <div className="panel-heading"><div className="heading-icon cable-bg"><FolderUp size={18}/></div><div><h2>文件传输</h2><p className="link-finder-sub">把文件或文件夹拖进窗口即上传到当前目录；点下载保存到 ~/下载/RoboLink/{target.name}。</p></div></div>
    <ErrorLine error={error} onClose={() => setError('')}/>
    <form className="path-bar" onSubmit={e => { e.preventDefault(); void load(input) }}><button type="button" className="icon-button" onClick={up} title="上一级" aria-label="上一级"><ArrowUp size={15}/></button><input value={input} onChange={e => setInput(e.target.value)} spellCheck={false} aria-label="机器人路径"/><button className="button button-subtle" type="submit">{loading ? <LoaderCircle className="spin-icon" size={13}/> : <RefreshCw size={13}/>}打开</button></form>
    <div className="file-list">{dir?.entries.map(e => <div className="file-row" key={e.name}><span className="file-icon">{e.kind === 'dir' ? <Folder size={15}/> : <File size={15}/>}</span>{e.kind === 'dir' ? <button className="file-name link" onClick={() => void load(`${dir.path.replace(/\/$/, '')}/${e.name}`)}>{e.name}</button> : <span className="file-name">{e.name}</span>}<small>{e.kind === 'dir' ? '文件夹' : formatBytes(e.size)}</small><small>{e.modified ? new Date(e.modified * 1000).toLocaleString('zh-CN', { hour12: false }) : ''}</small><button className="icon-button" title="下载" aria-label={`下载 ${e.name}`} onClick={() => void download(e)}><Download size={14}/></button></div>)}{dir && !dir.entries.length && <p className="small-muted">空目录</p>}</div>
    <form className="path-bar" onSubmit={e => { e.preventDefault(); if (localPath.trim()) { void upload(localPath.trim()); setLocalPath('') } }}><input value={localPath} onChange={e => setLocalPath(e.target.value)} placeholder="或输入本机文件/文件夹路径上传，如 ~/ws/build/app.tar.gz" spellCheck={false}/><button className="button button-primary" type="submit" disabled={!localPath.trim()}><Upload size={13}/>上传到当前目录</button></form>
    {jobs.length > 0 && <div className="job-list">{jobs.map(j => <div className={`job ${j.state}`} key={j.id}><span>{j.label}</span><small>{j.state === 'run' ? `${formatBytes(j.done)}${j.total ? ` / ${formatBytes(j.total)}` : ''}` : j.state === 'ok' ? `完成 · ${j.result}` : j.result}</small>{j.state === 'run' && j.total > 0 && <i style={{ width: `${Math.min(100, j.done / j.total * 100)}%` }}/>}</div>)}</div>}
    {dragging && <div className="drop-hint"><Upload size={22}/>松开上传到 {dir?.path ?? path}</div>}
  </section>
}

function CommandsTab({ target, runPrivileged, onLog, onTerminal }: Common & { active: boolean }) {
  const key = 'robolink-saved-commands'
  const [items, setItems] = useState<SavedCommand[]>(() => store.json<SavedCommand[]>(key, [
    { id: 'ex1', name: '查看 ROS 2 话题', command: 'source /opt/ros/*/setup.bash && ros2 topic list', sudo: false, timeout: 30 },
    { id: 'ex2', name: '磁盘占用', command: 'df -h /; du -sh ~/* 2>/dev/null | sort -h | tail', sudo: false, timeout: 30 },
  ]))
  const [edit, setEdit] = useState<SavedCommand | null>(null)
  const [results, setResults] = useState<Record<string, CommandResult & { at: string }>>({})
  const [running, setRunning] = useState('')
  const [error, setError] = useState('')
  const persist = (next: SavedCommand[]) => { setItems(next); store.setJson(key, next) }
  const clearResult = (id: string) => setResults(r => { const next = { ...r }; delete next[id]; return next })
  const run = async (c: SavedCommand) => {
    setRunning(c.id); setError('')
    try {
      const call = (sudoPassword?: string) => invoke<CommandResult>('run_saved_command', { targetId: target.id, command: c.command, timeoutSecs: c.timeout, sudoPassword: sudoPassword ?? null })
      const result = c.sudo ? await runPrivileged(`以 sudo 执行「${c.name}」`, async pw => { if (!pw) throw new Error('[需要sudo] 这条命令设置了用 sudo 执行'); return call(pw) }) : await call()
      setResults(r => ({ ...r, [c.id]: { ...result, at: new Date().toLocaleTimeString('zh-CN', { hour12: false }) } }))
      onLog(`执行「${c.name}」：退出码 ${result.code ?? '未知'}（${(result.millis / 1000).toFixed(1)} 秒）`, result.code === 0 ? 'ok' : 'warn')
    } catch (e) { setError(displayError(e)) } finally { setRunning('') }
  }
  return <section className="panel detail-panel">
    <div className="panel-heading"><div className="heading-icon cable-bg"><Terminal size={18}/></div><div><h2>常用命令</h2><p className="link-finder-sub">保存启动脚本、编译、检查命令，一键在机器人上执行并看输出。所有机器人共用这份列表。</p></div><span className="command-actions push-right">{Object.keys(results).length > 0 && <button className="button button-subtle" onClick={() => setResults({})}><Eraser size={13}/>清空所有结果</button>}<button className="button button-primary" onClick={() => setEdit({ id: newId(), name: '', command: '', sudo: false, timeout: 60 })}><Plus size={14}/>新建</button></span></div>
    <ErrorLine error={error} onClose={() => setError('')}/>
    {edit && <form className="command-edit" onSubmit={e => { e.preventDefault(); if (!edit.name.trim() || !edit.command.trim()) return; persist(items.some(i => i.id === edit.id) ? items.map(i => i.id === edit.id ? edit : i) : [...items, edit]); setEdit(null) }}>
      <label>名称<input value={edit.name} onChange={e => setEdit({ ...edit, name: e.target.value })} placeholder="如：启动底盘驱动" autoFocus/></label>
      <label>命令（可多行，按 sh 执行）<textarea value={edit.command} onChange={e => setEdit({ ...edit, command: e.target.value })} rows={4} spellCheck={false} placeholder="cd ~/ws && source install/setup.bash && ros2 launch …"/></label>
      <span className="share-row"><label className="check-label"><input type="checkbox" checked={edit.sudo} onChange={e => setEdit({ ...edit, sudo: e.target.checked })}/>用 sudo 执行</label><label>超时（秒）<input type="number" min={5} max={600} value={edit.timeout} onChange={e => setEdit({ ...edit, timeout: Number(e.target.value) || 60 })}/></label><button className="button button-primary" type="submit"><Save size={13}/>保存</button><button className="button button-subtle" type="button" onClick={() => setEdit(null)}>取消</button></span>
      <small className="small-muted">需要一直运行的程序（launch、节点）请用「在终端运行」，这里的执行会在超时后结束。</small>
    </form>}
    <div className="command-list">{items.map(c => <div className="command-item" key={c.id}>
      <div className="command-head"><strong>{c.name}{c.sudo && <span className="current-badge muted-badge">sudo</span>}</strong><span className="command-actions"><button className="button button-primary" onClick={() => void run(c)} disabled={!!running}>{running === c.id ? <LoaderCircle className="spin-icon" size={13}/> : <Play size={13}/>}执行</button><button className="button button-subtle" onClick={() => onTerminal(c.sudo ? `sudo sh -c ${JSON.stringify(c.command)}` : c.command)} title="在 SSH 终端里运行（适合长时间运行的程序）"><Terminal size={13}/>在终端运行</button><button className="icon-button" onClick={() => setEdit(c)} title="编辑" aria-label="编辑"><Save size={13}/></button><button className="icon-button" onClick={() => persist(items.filter(i => i.id !== c.id))} title="删除" aria-label="删除"><Trash2 size={13}/></button></span></div>
      <code className="command-code">{c.command}</code>
      {results[c.id] && <div className="command-output"><div className="command-result-head"><small className={results[c.id].code === 0 ? 'ok-text' : 'warn-text'}>{results[c.id].at} · 退出码 {results[c.id].code ?? '未知'} · {(results[c.id].millis / 1000).toFixed(1)} 秒</small><span><button className="text-button inline" onClick={() => void navigator.clipboard?.writeText(results[c.id].output)}>复制</button><button className="text-button inline" onClick={() => clearResult(c.id)}>清除结果</button></span></div><pre>{results[c.id].output || '（没有输出）'}</pre></div>}
    </div>)}{!items.length && <p className="small-muted">还没有保存的命令。</p>}</div>
  </section>
}

const FORWARD_PRESETS = [
  { label: 'Foxglove Bridge', port: 8765 },
  { label: 'rosbridge', port: 9090 },
  { label: 'Web 界面', port: 8080 },
  { label: 'Jupyter', port: 8888 },
]

function ForwardTab({ target, active, onLog }: Common & { active: boolean }) {
  const [list, setList] = useState<Forward[]>([])
  const [form, setForm] = useState({ local: '8080', host: '127.0.0.1', remote: '8080' })
  const [error, setError] = useState('')
  const refresh = () => invoke<Forward[]>('forward_list').then(setList).catch(e => setError(displayError(e)))
  useEffect(() => { if (active) void refresh() }, [active])
  const start = async (local: number, host: string, remote: number) => {
    setError('')
    try { setList(await invoke<Forward[]>('forward_start', { targetId: target.id, localPort: local, remoteHost: host, remotePort: remote })); onLog(`端口转发：本机 127.0.0.1:${local} → 机器人 ${host}:${remote}`, 'ok') }
    catch (e) { setError(displayError(e)) }
  }
  const stop = async (f: Forward) => { try { setList(await invoke<Forward[]>('forward_stop', { localPort: f.localPort })); onLog(`已停止端口转发 ${f.localPort}`, 'warn') } catch (e) { setError(displayError(e)) } }
  return <section className="panel detail-panel">
    <div className="panel-heading"><div className="heading-icon cable-bg"><Router size={18}/></div><div><h2>端口转发</h2><p className="link-finder-sub">把机器人上的网页、可视化或调试端口映射到本机，经已连接的 SSH 通道，不用改防火墙。</p></div><button className="icon-button push-right" onClick={() => void refresh()} aria-label="刷新"><RefreshCw size={14}/></button></div>
    <ErrorLine error={error} onClose={() => setError('')}/>
    <div className="preset-row">{FORWARD_PRESETS.map(p => <button key={p.port} className="log-chip" onClick={() => void start(p.port, '127.0.0.1', p.port)}>{p.label} :{p.port}</button>)}</div>
    <form className="share-row" onSubmit={e => { e.preventDefault(); void start(Number(form.local), form.host, Number(form.remote)) }}><label>本机端口<input value={form.local} onChange={e => setForm({ ...form, local: e.target.value })} inputMode="numeric"/></label><label>机器人侧主机<input value={form.host} onChange={e => setForm({ ...form, host: e.target.value })} spellCheck={false}/></label><label>机器人侧端口<input value={form.remote} onChange={e => setForm({ ...form, remote: e.target.value })} inputMode="numeric"/></label><button className="button button-primary" type="submit"><Plug size={13}/>开始转发</button></form>
    <div className="forward-list">{list.map(f => <div className="info-row" key={f.localPort}><span><span className={`state-label ${f.active ? 'state-ok' : 'state-down'}`}><i/></span>127.0.0.1:{f.localPort} → {f.remoteHost}:{f.remotePort}</span><strong className="forward-actions"><a href={`http://127.0.0.1:${f.localPort}`} target="_blank" rel="noreferrer" title="在浏览器打开"><ExternalLink size={13}/></a><button className="text-button inline" onClick={() => void stop(f)}>停止</button></strong></div>)}{!list.length && <p className="small-muted">没有转发。连接断开或机器人重启后转发会失效，需要重新开始。</p>}</div>
  </section>
}

function ProcessTab({ target, active, runPrivileged, onLog }: Common & { active: boolean }) {
  const [rows, setRows] = useState<ProcessRow[]>([])
  const [sort, setSort] = useState<'cpu' | 'mem'>('cpu')
  const [query, setQuery] = useState('')
  const [auto, setAuto] = useState(true)
  const [error, setError] = useState('')
  const [pending, setPending] = useState<{ pid: number; sig: 'TERM' | 'KILL' } | null>(null)
  const load = async () => { try { setRows(await invoke<ProcessRow[]>('process_list', { targetId: target.id, sort })); setError('') } catch (e) { setError(displayError(e)) } }
  useEffect(() => { if (!active) return; void load(); if (!auto) return; const t = window.setInterval(() => void load(), 3000); return () => window.clearInterval(t) }, [active, sort, auto, target.id])
  const signal = async (p: ProcessRow, sig: 'TERM' | 'KILL') => {
    if (!pending || pending.pid !== p.pid || pending.sig !== sig) { setPending({ pid: p.pid, sig }); window.setTimeout(() => setPending(cur => cur?.pid === p.pid ? null : cur), 4000); return }
    setPending(null)
    try { await runPrivileged(`结束进程 ${p.command}（${p.pid}）`, pw => invoke('process_signal', { targetId: target.id, pid: p.pid, signal: sig, sudoPassword: pw ?? null })); onLog(`已向 ${p.command}（${p.pid}）发送 ${sig}`, 'warn'); void load() }
    catch (e) { setError(displayError(e)) }
  }
  const visible = rows.filter(r => !query || `${r.command} ${r.args} ${r.user} ${r.pid}`.toLowerCase().includes(query.toLowerCase()))
  const fmtTime = (s: number) => s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m` : s < 86400 ? `${Math.floor(s / 3600)}h${Math.floor(s % 3600 / 60)}m` : `${Math.floor(s / 86400)}d`
  return <section className="panel detail-panel">
    <div className="panel-heading"><div className="heading-icon cable-bg"><Activity size={18}/></div><div><h2>进程</h2><p className="link-finder-sub">按 CPU 或内存排序的前 120 个进程，每 3 秒刷新。</p></div></div>
    <ErrorLine error={error} onClose={() => setError('')}/>
    <div className="share-row"><input value={query} onChange={e => setQuery(e.target.value)} placeholder="搜索进程名/参数/PID" spellCheck={false}/><select value={sort} onChange={e => setSort(e.target.value as 'cpu' | 'mem')}><option value="cpu">按 CPU</option><option value="mem">按内存</option></select><label className="check-label"><input type="checkbox" checked={auto} onChange={e => setAuto(e.target.checked)}/>自动刷新</label></div>
    <div className="process-table"><div className="process-row head"><span>PID</span><span>用户</span><span>CPU%</span><span>内存</span><span>运行</span><span>命令</span><span/></div>{visible.map(p => <div className="process-row" key={p.pid}><span>{p.pid}</span><span>{p.user}</span><span className={p.cpu > 80 ? 'warn-text' : ''}>{p.cpu.toFixed(1)}</span><span>{formatBytes(p.rssKb * 1024)}</span><span>{fmtTime(p.elapsedSecs)}</span><span className="process-args" title={p.args}><b>{p.command}</b> {p.args}</span><span className="process-actions"><button className="text-button inline" onClick={() => void signal(p, 'TERM')}>{pending?.pid === p.pid && pending.sig === 'TERM' ? '确认结束？' : '结束'}</button><button className="text-button inline danger" onClick={() => void signal(p, 'KILL')}>{pending?.pid === p.pid && pending.sig === 'KILL' ? '确认强杀？' : '强杀'}</button></span></div>)}</div>
  </section>
}

const DEVICE_ICONS: Record<string, typeof Cpu> = { usb: Usb, serial: Plug, camera: Camera, can: Network, bus: CircuitBoard, audio: Volume2, net: Router, disk: HardDrive, groups: Users, kernel: ScrollText }
const toneLabel = (tone: string) => tone === 'ok' ? '正常' : tone === 'warn' ? '注意' : tone === 'err' ? '异常' : ''

function DevicesTab({ target, active }: Common & { active: boolean }) {
  const [sections, setSections] = useState<ReportSection[] | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [checkedAt, setCheckedAt] = useState('')
  const load = async () => {
    setLoading(true); setError('')
    try { setSections(await invoke<ReportSection[]>('peripherals_report', { targetId: target.id })); setCheckedAt(new Date().toLocaleTimeString('zh-CN', { hour12: false })) }
    catch (e) { setError(displayError(e)) } finally { setLoading(false) }
  }
  useEffect(() => { if (active && !sections) void load() }, [active, target.id])
  const cards = sections?.filter(s => s.key !== 'kernel') ?? []
  const kernel = sections?.find(s => s.key === 'kernel')
  const issues = cards.reduce((n, s) => n + s.items.filter(i => i.tone === 'warn' || i.tone === 'err').length, 0)
  return <section className="panel detail-panel">
    <div className="panel-heading"><div className="heading-icon cable-bg"><Usb size={18}/></div><div><h2>外设检查</h2><p className="link-finder-sub">USB、串口、摄像头、CAN、I2C/SPI、声卡、网口、磁盘和访问权限。</p></div><button className="button button-subtle push-right" onClick={() => void load()} disabled={loading}>{loading ? <LoaderCircle className="spin-icon" size={13}/> : <RefreshCw size={13}/>}重新检查</button></div>
    <ErrorLine error={error} onClose={() => setError('')}/>
    {!sections && loading && <div className="empty-state"><LoaderCircle className="spin-icon" size={14}/><span>正在检查机器人外设…</span></div>}
    {sections && <>
      <div className="device-summary">
        {cards.filter(s => !['groups', 'net', 'disk'].includes(s.key)).map(s => { const Icon = DEVICE_ICONS[s.key] ?? Cpu; return <span key={s.key} className={s.items.length ? '' : 'none'}><Icon size={13}/>{s.title}<b>{s.items.length}</b></span> })}
        <em className={issues ? 'warn' : 'ok'}>{issues ? `${issues} 项需要注意` : '没有发现问题'}{checkedAt && ` · ${checkedAt} 检查`}</em>
      </div>
      <div className="device-grid">{cards.map(s => { const Icon = DEVICE_ICONS[s.key] ?? Cpu; return <div className="device-card" key={s.key}>
        <div className="device-card-head"><span className="device-card-icon"><Icon size={15}/></span><strong>{s.title}</strong><span className="device-count">{s.items.length}</span></div>
        {s.items.length ? <ul className="device-rows">{s.items.map((it, i) => <li key={`${it.name}-${i}`} className={`tone-${it.tone || 'none'}`}>
          <i className="device-dot" title={toneLabel(it.tone)}/>
          <span className="device-copy"><b className={it.name.startsWith('/') || s.key === 'net' ? 'mono' : ''}>{it.name}</b><small>{it.detail}</small>{it.value != null && <span className="device-bar"><span style={{ width: `${Math.min(100, it.value)}%` }}/></span>}</span>
          {it.value != null && <span className="device-value">{it.value}%</span>}
        </li>)}</ul> : <p className="device-empty">未检测到</p>}
        {s.notes.map(n => <p className="device-note" key={n}>{n}</p>)}
      </div> })}</div>
      {kernel && <div className="device-card device-kernel">
        <div className="device-card-head"><span className="device-card-icon"><ScrollText size={15}/></span><strong>{kernel.title}</strong><span className="device-sub">USB、串口、摄像头、CAN、I2C 相关和错误，最近 30 条</span></div>
        {kernel.lines.length ? <div className="device-log">{kernel.lines.map((l, i) => <div key={i} className={`log-line ${levelOf(l)}`}>{l}</div>)}</div> : <p className="device-empty">没有相关内核消息</p>}
        {kernel.notes.map(n => <p className="device-note" key={n}>{n}</p>)}
      </div>}
    </>}
  </section>
}

function RosTab({ target, active }: Common & { active: boolean }) {
  const [domain, setDomain] = useState(() => store.get(`robolink-ros-domain-${target.id}`, ''))
  const [setup, setSetup] = useState(() => store.get(`robolink-ros-setup-${target.id}`, ''))
  const [overview, setOverview] = useState<RosOverview | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [topicQuery, setTopicQuery] = useState('')
  const [nodeQuery, setNodeQuery] = useState('')
  const [detail, setDetail] = useState<{ topic: string; action: string; text: string; loading: boolean } | null>(null)
  const args = () => ({ targetId: target.id, domain: domain.trim() === '' ? null : Number(domain), setup: setup.trim() || null })
  const load = async () => {
    store.set(`robolink-ros-domain-${target.id}`, domain); store.set(`robolink-ros-setup-${target.id}`, setup)
    setLoading(true); setError('')
    try { setOverview(await invoke<RosOverview>('ros2_overview', args())) } catch (e) { setError(displayError(e)) } finally { setLoading(false) }
  }
  useEffect(() => { if (active && !overview) void load() }, [active, target.id])
  const topicAction = async (topic: string, action: 'echo' | 'hz' | 'info') => {
    setDetail({ topic, action, text: '', loading: true })
    try { const text = await invoke<string>('ros2_topic', { ...args(), topic, action }); setDetail(d => d && d.topic === topic && d.action === action ? { topic, action, text, loading: false } : d) }
    catch (e) { setDetail(d => d && d.topic === topic && d.action === action ? { topic, action, text: displayError(e), loading: false } : d) }
  }
  const match = (text: string, q: string) => !q || text.toLowerCase().includes(q.toLowerCase())
  const topics = overview?.topics.filter(t => match(`${t.name} ${t.kind}`, topicQuery)) ?? []
  const nodes = overview?.nodes.filter(n => match(n, nodeQuery)) ?? []
  const ACTIONS: { id: 'echo' | 'hz' | 'info'; label: string; icon: typeof Cpu }[] = [{ id: 'echo', label: '看一条', icon: Eye }, { id: 'hz', label: '频率', icon: Activity }, { id: 'info', label: '信息', icon: Info }]
  return <section className="panel detail-panel">
    <div className="panel-heading"><div className="heading-icon cable-bg"><Zap size={18}/></div><div><h2>ROS 2</h2><p className="link-finder-sub">节点和话题列表；选中话题可以看一条消息、测频率、看发布者和订阅者。</p></div></div>
    <form className="ros-config" onSubmit={e => { e.preventDefault(); void load() }}><label>ROS_DOMAIN_ID<input value={domain} onChange={e => setDomain(e.target.value.replace(/\D/g, ''))} placeholder="默认 0" inputMode="numeric"/></label><label className="grow">工作空间 setup（可选，自定义消息类型需要）<input value={setup} onChange={e => setSetup(e.target.value)} placeholder="~/ros2_ws/install/setup.sh" spellCheck={false}/></label><button className="button button-primary" type="submit" disabled={loading}>{loading ? <LoaderCircle className="spin-icon" size={13}/> : <RefreshCw size={13}/>}{overview ? '刷新' : '读取'}</button></form>
    <ErrorLine error={error} onClose={() => setError('')}/>
    {!overview && loading && <div className="empty-state"><LoaderCircle className="spin-icon" size={14}/><span>正在读取节点和话题（最多约 25 秒）…</span></div>}
    {overview && !overview.available && <div className="inline-hint"><AlertTriangle size={14}/><span>{overview.note ?? '没有找到 ROS 2'}</span></div>}
    {overview?.available && <>
      <div className="ros-stats"><span><small>发行版</small><b>{overview.distro || '未知'}</b></span><span><small>节点</small><b>{overview.nodes.length}</b></span><span><small>话题</small><b>{overview.topics.length}</b></span><span><small>DOMAIN_ID</small><b>{domain || '0'}</b></span>{overview.note && <em>{overview.note}</em>}</div>
      <div className="ros-grid">
        <div className="device-card ros-card">
          <div className="device-card-head"><span className="device-card-icon"><Boxes size={15}/></span><strong>节点</strong><span className="device-count">{nodes.length}</span><input className="inline-search push-right" value={nodeQuery} onChange={e => setNodeQuery(e.target.value)} placeholder="搜索节点" spellCheck={false}/></div>
          <ul className="ros-rows">{nodes.map(n => <li key={n}><i className="device-dot"/><code>{n}</code></li>)}{!nodes.length && <p className="device-empty">{overview.nodes.length ? '没有匹配的节点' : '没有发现节点，检查 ROS_DOMAIN_ID 是否一致'}</p>}</ul>
        </div>
        <div className="device-card ros-card">
          <div className="device-card-head"><span className="device-card-icon"><Radio size={15}/></span><strong>话题</strong><span className="device-count">{topics.length}</span><input className="inline-search push-right" value={topicQuery} onChange={e => setTopicQuery(e.target.value)} placeholder="搜索话题或类型" spellCheck={false}/></div>
          <ul className="ros-rows topics">{topics.map(t => { const open = detail?.topic === t.name; return <li key={t.name} className={open ? 'open' : ''}>
            <div className="ros-topic-row"><span className="ros-topic-copy"><code>{t.name}</code><small>{t.kind}</small></span>
              <span className="ros-seg">{ACTIONS.map(a => { const Icon = a.icon; return <button key={a.id} type="button" className={open && detail?.action === a.id ? 'on' : ''} onClick={() => void topicAction(t.name, a.id)} title={`ros2 topic ${a.id} ${t.name}`}><Icon size={12}/>{a.label}</button> })}</span>
            </div>
            {open && detail && <div className="ros-detail"><div className="ros-detail-head"><code>ros2 topic {detail.action} {detail.topic}</code><button className="icon-button" onClick={() => setDetail(null)} aria-label="收起"><X size={13}/></button></div>{detail.loading ? <div className="empty-state"><LoaderCircle className="spin-icon" size={14}/><span>等待中（最多 8 秒）…</span></div> : <pre>{detail.text || '（没有输出）'}</pre>}</div>}
          </li> })}{!topics.length && <p className="device-empty">没有匹配的话题</p>}</ul>
        </div>
      </div>
    </>}
  </section>
}

function TimeTab({ target, active, runPrivileged, onLog }: Common & { active: boolean }) {
  const [status, setStatus] = useState<TimeStatus | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const load = async () => { try { setStatus(await invoke<TimeStatus>('time_status', { targetId: target.id })); setError('') } catch (e) { setError(displayError(e)) } }
  useEffect(() => { if (active) void load() }, [active, target.id])
  const sync = async () => {
    setBusy(true); setError('')
    try { const s = await runPrivileged('同步机器人时间', pw => invoke<TimeStatus>('time_sync', { targetId: target.id, sudoPassword: pw ?? null })); setStatus(s); onLog(`已把 ${target.name} 的时间同步为本机时间，现在相差 ${s.offset.toFixed(2)} 秒`, 'ok') }
    catch (e) { setError(displayError(e)) } finally { setBusy(false) }
  }
  const fmt = (epoch: number) => new Date(epoch * 1000).toLocaleString('zh-CN', { hour12: false })
  const off = status ? Math.abs(status.offset) : 0
  return <section className="panel detail-panel">
    <div className="panel-heading"><div className="heading-icon cable-bg"><Clock3 size={18}/></div><div><h2>时间同步</h2><p className="link-finder-sub">机器人没有电池时钟又不能上网时，重启后时间会错，导致 apt、证书、日志时间和 ROS 消息时间戳出问题。</p></div><button className="icon-button push-right" onClick={() => void load()} aria-label="刷新"><RefreshCw size={14}/></button></div>
    <ErrorLine error={error} onClose={() => setError('')}/>
    {status && <div className="time-grid">
      <div className="info-row"><span>机器人时间</span><strong>{fmt(status.robotEpoch)} {status.timezone}</strong></div>
      <div className="info-row"><span>本机时间</span><strong>{fmt(status.localEpoch)}</strong></div>
      <div className="info-row"><span>相差</span><strong className={off > 2 ? 'warn-text' : 'ok-text'}>{status.offset >= 0 ? '快' : '慢'} {off < 120 ? `${off.toFixed(2)} 秒` : off < 7200 ? `${(off / 60).toFixed(1)} 分钟` : off < 172800 ? `${(off / 3600).toFixed(1)} 小时` : `${(off / 86400).toFixed(0)} 天`}</strong></div>
      <div className="info-row"><span>NTP 已同步</span><strong>{status.ntp == null ? '未知' : status.ntp ? '是' : '否'}</strong></div>
    </div>}
    <div className="share-row"><button className="button button-primary" onClick={() => void sync()} disabled={busy}>{busy ? <LoaderCircle className="spin-icon" size={13}/> : <Clock3 size={13}/>}把机器人时间设为本机时间</button><small className="small-muted">执行 sudo date -u -s @&lt;本机时间&gt;，并尝试写入硬件时钟。若机器人开着 NTP 且能上网，它之后会自己校准。</small></div>
  </section>
}

