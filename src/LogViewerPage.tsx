import { useEffect, useMemo, useRef, useState } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import { AlertTriangle, Columns2, Copy, Eraser, LoaderCircle, Pause, Play, Plus, Rows2, Square, Star, Trash2, X } from 'lucide-react'
import { displayError, SUDO_MARK, store, type BasicTarget, type RunPrivileged } from './common'

type Kind = 'file' | 'journal' | 'journal-user' | 'dmesg'
type Source = { kind: Kind; arg: string }
type Line = { n: number; text: string; level: '' | 'error' | 'warn' }
type StreamData = { id: string; data: string }
type StreamExit = { id: string; message?: string | null }
type Layout = 'single' | 'columns' | 'rows'

const MAX_LINES = 5000
const ERROR_RE = /\b(error|errors|err|fatal|fail|failed|failure|critical|crit|panic|exception|traceback|segfault|abort(ed)?)\b|\[(E|ERROR|FATAL)\]|错误|失败|异常|崩溃/i
const WARN_RE = /\b(warn|warning|warnings|deprecated|timeout|timed out|retry(ing)?|refused|unreachable)\b|\[(W|WARN|WARNING)\]|警告|超时/i
const KEYWORD_COLORS = ['kw-1', 'kw-2', 'kw-3', 'kw-4', 'kw-5', 'kw-6']
const PRESETS: { label: string; source: Source }[] = [
  { label: '系统日志 /var/log/syslog', source: { kind: 'file', arg: '/var/log/syslog' } },
  { label: 'journalctl（全部）', source: { kind: 'journal', arg: '' } },
  { label: '内核消息 dmesg', source: { kind: 'dmesg', arg: '' } },
]

export const levelOf = (text: string): Line['level'] => ERROR_RE.test(text) ? 'error' : WARN_RE.test(text) ? 'warn' : ''
const sourceLabel = (s: Source) => s.kind === 'file' ? s.arg : s.kind === 'journal' ? `journalctl${s.arg ? ` -u ${s.arg}` : ''}` : s.kind === 'journal-user' ? `journalctl --user${s.arg ? ` -u ${s.arg}` : ''}` : 'dmesg -w'
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

function Highlighted({ text, keywords }: { text: string; keywords: string[] }) {
  if (!keywords.length) return <>{text}</>
  const re = new RegExp(`(${keywords.map(escapeRe).join('|')})`, 'gi')
  const parts = text.split(re)
  return <>{parts.map((part, i) => {
    const k = keywords.findIndex(w => w.toLowerCase() === part.toLowerCase())
    return k >= 0 ? <mark key={i} className={KEYWORD_COLORS[k % KEYWORD_COLORS.length]}>{part}</mark> : <span key={i}>{part}</span>
  })}</>
}

function LogPane({ index, target, connected, keywords, saved, onSave, runPrivileged }: { index: number; target?: BasicTarget; connected: boolean; keywords: string[]; saved: Source[]; onSave: (s: Source) => void; runPrivileged: RunPrivileged }) {
  const paneKey = `robolink-log-pane-${index}-${target?.id ?? ''}`
  const [source, setSource] = useState<Source>(() => store.json<Source>(paneKey, index === 0 ? PRESETS[0].source : PRESETS[1].source))
  const [lines, setLines] = useState<Line[]>([])
  const [streamId, setStreamId] = useState('')
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState('')
  const [needSudo, setNeedSudo] = useState(false)
  const [filter, setFilter] = useState('')
  const [onlyIssues, setOnlyIssues] = useState(false)
  const [follow, setFollow] = useState(true)
  const [wrap, setWrap] = useState(true)
  const [history, setHistory] = useState(300)
  const [quiet, setQuiet] = useState(false)
  const [viaSudo, setViaSudo] = useState(false)
  const idRef = useRef(''); const carryRef = useRef(''); const counterRef = useRef(0)
  const bodyRef = useRef<HTMLDivElement>(null)

  useEffect(() => { store.setJson(paneKey, source) }, [paneKey, source])
  useEffect(() => {
    let offData: UnlistenFn | undefined; let offExit: UnlistenFn | undefined; let gone = false
    void listen<StreamData>('stream-data', e => {
      if (e.payload.id !== idRef.current) return
      const text = carryRef.current + e.payload.data
      const parts = text.split('\n')
      carryRef.current = parts.pop() ?? ''
      if (!parts.length) return
      setLines(old => {
        const added = parts.map(t => { const clean = t.replace(/\r$/, ''); return { n: ++counterRef.current, text: clean, level: levelOf(clean) } })
        const next = old.concat(added)
        return next.length > MAX_LINES ? next.slice(next.length - MAX_LINES) : next
      })
    }).then(f => { if (gone) f(); else offData = f })
    void listen<StreamExit>('stream-exit', e => {
      if (e.payload.id !== idRef.current) return
      idRef.current = ''; setStreamId('')
      const msg = e.payload.message ?? ''
      if (msg.startsWith(SUDO_MARK)) { setNeedSudo(true); setError(`权限不足：${msg.slice(SUDO_MARK.length)}`) }
      else if (msg) setError(msg)
    }).then(f => { if (gone) f(); else offExit = f })
    return () => { gone = true; offData?.(); offExit?.(); if (idRef.current) void invoke('stream_stop', { id: idRef.current }) }
  }, [])
  // A new robot: stop the old stream.
  useEffect(() => { void stop(); setLines([]); setError('') }, [target?.id])
  useEffect(() => { if (follow && bodyRef.current) bodyRef.current.scrollTop = bodyRef.current.scrollHeight }, [lines, follow])

  const start = async (sudo = false) => {
    if (!target) return
    await stop()
    setStarting(true); setError(''); setNeedSudo(false); carryRef.current = ''
    setLines([])
    try {
      const run = (sudoPassword?: string) => invoke<string>('stream_start', { targetId: target.id, kind: source.kind, arg: source.arg, lines: history, sudoPassword: sudoPassword ?? null })
      const id = sudo
        ? await runPrivileged(`以 sudo 查看 ${sourceLabel(source)}`, async pw => { if (!pw) throw new Error(`${SUDO_MARK}读取这个日志需要 sudo`); return run(pw) })
        : await run()
      idRef.current = id; setStreamId(id); setFollow(true); setViaSudo(sudo)
    } catch (e) { setError(displayError(e)) }
    finally { setStarting(false) }
  }
  // journalctl prints nothing when the caller may not read the journal that holds the unit
  // (e.g. a user service while journald keeps logs only in the system journal).
  useEffect(() => {
    setQuiet(false)
    if (!streamId || lines.length) return
    const timer = window.setTimeout(() => setQuiet(true), 4000)
    return () => window.clearTimeout(timer)
  }, [streamId, lines.length > 0])
  const stop = async () => { const id = idRef.current; idRef.current = ''; setStreamId(''); if (id) await invoke('stream_stop', { id }).catch(() => {}) }
  const onScroll = () => { const el = bodyRef.current; if (!el) return; const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 30; if (atBottom !== follow) setFollow(atBottom) }

  const visible = useMemo(() => {
    let rows = lines
    if (onlyIssues) rows = rows.filter(l => l.level)
    if (filter.trim()) { const f = filter.toLowerCase(); rows = rows.filter(l => l.text.toLowerCase().includes(f)) }
    return rows.slice(-2000)
  }, [lines, filter, onlyIssues])
  const counts = useMemo(() => ({ error: lines.filter(l => l.level === 'error').length, warn: lines.filter(l => l.level === 'warn').length }), [lines])

  return <section className="panel log-pane">
    <div className="log-pane-bar">
      <select value={source.kind} onChange={e => setSource({ kind: e.target.value as Kind, arg: e.target.value === 'file' ? (source.kind === 'file' ? source.arg : '') : '' })} aria-label="日志来源">
        <option value="file">文件</option><option value="journal">系统服务 journalctl</option><option value="journal-user">用户服务 journalctl --user</option><option value="dmesg">dmesg</option>
      </select>
      {source.kind !== 'dmesg' && <input className="log-path" value={source.arg} onChange={e => setSource({ ...source, arg: e.target.value })} placeholder={source.kind === 'file' ? '日志路径，如 /var/log/syslog 或 ~/ros_ws/log/latest/launch.log' : source.kind === 'journal-user' ? '用户服务名（可空），如 robot-voice.service' : '服务名（可空），如 robot.service；也可粘贴 journalctl --user -u xxx'} spellCheck={false} onKeyDown={e => { if (e.key === 'Enter') void start() }} list={`log-saved-${index}`}/>}
      <datalist id={`log-saved-${index}`}>{saved.filter(s => s.kind === source.kind).map(s => <option key={s.arg} value={s.arg}/>)}</datalist>
      <button className="icon-button" title="收藏这个日志" aria-label="收藏" onClick={() => onSave(source)} disabled={source.kind === 'file' && !source.arg.trim()}><Star size={14}/></button>
      {streamId ? <button className="button button-subtle" onClick={() => void stop()}><Square size={13}/>停止</button> : <button className="button button-primary" onClick={() => void start()} disabled={!connected || starting || (source.kind === 'file' && !source.arg.trim())}>{starting ? <LoaderCircle className="spin-icon" size={13}/> : <Play size={13}/>}查看</button>}
    </div>
    {saved.length > 0 && <div className="log-saved">{saved.map(s => <button key={`${s.kind}:${s.arg}`} className={`log-chip ${s.kind === source.kind && s.arg === source.arg ? 'on' : ''}`} onClick={() => setSource(s)} title={sourceLabel(s)}>{sourceLabel(s).split('/').pop() || sourceLabel(s)}</button>)}</div>}
    <div className="log-pane-tools">
      <input className="log-filter" value={filter} onChange={e => setFilter(e.target.value)} placeholder="过滤（只显示包含的行）" spellCheck={false}/>
      <label className="check-label"><input type="checkbox" checked={onlyIssues} onChange={e => setOnlyIssues(e.target.checked)}/>只看错误/警告</label>
      <label className="check-label"><input type="checkbox" checked={wrap} onChange={e => setWrap(e.target.checked)}/>换行</label>
      <label className="check-label">先读<select value={history} onChange={e => setHistory(Number(e.target.value))}>{[100, 300, 1000, 3000].map(n => <option key={n} value={n}>{n}</option>)}</select>行</label>
      <span className="log-counts"><span className="count-error">错误 {counts.error}</span><span className="count-warn">警告 {counts.warn}</span></span>
      <button className="icon-button" title={follow ? '暂停滚动' : '跟随最新'} aria-label="跟随" onClick={() => setFollow(f => !f)}>{follow ? <Pause size={14}/> : <Play size={14}/>}</button>
      <button className="icon-button" title="复制可见内容" aria-label="复制" onClick={() => void navigator.clipboard?.writeText(visible.map(l => l.text).join('\n'))}><Copy size={14}/></button>
      <button className="icon-button" title="清屏" aria-label="清屏" onClick={() => setLines([])}><Eraser size={14}/></button>
    </div>
    {quiet && streamId && !lines.length && source.kind !== 'file' && !viaSudo && <div className="inline-hint"><AlertTriangle size={14}/><span>{source.kind === 'dmesg' ? '没有输出，可能没有权限读取内核消息。' : '没有输出。可能这个服务确实没有日志，或当前用户读不到它所在的日志（用户服务的日志常写在系统日志里）。'}{source.kind === 'journal' && source.arg && !source.arg.includes('--user') ? ' 如果它是用 systemctl --user 启动的，请把来源换成「用户服务」。' : ''}</span><button className="text-button inline" onClick={() => void start(true)}>用 sudo 查看</button></div>}
    {error && <div className="inline-error"><AlertTriangle size={14}/><span>{error}</span>{needSudo && <button className="text-button inline" onClick={() => void start(true)}>用 sudo 查看</button>}<button onClick={() => setError('')} aria-label="关闭"><X size={13}/></button></div>}
    <div className={`log-body ${wrap ? 'wrap' : ''}`} ref={bodyRef} onScroll={onScroll}>
      {visible.length ? visible.map(l => <div key={l.n} className={`log-line ${l.level}`}><Highlighted text={l.text} keywords={keywords}/></div>) : <div className="log-empty">{!connected ? '连接机器人后可查看日志。' : streamId ? '等待新内容…' : '选择来源后点「查看」，内容会实时追加（tail -F）。'}</div>}
    </div>
    {streamId && <div className="log-status"><span className="pulse-dot"/>实时 · {sourceLabel(source)} · {lines.length} 行{!follow && ' · 已暂停滚动'}</div>}
  </section>
}

export function LogViewerPage({ target, connected, runPrivileged }: { target?: BasicTarget; connected: boolean; runPrivileged: RunPrivileged }) {
  const [layout, setLayout] = useState<Layout>(() => store.get('robolink-log-layout', 'columns') as Layout)
  const [keywordText, setKeywordText] = useState(() => store.get('robolink-log-keywords', ''))
  const savedKey = `robolink-log-sources-${target?.id ?? ''}`
  const [saved, setSaved] = useState<Source[]>(() => store.json<Source[]>(savedKey, []))
  useEffect(() => { setSaved(store.json<Source[]>(savedKey, [])) }, [savedKey])
  useEffect(() => { store.set('robolink-log-layout', layout) }, [layout])
  useEffect(() => { store.set('robolink-log-keywords', keywordText) }, [keywordText])
  const keywords = keywordText.split(/[,，]/).map(s => s.trim()).filter(Boolean).slice(0, 12)
  const save = (s: Source) => { const next = [s, ...saved.filter(x => !(x.kind === s.kind && x.arg === s.arg))].slice(0, 20); setSaved(next); store.setJson(savedKey, next) }
  const remove = (s: Source) => { const next = saved.filter(x => !(x.kind === s.kind && x.arg === s.arg)); setSaved(next); store.setJson(savedKey, next) }
  return <div className="page-stack log-viewer">
    <section className="panel log-toolbar">
      <div className="layout-toggle" role="group" aria-label="布局">
        <button className={layout === 'single' ? 'on' : ''} onClick={() => setLayout('single')} title="单屏"><Square size={14}/>单屏</button>
        <button className={layout === 'columns' ? 'on' : ''} onClick={() => setLayout('columns')} title="左右分屏"><Columns2 size={14}/>左右</button>
        <button className={layout === 'rows' ? 'on' : ''} onClick={() => setLayout('rows')} title="上下分屏"><Rows2 size={14}/>上下</button>
      </div>
      <label className="keyword-field">关键词高亮<input value={keywordText} onChange={e => setKeywordText(e.target.value)} placeholder="用逗号分隔，如 imu, odom, timeout" spellCheck={false}/></label>
      <span className="keyword-preview">{keywords.map((k, i) => <mark key={k} className={KEYWORD_COLORS[i % KEYWORD_COLORS.length]}>{k}</mark>)}</span>
      <span className="small-muted push-right">错误行标红、警告行标黄</span>
    </section>
    {saved.length > 0 && <section className="panel log-saved-manage"><span className="small-muted">已收藏：</span>{saved.map(s => <span className="log-chip" key={`${s.kind}:${s.arg}`}>{sourceLabel(s)}<button onClick={() => remove(s)} aria-label="移除"><Trash2 size={11}/></button></span>)}<span className="small-muted"><Plus size={11}/> 在面板里点星标收藏</span></section>}
    <div className={`log-panes ${layout}`}>
      <LogPane index={0} target={target} connected={connected} keywords={keywords} saved={saved} onSave={save} runPrivileged={runPrivileged}/>
      {layout !== 'single' && <LogPane index={1} target={target} connected={connected} keywords={keywords} saved={saved} onSave={save} runPrivileged={runPrivileged}/>}
    </div>
  </div>
}
