// Shared helpers for the v0.9 pages (wired wizard, log viewer, debug tools).
export const SUDO_MARK = '[需要sudo] '
export const PASSWORD_MARK = '[需要密码] '
export const rawError = (e: unknown) => typeof e === 'string' ? e : e instanceof Error ? e.message : String(e)
export const needsSudo = (e: unknown) => rawError(e).startsWith(SUDO_MARK)
export const displayError = (e: unknown) => { const text = rawError(e); return text.startsWith(SUDO_MARK) ? `需要机器人 sudo 权限：${text.slice(SUDO_MARK.length)}` : text.startsWith(PASSWORD_MARK) ? text.slice(PASSWORD_MARK.length) : text }
export type LogTone = 'ok' | 'warn' | 'info'
export type RunPrivileged = <T>(reason: string, call: (sudoPassword?: string) => Promise<T>) => Promise<T>
export type BasicTarget = { id: string; name: string; host: string; port: number; username: string; macs?: string[]; interface?: string | null; keyLogin?: boolean; hostname?: string | null }
export const ipv4ToInt = (ip: string) => { const p = ip.split('.').map(Number); return p.length === 4 && p.every(n => Number.isInteger(n) && n >= 0 && n <= 255) ? ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0 : null }
export const parseCidr = (text: string): [number, number] | null => { const m = text.trim().match(/^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/); if (!m) return null; const ip = ipv4ToInt(m[1]); const p = Number(m[2]); return ip === null || p < 0 || p > 32 ? null : [ip, p] }
export const maskOf = (p: number) => p === 0 ? 0 : (0xffffffff << (32 - p)) >>> 0
export const sameSubnet = (a: number, b: number, p: number) => ((a & maskOf(p)) >>> 0) === ((b & maskOf(p)) >>> 0)
export const intToIp = (n: number) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.')
export const store = {
  get: (key: string, fallback = '') => { try { return localStorage.getItem(key) ?? fallback } catch { return fallback } },
  set: (key: string, value: string) => { try { localStorage.setItem(key, value) } catch { /* not persisted */ } },
  json: <T,>(key: string, fallback: T): T => { try { const v = localStorage.getItem(key); return v ? JSON.parse(v) as T : fallback } catch { return fallback } },
  setJson: (key: string, value: unknown) => { try { localStorage.setItem(key, JSON.stringify(value)) } catch { /* not persisted */ } },
}
export const formatBytes = (n: number) => n < 1024 ? `${n} B` : n < 1024 ** 2 ? `${(n / 1024).toFixed(1)} KB` : n < 1024 ** 3 ? `${(n / 1024 ** 2).toFixed(1)} MB` : `${(n / 1024 ** 3).toFixed(2)} GB`
