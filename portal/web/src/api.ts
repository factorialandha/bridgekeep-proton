// JSON API client. Same origin only; writes carry the CSRF token in a header.
// The server decides everything that matters (sessions, step-up, validation).
import { demo } from "./demo"

export type Session = {
  signed_in: boolean
  csrf: string
  product: string
  mode: "shadow" | "live"
  totp_on: boolean
  review_waiting: number
  versions: { bridgekeep: string; commit: string; portal: string; portal_commit?: string; portal_stale?: boolean; bridge: string }
}

export type Need = { level: "bad" | "todo"; text: string; how?: string; href?: string; action?: string }

export type StatusData = {
  summary: { ok: boolean; headline: string }
  needs: Need[]
  glance: { bridge: string; bridge_ok: boolean; messages: number | null; spend: number | null; budget: number | null; disk_free: string | null; disk_used_pct: number | null }
  details: { label: string; rows: { label: string; value: string; tone?: "ok" | "warn" | "bad" | "muted" }[] }[]
}

export type ReviewItem = {
  id: number
  from_addr: string
  subject: string | null
  ts: number
  when: string
  confidence: number | null
  label: string | null
  reason: string | null
  explain: string
}

export type AnalyzerData = {
  mode: "shadow" | "live"
  live_available: boolean
  vendor: string
  vendor_label: string
  model_name: string
  spend: number | null
  budget: number | null
  key: { on: boolean; last4: string; pending: boolean; when: number | null }
  /** Settings keys the portal hasn't saved yet: the analyzer uses its own config for them. */
  unsaved?: string[]
  settings: {
    "model.enabled": boolean
    "model.monthly_budget_usd": number
    "thresholds.quarantine": number
    "thresholds.review": number
    "limits.max_per_hour": number
    "limits.max_per_day": number
    "limits.max_moves_per_day": number
    "imap.poll_seconds": number
  }
  preview: { checked: number; scores: number[] }
  writable: boolean
}

export type LogRow = {
  id: number
  from_addr: string
  subject: string | null
  ts: number
  when: string
  full_when: string
  action: "quarantine" | "review" | "keep"
  applied: boolean
  moved_to: string | null
  moved_back: boolean
  why: string
  verdict: "" | "keep" | "trash"
  /** Folder rules: where it was (or would be) sorted, or why it stayed in Inbox. */
  sort?: LogSort | null
}

export type LogSort = {
  folder: string
  state: "sorted" | "would" | "held"
  explain: string
  moved_back: boolean
  can_move_back: boolean
}

export type LogEntry = LogRow & {
  key: string
  explain: string
  label: string | null
  confidence: number | null
  reason: string | null
  verified: boolean
  injections: string[]
  error: string | null
  rule: string
  mode: string
  model: string | null
  prompt_version: string | null
}

export type LogEntryData = {
  row: LogEntry
  verdict: "" | "keep" | "trash"
  unsub: { method: "one_click"; host: string } | { method: "mailto"; mailto: string } | null
  unavailable?: string
}

export type BackfillJob = {
  id: string
  status: "estimating" | "estimated" | "running" | "paused" | "done" | "cancelled"
  since: string
  until: string
  limit: number
  scanned: number
  candidates: number
  selected: number
  est_calls: number
  est_usd: number
  budget_left_usd: number
  budget_usd: number
  est_hours: number
  processed: number
  model_calls: number
  spend_usd: number
  calls_that_fit: number
  fits_budget: boolean
  estimated: boolean
  finished: number
  reason: string
  /** The AI vendor the job was started for. */
  provider?: string
}

export type BackfillData = {
  job: BackfillJob | null
  pending: boolean
  provider: string
  vendor: string
  stale: boolean
  model_state: string
  writable: boolean
  disclosure: string
}

export type LogData = {
  rows: LogRow[]
  card: { seen: number; quarantine: number; review: number; protected: number; answered: number } | null
  filters: { key: string; label: string }[]
  /** Folder-rule folders, for the folder filter. */
  folders?: string[]
  older: string | null
  /** Set (with empty data) when the analyzer's database can't be read yet. */
  unavailable?: string
}

export type ReviewData = { items: ReviewItem[]; unavailable?: string }

export type ListEntry = {
  index: number
  value: string
  kind: "address" | "domain" | "pattern"
  subdomains: boolean
  reason: string
  expires: string
  added: string
  source: "portal" | "file"
}

export type ListsData = {
  lists: { key: "protect" | "block" | "keywords"; label: string; help: string; field: string; entries: ListEntry[] }[]
  problems: { text: string; list: string; index: number; value: string; fix: string }[]
  removed: { list: string; label: string; value: string }[]
  writable: boolean
}

export type SecretState = { on: boolean; last4: string; pending: boolean; when: number | null; when_text: string; result: string }

export type SettingsData = {
  lan: boolean
  urls: string[]
  fingerprint: string[]
  port: number
  totp_on: boolean
  min_password: number
  totp_secret: string | null
  alerts: SecretState
  test_alert: { pending: boolean; result: string }
  alerts_writable: boolean
  digest: DigestState
}

export type DigestState = {
  enabled: boolean
  time: string                 // HH:MM on the host's clock
  host_clock: string           // HH:MM on the host now, "" until it reports
  host_tz: string
  last_ts: number
  last_text: string
  last_result: "" | "sent" | "not_sent" | "no_webhook" | "no_portal"
  sending: boolean             // "Send one now" asked, not sent yet
  writable: boolean            // the portal can write its config folder
}

export type AuditData = { rows: { id: number; when: string; action: string; target: string; ip: string; result: string }[] }

export interface VendorFields { provider: string; model: string; endpoint: string; price_in: string; price_out: string }
export interface VendorData {
  current: { provider: string; label: string; model: string }
  vendors: Record<string, { label: string; model_hint: string; key_placeholder: string; needs_price: boolean }>
  state: { pending: boolean; when: number | null; result: string }
  drop_writable: boolean
  no_price: boolean
}
export interface VendorReview { fields: VendorFields; label: string; disclosure: string; key_placeholder: string; current_provider: string }
export interface LiveData {
  available: boolean
  paused: boolean
  /** Folders of folder rules that are On: live mode also moves mail there. */
  folders_on?: string[]
  live: {
    shadow_since?: number | null; would_review?: number | null; would_quarantine?: number | null; move_cap?: number | null
    agreement?: { corrections?: number; model_agreed?: number; said_spam_was_fine?: number; missed_spam?: number } | null
  }
}

export type FolderRule = {
  id: string
  folder: string
  describe: string
  state: "off" | "log" | "on"
  since: number
  /** Whole percent, 50 to 100. */
  min_confidence: number
  only_senders: string[]
  always_senders: string[]
  stats: { would: number; sorted: number; moved_back: number }
}

export type FoldersData = {
  rules: FolderRule[]
  problems: string[]
  max_rules: number
  mode: "shadow" | "live"
  paused: boolean
  limits: { per_day: number; per_folder_hour: number }
  sorted_today: number
  undo: { ts: number; moved: number; failed: number; folder: string } | null
  writable: boolean
}

export interface UnsubscribeResult { result: "done" | "refused" | "failed"; detail: string; host: string }

export interface ProtonStatus {
  available: boolean
  state: "" | "signed_out" | "signing_in" | "waiting_2fa" | "waiting_mailbox_password" | "waiting_human" | "signed_in" | "error"
  account: string
  error: string
  hv_url: string
  step_expires: number | null
  mail_paused: boolean
}

export interface MailAppsData {
  /** The host has written its status file at least once. */
  known: boolean
  on: boolean
  running: boolean
  /** A change is waiting in the host's drop box (applied within 5 minutes). */
  pending: boolean
  writable: boolean
  address: string
  /** What to type as the server, best first (a .local name, then the address). */
  servers: string[]
  imap_port: number | null
  smtp_port: number | null
  fingerprint: string
  since: number | null
  since_text: string
  when: number | null
  when_text: string
  /** "ok", or "refused: <why>" for the last request. */
  result: string
  cert: boolean
  /** The relay container's health: healthy, starting, unhealthy, ... ("" when off). */
  health: string
  /** This computer's home-network addresses it can publish on (a choice when there are several). */
  addresses: string[]
  /** The signed-in Proton address (the mail apps' username), if known. */
  account: string
}

export class ApiError extends Error {
  status: number
  stepUp: boolean
  /** The error reply's JSON body, for endpoints that send more than `error`. */
  data: Record<string, unknown>
  constructor(status: number, message: string, stepUp = false, data: Record<string, unknown> = {}) {
    super(message)
    this.status = status
    this.stepUp = stepUp
    this.data = data
  }
}

let csrf = ""
export const setCsrf = (t: string) => { csrf = t }
export const getCsrf = () => csrf

// Step-up: the server answers 401 {"step_up": true}; the shell shows the
// password dialog, the server re-checks, and the write is sent once more.
type StepUpPrompt = () => Promise<boolean>
let stepUpPrompt: StepUpPrompt | null = null
export const onStepUp = (fn: StepUpPrompt | null) => { stepUpPrompt = fn }

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  if (import.meta.env.DEV && demo.has(path)) return demo.get(path) as T
  const r = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: method === "GET" ? { Accept: "application/json" }
      : { Accept: "application/json", "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const data = await r.json().catch(() => ({}))
  if (r.status === 401 && data.signed_out) {
    // The session ended (expired, or signed out in another tab): back to sign-in.
    window.location.assign("/login")
    throw new ApiError(401, "You've been signed out.")
  }
  if (!r.ok) throw new ApiError(r.status, data.error || "Something went wrong.", Boolean(data.step_up), data)
  return data as T
}

// A write refused by the CSRF check (403) usually means the session or its
// token changed in another tab. Fetch the session again (which sends a
// signed-out browser to sign-in) and retry once with the fresh token.
async function refreshSession(): Promise<boolean> {
  try {
    const s = await call<{ signed_in?: boolean; csrf: string }>("GET", "/api/session")
    if (s.signed_in === false) {
      window.location.assign("/login")
      return false
    }
    if (!s.csrf || s.csrf === csrf) return false
    csrf = s.csrf
    return true
  } catch {
    return false
  }
}

async function write<T>(path: string, body: unknown): Promise<T> {
  try {
    return await call<T>("POST", path, body)
  } catch (e) {
    if (e instanceof ApiError && e.stepUp && stepUpPrompt && (await stepUpPrompt())) return call<T>("POST", path, body)
    if (e instanceof ApiError && e.status === 403 && (await refreshSession())) return call<T>("POST", path, body)
    throw e
  }
}

export const api = {
  get: <T,>(path: string) => call<T>("GET", path),
  post: <T,>(path: string, body: unknown = {}) => write<T>(path, body),
  reauth: (password: string, code: string) => call<{ ok: true }>("POST", "/api/reauth", { password, code }),
}
