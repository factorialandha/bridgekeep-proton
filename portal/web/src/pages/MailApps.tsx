import { useEffect, useRef, useState } from "react"
import { Link } from "react-router"
import { Check, CircleAlert, Copy, Download, Eye, EyeOff, Info, Loader2, Lock, Smartphone, Wifi } from "lucide-react"
import { api, ApiError, type MailAppsData } from "@/api"
import { useApi } from "@/useApi"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Failed, Loading, PageHeader } from "./common"

/** How long a shown password stays on screen. */
const SHOW_SECONDS = 60
const iconBtn = "size-11 shrink-0 sm:size-9"

/** The host's reason as a sentence: capital first, full stop last. */
function sentence(s: string) {
  const t = s.replace(/^refused:\s*/, "").trim()
  if (!t) return ""
  return t.charAt(0).toUpperCase() + t.slice(1) + (/[.!?]$/.test(t) ? "" : ".")
}

function CopyButton({ value, label }: { value: string; label: string }) {
  const [said, setSaid] = useState("")
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  if (!navigator.clipboard) return null
  const tell = (msg: string, ms: number) => { clearTimeout(timer.current); setSaid(msg); timer.current = setTimeout(() => setSaid(""), ms) }
  const copy = () => navigator.clipboard.writeText(value).then(
    () => tell("Copied.", 1500),
    () => tell("Couldn't copy. Select the text instead.", 4000))
  return (
    <>
      <Button type="button" variant="ghost" size="icon" className={iconBtn} aria-label={`Copy ${label}`} onClick={copy}>
        {said === "Copied." ? <Check className="text-success" /> : <Copy />}
      </Button>
      <span role="status" className={said && said !== "Copied." ? "text-xs text-destructive" : "sr-only"}>{said}</span>
    </>
  )
}

/** One setting the mail app asks for. Stacks on phones so long values get the full width. */
function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-1 gap-x-3 gap-y-0.5 py-2 sm:grid-cols-[9rem_1fr] sm:items-center">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className="flex min-w-0 flex-wrap items-center gap-1">{children}</dd>
    </div>
  )
}

function Value({ label, value }: { label: string; value: string }) {
  return <><span className="min-w-0 font-mono text-sm break-all">{value}</span><CopyButton value={value} label={label} /></>
}

function Password({ account }: { account: string }) {
  const [shown, setShown] = useState<{ username: string; password: string; until: number } | null>(null)
  const [now, setNow] = useState(() => Date.now())
  const [say, setSay] = useState("")
  const [fail, setFail] = useState("")
  const [busy, setBusy] = useState(false)
  const hide = (why: string) => { setShown(null); setSay(why) }
  useEffect(() => {
    if (!shown) return
    const t = setInterval(() => setNow(Date.now()), 1000)
    // Hidden as soon as you switch tabs or apps, too.
    const away = () => { if (document.hidden) hide("Password hidden.") }
    document.addEventListener("visibilitychange", away)
    return () => { clearInterval(t); document.removeEventListener("visibilitychange", away) }
  }, [shown])
  useEffect(() => { if (shown && now >= shown.until) hide("Password hidden.") }, [now, shown])

  const show = () => {
    setFail(""); setBusy(true)
    api.post<{ username: string; password: string }>("/api/mail-apps/password", {}).then(
      (v) => { setNow(Date.now()); setShown({ ...v, until: Date.now() + SHOW_SECONDS * 1000 }); setSay(`Password shown. It hides in ${SHOW_SECONDS} seconds.`) },
      (e: ApiError) => setFail(e.message)).finally(() => setBusy(false))
  }
  const user = shown?.username || account
  const left = shown ? Math.max(0, Math.ceil((shown.until - now) / 1000)) : 0

  return (
    <>
      <Row label="Username">{user ? <Value label="username" value={user} /> : <span className="text-sm">Shown with the password.</span>}</Row>
      <div className="grid grid-cols-1 gap-x-3 gap-y-1 py-2 sm:grid-cols-[9rem_1fr]">
        <dt className="text-sm text-muted-foreground sm:pt-2">Password</dt>
        <dd className="min-w-0 space-y-2">
          <span role="status" className="sr-only">{say}</span>
          {shown ? (
            <>
              <div className="flex flex-wrap items-center gap-1">
                {/* Groups of four are easier to read out and type; copying gives the real thing. */}
                <code className="flex min-w-0 flex-wrap gap-x-2 rounded-md bg-muted px-2 py-1.5 font-mono text-base tracking-wide" aria-hidden="true">
                  {shown.password.match(/.{1,4}/g)?.map((g, i) => <span key={i}>{g}</span>)}
                </code>
                <span className="sr-only">{shown.password}</span>
                <CopyButton value={shown.password} label="password" />
                <Button type="button" variant="ghost" size="icon" className={iconBtn} aria-label="Hide password" onClick={() => hide("Password hidden.")}><EyeOff /></Button>
              </div>
              <p className="text-xs text-muted-foreground" aria-hidden="true">Hides in <span className="tabular-nums">{left}</span> s. The spaces are only for reading: type it without them.</p>
            </>
          ) : (
            <Button type="button" variant="outline" className="min-h-11 sm:min-h-9" disabled={busy} onClick={show}>
              {busy ? <Loader2 className="animate-spin" /> : <Eye />} Show password
            </Button>
          )}
          {fail && <p role="alert" className="text-sm text-destructive">{fail}</p>}
          <p className="text-xs text-muted-foreground">This is Bridge's own password, not your Proton password. It can read, send and delete your mail, so type it only into your own apps. You'll confirm your portal password first; each showing is in the audit log and sends an alert. After pasting it, copy something else so it doesn't stay in your clipboard history.</p>
        </dd>
      </div>
    </>
  )
}

type Confirm = (address: string) => Promise<boolean>
/** Opening a dialog starts without the last attempt's error. */
type Opened = () => void

function TurnOn({ data, busy, fail, onConfirm, onOpen }: { data: MailAppsData; busy: boolean; fail: string; onConfirm: Confirm; onOpen: Opened }) {
  const [open, setOpenRaw] = useState(false)
  const setOpen = (o: boolean) => { if (o) onOpen(); setOpenRaw(o) }
  const choices = data.addresses
  const [address, setAddress] = useState("")
  useEffect(() => {
    if (open) setAddress(choices.includes(data.address) ? data.address : choices[0] ?? "")
  }, [open, choices, data.address])
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild><Button className="min-h-11 sm:min-h-9" disabled={busy || !data.writable}><Wifi /> Turn on</Button></DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Let mail apps on your network in?</DialogTitle>
          <DialogDescription>Devices on your home network will be able to reach Bridge's mail server. They still need Bridge's password, which you copy from this page.</DialogDescription>
        </DialogHeader>
        {choices.length > 1 && (
          <div className="grid gap-1.5">
            <Label htmlFor="ma-address">This computer has more than one network. Which one is your home network?</Label>
            <Select value={address} onValueChange={setAddress}>
              <SelectTrigger id="ma-address" className="min-h-11 w-full font-mono sm:min-h-9"><SelectValue /></SelectTrigger>
              <SelectContent>{choices.map((a) => <SelectItem key={a} value={a} className="font-mono">{a}</SelectItem>)}</SelectContent>
            </Select>
          </div>
        )}
        <ul className="list-disc space-y-1.5 pl-5 text-sm">
          <li>Encrypted only (SSL/TLS). Connections from outside private network ranges are turned away.</li>
          <li>Bridge restarts once, so mail pauses for about a minute.</li>
          <li>The host applies it within 5 minutes, and you get an alert if alerts are on.</li>
        </ul>
        {fail && <p role="alert" className="text-sm text-destructive">{fail}</p>}
        <DialogFooter>
          <Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
          <Button disabled={busy || (choices.length > 1 && !address)} onClick={() => onConfirm(choices.length > 1 ? address : "").then((ok) => { if (ok) setOpen(false) })}>
            {busy && <Loader2 className="animate-spin" />} Turn on
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function TurnOff({ busy, fail, onConfirm, onOpen }: { busy: boolean; fail: string; onConfirm: Confirm; onOpen: Opened }) {
  const [open, setOpenRaw] = useState(false)
  const setOpen = (o: boolean) => { if (o) onOpen(); setOpenRaw(o) }
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild><Button variant="outline" className="min-h-11 sm:min-h-9" disabled={busy}>Turn off</Button></DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Turn off mail apps on your network?</DialogTitle>
          <DialogDescription>Mail apps stop syncing within 5 minutes. Bridge restarts once. Nothing in your mailbox changes, and the analyzer keeps working.</DialogDescription>
        </DialogHeader>
        {fail && <p role="alert" className="text-sm text-destructive">{fail}</p>}
        <DialogFooter>
          <Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
          <Button disabled={busy} onClick={() => onConfirm("").then((ok) => { if (ok) setOpen(false) })}>
            {busy && <Loader2 className="animate-spin" />} Turn off
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function MailAppsPage() {
  const { data, error, reload } = useApi<MailAppsData>("/api/mail-apps")
  const [view, setView] = useState<MailAppsData | null>(null)
  const [fail, setFail] = useState("")
  const [busy, setBusy] = useState(false)
  useEffect(() => { if (data) setView(data) }, [data])
  // While the host works on it, or the relay is coming up, look again every 10 seconds.
  const settling = !!view && (view.pending || (view.on && !view.running))
  useEffect(() => {
    if (!settling) return
    const t = setInterval(reload, 10000)
    return () => clearInterval(t)
  }, [settling, reload])

  // A failed refresh keeps what's on screen; only a failed first load replaces the page.
  if (error && !view) return <Failed error={error} />
  if (!view) return <Loading />
  const d = view

  const set = (on: boolean) => (address: string) => {
    setFail(""); setBusy(true)
    return api.post<MailAppsData>("/api/mail-apps", on ? { on, confirm: true, ...(address ? { address } : {}) } : { on }).then(
      (v) => { setView(v); return true },
      (e: ApiError) => { setFail(e.message); return false }).finally(() => setBusy(false))
  }
  const refused = d.result.startsWith("refused") && !d.pending
  const server = d.servers[0] ?? ""
  const since = d.since_text ? `Turned on ${d.since_text}.` : "On."

  return (
    <div className="max-w-2xl space-y-5">
      <PageHeader title="Mail apps" lead="Read and send your Proton mail from your phone's or computer's own mail app, at home. Bridge is the mail server; this page lets your home network reach it." />

      {!d.writable && (
        <Alert variant="destructive"><CircleAlert /><AlertTitle>The portal can't reach the host yet</AlertTitle>
          <AlertDescription>Run ./bridgekeep setup on the host once, then come back.</AlertDescription></Alert>
      )}
      {refused && (
        <Alert variant="destructive"><CircleAlert /><AlertTitle>The host didn't make the last change</AlertTitle>
          <AlertDescription>{sentence(d.result)}</AlertDescription></Alert>
      )}
      {error && (
        <p role="status" className="flex flex-wrap items-center gap-x-2 text-sm text-muted-foreground">
          Couldn't refresh this page.{settling ? " It tries again shortly." : ""}
          <Button type="button" variant="link" className="h-auto min-h-11 p-0 sm:min-h-0" onClick={reload}>Try again</Button>
        </p>
      )}

      <Card className="gap-4">
        <CardHeader aria-live="polite">
          <CardTitle className="flex flex-wrap items-center gap-2">
            <Smartphone className="size-5 text-muted-foreground" aria-hidden="true" /> Mail apps on your network
            {d.pending ? <Badge variant="outline" className="text-warning"><Loader2 className="animate-spin" /> Waiting for the host</Badge>
              : d.on && d.running ? <Badge variant="outline" className="text-success">On</Badge>
              : d.on ? <Badge variant="outline" className="text-warning">{d.health === "starting" ? "Starting" : "On, not running"}</Badge>
              : !d.known ? <Badge variant="outline">Not reported yet</Badge>
              : <Badge variant="outline">Off</Badge>}
          </CardTitle>
          <CardDescription>
            {d.pending ? "The host applies it within 5 minutes. Bridge restarts once on the way, so mail pauses for about a minute."
              : d.on && d.running ? `${since} Encrypted, and only reachable from private network addresses.`
              : d.on && d.health === "starting" ? "The mail-apps service is starting. This takes a few seconds."
              : d.on ? <>The host restarts it on its next check, within 5 minutes. If this doesn't clear, the <Link to="/" className="text-primary underline-offset-4 hover:underline">Status page</Link> shows what's wrong.</>
              : !d.known ? "The host hasn't reported on this yet. That happens within 5 minutes of setup. Until then it's off."
              : "Nothing on your network can reach Bridge. Only Bridgekeep's own analyzer uses it."}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {d.on ? <TurnOff busy={busy || d.pending} fail={fail} onConfirm={set(false)} onOpen={() => setFail("")} />
            : <TurnOn data={d} busy={busy || d.pending} fail={fail} onConfirm={set(true)} onOpen={() => setFail("")} />}
        </CardContent>
      </Card>

      {d.on && (
        <Card className="gap-2">
          <CardHeader>
            <CardTitle>Settings for your mail app</CardTitle>
            <CardDescription>Add an account by hand (in some apps: "Other" or "Manual setup"), with IMAP. Use the same username and password for incoming and outgoing mail.</CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="divide-y">
              <Password account={d.account} />
              <Row label="Incoming (IMAP)">{server ? <Value label="IMAP server" value={server} /> : <span className="text-sm">Unknown</span>}</Row>
              <Row label="IMAP port">{d.imap_port ? <Value label="IMAP port" value={String(d.imap_port)} /> : <span className="text-sm">Unknown</span>}</Row>
              <Row label="Outgoing (SMTP)">{server ? <Value label="SMTP server" value={server} /> : <span className="text-sm">Unknown</span>}</Row>
              <Row label="SMTP port">{d.smtp_port ? <Value label="SMTP port" value={String(d.smtp_port)} /> : <span className="text-sm">Unknown</span>}</Row>
              <Row label="Security"><span className="inline-flex items-center gap-1.5 text-sm"><Lock className="size-3.5" aria-hidden="true" /> SSL/TLS (not STARTTLS)</span></Row>
              <Row label="Sign-in"><span className="text-sm">Normal password</span></Row>
            </dl>
            {d.servers.length > 1 && (
              <p className="mt-3 text-sm text-muted-foreground">If <span className="font-mono">{server}</span> doesn't work on a device, use <span className="font-mono">{d.servers[d.servers.length - 1]}</span> instead.</p>
            )}
          </CardContent>
        </Card>
      )}

      {d.on && (
        <Card className="gap-3">
          <CardHeader>
            <CardTitle>The first connection</CardTitle>
            <CardDescription>Bridgekeep made its own certificate for this, so each app warns once that it can't verify the server. Continue only if the app shows this fingerprint.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {d.fingerprint ? (
              <figure className="space-y-1">
                <figcaption className="text-xs font-medium text-muted-foreground">SHA-256 fingerprint</figcaption>
                <pre className="overflow-x-auto rounded-md bg-muted px-3 py-2 font-mono text-xs leading-relaxed">{d.fingerprint.match(/.{1,24}/g)?.join("\n")}</pre>
              </figure>
            ) : <p className="text-sm text-muted-foreground">The fingerprint appears here within 5 minutes of turning it on.</p>}
            {d.cert && (
              <div className="space-y-1.5">
                <Button asChild variant="outline" className="min-h-11 sm:min-h-9"><a href="/api/mail-apps/cert" download="bridgekeep-mail.crt"><Download /> Download the certificate</a></Button>
                <p className="text-sm text-muted-foreground">Some computers and mail apps let you trust it ahead of time, which stops the warning.</p>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      <p className="flex gap-2 text-sm text-muted-foreground"><Info className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
        <span>Don't forward these ports on your router. Away from home, use a VPN such as Tailscale or WireGuard.</span></p>
    </div>
  )
}
