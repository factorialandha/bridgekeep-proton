import { useEffect, useState } from "react"
import { Check, CircleAlert, Copy, Download, Eye, EyeOff, Loader2, Lock, Smartphone, Wifi } from "lucide-react"
import { api, ApiError, type MailAppsData } from "@/api"
import { useApi } from "@/useApi"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog"
import { Failed, Loading, PageHeader } from "./common"

/** How long a shown password stays on screen. */
const SHOW_SECONDS = 60

function CopyButton({ value, label }: { value: string; label: string }) {
  const [done, setDone] = useState(false)
  if (!navigator.clipboard) return null
  return (
    <Button type="button" variant="ghost" size="icon" className="size-8 shrink-0" aria-label={`Copy ${label}`}
      onClick={() => navigator.clipboard.writeText(value).then(() => { setDone(true); setTimeout(() => setDone(false), 1500) })}>
      {done ? <Check className="text-success" /> : <Copy />}
    </Button>
  )
}

/** One setting the mail app asks for: label, value, copy. */
function Row({ label, value, mono = true, copy = true }: { label: string; value: React.ReactNode; mono?: boolean; copy?: string | boolean }) {
  return (
    <div className="grid grid-cols-[7rem_1fr] items-center gap-x-3 py-2 sm:grid-cols-[9rem_1fr]">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className="flex min-w-0 items-center gap-1">
        <span className={(mono ? "font-mono break-all " : "break-words ") + "min-w-0 text-sm"}>{value}</span>
        {copy && typeof value === "string" && <CopyButton value={typeof copy === "string" ? copy : value} label={label.toLowerCase()} />}
      </dd>
    </div>
  )
}

function Password({ account }: { account: string }) {
  const [shown, setShown] = useState<{ username: string; password: string } | null>(null)
  const [left, setLeft] = useState(0)
  const [fail, setFail] = useState("")
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    if (!shown) return
    const t = setInterval(() => setLeft((n) => {
      if (n <= 1) { setShown(null); return 0 }
      return n - 1
    }), 1000)
    return () => clearInterval(t)
  }, [shown])
  // Gone when the page is left, too.
  useEffect(() => () => setShown(null), [])

  const show = () => {
    setFail(""); setBusy(true)
    api.post<{ username: string; password: string }>("/api/mail-apps/password", {}).then(
      (v) => { setShown(v); setLeft(SHOW_SECONDS) },
      (e: ApiError) => setFail(e.message)).finally(() => setBusy(false))
  }

  return (
    <>
      <Row label="Username" value={shown?.username || account || "shown with the password"} mono={!!(shown?.username || account)}
        copy={!!(shown?.username || account)} />
      <div className="grid grid-cols-[7rem_1fr] items-start gap-x-3 py-2 sm:grid-cols-[9rem_1fr]">
        <dt className="pt-1.5 text-sm text-muted-foreground">Password</dt>
        <dd className="min-w-0 space-y-2">
          {shown ? (
            <>
              <div className="flex items-center gap-1">
                <code className="min-w-0 rounded-md bg-muted px-2 py-1 font-mono text-sm break-all">{shown.password}</code>
                <CopyButton value={shown.password} label="password" />
                <Button type="button" variant="ghost" size="icon" className="size-8 shrink-0" aria-label="Hide password" onClick={() => setShown(null)}><EyeOff /></Button>
              </div>
              <p className="text-xs text-muted-foreground" aria-live="polite">Hides in <span className="tabular-nums">{left}</span> s.</p>
            </>
          ) : (
            <Button type="button" variant="outline" size="sm" disabled={busy} onClick={show}>
              {busy ? <Loader2 className="animate-spin" /> : <Eye />} Show password
            </Button>
          )}
          {fail && <p role="alert" className="text-sm text-destructive">{fail}</p>}
          <p className="text-xs text-muted-foreground">This is Bridge's own password, not your Proton password. It can read, send and delete your mail, so type it only into your own apps. You'll confirm your portal password first, and each showing is in the audit log.</p>
        </dd>
      </div>
    </>
  )
}

function TurnOn({ data, busy, onConfirm }: { data: MailAppsData; busy: boolean; onConfirm: () => Promise<boolean> }) {
  const [open, setOpen] = useState(false)
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild><Button disabled={busy || !data.writable}><Wifi /> Turn on</Button></DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Let mail apps on your network in?</DialogTitle>
          <DialogDescription>Devices on your home network will be able to reach Bridge's mail server. They still need Bridge's password, which you copy from this page.</DialogDescription>
        </DialogHeader>
        <ul className="list-disc space-y-1.5 pl-5 text-sm">
          <li>Encrypted only (SSL/TLS). Addresses outside your home network are refused.</li>
          <li>Bridge restarts once, so mail pauses for about a minute.</li>
          <li>The host applies it within 5 minutes, and your alert channel hears about it.</li>
        </ul>
        <DialogFooter>
          <Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
          <Button disabled={busy} onClick={() => onConfirm().then((ok) => { if (ok) setOpen(false) })}>Turn on</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function TurnOff({ busy, onConfirm }: { busy: boolean; onConfirm: () => Promise<boolean> }) {
  const [open, setOpen] = useState(false)
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild><Button variant="outline" disabled={busy}>Turn off</Button></DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Turn off mail apps on your network?</DialogTitle>
          <DialogDescription>Mail apps stop syncing within 5 minutes. Bridge restarts once. Nothing in your mailbox changes, and the analyzer keeps working.</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
          <Button variant="destructive" disabled={busy} onClick={() => onConfirm().then((ok) => { if (ok) setOpen(false) })}>Turn off</Button>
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
  // While the host works on it, look again every 10 seconds.
  useEffect(() => {
    if (!view?.pending) return
    const t = setInterval(reload, 10000)
    return () => clearInterval(t)
  }, [view?.pending, reload])

  if (error) return <Failed error={error} />
  if (!view) return <Loading />
  const d = view

  const set = (on: boolean) => {
    setFail(""); setBusy(true)
    return api.post<MailAppsData>("/api/mail-apps", on ? { on, confirm: true } : { on }).then(
      (v) => { setView(v); return true },
      (e: ApiError) => { setFail(e.message); return false }).finally(() => setBusy(false))
  }
  const refused = d.result.startsWith("refused") && !d.pending
  const server = d.servers[0] ?? ""

  return (
    <div className="max-w-2xl space-y-5">
      <PageHeader title="Mail apps" lead="Read and send your Proton mail from your phone's or computer's own mail app, at home. Bridge is the mail server; this page lets your home network reach it." />

      {!d.writable && (
        <Alert variant="destructive"><CircleAlert /><AlertTitle>The portal can't reach the host yet</AlertTitle>
          <AlertDescription>Run ./bridgekeep setup on the host once, then come back.</AlertDescription></Alert>
      )}
      {refused && (
        <Alert variant="destructive"><CircleAlert /><AlertTitle>The host didn't make the last change</AlertTitle>
          <AlertDescription>{d.result.replace(/^refused: /, "")}.</AlertDescription></Alert>
      )}
      {fail && <p role="alert" className="text-sm text-destructive">{fail}</p>}

      <Card className="gap-4">
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2">
            <Smartphone className="size-5 text-muted-foreground" aria-hidden="true" /> Mail apps on your network
            {d.pending ? <Badge variant="outline" className="text-warning"><Loader2 className="animate-spin" /> Waiting for the host</Badge>
              : d.on && d.running ? <Badge variant="outline" className="text-success">On</Badge>
              : d.on ? <Badge variant="outline" className="text-destructive">On, not running</Badge>
              : <Badge variant="outline">Off</Badge>}
          </CardTitle>
          <CardDescription>
            {d.pending ? "The host applies it within 5 minutes. Bridge restarts once on the way, so mail pauses for about a minute."
              : d.on && d.running ? <>Since {d.since_text || "recently"}. Encrypted only, home network only.</>
              : d.on ? "The host restarts it on its next check, within 5 minutes. If this stays, run ./bridgekeep doctor on the host."
              : "Nothing on your network can reach Bridge. Only Bridgekeep's own analyzer uses it."}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {d.on ? <TurnOff busy={busy || d.pending} onConfirm={() => set(false)} />
            : <TurnOn data={d} busy={busy || d.pending} onConfirm={() => set(true)} />}
        </CardContent>
      </Card>

      {d.on && (
        <Card className="gap-2">
          <CardHeader>
            <CardTitle>Settings for your mail app</CardTitle>
            <CardDescription>Add an account by hand (in some apps: "Other" or "Manual setup"), with IMAP. Use these for both incoming and outgoing mail.</CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="divide-y">
              <Password account={d.account} />
              <Row label="Incoming (IMAP)" value={server || "unknown"} copy={!!server} />
              <Row label="IMAP port" value={d.imap_port ? String(d.imap_port) : "unknown"} copy={!!d.imap_port} />
              <Row label="Outgoing (SMTP)" value={server || "unknown"} copy={!!server} />
              <Row label="SMTP port" value={d.smtp_port ? String(d.smtp_port) : "unknown"} copy={!!d.smtp_port} />
              <Row label="Security" value={<span className="inline-flex items-center gap-1.5"><Lock className="size-3.5" aria-hidden="true" /> SSL/TLS (not STARTTLS)</span>} mono={false} copy={false} />
              <Row label="Sign-in" value="Normal password" mono={false} copy={false} />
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
            <CardDescription>Bridgekeep made its own certificate for this, so each app warns once that it can't verify the server. Continue only if the app shows this SHA-256 fingerprint:</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {d.fingerprint
              ? <pre className="overflow-x-auto rounded-md bg-muted px-3 py-2 font-mono text-xs leading-relaxed" aria-label="SHA-256 fingerprint">{d.fingerprint.match(/.{1,24}/g)?.join("\n")}</pre>
              : <p className="text-sm text-muted-foreground">The fingerprint appears here within 5 minutes of turning it on.</p>}
            {d.cert && (
              <div className="space-y-1.5">
                <Button asChild variant="outline" size="sm"><a href="/api/mail-apps/cert" download="bridgekeep-mail.crt"><Download /> Download the certificate</a></Button>
                <p className="text-sm text-muted-foreground">Installing it stops the warning. On an iPhone or iPad, open it in Safari, then install the profile in Settings.</p>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      <p className="text-sm text-muted-foreground">Don't forward these ports on your router: they only work from your home network anyway. Away from home, use a VPN such as Tailscale or WireGuard.</p>
    </div>
  )
}
