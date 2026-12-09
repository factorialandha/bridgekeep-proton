import { useEffect, useState } from "react"
import { Link } from "react-router"
import { ChevronRight, CircleAlert, FolderInput, Info, Plus, Trash2, Undo2 } from "lucide-react"
import { api, ApiError, type FolderRule, type FoldersData } from "@/api"
import { useApi } from "@/useApi"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import {
  Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { Failed, Loading, PageHeader } from "./common"

// Ready-made rules: plain wording, nothing about money or accounts (those need
// "only these senders", see SENSITIVE), each starts in Log only like any rule.
const READY = [
  { folder: "Receipts", describe: "Receipts and order confirmations from shops and online services." },
  { folder: "Shipping", describe: "Shipping and delivery updates: dispatched, tracking, out for delivery, delivered." },
  { folder: "Newsletters", describe: "Newsletters and mailing lists I signed up for." },
  { folder: "Promotions", describe: "Sales, offers and marketing from shops and brands I've bought from." },
  { folder: "Social", describe: "Notifications from social networks and community sites: likes, comments, follows, mentions." },
  { folder: "Travel", describe: "Bookings and updates for flights, trains, hotels and rental cars." },
]
const SENSITIVE = /\b(bank|banking|payment|payments|account|accounts|security|invoice|invoices|tax|taxes|money|finance|card|paypal)\b/i
const n = (v: number) => v.toLocaleString()
const lines = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean)

export function FoldersPage() {
  const { data, error, reload } = useApi<FoldersData>("/api/folders")
  if (error) return <Failed error={error} />
  if (!data) return <Loading />
  const anyOn = data.rules.some((r) => r.state === "on")

  return (
    <div className="max-w-3xl space-y-5">
      <PageHeader title="Folders"
        lead="File mail the analyzer judges fine into your own Proton folders. Describe in plain words what goes in each one. Spam handling always comes first." />

      {anyOn && data.mode === "shadow" && (
        <Alert><Info /><AlertTitle>Rules set to Move mail wait for live mode</AlertTitle>
          <AlertDescription>The analyzer is in shadow mode, so they only log what they would sort. <Link to="/analyzer" className="text-primary hover:underline">Analyzer</Link></AlertDescription></Alert>
      )}
      {data.problems.length > 0 && (
        <Alert variant="destructive"><CircleAlert />
          <AlertTitle>The analyzer is ignoring {data.problems.length === 1 ? "a rule" : "some rules"}</AlertTitle>
          <AlertDescription><ul className="mt-1 list-disc pl-4">{data.problems.map((p, i) => <li key={i}>{p}</li>)}</ul></AlertDescription>
        </Alert>
      )}
      {data.undo && data.undo.ts > 0 && (
        <p role="status" className="text-sm">
          Moved back {n(data.undo.moved)} from {data.undo.folder}.
          {data.undo.failed > 0 && <> {n(data.undo.failed)} couldn't be moved, for example because you'd moved them yourself (see <Link to={`/log?folder=${encodeURIComponent(data.undo.folder)}`} className="text-primary hover:underline">Log</Link>).</>}
        </p>
      )}

      {data.rules.length === 0 && <ReadyCard data={data} onDone={reload} />}

      {data.rules.map((r) => <RuleCard key={r.id} rule={r} data={data} onChange={reload} />)}

      {data.rules.length > 0 && <ReadyCard data={data} onDone={reload} />}
      <AddCard data={data} onDone={reload} />

      <LimitsCard data={data} onDone={reload} />
      <p className="text-sm text-muted-foreground">
        Folder names and descriptions are sent to your AI vendor with each message it checks. Setting a rule to Move mail, editing one that moves mail, deleting one and changing limits ask for your password if you haven't confirmed it in the last 5 minutes.
      </p>
    </div>
  )
}

function ReadyCard({ data, onDone }: { data: FoldersData; onDone: () => void }) {
  const [err, setErr] = useState("")
  const [busy, setBusy] = useState("")
  const full = data.rules.length >= data.max_rules
  const ruleOf = (x: (typeof READY)[number]) => data.rules.find((r) => r.folder.toLowerCase() === x.folder.toLowerCase())
  // On: add it (Log only) or switch the existing rule back to Log only. Off: set it Off (kept, not deleted).
  const toggle = (x: (typeof READY)[number], on: boolean) => {
    const r = ruleOf(x)
    setErr(""); setBusy(x.folder)
    const req = r ? api.post("/api/folders/state", { id: r.id, state: on ? "log" : "off" })
      : api.post("/api/folders/add", { folder: x.folder, describe: x.describe })
    req.then(onDone, (e: ApiError) => setErr(e.message)).finally(() => setBusy(""))
  }
  return (
    <Card className="gap-4">
      <CardHeader>
        <CardTitle className="flex items-baseline gap-2">Ready-made rules
          <span className="text-sm font-normal text-muted-foreground tabular-nums">{data.rules.length} of {data.max_rules} in use</span></CardTitle>
        <CardDescription>Switch one on to start it in Log only: it shows in the Log what it would sort, and nothing moves. Its card above lets you change the wording or set it to Move mail.</CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="divide-y">
          {READY.map((x) => {
            const r = ruleOf(x)
            const on = Boolean(r && r.state !== "off")
            return (
              <li key={x.folder} className="flex items-center justify-between gap-4 py-3 first:pt-0 last:pb-0">
                <div className="min-w-0">
                  <Label htmlFor={`ready-${x.folder}`} className="font-medium">{x.folder}
                    {r?.state === "on" && <Badge variant="outline" className="ml-2 font-normal">Moves mail</Badge>}</Label>
                  <p className="text-sm text-muted-foreground">{r ? r.describe : x.describe}</p>
                </div>
                <Switch id={`ready-${x.folder}`} checked={on} onCheckedChange={(v) => toggle(x, v)}
                  disabled={!data.writable || busy !== "" || (!r && full)} aria-describedby={err ? "ready-err" : undefined} />
              </li>
            )
          })}
        </ul>
        {err && <p id="ready-err" role="alert" className="mt-3 text-sm text-destructive">{err}</p>}
      </CardContent>
    </Card>
  )
}

function AddCard({ data, onDone }: { data: FoldersData; onDone: () => void }) {
  const [folder, setFolder] = useState("")
  const [describe, setDescribe] = useState("")
  const [err, setErr] = useState("")
  const [busy, setBusy] = useState(false)
  const full = data.rules.length >= data.max_rules
  const add = (f: string, d: string) => {
    setErr(""); setBusy(true)
    api.post("/api/folders/add", { folder: f.trim(), describe: d.trim() }).then(
      () => { setFolder(""); setDescribe(""); onDone() }, (x: ApiError) => setErr(x.message)).finally(() => setBusy(false))
  }

  return (
    <Card className="gap-4">
      <CardHeader>
        <CardTitle className="flex items-baseline gap-2">Make your own rule
          <span className="text-sm font-normal text-muted-foreground tabular-nums">{data.rules.length} of {data.max_rules} folders</span></CardTitle>
        <CardDescription>Name a folder and say in plain words what goes in it. Like the ready-made rules, it starts in Log only.</CardDescription>
      </CardHeader>
      <CardContent>
        <form className="grid gap-3" onSubmit={(e) => { e.preventDefault(); add(folder, describe) }}>
          <div className="grid gap-1.5">
            <Label htmlFor="nf-folder">Folder</Label>
            <Input id="nf-folder" value={folder} onChange={(e) => setFolder(e.target.value)} maxLength={121} placeholder="Receipts, or Shopping/Receipts"
              autoComplete="off" required aria-invalid={Boolean(err)} aria-describedby={err ? "nf-err" : "nf-help"} />
            <p id="nf-help" className="text-xs text-muted-foreground">A Proton folder. If it doesn't exist yet, it's made when the first message is sorted into it.</p>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="nf-desc">What goes in it</Label>
            <Textarea id="nf-desc" value={describe} onChange={(e) => setDescribe(e.target.value)} maxLength={300} required
              placeholder="e.g. Receipts, order confirmations and shipping updates from shops." />
          </div>
          {err && <p id="nf-err" role="alert" className="text-sm text-destructive">{err}</p>}
          <Button type="submit" className="w-fit" disabled={!data.writable || busy || full}><Plus /> Add rule</Button>
          {full && <p className="text-sm text-muted-foreground">That's the most folders a rule set can have.</p>}
        </form>
      </CardContent>
    </Card>
  )
}

function stateNote(r: FolderRule, data: FoldersData): string {
  if (r.state !== "on") return ""
  if (data.paused) return "Moving paused"
  if (data.mode === "shadow") return "Moves mail once live mode is on"
  return ""
}

function RuleCard({ rule: r, data, onChange }: { rule: FolderRule; data: FoldersData; onChange: () => void }) {
  const [describe, setDescribe] = useState(r.describe)
  const [conf, setConf] = useState(String(r.min_confidence))
  const [only, setOnly] = useState(r.only_senders.join("\n"))
  const [always, setAlways] = useState(r.always_senders.join("\n"))
  const [err, setErr] = useState("")
  const [msg, setMsg] = useState("")
  const [confirmOn, setConfirmOn] = useState(false)
  useEffect(() => {
    setDescribe(r.describe); setConf(String(r.min_confidence)); setOnly(r.only_senders.join("\n")); setAlways(r.always_senders.join("\n"))
  }, [r])
  const id = `r-${r.id}`
  const dirty = describe !== r.describe || conf !== String(r.min_confidence)
    || only !== r.only_senders.join("\n") || always !== r.always_senders.join("\n")
  const note = stateNote(r, data)
  const sensitive = SENSITIVE.test(`${r.folder} ${describe}`) && lines(only).length === 0

  const setState = (state: string) => {
    if (!state || state === r.state) return
    if (state === "on") { setConfirmOn(true); return }
    setErr("")
    api.post("/api/folders/state", { id: r.id, state }).then(onChange, (x: ApiError) => setErr(x.message))
  }
  const save = () => {
    setErr(""); setMsg("")
    api.post<{ changed: string[] }>("/api/folders/update", {
      id: r.id, describe: describe.trim(), min_confidence: Number(conf), only_senders: lines(only), always_senders: lines(always),
    }).then((out) => {
      setMsg(r.state !== "off" && out.changed.some((c) => c !== "min_confidence")
        ? "Saved. Only mail that arrives from now on is sorted under the new wording." : "Saved.")
      onChange()
    }, (x: ApiError) => setErr(x.message))
  }

  return (
    <Card id={id} className="gap-4">
      <CardHeader className="gap-3">
        <div className="flex items-center justify-between gap-3">
          <CardTitle className="flex min-w-0 items-center gap-2 break-all"><FolderInput className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" /> {r.folder}</CardTitle>
          <div className="flex shrink-0 items-center gap-2">
            <Switch id={`${id}-on`} checked={r.state !== "off"} onCheckedChange={(v) => setState(v ? "log" : "off")} disabled={!data.writable} />
            <Label htmlFor={`${id}-on`} className="w-7">{r.state !== "off" ? "On" : "Off"}</Label>
          </div>
        </div>
        {r.state !== "off" && (
          <div className="flex flex-wrap items-center gap-3">
            <ToggleGroup type="single" variant="outline" size="sm" value={r.state} onValueChange={setState} aria-label={`${r.folder}: Log only or Move mail`} disabled={!data.writable}>
              <ToggleGroupItem value="log" className="px-3">Log only</ToggleGroupItem>
              <ToggleGroupItem value="on" className="px-3">Move mail</ToggleGroupItem>
            </ToggleGroup>
            {note && <Badge variant="outline">{note}</Badge>}
          </div>
        )}
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid gap-1.5">
          <Label htmlFor={`${id}-d`}>What goes in it</Label>
          <Textarea id={`${id}-d`} value={describe} onChange={(e) => setDescribe(e.target.value)} maxLength={300} />
        </div>
        <p className="text-sm text-muted-foreground tabular-nums">
          Last 7 days: {n(r.stats.would)} would sort · {n(r.stats.sorted)} sorted · {n(r.stats.moved_back)} moved back
        </p>
        {sensitive && (
          <p className="rounded-md border-l-4 border-l-warning bg-muted/60 px-3 py-2 text-sm">
            For money or account mail, add “only these senders” so a lookalike can't be filed here.
          </p>
        )}
        <Collapsible defaultOpen={sensitive}>
          <CollapsibleTrigger asChild>
            <Button type="button" variant="ghost" size="sm" className="group -ml-2 text-muted-foreground">
              <ChevronRight className="transition-transform group-data-[state=open]:rotate-90" /> More options
            </Button>
          </CollapsibleTrigger>
          <CollapsibleContent className="grid gap-4 pt-2">
            <div className="grid max-w-xs gap-1.5">
              <Label htmlFor={`${id}-c`}>How sure it must be</Label>
              <Select value={conf} onValueChange={setConf}>
                <SelectTrigger id={`${id}-c`}><SelectValue /></SelectTrigger>
                <SelectContent>
                  {[60, 70, 80, 90, 95].map((v) => <SelectItem key={v} value={String(v)}>{v}%{v === 80 ? " (recommended)" : ""}</SelectItem>)}
                  {![60, 70, 80, 90, 95].includes(Number(conf)) && <SelectItem value={conf}>{conf}%</SelectItem>}
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor={`${id}-o`}>Only these senders <span className="font-normal text-muted-foreground">(optional)</span></Label>
              <Textarea id={`${id}-o`} value={only} onChange={(e) => setOnly(e.target.value)} placeholder={"name@example.com\nexample.com\n*.example.com"} />
              <p className="text-xs text-muted-foreground">One per line. The AI may only file mail from these here. A domain means that domain only; write *.example.com to include its subdomains. Free-mail domains such as gmail.com only as exact addresses.</p>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor={`${id}-a`}>Always these senders <span className="font-normal text-muted-foreground">(optional)</span></Label>
              <Textarea id={`${id}-a`} value={always} onChange={(e) => setAlways(e.target.value)} placeholder="name@example.com" />
              <p className="text-xs text-muted-foreground">Signed mail from these goes here without asking the AI, so it works over budget too.</p>
            </div>
          </CollapsibleContent>
        </Collapsible>
        {err && <p role="alert" className="text-sm text-destructive">{err}</p>}
        {msg && !dirty && <p role="status" className="text-sm text-success">{msg}</p>}
        {dirty && (
          <div className="flex gap-2">
            <Button onClick={save} disabled={!data.writable}>Save</Button>
            <Button variant="ghost" onClick={() => { setDescribe(r.describe); setConf(String(r.min_confidence)); setOnly(r.only_senders.join("\n")); setAlways(r.always_senders.join("\n")) }}>Undo</Button>
          </div>
        )}
      </CardContent>
      <CardFooter className="flex flex-col items-start gap-1 border-t pt-4 sm:flex-row sm:flex-wrap sm:items-center sm:gap-x-1 sm:gap-y-2">
        <Button asChild variant="link" size="sm" className="px-1"><Link to={`/log?folder=${encodeURIComponent(r.folder)}`}>Show in Log</Link></Button>
        <span aria-hidden="true" className="hidden text-muted-foreground sm:inline">·</span>
        <UnsortDialog rule={r} disabled={!data.writable} onDone={onChange} />
        <DeleteDialog rule={r} disabled={!data.writable} onDone={onChange} />
      </CardFooter>
      <OnDialog rule={r} open={confirmOn} setOpen={setConfirmOn} onDone={onChange} />
    </Card>
  )
}

function OnDialog({ rule: r, open, setOpen, onDone }: { rule: FolderRule; open: boolean; setOpen: (o: boolean) => void; onDone: () => void }) {
  const [err, setErr] = useState("")
  return (
    <Dialog open={open} onOpenChange={(o) => { setOpen(o); if (!o) setErr("") }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Move mail into {r.folder}?</DialogTitle>
          <DialogDescription>
            In live mode, new mail that matches this rule moves into {r.folder} in Proton. Only mail that arrives from now on, and only mail the analyzer judged fine. Nothing is deleted, and you can move any message back from the Log. You get a Discord alert.
          </DialogDescription>
        </DialogHeader>
        {r.stats.would > 0 && <p className="text-sm">In the last 7 days it would have sorted {n(r.stats.would)}. <Link to={`/log?folder=${encodeURIComponent(r.folder)}`} className="text-primary hover:underline">Check them in the Log</Link></p>}
        {err && <p role="alert" className="text-sm text-destructive">{err}</p>}
        <DialogFooter>
          <DialogClose asChild><Button variant="ghost">Cancel</Button></DialogClose>
          <Button onClick={() => api.post("/api/folders/state", { id: r.id, state: "on", confirm: true }).then(
            () => { setOpen(false); onDone() }, (x: ApiError) => setErr(x.message))}>Move mail</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function UnsortDialog({ rule: r, disabled, onDone }: { rule: FolderRule; disabled: boolean; onDone: () => void }) {
  const [open, setOpen] = useState(false)
  const [days, setDays] = useState("7")
  const [count, setCount] = useState<number | null>(null)
  const [err, setErr] = useState("")
  const [done, setDone] = useState(false)
  useEffect(() => {
    if (!open) return
    setCount(null); setErr("")
    api.post<{ count: number }>("/api/folders/unsort-count", { id: r.id, days: Number(days) }).then(
      (x) => setCount(x.count), (x: ApiError) => setErr(x.message))
  }, [open, days, r.id])
  const go = () => api.post("/api/folders/unsort", { id: r.id, days: Number(days), confirm: true }).then(
    () => { setDone(true); onDone() }, (x: ApiError) => setErr(x.message))

  return (
    <Dialog open={open} onOpenChange={(o) => { setOpen(o); if (!o) setDone(false) }}>
      <DialogTrigger asChild><Button variant="link" size="sm" className="px-1" disabled={disabled}><Undo2 /> Move back everything it sorted…</Button></DialogTrigger>
      <DialogContent>
        {!done ? <>
          <DialogHeader>
            <DialogTitle>Move mail back from {r.folder}</DialogTitle>
            <DialogDescription>Moves what this rule sorted back to your Inbox, and turns the rule Off. Mail you moved yourself since stays where it is.</DialogDescription>
          </DialogHeader>
          <div className="grid max-w-xs gap-1.5">
            <Label htmlFor={`u-${r.id}`}>Sorted in the last</Label>
            <Select value={days} onValueChange={setDays}>
              <SelectTrigger id={`u-${r.id}`}><SelectValue /></SelectTrigger>
              <SelectContent>{["1", "7", "30"].map((d) => <SelectItem key={d} value={d}>{d === "1" ? "1 day" : `${d} days`}</SelectItem>)}</SelectContent>
            </Select>
          </div>
          <p className="text-sm" aria-live="polite">{count === null ? "Counting…"
            : count === 0 ? `Nothing to move back from ${r.folder} in that time.`
            : `Move ${n(count)} message${count === 1 ? "" : "s"} from ${r.folder} back to Inbox, and turn this rule off?`}</p>
          {err && <p role="alert" className="text-sm text-destructive">{err}</p>}
          <DialogFooter>
            <DialogClose asChild><Button variant="ghost">Cancel</Button></DialogClose>
            <Button onClick={go} disabled={!count}>Move back{count ? ` ${n(count)}` : ""}</Button>
          </DialogFooter>
        </> : <>
          <DialogHeader>
            <DialogTitle>Moving them back</DialogTitle>
            <DialogDescription role="status">The rule is Off. The analyzer moves them back within a minute or two, and this page then says how many it moved.</DialogDescription>
          </DialogHeader>
          <DialogFooter><DialogClose asChild><Button>Close</Button></DialogClose></DialogFooter>
        </>}
      </DialogContent>
    </Dialog>
  )
}

function DeleteDialog({ rule: r, disabled, onDone }: { rule: FolderRule; disabled: boolean; onDone: () => void }) {
  const [err, setErr] = useState("")
  return (
    <Dialog>
      <DialogTrigger asChild><Button variant="link" size="sm" className="px-1 text-destructive sm:ml-auto" disabled={disabled}><Trash2 /> Delete rule</Button></DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Delete the rule for {r.folder}?</DialogTitle>
          <DialogDescription>
            Deleting a rule doesn't move anything back, and doesn't delete the folder in Proton. To move its mail back first, use “Move back everything it sorted”.
          </DialogDescription>
        </DialogHeader>
        {err && <p role="alert" className="text-sm text-destructive">{err}</p>}
        <DialogFooter>
          <DialogClose asChild><Button variant="ghost">Cancel</Button></DialogClose>
          <Button variant="destructive" onClick={() => api.post("/api/folders/delete", { id: r.id, confirm: true }).then(onDone, (x: ApiError) => setErr(x.message))}>Delete rule</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function LimitsCard({ data, onDone }: { data: FoldersData; onDone: () => void }) {
  const [perDay, setPerDay] = useState(String(data.limits.per_day))
  const [perHour, setPerHour] = useState(String(data.limits.per_folder_hour))
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const dirty = perDay !== String(data.limits.per_day) || perHour !== String(data.limits.per_folder_hour)
  const save = () => api.post("/api/folders/limits", { per_day: Number(perDay), per_folder_hour: Number(perHour) }).then(
    () => { setMsg({ ok: true, text: "Saved." }); onDone() }, (x: ApiError) => setMsg({ ok: false, text: x.message }))
  return (
    <Collapsible>
      <CollapsibleTrigger asChild>
        <Button variant="ghost" className="group -ml-3 text-muted-foreground">
          <ChevronRight className="transition-transform group-data-[state=open]:rotate-90" /> Limits
        </Button>
      </CollapsibleTrigger>
      <CollapsibleContent className="mt-2 space-y-3">
        <p className="text-sm text-muted-foreground">Sorted today: {n(data.sorted_today)}. These are separate from spam moves, so a busy folder never stops spam being moved. When a limit is reached, mail stays in Inbox and you get one alert.</p>
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="grid gap-2">
            <Label htmlFor="lim-day">Sorts a day, at most</Label>
            <Input id="lim-day" type="number" inputMode="numeric" min={0} max={5000} value={perDay} onChange={(e) => setPerDay(e.target.value)} />
            <p className="text-xs text-muted-foreground">Default 300. 0 never sorts.</p>
          </div>
          <div className="grid gap-2">
            <Label htmlFor="lim-hour">Into one folder within an hour, at most</Label>
            <Input id="lim-hour" type="number" inputMode="numeric" min={1} max={500} value={perHour} onChange={(e) => setPerHour(e.target.value)} />
            <p className="text-xs text-muted-foreground">Default 30. Stops a rule that suddenly matches far too much.</p>
          </div>
        </div>
        {msg && <p role={msg.ok ? "status" : "alert"} className={msg.ok ? "text-sm text-success" : "text-sm text-destructive"}>{msg.text}</p>}
        {dirty && <Button onClick={save} disabled={!data.writable}>Save limits</Button>}
      </CollapsibleContent>
    </Collapsible>
  )
}
