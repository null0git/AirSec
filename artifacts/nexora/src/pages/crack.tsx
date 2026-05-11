import { useState, useEffect, useRef } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useListNetworks, useGetScanStatus } from "@workspace/api-client-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue
} from "@/components/ui/select";
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter
} from "@/components/ui/dialog";
import {
  Key, Play, Square, ChevronDown, ChevronUp, AlertTriangle,
  Zap, Lock, Wifi, CheckCircle2, XCircle, Clock, Shield
} from "lucide-react";

type CrackJob = {
  id: string;
  bssid: string;
  ssid: string;
  method: string;
  channel: number | null;
  wordlist: string | null;
  iface: string;
  status: "running" | "completed" | "failed" | "stopped";
  startedAt: string;
  stoppedAt: string | null;
  output: string[];
  result: {
    found: boolean;
    password: string | null;
    hashFile: string | null;
    capFile: string | null;
  };
};

type ToolStatus = Record<string, boolean>;
type WordlistEntry = { path: string; exists: boolean; sizeMb: number };

const METHOD_INFO: Record<string, { label: string; desc: string; risk: string }> = {
  auto: {
    label: "Auto (Recommended)",
    desc: "Tries PMKID → WPS Pixie Dust → Deauth + Handshake in sequence. Best option for unknown targets.",
    risk: "high",
  },
  pmkid: {
    label: "PMKID Attack",
    desc: "Sends association frames to extract PMKID from AP. No connected client needed. Works on WPA2.",
    risk: "high",
  },
  handshake: {
    label: "Deauth + Handshake",
    desc: "Deauths clients to force re-auth, captures 4-way EAPOL handshake, then cracks offline.",
    risk: "critical",
  },
  wep: {
    label: "WEP IV Cracking",
    desc: "Collects WEP IVs from network traffic, then uses aircrack-ng to statistically crack the key.",
    risk: "critical",
  },
  wps: {
    label: "WPS Pixie Dust / PIN",
    desc: "Exploits WPS vulnerabilities. Tries Pixie Dust first (instant), then PIN brute-force via reaver.",
    risk: "high",
  },
};

function riskBadge(risk: string) {
  if (risk === "critical") return <Badge variant="destructive" className="font-mono text-[10px]">CRITICAL</Badge>;
  if (risk === "high") return <Badge className="bg-orange-500 text-white font-mono text-[10px]">HIGH</Badge>;
  return <Badge variant="secondary" className="font-mono text-[10px]">MEDIUM</Badge>;
}

function StatusBadge({ status }: { status: CrackJob["status"] }) {
  if (status === "running") return (
    <Badge className="bg-primary/20 text-primary border-primary/30 font-mono text-xs animate-pulse">
      <div className="h-1.5 w-1.5 rounded-full bg-primary mr-1.5" /> RUNNING
    </Badge>
  );
  if (status === "completed") return (
    <Badge variant="outline" className="text-green-400 border-green-400/30 font-mono text-xs">
      <CheckCircle2 className="h-3 w-3 mr-1" /> DONE
    </Badge>
  );
  if (status === "failed") return (
    <Badge variant="outline" className="text-red-400 border-red-400/30 font-mono text-xs">
      <XCircle className="h-3 w-3 mr-1" /> FAILED
    </Badge>
  );
  return (
    <Badge variant="outline" className="text-muted-foreground font-mono text-xs">
      <Square className="h-3 w-3 mr-1" /> STOPPED
    </Badge>
  );
}

function OutputPanel({ job, expanded }: { job: CrackJob; expanded: boolean }) {
  const logRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (logRef.current && expanded) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [job.output, expanded]);

  if (!expanded) return null;

  const lineClass = (l: string) => {
    if (l.startsWith("[!!!]")) return "text-red-400 font-bold";
    if (l.startsWith("[!]")) return "text-orange-400";
    if (l.startsWith("[+]")) return "text-green-400";
    if (l.startsWith("[*]")) return "text-cyan-400";
    return "text-muted-foreground";
  };

  return (
    <div
      ref={logRef}
      className="mt-3 bg-black/60 rounded border border-border p-3 font-mono text-xs max-h-56 overflow-y-auto space-y-0.5"
    >
      {job.output.length === 0 ? (
        <span className="text-muted-foreground">Initializing...</span>
      ) : (
        job.output.map((l, i) => <div key={i} className={lineClass(l)}>{l}</div>)
      )}
    </div>
  );
}

export default function Crack() {
  const { data: networks } = useListNetworks();
  const { data: scanStatus } = useGetScanStatus();

  const [jobs, setJobs] = useState<CrackJob[]>([]);
  const [tools, setTools] = useState<ToolStatus>({});
  const [wordlists, setWordlists] = useState<WordlistEntry[]>([]);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [showDialog, setShowDialog] = useState(false);
  const [pollMs] = useState(1500);

  // Form state
  const [formBssid, setFormBssid] = useState("");
  const [formSsid, setFormSsid] = useState("");
  const [formMethod, setFormMethod] = useState("auto");
  const [formChannel, setFormChannel] = useState("");
  const [formWordlist, setFormWordlist] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const BASE = import.meta.env.BASE_URL?.replace(/\/$/, "") || "";

  // Load tools + wordlists once
  useEffect(() => {
    fetch(`${BASE}/api/crack/tools`).then(r => r.json()).then(setTools).catch(() => {});
    fetch(`${BASE}/api/crack/wordlists`).then(r => r.json()).then(setWordlists).catch(() => {});
  }, [BASE]);

  // Poll jobs
  useEffect(() => {
    const poll = () =>
      fetch(`${BASE}/api/crack/jobs`).then(r => r.json()).then(setJobs).catch(() => {});
    poll();
    const id = setInterval(poll, pollMs);
    return () => clearInterval(id);
  }, [BASE, pollMs]);

  const toggleExpand = (id: string) =>
    setExpanded(prev => {
      const s = new Set(prev);
      s.has(id) ? s.delete(id) : s.add(id);
      return s;
    });

  const stopJob = async (id: string) => {
    await fetch(`${BASE}/api/crack/jobs/${id}/stop`, { method: "POST" });
    fetch(`${BASE}/api/crack/jobs`).then(r => r.json()).then(setJobs).catch(() => {});
  };

  const openFor = (bssid: string, ssid: string, channel?: number) => {
    setFormBssid(bssid);
    setFormSsid(ssid);
    setFormChannel(channel ? String(channel) : "");
    const avail = wordlists.find(w => w.exists);
    setFormWordlist(avail?.path || "");
    setShowDialog(true);
  };

  const handleSubmit = async () => {
    setSubmitting(true);
    try {
      const body: Record<string, unknown> = {
        bssid: formBssid,
        ssid: formSsid,
        method: formMethod,
        wordlist: formWordlist || null,
      };
      if (formChannel) body.channel = parseInt(formChannel, 10);

      const res = await fetch(`${BASE}/api/crack/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const job = await res.json();
      setJobs(prev => [job, ...prev.filter(j => j.id !== job.id)]);
      setExpanded(prev => new Set([...prev, job.id]));
      setShowDialog(false);
    } finally {
      setSubmitting(false);
    }
  };

  const runningJobs = jobs.filter(j => j.status === "running");
  const doneJobs = jobs.filter(j => j.status !== "running");
  const crackedCount = jobs.filter(j => j.result.found).length;

  const CHANNELS_24 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
  const CHANNELS_5 = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 149, 153, 157, 161];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-4">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary flex items-center gap-3">
          <Key className="h-8 w-8" />
          PASSWORD CRACKER
        </h1>
        <Button
          className="font-mono"
          onClick={() => {
            setFormBssid(""); setFormSsid(""); setFormChannel(""); setFormMethod("auto");
            const avail = wordlists.find(w => w.exists);
            setFormWordlist(avail?.path || "");
            setShowDialog(true);
          }}
        >
          <Play className="mr-2 h-4 w-4" /> New Crack Job
        </Button>
      </div>

      {/* Warnings */}
      <div className="flex items-start gap-3 p-3 rounded-md bg-amber-500/10 border border-amber-500/30">
        <AlertTriangle className="h-5 w-5 text-amber-400 mt-0.5 shrink-0" />
        <div className="text-xs font-mono text-amber-300 space-y-1">
          <div className="font-bold">AUTHORIZED NETWORKS ONLY — OFFENSIVE TOOL</div>
          <div>All attacks require: Linux, monitor-mode adapter, root/sudo. aircrack-ng and hashcat must be installed for cracking. Captured files are saved to /tmp/nexora_captures/.</div>
        </div>
      </div>

      {/* Tool Status + Stats */}
      <div className="grid gap-4 md:grid-cols-3">
        <Card className="bg-card border-card-border">
          <CardHeader className="pb-2">
            <CardTitle className="font-mono text-sm flex items-center gap-2">
              <Shield className="h-4 w-4 text-primary" /> Tool Status
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-1.5">
            {["aircrack-ng", "hashcat", "hcxdumptool", "reaver", "bully"].map(t => (
              <div key={t} className="flex items-center justify-between text-xs font-mono">
                <span className="text-muted-foreground">{t}</span>
                {tools[t] ? (
                  <span className="text-green-400 flex items-center gap-1"><CheckCircle2 className="h-3 w-3" /> installed</span>
                ) : (
                  <span className="text-red-400/70 flex items-center gap-1"><XCircle className="h-3 w-3" /> missing</span>
                )}
              </div>
            ))}
          </CardContent>
        </Card>

        <Card className="bg-card border-card-border">
          <CardHeader className="pb-2">
            <CardTitle className="font-mono text-sm flex items-center gap-2">
              <Lock className="h-4 w-4 text-primary" /> Wordlists
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-1.5">
            {wordlists.map(w => (
              <div key={w.path} className="flex items-center justify-between text-xs font-mono">
                <span className="text-muted-foreground truncate max-w-[140px]" title={w.path}>
                  {w.path.split("/").pop()}
                </span>
                {w.exists ? (
                  <span className="text-green-400">{w.sizeMb} MB</span>
                ) : (
                  <span className="text-muted-foreground/50">not found</span>
                )}
              </div>
            ))}
          </CardContent>
        </Card>

        <Card className="bg-card border-card-border">
          <CardHeader className="pb-2">
            <CardTitle className="font-mono text-sm flex items-center gap-2">
              <Zap className="h-4 w-4 text-primary" /> Summary
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-1.5 text-xs font-mono">
            <div className="flex justify-between"><span className="text-muted-foreground">Total jobs</span><span>{jobs.length}</span></div>
            <div className="flex justify-between"><span className="text-muted-foreground">Running</span><span className="text-primary">{runningJobs.length}</span></div>
            <div className="flex justify-between"><span className="text-muted-foreground">Passwords found</span><span className={crackedCount > 0 ? "text-green-400 font-bold" : ""}>{crackedCount}</span></div>
            <div className="flex justify-between"><span className="text-muted-foreground">Scan active</span><span className={scanStatus?.running ? "text-green-400" : "text-muted-foreground"}>{scanStatus?.running ? "YES" : "NO"}</span></div>
          </CardContent>
        </Card>
      </div>

      {/* Quick-pentest from scanned networks */}
      {networks && networks.length > 0 && (
        <Card className="bg-card border-card-border">
          <CardHeader className="pb-2">
            <CardTitle className="font-mono text-sm flex items-center gap-2">
              <Wifi className="h-4 w-4 text-primary" /> Quick Pentest — Scanned Networks
            </CardTitle>
            <CardDescription className="text-xs font-mono">
              Click a network to pre-fill and launch an automated crack job against it.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-1.5 max-h-56 overflow-y-auto">
              {networks.map(net => (
                <div
                  key={net.bssid}
                  className="flex items-center justify-between p-2.5 rounded-md bg-background/50 border border-border hover:border-primary/40 transition-colors"
                >
                  <div className="min-w-0 flex-1">
                    <div className="font-mono font-bold text-xs text-foreground truncate">
                      {net.ssid || <span className="italic text-muted-foreground">&lt;hidden&gt;</span>}
                    </div>
                    <div className="font-mono text-[10px] text-muted-foreground">
                      {net.bssid} · Ch {net.channel} · {net.band}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 ml-3 shrink-0">
                    <Badge
                      variant="outline"
                      className={`font-mono text-[10px] ${
                        net.encryption === "OPEN" ? "text-red-400 border-red-400/30" :
                        net.encryption === "WEP" ? "text-orange-400 border-orange-400/30" :
                        net.encryption === "WPA3" ? "text-green-400 border-green-400/30" :
                        "text-yellow-400 border-yellow-400/30"
                      }`}
                    >
                      {net.encryption}
                    </Badge>
                    {net.wpsEnabled && (
                      <Badge variant="outline" className="font-mono text-[10px] text-red-400 border-red-400/30">WPS</Badge>
                    )}
                    <Button
                      size="sm"
                      variant="outline"
                      className="font-mono text-xs h-7 px-2 border-primary/30 text-primary hover:bg-primary hover:text-primary-foreground"
                      onClick={() => openFor(net.bssid, net.ssid, net.channel)}
                    >
                      <Key className="h-3 w-3 mr-1" /> Crack
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* Running Jobs */}
      {runningJobs.length > 0 && (
        <div className="space-y-3">
          <h2 className="font-mono text-sm font-bold text-primary flex items-center gap-2">
            <div className="h-2 w-2 rounded-full bg-primary animate-pulse" /> ACTIVE JOBS ({runningJobs.length})
          </h2>
          {runningJobs.map(job => (
            <Card key={job.id} className="bg-card border-primary/20 ring-1 ring-primary/20">
              <CardContent className="pt-4 space-y-3">
                <div className="flex items-center justify-between gap-3 flex-wrap">
                  <div>
                    <div className="font-mono font-bold text-sm">
                      {job.ssid || job.bssid}
                    </div>
                    <div className="text-xs font-mono text-muted-foreground">
                      {job.bssid} · {METHOD_INFO[job.method]?.label || job.method}
                      {job.channel ? ` · Ch ${job.channel}` : " · hopping"}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusBadge status={job.status} />
                    <Button
                      variant="ghost"
                      size="sm"
                      className="font-mono text-xs h-7 px-2"
                      onClick={() => toggleExpand(job.id)}
                    >
                      {expanded.has(job.id) ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                    </Button>
                    <Button
                      variant="destructive"
                      size="sm"
                      className="font-mono text-xs h-7"
                      onClick={() => stopJob(job.id)}
                    >
                      <Square className="h-3 w-3 mr-1" /> ABORT
                    </Button>
                  </div>
                </div>
                <OutputPanel job={job} expanded={expanded.has(job.id)} />
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {/* Completed Jobs */}
      {doneJobs.length > 0 && (
        <div className="space-y-3">
          <h2 className="font-mono text-sm font-bold text-muted-foreground flex items-center gap-2">
            <Clock className="h-4 w-4" /> HISTORY ({doneJobs.length})
          </h2>
          {doneJobs.map(job => (
            <Card
              key={job.id}
              className={`bg-card border-card-border ${job.result.found ? "ring-1 ring-green-500/40" : ""}`}
            >
              <CardContent className="pt-4 space-y-2">
                <div className="flex items-center justify-between gap-3 flex-wrap">
                  <div>
                    <div className="font-mono font-bold text-sm flex items-center gap-2">
                      {job.ssid || job.bssid}
                      {job.result.found && (
                        <CheckCircle2 className="h-4 w-4 text-green-400" />
                      )}
                    </div>
                    <div className="text-xs font-mono text-muted-foreground">
                      {job.bssid} · {METHOD_INFO[job.method]?.label || job.method}
                      {job.channel ? ` · Ch ${job.channel}` : ""}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusBadge status={job.status} />
                    <Button
                      variant="ghost"
                      size="sm"
                      className="font-mono text-xs h-7 px-2"
                      onClick={() => toggleExpand(job.id)}
                    >
                      {expanded.has(job.id) ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                    </Button>
                  </div>
                </div>

                {job.result.found && job.result.password && (
                  <div className="flex items-center gap-2 p-2 bg-green-500/10 border border-green-500/30 rounded font-mono text-sm">
                    <Key className="h-4 w-4 text-green-400 shrink-0" />
                    <span className="text-green-300 font-bold">PASSWORD:</span>
                    <span className="text-green-200 select-all">{job.result.password}</span>
                  </div>
                )}
                {(job.result.capFile || job.result.hashFile) && (
                  <div className="text-[10px] font-mono text-muted-foreground">
                    {job.result.capFile && <div>Cap: {job.result.capFile}</div>}
                    {job.result.hashFile && <div>Hash: {job.result.hashFile}</div>}
                  </div>
                )}

                <OutputPanel job={job} expanded={expanded.has(job.id)} />
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {jobs.length === 0 && (
        <div className="flex flex-col items-center justify-center py-20 text-muted-foreground font-mono text-sm gap-3">
          <Key className="h-10 w-10 opacity-20" />
          <div>No crack jobs yet.</div>
          <div className="text-xs">Start a scan to discover targets, then click "Crack" on any network.</div>
        </div>
      )}

      {/* New Job Dialog */}
      <Dialog open={showDialog} onOpenChange={setShowDialog}>
        <DialogContent className="bg-card border-card-border max-w-lg font-mono" aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-primary">
              <Key className="h-5 w-5" /> Configure Crack Job
            </DialogTitle>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label className="text-xs text-muted-foreground">Target BSSID <span className="text-red-400">*</span></Label>
                <Select
                  value={formBssid}
                  onValueChange={v => {
                    setFormBssid(v);
                    const net = networks?.find(n => n.bssid === v);
                    if (net) { setFormSsid(net.ssid); setFormChannel(String(net.channel || "")); }
                  }}
                >
                  <SelectTrigger className="text-xs h-8"><SelectValue placeholder="Select network..." /></SelectTrigger>
                  <SelectContent>
                    {networks?.map(n => (
                      <SelectItem key={n.bssid} value={n.bssid} className="text-xs font-mono">
                        {n.bssid}{n.ssid ? ` — ${n.ssid}` : ""}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Input
                  className="text-xs h-7 font-mono mt-1"
                  placeholder="Or type BSSID..."
                  value={formBssid}
                  onChange={e => setFormBssid(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label className="text-xs text-muted-foreground">SSID (optional)</Label>
                <Input
                  className="text-xs h-8 font-mono"
                  placeholder="Network name..."
                  value={formSsid}
                  onChange={e => setFormSsid(e.target.value)}
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <Label className="text-xs text-muted-foreground">Attack Method</Label>
              <Select value={formMethod} onValueChange={setFormMethod}>
                <SelectTrigger className="text-xs h-8"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {Object.entries(METHOD_INFO).map(([k, v]) => (
                    <SelectItem key={k} value={k} className="text-xs font-mono">{v.label}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {formMethod && (
                <p className="text-[10px] text-muted-foreground">{METHOD_INFO[formMethod]?.desc}</p>
              )}
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label className="text-xs text-muted-foreground">
                  Channel <span className="text-muted-foreground/60">(blank = continuous hop)</span>
                </Label>
                <Select
                  value={formChannel}
                  onValueChange={setFormChannel}
                >
                  <SelectTrigger className="text-xs h-8"><SelectValue placeholder="Auto-hop..." /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="" className="text-xs font-mono">Continuous channel hopping</SelectItem>
                    <SelectItem value="---" disabled className="text-[10px] text-muted-foreground">── 2.4 GHz ──</SelectItem>
                    {CHANNELS_24.map(c => (
                      <SelectItem key={c} value={String(c)} className="text-xs font-mono">Channel {c}</SelectItem>
                    ))}
                    <SelectItem value="---5" disabled className="text-[10px] text-muted-foreground">── 5 GHz ──</SelectItem>
                    {CHANNELS_5.map(c => (
                      <SelectItem key={c} value={String(c)} className="text-xs font-mono">Channel {c}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label className="text-xs text-muted-foreground">Wordlist</Label>
                <Select value={formWordlist} onValueChange={setFormWordlist}>
                  <SelectTrigger className="text-xs h-8 truncate"><SelectValue placeholder="Select wordlist..." /></SelectTrigger>
                  <SelectContent>
                    {wordlists.map(w => (
                      <SelectItem
                        key={w.path}
                        value={w.path}
                        disabled={!w.exists}
                        className={`text-xs font-mono ${!w.exists ? "opacity-40" : ""}`}
                      >
                        {w.path.split("/").pop()} {w.exists ? `(${w.sizeMb}MB)` : "(missing)"}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Input
                  className="text-xs h-7 font-mono mt-1"
                  placeholder="/path/to/wordlist.txt"
                  value={formWordlist}
                  onChange={e => setFormWordlist(e.target.value)}
                />
              </div>
            </div>
          </div>

          <DialogFooter className="gap-2">
            <Button variant="outline" size="sm" className="font-mono text-xs" onClick={() => setShowDialog(false)}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              size="sm"
              className="font-mono text-xs"
              onClick={handleSubmit}
              disabled={!formBssid || submitting}
            >
              <Play className="h-3 w-3 mr-1.5" />
              {submitting ? "Starting..." : "START CRACK JOB"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
