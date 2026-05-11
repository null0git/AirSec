import { useState, useEffect, useRef } from "react";
import {
  useListAttacks, useLaunchAttack, useStopAttack, useGetActiveAttacks,
  useListNetworks, useListClients, useGetScanStatus,
  getGetActiveAttacksQueryKey
} from "@workspace/api-client-react";
import { useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter
} from "@/components/ui/dialog";
import { VisuallyHidden } from "@radix-ui/react-visually-hidden";
import { Play, Square, ShieldAlert, Terminal, ChevronDown, ChevronUp, AlertTriangle, Zap } from "lucide-react";

type AttackParam = {
  name: string;
  label: string;
  type: string;
  required: boolean;
  default: string | null;
  options?: string[];
};

type AttackModule = {
  id: string;
  name: string;
  category: string;
  description: string;
  riskLevel: string;
  requiresMonitorMode: boolean;
  parameters: AttackParam[];
  status: string;
};

type AttackResult = {
  attackId: string;
  name: string;
  status: string;
  startedAt: string | null;
  stoppedAt: string | null;
  targetBssid: string | null;
  targetMac: string | null;
  output: string[];
  result: string | null;
};

function getRiskBadge(risk: string) {
  switch (risk) {
    case "critical": return <Badge variant="destructive" className="font-mono text-xs">CRITICAL</Badge>;
    case "high": return <Badge className="bg-orange-500 hover:bg-orange-600 font-mono text-xs">HIGH</Badge>;
    case "medium": return <Badge className="bg-yellow-500 hover:bg-yellow-600 font-mono text-xs text-black">MEDIUM</Badge>;
    default: return <Badge variant="secondary" className="font-mono text-xs">LOW</Badge>;
  }
}

function getCategoryColor(cat: string) {
  const map: Record<string, string> = {
    "Management Frame Abuse": "text-red-400 border-red-400/30 bg-red-400/5",
    "Rogue Access Point": "text-orange-400 border-orange-400/30 bg-orange-400/5",
    "Encryption Weakness": "text-yellow-400 border-yellow-400/30 bg-yellow-400/5",
    "Wireless Reconnaissance": "text-blue-400 border-blue-400/30 bg-blue-400/5",
    "Man-in-the-Middle": "text-purple-400 border-purple-400/30 bg-purple-400/5",
    "Client Exploitation": "text-pink-400 border-pink-400/30 bg-pink-400/5",
    "Authentication & Association": "text-cyan-400 border-cyan-400/30 bg-cyan-400/5",
    "Captive Portal Abuse": "text-green-400 border-green-400/30 bg-green-400/5",
    "Traffic Interference": "text-amber-400 border-amber-400/30 bg-amber-400/5",
  };
  return map[cat] || "text-muted-foreground border-border bg-muted/10";
}

function ParamForm({
  params,
  networks,
  clients,
  values,
  onChange,
}: {
  params: AttackParam[];
  networks: { bssid: string; ssid: string }[];
  clients: { mac: string; vendor: string }[];
  values: Record<string, string>;
  onChange: (name: string, val: string) => void;
}) {
  return (
    <div className="space-y-3">
      {params.map((p) => {
        const val = values[p.name] ?? p.default ?? "";
        
        // BSSID fields — show a dropdown of discovered networks
        if (p.name.includes("bssid") || p.name === "target_bssid") {
          return (
            <div key={p.name} className="space-y-1">
              <Label className="text-xs font-mono text-muted-foreground">
                {p.label} {p.required && <span className="text-red-400">*</span>}
              </Label>
              <Select value={val} onValueChange={(v) => onChange(p.name, v)}>
                <SelectTrigger className="font-mono text-xs h-8">
                  <SelectValue placeholder="Select or type BSSID..." />
                </SelectTrigger>
                <SelectContent>
                  {networks.map((n) => (
                    <SelectItem key={n.bssid} value={n.bssid} className="font-mono text-xs">
                      {n.bssid} {n.ssid ? `— ${n.ssid}` : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                className="font-mono text-xs h-7 mt-1"
                placeholder="Or type BSSID manually..."
                value={val}
                onChange={(e) => onChange(p.name, e.target.value)}
                data-testid={`input-param-${p.name}`}
              />
            </div>
          );
        }

        // MAC/client fields — show dropdown of discovered clients
        if (p.name.includes("client") || p.name.includes("mac") && !p.name.includes("gateway")) {
          return (
            <div key={p.name} className="space-y-1">
              <Label className="text-xs font-mono text-muted-foreground">
                {p.label} {p.required && <span className="text-red-400">*</span>}
              </Label>
              <Select value={val} onValueChange={(v) => onChange(p.name, v)}>
                <SelectTrigger className="font-mono text-xs h-8">
                  <SelectValue placeholder="Select client..." />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="ff:ff:ff:ff:ff:ff" className="font-mono text-xs">
                    ff:ff:ff:ff:ff:ff — Broadcast (all clients)
                  </SelectItem>
                  {clients.map((c) => (
                    <SelectItem key={c.mac} value={c.mac} className="font-mono text-xs">
                      {c.mac} — {c.vendor}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                className="font-mono text-xs h-7 mt-1"
                placeholder="Or type MAC manually..."
                value={val}
                onChange={(e) => onChange(p.name, e.target.value)}
                data-testid={`input-param-${p.name}`}
              />
            </div>
          );
        }

        // Select type
        if (p.type === "select" && p.options && p.options.length > 0) {
          return (
            <div key={p.name} className="space-y-1">
              <Label className="text-xs font-mono text-muted-foreground">
                {p.label} {p.required && <span className="text-red-400">*</span>}
              </Label>
              <Select value={val} onValueChange={(v) => onChange(p.name, v)}>
                <SelectTrigger className="font-mono text-xs h-8">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {p.options.map((opt) => (
                    <SelectItem key={opt} value={opt} className="font-mono text-xs">{opt}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          );
        }

        // Boolean type
        if (p.type === "boolean") {
          return (
            <div key={p.name} className="flex items-center justify-between">
              <Label className="text-xs font-mono text-muted-foreground">
                {p.label}
              </Label>
              <Switch
                checked={val === "true"}
                onCheckedChange={(c) => onChange(p.name, c ? "true" : "false")}
                data-testid={`switch-param-${p.name}`}
              />
            </div>
          );
        }

        // Integer type
        if (p.type === "integer") {
          return (
            <div key={p.name} className="space-y-1">
              <Label className="text-xs font-mono text-muted-foreground">
                {p.label} {p.required && <span className="text-red-400">*</span>}
              </Label>
              <Input
                type="number"
                className="font-mono text-xs h-8"
                value={val}
                onChange={(e) => onChange(p.name, e.target.value)}
                data-testid={`input-param-${p.name}`}
              />
            </div>
          );
        }

        // Default: string
        return (
          <div key={p.name} className="space-y-1">
            <Label className="text-xs font-mono text-muted-foreground">
              {p.label} {p.required && <span className="text-red-400">*</span>}
            </Label>
            <Input
              className="font-mono text-xs h-8"
              value={val}
              onChange={(e) => onChange(p.name, e.target.value)}
              data-testid={`input-param-${p.name}`}
            />
          </div>
        );
      })}
    </div>
  );
}

function AttackOutputPanel({ attack }: { attack: AttackResult }) {
  const logRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight;
    }
  }, [attack.output]);

  const lineColor = (line: string) => {
    if (line.startsWith("[!!!]")) return "text-red-400 font-bold";
    if (line.startsWith("[!]")) return "text-orange-400";
    if (line.startsWith("[+]")) return "text-green-400";
    if (line.startsWith("[*]")) return "text-cyan-400";
    return "text-muted-foreground";
  };

  return (
    <div
      ref={logRef}
      className="bg-black/60 rounded border border-border p-3 font-mono text-xs max-h-48 overflow-y-auto space-y-0.5"
      data-testid={`output-attack-${attack.attackId}`}
    >
      {attack.output.length === 0 ? (
        <div className="text-muted-foreground">Initializing...</div>
      ) : (
        attack.output.map((line, i) => (
          <div key={i} className={lineColor(line)}>{line}</div>
        ))
      )}
    </div>
  );
}

export default function Attacks() {
  const queryClient = useQueryClient();
  const { data: attacks, isLoading: attacksLoading } = useListAttacks();
  const { data: activeAttacks } = useGetActiveAttacks();
  const { data: networks } = useListNetworks();
  const { data: clients } = useListClients();
  const { data: scanStatus } = useGetScanStatus();
  const launchAttack = useLaunchAttack();
  const stopAttack = useStopAttack();

  // Poll active attacks every 1s when any are running
  useEffect(() => {
    const interval = setInterval(() => {
      if (activeAttacks && activeAttacks.length > 0) {
        queryClient.invalidateQueries({ queryKey: getGetActiveAttacksQueryKey() });
      }
    }, 1000);
    return () => clearInterval(interval);
  }, [queryClient, activeAttacks]);

  // Local state: which module's launch dialog is open
  const [launchDialog, setLaunchDialog] = useState<AttackModule | null>(null);
  const [paramValues, setParamValues] = useState<Record<string, string>>({});
  const [expandedOutput, setExpandedOutput] = useState<Set<string>>(new Set());

  const openLaunch = (module: AttackModule) => {
    const defaults: Record<string, string> = {};
    module.parameters.forEach((p) => {
      defaults[p.name] = p.default ?? "";
    });
    setParamValues(defaults);
    setLaunchDialog(module);
  };

  const handleLaunch = () => {
    if (!launchDialog) return;
    launchAttack.mutate(
      {
        params: { attackId: launchDialog.id },
        data: {
          targetBssid: paramValues["target_bssid"] || null,
          targetMac: paramValues["target_client"] || null,
          parameters: paramValues,
        },
      },
      {
        onSuccess: () => {
          setLaunchDialog(null);
          queryClient.invalidateQueries({ queryKey: getGetActiveAttacksQueryKey() });
          setExpandedOutput((prev) => new Set([...prev, launchDialog!.id]));
        },
      }
    );
  };

  const handleStop = (attackId: string) => {
    stopAttack.mutate({ params: { attackId } }, {
      onSuccess: () => {
        queryClient.invalidateQueries({ queryKey: getGetActiveAttacksQueryKey() });
      }
    });
  };

  const toggleOutput = (id: string) => {
    setExpandedOutput((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const networkList = networks?.map((n) => ({ bssid: n.bssid, ssid: n.ssid })) || [];
  const clientList = clients?.map((c) => ({ mac: c.mac, vendor: c.vendor })) || [];

  const isActive = (id: string) => activeAttacks?.some((a) => a.attackId === id);
  const getActiveData = (id: string): AttackResult | undefined =>
    activeAttacks?.find((a) => a.attackId === id) as AttackResult | undefined;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary flex items-center gap-3">
          <ShieldAlert className="h-8 w-8 text-destructive" />
          ATTACK LAB
        </h1>
        <div className="flex items-center gap-2">
          {scanStatus?.running ? (
            <Badge className="bg-green-500/20 text-green-400 border-green-500/30 font-mono">
              <div className="h-1.5 w-1.5 rounded-full bg-green-400 animate-pulse mr-2" />
              SCAN ACTIVE — {networkList.length} APs / {clientList.length} Clients
            </Badge>
          ) : (
            <Badge variant="outline" className="font-mono text-muted-foreground">
              NO SCAN ACTIVE — start a scan to populate target data
            </Badge>
          )}
        </div>
      </div>

      <div className="flex items-start gap-3 p-3 rounded-md bg-amber-500/10 border border-amber-500/30">
        <AlertTriangle className="h-5 w-5 text-amber-400 mt-0.5 shrink-0" />
        <div className="text-xs font-mono text-amber-300 space-y-1">
          <div className="font-bold">USE ON AUTHORIZED TARGETS ONLY</div>
          <div>Real attack execution requires: Linux host, monitor-mode capable WiFi adapter, root/sudo privileges. All actions are logged to the session audit trail.</div>
        </div>
      </div>

      {activeAttacks && activeAttacks.length > 0 && (
        <Card className="bg-destructive/10 border-destructive/30">
          <CardHeader className="pb-2">
            <CardTitle className="text-destructive flex items-center gap-2 font-mono text-sm">
              <div className="h-2 w-2 rounded-full bg-destructive animate-pulse" />
              ACTIVE OPERATIONS ({activeAttacks.length})
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {(activeAttacks as AttackResult[]).map((active) => (
              <div key={active.attackId} className="bg-background/50 p-3 rounded-md border border-border space-y-2">
                <div className="flex items-center justify-between">
                  <div>
                    <div className="font-mono font-bold text-primary text-sm">{active.name}</div>
                    <div className="text-xs font-mono text-muted-foreground mt-0.5">
                      {active.targetBssid ? `Target: ${active.targetBssid}` : "Target: BROADCAST"}
                      {active.startedAt && ` · Started: ${new Date(active.startedAt).toLocaleTimeString()}`}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      className="text-xs font-mono text-muted-foreground hover:text-foreground"
                      onClick={() => toggleOutput(active.attackId)}
                      data-testid={`toggle-output-${active.attackId}`}
                    >
                      {expandedOutput.has(active.attackId) ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                    </button>
                    <Button
                      variant="destructive"
                      size="sm"
                      className="font-mono text-xs h-7"
                      onClick={() => handleStop(active.attackId)}
                      data-testid={`button-stop-${active.attackId}`}
                    >
                      <Square className="h-3 w-3 mr-1" /> ABORT
                    </Button>
                  </div>
                </div>
                {expandedOutput.has(active.attackId) && (
                  <AttackOutputPanel attack={active} />
                )}
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
        {attacksLoading ? (
          Array.from({ length: 6 }).map((_, i) => (
            <Card key={i} className="bg-card border-card-border animate-pulse h-64" />
          ))
        ) : (
          attacks?.map((module) => {
            const active = isActive(module.id);
            const activeData = getActiveData(module.id);

            return (
              <Card
                key={module.id}
                className={`bg-card border-card-border flex flex-col ${active ? "ring-1 ring-destructive/50" : ""}`}
                data-testid={`card-attack-${module.id}`}
              >
                <CardHeader className="pb-2">
                  <div className="flex justify-between items-start mb-2 gap-2">
                    <Badge
                      variant="outline"
                      className={`font-mono text-[10px] px-1.5 py-0.5 shrink-0 ${getCategoryColor(module.category)}`}
                    >
                      {module.category}
                    </Badge>
                    {getRiskBadge(module.riskLevel)}
                  </div>
                  <CardTitle className="font-mono text-base leading-tight">{module.name}</CardTitle>
                  <CardDescription className="text-xs mt-1 leading-relaxed min-h-[48px]">
                    {module.description}
                  </CardDescription>
                </CardHeader>

                <CardContent className="flex-1 pt-0 space-y-2">
                  {module.requiresMonitorMode && (
                    <div className="flex items-center gap-1.5 text-[10px] text-orange-400 font-mono bg-orange-500/10 px-2 py-1 rounded border border-orange-500/20">
                      <Zap className="h-3 w-3 shrink-0" />
                      Requires monitor-mode adapter
                    </div>
                  )}
                  <div className="flex items-center gap-1.5 text-[10px] text-muted-foreground font-mono">
                    <Terminal className="h-3 w-3 shrink-0" />
                    {module.parameters.length} parameter{module.parameters.length !== 1 ? "s" : ""}
                  </div>

                  {active && activeData && expandedOutput.has(module.id) && (
                    <AttackOutputPanel attack={activeData} />
                  )}
                </CardContent>

                <CardFooter className="pt-2 border-t border-border gap-2">
                  {active ? (
                    <>
                      <Button
                        variant="destructive"
                        size="sm"
                        className="flex-1 font-mono text-xs"
                        onClick={() => handleStop(module.id)}
                        data-testid={`button-abort-${module.id}`}
                      >
                        <Square className="mr-1.5 h-3 w-3" /> ABORT
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="font-mono text-xs px-2"
                        onClick={() => toggleOutput(module.id)}
                        data-testid={`button-toggle-${module.id}`}
                      >
                        <Terminal className="h-3 w-3" />
                      </Button>
                    </>
                  ) : (
                    <Button
                      size="sm"
                      className="flex-1 font-mono text-xs bg-primary/10 border border-primary/30 text-primary hover:bg-primary hover:text-primary-foreground transition-colors"
                      onClick={() => openLaunch(module as AttackModule)}
                      data-testid={`button-launch-${module.id}`}
                    >
                      <Play className="mr-1.5 h-3 w-3" /> CONFIGURE & LAUNCH
                    </Button>
                  )}
                </CardFooter>
              </Card>
            );
          })
        )}
      </div>

      {/* Launch Dialog */}
      <Dialog open={!!launchDialog} onOpenChange={(open) => !open && setLaunchDialog(null)}>
        <DialogContent className="bg-card border-card-border max-w-md font-mono" aria-describedby={undefined}>
          <DialogHeader>
            <VisuallyHidden>
              <DialogTitle>Configure Attack</DialogTitle>
            </VisuallyHidden>
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2 mb-1">
                  {launchDialog && getRiskBadge(launchDialog.riskLevel)}
                  {launchDialog?.requiresMonitorMode && (
                    <span className="text-[10px] text-orange-400 bg-orange-500/10 px-1.5 py-0.5 rounded border border-orange-500/20">
                      Monitor mode required
                    </span>
                  )}
                </div>
                <h2 className="text-lg font-bold text-primary">{launchDialog?.name}</h2>
                <p className="text-xs text-muted-foreground mt-1">{launchDialog?.description}</p>
              </div>
            </div>
          </DialogHeader>

          <div className="py-2 space-y-4">
            {launchDialog && launchDialog.parameters.length > 0 ? (
              <ParamForm
                params={launchDialog.parameters}
                networks={networkList}
                clients={clientList}
                values={paramValues}
                onChange={(name, val) => setParamValues((prev) => ({ ...prev, [name]: val }))}
              />
            ) : (
              <div className="text-xs text-muted-foreground">
                No parameters required. Click LAUNCH to execute.
              </div>
            )}
          </div>

          <DialogFooter className="gap-2">
            <Button
              variant="outline"
              size="sm"
              className="font-mono text-xs"
              onClick={() => setLaunchDialog(null)}
              data-testid="button-cancel-launch"
            >
              Cancel
            </Button>
            <Button
              variant="destructive"
              size="sm"
              className="font-mono text-xs"
              onClick={handleLaunch}
              disabled={launchAttack.isPending}
              data-testid="button-confirm-launch"
            >
              <Play className="mr-1.5 h-3 w-3" />
              {launchAttack.isPending ? "Launching..." : "LAUNCH ATTACK"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
