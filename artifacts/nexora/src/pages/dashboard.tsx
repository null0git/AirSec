import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  useGetScanStatus,
  getGetScanStatusQueryKey,
  useListNetworks,
  getListNetworksQueryKey,
  useListClients,
  getListClientsQueryKey,
  useGetPacketStats,
  getGetPacketStatsQueryKey,
  useGetSystemHealth,
  getGetSystemHealthQueryKey,
  useStartScan,
  useStopScan,
  useListAdapters,
  getListAdaptersQueryKey,
  useListAlerts,
  getListAlertsQueryKey,
} from "@workspace/api-client-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue
} from "@/components/ui/select";
import {
  Activity, Play, Square, Wifi, Smartphone, RadioReceiver, Cpu,
  AlertTriangle, ShieldAlert, Radio, WifiOff
} from "lucide-react";
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip as RechartsTooltip, ResponsiveContainer
} from "recharts";

export default function Dashboard() {
  const queryClient = useQueryClient();
  const [history, setHistory] = useState<{ time: string; pps: number }[]>([]);
  const [selectedAdapter, setSelectedAdapter] = useState<string>("");

  useEffect(() => {
    const interval = setInterval(() => {
      queryClient.invalidateQueries({ queryKey: getGetScanStatusQueryKey() });
      queryClient.invalidateQueries({ queryKey: getListNetworksQueryKey() });
      queryClient.invalidateQueries({ queryKey: getListClientsQueryKey() });
      queryClient.invalidateQueries({ queryKey: getGetPacketStatsQueryKey() });
      queryClient.invalidateQueries({ queryKey: getGetSystemHealthQueryKey() });
      queryClient.invalidateQueries({ queryKey: getListAlertsQueryKey() });
      queryClient.invalidateQueries({ queryKey: getListAdaptersQueryKey() });
    }, 2000);
    return () => clearInterval(interval);
  }, [queryClient]);

  const { data: scanStatus } = useGetScanStatus();
  const { data: systemHealth } = useGetSystemHealth();
  const { data: packetStats } = useGetPacketStats();
  const { data: adapters } = useListAdapters();
  const { data: alerts } = useListAlerts();

  const startScan = useStartScan();
  const stopScan = useStopScan();

  // Auto-select first adapter
  useEffect(() => {
    if (adapters && adapters.length > 0 && !selectedAdapter) {
      setSelectedAdapter(adapters[0].id);
    }
  }, [adapters, selectedAdapter]);

  // Track PPS history for chart
  useEffect(() => {
    if (packetStats) {
      setHistory((prev) => {
        const now = new Date().toLocaleTimeString([], { hour12: false });
        const next = [...prev, { time: now, pps: packetStats.perSecond }];
        return next.length > 30 ? next.slice(next.length - 30) : next;
      });
    }
  }, [packetStats]);

  const handleStartScan = () => {
    const adapterId = selectedAdapter || adapters?.[0]?.id;
    if (!adapterId) return;
    startScan.mutate({ data: { adapterId } });
  };

  const handleStopScan = () => {
    stopScan.mutate();
  };

  const activeAlerts = alerts?.filter((a) => !a.dismissed).slice(0, 6) || [];
  const hasAdapters = adapters && adapters.length > 0;
  const monitorAdapters = adapters?.filter((a) => a.monitorMode) || [];

  return (
    <div className="space-y-6">
      {/* Header row */}
      <div className="flex items-center justify-between flex-wrap gap-4">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary">DASHBOARD</h1>
        <div className="flex items-center gap-3 flex-wrap">
          <div className="flex items-center gap-2">
            <div className={`h-2.5 w-2.5 rounded-full ${scanStatus?.running ? "bg-primary animate-pulse" : "bg-muted"}`} />
            <span className="text-xs font-mono text-muted-foreground uppercase">
              {scanStatus?.running ? "SCANNING ACTIVE" : "SYSTEM IDLE"}
            </span>
          </div>

          {!scanStatus?.running && (
            <Select value={selectedAdapter} onValueChange={setSelectedAdapter}>
              <SelectTrigger
                className="w-44 h-8 font-mono text-xs"
                data-testid="select-adapter"
              >
                <SelectValue placeholder="Select adapter..." />
              </SelectTrigger>
              <SelectContent>
                {adapters?.map((a) => (
                  <SelectItem key={a.id} value={a.id} className="font-mono text-xs">
                    {a.name} {a.monitorMode ? "(monitor)" : "(managed)"}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}

          {scanStatus?.running ? (
            <Button
              variant="destructive"
              size="sm"
              onClick={handleStopScan}
              disabled={stopScan.isPending}
              className="font-mono"
              data-testid="button-stop-scan"
            >
              <Square className="mr-2 h-4 w-4" /> Stop Scan
            </Button>
          ) : (
            <Button
              size="sm"
              onClick={handleStartScan}
              disabled={!hasAdapters || startScan.isPending}
              className="font-mono"
              data-testid="button-start-scan"
            >
              <Play className="mr-2 h-4 w-4" />
              {startScan.isPending ? "Starting..." : "Start Scan"}
            </Button>
          )}
        </div>
      </div>

      {/* No adapter banner */}
      {!hasAdapters && (
        <div className="flex items-center gap-3 p-4 rounded-lg border border-dashed border-primary/30 bg-primary/5">
          <WifiOff className="h-6 w-6 text-primary shrink-0" />
          <div className="font-mono text-sm">
            <div className="text-primary font-bold">NO WIRELESS ADAPTER DETECTED</div>
            <div className="text-muted-foreground text-xs mt-1">
              Plug in a monitor-mode capable USB WiFi adapter. Nexora will detect it automatically and begin real-time capture.
            </div>
          </div>
        </div>
      )}

      {/* Monitor mode warning */}
      {hasAdapters && monitorAdapters.length === 0 && !scanStatus?.running && (
        <div className="flex items-center gap-3 p-3 rounded-md border border-amber-500/30 bg-amber-500/5">
          <AlertTriangle className="h-5 w-5 text-amber-400 shrink-0" />
          <div className="text-xs font-mono text-amber-300">
            <span className="font-bold">No adapter in monitor mode.</span>{" "}
            Go to Adapters to enable monitor mode before scanning, or Nexora will attempt to enable it automatically.
          </div>
        </div>
      )}

      {/* Metric cards */}
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        <Card className="bg-card border-card-border" data-testid="card-networks">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium font-mono">Networks Found</CardTitle>
            <Wifi className="h-4 w-4 text-primary" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold font-mono">{scanStatus?.networksFound ?? 0}</div>
            <p className="text-xs text-muted-foreground font-mono mt-1">Unique BSSIDs captured</p>
          </CardContent>
        </Card>

        <Card className="bg-card border-card-border" data-testid="card-clients">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium font-mono">Active Clients</CardTitle>
            <Smartphone className="h-4 w-4 text-primary" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold font-mono">{scanStatus?.clientsFound ?? 0}</div>
            <p className="text-xs text-muted-foreground font-mono mt-1">Devices in range</p>
          </CardContent>
        </Card>

        <Card className="bg-card border-card-border" data-testid="card-packets">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium font-mono">Packets Captured</CardTitle>
            <RadioReceiver className="h-4 w-4 text-primary" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold font-mono">{scanStatus?.packetsCapture?.toLocaleString() ?? 0}</div>
            <p className="text-xs text-muted-foreground font-mono mt-1">
              {packetStats?.perSecond?.toFixed(1) ?? "0.0"} pps
            </p>
          </CardContent>
        </Card>

        <Card className="bg-card border-card-border" data-testid="card-system">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium font-mono">System Load</CardTitle>
            <Cpu className="h-4 w-4 text-primary" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold font-mono">{systemHealth?.cpuPercent?.toFixed(1) ?? "0"}%</div>
            <p className="text-xs text-muted-foreground font-mono mt-1">
              {systemHealth?.memoryUsedMb?.toFixed(0) ?? "0"} MB RAM
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Charts + Alerts */}
      <div className="grid gap-4 lg:grid-cols-7">
        <Card className="col-span-4 bg-card border-card-border flex flex-col">
          <CardHeader className="pb-0">
            <div className="flex items-center justify-between">
              <CardTitle className="font-mono text-sm">Packet Activity (PPS)</CardTitle>
              {scanStatus?.running && (
                <div className="flex items-center gap-1.5 text-xs font-mono text-primary">
                  <Radio className="h-3 w-3 animate-pulse" />
                  LIVE
                </div>
              )}
            </div>
          </CardHeader>
          <CardContent className="flex-1 min-h-[280px] pt-4">
            {history.length === 0 ? (
              <div className="h-full flex items-center justify-center text-muted-foreground font-mono text-sm">
                {scanStatus?.running ? "Waiting for packets..." : "Start a scan to see live packet data"}
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={history} margin={{ top: 5, right: 5, left: -25, bottom: 0 }}>
                  <defs>
                    <linearGradient id="colorPps" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="hsl(var(--primary))" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="hsl(var(--primary))" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" vertical={false} />
                  <XAxis
                    dataKey="time"
                    stroke="hsl(var(--muted-foreground))"
                    fontSize={10}
                    tickLine={false}
                    axisLine={false}
                    interval="preserveStartEnd"
                  />
                  <YAxis
                    stroke="hsl(var(--muted-foreground))"
                    fontSize={10}
                    tickLine={false}
                    axisLine={false}
                    allowDecimals={false}
                  />
                  <RechartsTooltip
                    contentStyle={{ backgroundColor: "hsl(var(--card))", borderColor: "hsl(var(--border))", fontSize: 11 }}
                    itemStyle={{ color: "hsl(var(--primary))" }}
                    labelStyle={{ color: "hsl(var(--muted-foreground))" }}
                  />
                  <Area
                    type="monotone"
                    dataKey="pps"
                    stroke="hsl(var(--primary))"
                    strokeWidth={1.5}
                    fillOpacity={1}
                    fill="url(#colorPps)"
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        <Card className="col-span-3 bg-card border-card-border flex flex-col">
          <CardHeader className="pb-2">
            <CardTitle className="font-mono text-sm">Active Alerts</CardTitle>
          </CardHeader>
          <CardContent className="flex-1 overflow-y-auto max-h-[320px]">
            {activeAlerts.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-32 text-muted-foreground text-xs font-mono gap-2">
                <Activity className="h-6 w-6 opacity-30" />
                {scanStatus?.running ? "No alerts — environment looks clean" : "No alerts"}
              </div>
            ) : (
              <div className="space-y-2">
                {activeAlerts.map((alert) => (
                  <div
                    key={alert.id}
                    className="flex items-start gap-2.5 p-2.5 rounded-md bg-background/50 border border-border"
                    data-testid={`alert-item-${alert.id}`}
                  >
                    {alert.severity === "critical" ? (
                      <ShieldAlert className="h-4 w-4 text-red-500 mt-0.5 shrink-0" />
                    ) : alert.severity === "high" ? (
                      <AlertTriangle className="h-4 w-4 text-orange-500 mt-0.5 shrink-0" />
                    ) : (
                      <Activity className="h-4 w-4 text-primary mt-0.5 shrink-0" />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="font-bold text-xs font-mono truncate">{alert.title}</div>
                      {alert.bssid && (
                        <div className="text-[10px] text-muted-foreground font-mono mt-0.5">{alert.bssid}</div>
                      )}
                      <div className="text-[10px] text-muted-foreground font-mono mt-1">
                        {new Date(alert.timestamp).toLocaleTimeString()}
                      </div>
                    </div>
                    <Badge
                      variant="outline"
                      className={`text-[9px] font-mono shrink-0 ${
                        alert.severity === "critical" ? "text-red-400 border-red-400/30" :
                        alert.severity === "high" ? "text-orange-400 border-orange-400/30" :
                        "text-yellow-400 border-yellow-400/30"
                      }`}
                    >
                      {alert.severity.toUpperCase()}
                    </Badge>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
