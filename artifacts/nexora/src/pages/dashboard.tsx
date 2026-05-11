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
  useListAlerts,
  getListAlertsQueryKey
} from "@workspace/api-client-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Activity, Play, Square, Wifi, Smartphone, RadioReceiver, Cpu, AlertTriangle, ShieldAlert } from "lucide-react";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip as RechartsTooltip, ResponsiveContainer } from "recharts";
import { Badge } from "@/components/ui/badge";

export default function Dashboard() {
  const queryClient = useQueryClient();
  const [history, setHistory] = useState<{time: string, pps: number}[]>([]);

  useEffect(() => {
    const interval = setInterval(() => {
      queryClient.invalidateQueries({ queryKey: getGetScanStatusQueryKey() });
      queryClient.invalidateQueries({ queryKey: getListNetworksQueryKey() });
      queryClient.invalidateQueries({ queryKey: getListClientsQueryKey() });
      queryClient.invalidateQueries({ queryKey: getGetPacketStatsQueryKey() });
      queryClient.invalidateQueries({ queryKey: getGetSystemHealthQueryKey() });
      queryClient.invalidateQueries({ queryKey: getListAlertsQueryKey() });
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

  // Update history for chart
  useEffect(() => {
    if (packetStats) {
      setHistory(prev => {
        const now = new Date().toLocaleTimeString([], { hour12: false });
        const newHistory = [...prev, { time: now, pps: packetStats.perSecond }];
        if (newHistory.length > 20) return newHistory.slice(newHistory.length - 20);
        return newHistory;
      });
    }
  }, [packetStats]);

  const handleStartScan = () => {
    if (adapters && adapters.length > 0) {
      startScan.mutate({ data: { adapterId: adapters[0].id } });
    }
  };

  const handleStopScan = () => {
    stopScan.mutate();
  };

  const activeAlerts = alerts?.filter(a => !a.dismissed).slice(0, 5) || [];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary">DASHBOARD</h1>
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2">
            <div className={`h-3 w-3 rounded-full ${scanStatus?.running ? 'bg-primary animate-pulse' : 'bg-muted'}`} />
            <span className="text-sm font-mono text-muted-foreground uppercase">
              {scanStatus?.running ? "SCANNING ACTIVE" : "SYSTEM IDLE"}
            </span>
          </div>
          {scanStatus?.running ? (
            <Button variant="destructive" onClick={handleStopScan}>
              <Square className="mr-2 h-4 w-4" /> Stop Scan
            </Button>
          ) : (
            <Button onClick={handleStartScan} disabled={!adapters || adapters.length === 0}>
              <Play className="mr-2 h-4 w-4" /> Start Scan
            </Button>
          )}
        </div>
      </div>

      <div className="grid gap-6 md:grid-cols-2 lg:grid-cols-4">
        <Card className="bg-card border-card-border">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium font-mono">Networks Found</CardTitle>
            <Wifi className="h-4 w-4 text-primary" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold font-mono">{scanStatus?.networksFound || 0}</div>
            <p className="text-xs text-muted-foreground font-mono">Total BSSIDs tracked</p>
          </CardContent>
        </Card>
        <Card className="bg-card border-card-border">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium font-mono">Active Clients</CardTitle>
            <Smartphone className="h-4 w-4 text-primary" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold font-mono">{scanStatus?.clientsFound || 0}</div>
            <p className="text-xs text-muted-foreground font-mono">Devices in range</p>
          </CardContent>
        </Card>
        <Card className="bg-card border-card-border">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium font-mono">Packets Captured</CardTitle>
            <RadioReceiver className="h-4 w-4 text-primary" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold font-mono">{scanStatus?.packetsCapture || 0}</div>
            <p className="text-xs text-muted-foreground font-mono">{packetStats?.perSecond || 0} pps</p>
          </CardContent>
        </Card>
        <Card className="bg-card border-card-border">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium font-mono">System Load</CardTitle>
            <Cpu className="h-4 w-4 text-primary" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold font-mono">{systemHealth?.cpuPercent || 0}%</div>
            <p className="text-xs text-muted-foreground font-mono">{systemHealth?.memoryUsedMb || 0}MB RAM</p>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-6 md:grid-cols-2 lg:grid-cols-7">
        <Card className="col-span-4 bg-card border-card-border flex flex-col">
          <CardHeader>
            <CardTitle className="font-mono">Packet Activity (PPS)</CardTitle>
          </CardHeader>
          <CardContent className="flex-1 min-h-[300px]">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={history} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="colorPps" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="hsl(var(--primary))" stopOpacity={0.8}/>
                    <stop offset="95%" stopColor="hsl(var(--primary))" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" vertical={false} />
                <XAxis dataKey="time" stroke="hsl(var(--muted-foreground))" fontSize={12} tickLine={false} axisLine={false} />
                <YAxis stroke="hsl(var(--muted-foreground))" fontSize={12} tickLine={false} axisLine={false} />
                <RechartsTooltip 
                  contentStyle={{ backgroundColor: 'hsl(var(--card))', borderColor: 'hsl(var(--border))' }}
                  itemStyle={{ color: 'hsl(var(--primary))' }}
                  labelStyle={{ color: 'hsl(var(--muted-foreground))' }}
                />
                <Area type="monotone" dataKey="pps" stroke="hsl(var(--primary))" fillOpacity={1} fill="url(#colorPps)" isAnimationActive={false} />
              </AreaChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
        <Card className="col-span-3 bg-card border-card-border flex flex-col">
          <CardHeader>
            <CardTitle className="font-mono">Recent Alerts</CardTitle>
          </CardHeader>
          <CardContent className="flex-1 overflow-y-auto max-h-[300px]">
            <div className="space-y-4">
              {activeAlerts.length === 0 ? (
                <div className="text-sm text-muted-foreground font-mono">No recent alerts.</div>
              ) : (
                activeAlerts.map(alert => (
                  <div key={alert.id} className="flex items-start gap-3 p-3 rounded-md bg-background/50 border border-border">
                    {alert.severity === 'critical' ? (
                      <ShieldAlert className="h-5 w-5 text-red-500 mt-0.5 shrink-0" />
                    ) : alert.severity === 'high' ? (
                      <AlertTriangle className="h-5 w-5 text-orange-500 mt-0.5 shrink-0" />
                    ) : (
                      <Activity className="h-5 w-5 text-primary mt-0.5 shrink-0" />
                    )}
                    <div className="min-w-0">
                      <div className="font-bold text-sm font-mono truncate">{alert.title}</div>
                      <div className="text-xs text-muted-foreground line-clamp-2 mt-1">{alert.description}</div>
                      <div className="text-[10px] text-muted-foreground font-mono mt-2">
                        {new Date(alert.timestamp).toLocaleTimeString()}
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
