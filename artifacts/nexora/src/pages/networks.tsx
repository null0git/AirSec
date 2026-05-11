import { useState } from "react";
import { useLocation } from "wouter";
import { useListNetworks } from "@workspace/api-client-react";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow
} from "@/components/ui/table";
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem,
  DropdownMenuSeparator, DropdownMenuTrigger
} from "@/components/ui/dropdown-menu";
import { Search, Key, ShieldAlert, Eye, ChevronDown } from "lucide-react";

export default function Networks() {
  const [, navigate] = useLocation();
  const { data: networks, isLoading } = useListNetworks();
  const [search, setSearch] = useState("");

  const filtered = networks?.filter(n =>
    n.ssid.toLowerCase().includes(search.toLowerCase()) ||
    n.bssid.toLowerCase().includes(search.toLowerCase())
  );

  const BASE = import.meta.env.BASE_URL?.replace(/\/$/, "") || "";

  const getEncColor = (enc: string) => {
    switch (enc) {
      case "WPA3": return "text-green-400 border-green-400/30 bg-green-400/5";
      case "WPA2_WPA3": return "text-green-400 border-green-400/30 bg-green-400/5";
      case "WPA2": return "text-yellow-400 border-yellow-400/30 bg-yellow-400/5";
      case "WPA": return "text-orange-400 border-orange-400/30 bg-orange-400/5";
      case "WEP": return "text-red-400 border-red-400/30 bg-red-400/5";
      case "OPEN": return "text-red-500 border-red-500/30 bg-red-500/10";
      default: return "text-muted-foreground border-border";
    }
  };

  const getRssiBar = (rssi: number) => {
    const pct = Math.max(0, Math.min(100, (rssi + 100) * 2));
    const color = rssi > -50 ? "bg-green-500" : rssi > -70 ? "bg-yellow-500" : "bg-red-500";
    return { pct, color };
  };

  // Launch crack via API — then navigate to cracker page
  const launchCrack = async (bssid: string, ssid: string, method: string, channel: number) => {
    try {
      await fetch(`${BASE}/api/networks/${encodeURIComponent(bssid)}/pentest`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ method, channel }),
      });
      navigate("/crack");
    } catch {
      navigate("/crack");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary">NETWORKS</h1>
        <div className="text-xs font-mono text-muted-foreground">
          {filtered?.length ?? 0} / {networks?.length ?? 0} shown
        </div>
      </div>

      <Card className="bg-card border-card-border">
        <CardHeader className="pb-3">
          <div className="flex items-center space-x-2">
            <Search className="w-4 h-4 text-muted-foreground" />
            <Input
              placeholder="Filter by SSID or BSSID..."
              value={search}
              onChange={e => setSearch(e.target.value)}
              className="max-w-sm font-mono"
            />
          </div>
        </CardHeader>
        <CardContent>
          <div className="rounded-md border border-border overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="font-mono">SSID</TableHead>
                  <TableHead className="font-mono">BSSID</TableHead>
                  <TableHead className="font-mono">CH / BAND</TableHead>
                  <TableHead className="font-mono">SECURITY</TableHead>
                  <TableHead className="font-mono">RSSI</TableHead>
                  <TableHead className="font-mono text-right">CLIENTS</TableHead>
                  <TableHead className="font-mono text-right">PENTEST</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {isLoading ? (
                  <TableRow>
                    <TableCell colSpan={7} className="text-center font-mono text-muted-foreground py-8">
                      Loading networks...
                    </TableCell>
                  </TableRow>
                ) : filtered?.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="text-center font-mono text-muted-foreground py-8">
                      {networks?.length === 0
                        ? "No networks found — start a scan to discover APs."
                        : "No networks match the filter."}
                    </TableCell>
                  </TableRow>
                ) : (
                  filtered?.map(net => {
                    const { pct, color } = getRssiBar(net.rssi);
                    const canCrack = net.encryption !== "WPA3" && net.encryption !== "UNKNOWN";
                    return (
                      <TableRow key={net.bssid} className="hover:bg-muted/20 transition-colors">
                        <TableCell className="font-medium font-mono">
                          {net.hidden
                            ? <span className="text-muted-foreground italic">&lt;hidden&gt;</span>
                            : net.ssid || <span className="text-muted-foreground italic">&lt;empty SSID&gt;</span>}
                        </TableCell>
                        <TableCell className="font-mono text-muted-foreground text-xs">{net.bssid}</TableCell>
                        <TableCell className="font-mono text-sm">
                          {net.channel}
                          <span className="text-muted-foreground text-xs ml-1">({net.band})</span>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <Badge variant="outline" className={`font-mono text-xs ${getEncColor(net.encryption)}`}>
                              {net.encryption}
                            </Badge>
                            {net.wpsEnabled && (
                              <Badge variant="outline" className="font-mono text-[10px] text-red-400 border-red-400/20">
                                WPS
                              </Badge>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs w-8 text-right">{net.rssi}</span>
                            <div className="w-20 h-1.5 bg-secondary rounded-full overflow-hidden">
                              <div className={`h-full ${color}`} style={{ width: `${pct}%` }} />
                            </div>
                          </div>
                        </TableCell>
                        <TableCell className="text-right font-mono">{net.clientCount}</TableCell>
                        <TableCell className="text-right">
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button
                                size="sm"
                                variant="outline"
                                className={`font-mono text-xs h-7 px-2 ${
                                  canCrack
                                    ? "border-primary/30 text-primary hover:bg-primary hover:text-primary-foreground"
                                    : "opacity-40 cursor-not-allowed"
                                }`}
                                disabled={!canCrack}
                                data-testid={`pentest-btn-${net.bssid}`}
                              >
                                <ShieldAlert className="h-3 w-3 mr-1" /> Pentest
                                <ChevronDown className="h-3 w-3 ml-1" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end" className="font-mono text-xs w-52">
                              <DropdownMenuItem
                                className="cursor-pointer"
                                onClick={() => launchCrack(net.bssid, net.ssid, "auto", net.channel)}
                              >
                                <Key className="h-3.5 w-3.5 mr-2 text-primary" />
                                Auto Crack (recommended)
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              {net.encryption !== "WEP" && net.encryption !== "OPEN" && (
                                <DropdownMenuItem
                                  className="cursor-pointer"
                                  onClick={() => launchCrack(net.bssid, net.ssid, "pmkid", net.channel)}
                                >
                                  <Key className="h-3.5 w-3.5 mr-2" />
                                  PMKID Attack
                                </DropdownMenuItem>
                              )}
                              {net.encryption !== "WEP" && net.encryption !== "OPEN" && (
                                <DropdownMenuItem
                                  className="cursor-pointer"
                                  onClick={() => launchCrack(net.bssid, net.ssid, "handshake", net.channel)}
                                >
                                  <Key className="h-3.5 w-3.5 mr-2" />
                                  Deauth + Handshake
                                </DropdownMenuItem>
                              )}
                              {net.encryption === "WEP" && (
                                <DropdownMenuItem
                                  className="cursor-pointer"
                                  onClick={() => launchCrack(net.bssid, net.ssid, "wep", net.channel)}
                                >
                                  <Key className="h-3.5 w-3.5 mr-2 text-orange-400" />
                                  WEP IV Cracking
                                </DropdownMenuItem>
                              )}
                              {net.wpsEnabled && (
                                <DropdownMenuItem
                                  className="cursor-pointer"
                                  onClick={() => launchCrack(net.bssid, net.ssid, "wps", net.channel)}
                                >
                                  <Key className="h-3.5 w-3.5 mr-2 text-red-400" />
                                  WPS Pixie Dust / PIN
                                </DropdownMenuItem>
                              )}
                              <DropdownMenuSeparator />
                              <DropdownMenuItem
                                className="cursor-pointer"
                                onClick={() => {
                                  navigate("/attacks");
                                }}
                              >
                                <ShieldAlert className="h-3.5 w-3.5 mr-2" />
                                Full Attack Lab
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                className="cursor-pointer"
                                onClick={() => navigate("/crack")}
                              >
                                <Eye className="h-3.5 w-3.5 mr-2" />
                                View Cracker
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </TableCell>
                      </TableRow>
                    );
                  })
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
