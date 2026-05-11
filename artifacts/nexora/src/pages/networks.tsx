import { useState } from "react";
import { useListNetworks } from "@workspace/api-client-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Progress } from "@/components/ui/progress";
import { Search } from "lucide-react";
import { formatDistanceToNow } from "date-fns";

export default function Networks() {
  const { data: networks, isLoading } = useListNetworks();
  const [search, setSearch] = useState("");

  const filteredNetworks = networks?.filter(n => 
    n.ssid.toLowerCase().includes(search.toLowerCase()) || 
    n.bssid.toLowerCase().includes(search.toLowerCase())
  );

  const getEncryptionColor = (enc: string) => {
    switch (enc) {
      case "WPA3": return "bg-green-500/10 text-green-500 hover:bg-green-500/20";
      case "WPA2": return "bg-yellow-500/10 text-yellow-500 hover:bg-yellow-500/20";
      case "WPA": return "bg-orange-500/10 text-orange-500 hover:bg-orange-500/20";
      case "WEP":
      case "OPEN": return "bg-red-500/10 text-red-500 hover:bg-red-500/20";
      default: return "bg-gray-500/10 text-gray-500 hover:bg-gray-500/20";
    }
  };

  const getRssiColor = (rssi: number) => {
    if (rssi > -50) return "bg-green-500";
    if (rssi > -70) return "bg-yellow-500";
    return "bg-red-500";
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary">NETWORKS</h1>
      </div>

      <Card className="bg-card border-card-border">
        <CardHeader className="pb-3">
          <div className="flex items-center space-x-2">
            <Search className="w-4 h-4 text-muted-foreground" />
            <Input 
              placeholder="Filter by SSID or BSSID..." 
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="max-w-sm font-mono"
            />
          </div>
        </CardHeader>
        <CardContent>
          <div className="rounded-md border border-border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="font-mono">SSID</TableHead>
                  <TableHead className="font-mono">BSSID</TableHead>
                  <TableHead className="font-mono">CH/BAND</TableHead>
                  <TableHead className="font-mono">SECURITY</TableHead>
                  <TableHead className="font-mono">RSSI</TableHead>
                  <TableHead className="font-mono text-right">CLIENTS</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {isLoading ? (
                  <TableRow><TableCell colSpan={6} className="text-center">Loading...</TableCell></TableRow>
                ) : filteredNetworks?.length === 0 ? (
                  <TableRow><TableCell colSpan={6} className="text-center">No networks found.</TableCell></TableRow>
                ) : (
                  filteredNetworks?.map((net) => (
                    <TableRow key={net.bssid}>
                      <TableCell className="font-medium">
                        {net.hidden ? <span className="text-muted-foreground italic">&lt;hidden&gt;</span> : net.ssid}
                      </TableCell>
                      <TableCell className="font-mono text-muted-foreground">{net.bssid}</TableCell>
                      <TableCell className="font-mono">
                        {net.channel} <span className="text-muted-foreground text-xs ml-1">({net.band})</span>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <Badge variant="outline" className={`font-mono text-xs ${getEncryptionColor(net.encryption)}`}>
                            {net.encryption}
                          </Badge>
                          {net.wpsEnabled && (
                            <Badge variant="outline" className="font-mono text-xs bg-red-500/10 text-red-500 border-red-500/20">WPS</Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs w-8 text-right">{net.rssi}</span>
                          <div className="w-24 h-2 bg-secondary rounded-full overflow-hidden">
                            <div 
                              className={`h-full ${getRssiColor(net.rssi)}`} 
                              style={{ width: `${Math.max(0, Math.min(100, (net.rssi + 100) * 2))}%` }} 
                            />
                          </div>
                        </div>
                      </TableCell>
                      <TableCell className="text-right font-mono">{net.clientCount}</TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
