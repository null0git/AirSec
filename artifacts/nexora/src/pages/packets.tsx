import { useState } from "react";
import { useListPackets, useGetPacketStats } from "@workspace/api-client-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "recharts";

export default function Packets() {
  const [filterType, setFilterType] = useState<string>("all");
  const { data: packets, isLoading } = useListPackets({ type: filterType === "all" ? undefined : filterType, limit: 100 });
  const { data: stats } = useGetPacketStats();

  const getTypeColor = (type: string) => {
    switch (type) {
      case "beacon": return "bg-cyan-500/10 text-cyan-500";
      case "probe_req":
      case "probe_resp": return "bg-blue-500/10 text-blue-500";
      case "auth":
      case "assoc_req":
      case "assoc_resp": return "bg-purple-500/10 text-purple-500";
      case "deauth":
      case "disassoc": return "bg-red-500/10 text-red-500 border border-red-500/50";
      case "data": return "bg-emerald-500/10 text-emerald-500";
      case "eapol": return "bg-orange-500/10 text-orange-500 font-bold border border-orange-500/50";
      default: return "bg-gray-500/10 text-gray-500";
    }
  };

  const chartData = stats ? [
    { name: "Beacon", count: stats.beacon },
    { name: "Probe", count: stats.probe_req + stats.probe_resp },
    { name: "Auth/Assoc", count: stats.auth + stats.assoc_req },
    { name: "Data", count: stats.data },
    { name: "EAPOL", count: stats.eapol },
    { name: "Deauth", count: stats.deauth },
  ] : [];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary">PACKET INSPECTOR</h1>
        <Select value={filterType} onValueChange={setFilterType}>
          <SelectTrigger className="w-[180px] font-mono">
            <SelectValue placeholder="Filter by type" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">ALL PACKETS</SelectItem>
            <SelectItem value="beacon">BEACON</SelectItem>
            <SelectItem value="probe_req">PROBE REQ</SelectItem>
            <SelectItem value="auth">AUTH</SelectItem>
            <SelectItem value="data">DATA</SelectItem>
            <SelectItem value="eapol">EAPOL (HANDSHAKE)</SelectItem>
            <SelectItem value="deauth">DEAUTH</SelectItem>
          </SelectContent>
        </Select>
      </div>

      <Card className="bg-card border-card-border mb-6">
        <CardHeader>
          <CardTitle className="font-mono text-sm">Distribution</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="h-[200px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 5, right: 0, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#333" vertical={false} />
                <XAxis dataKey="name" stroke="#666" fontSize={12} tickLine={false} axisLine={false} />
                <YAxis stroke="#666" fontSize={12} tickLine={false} axisLine={false} />
                <Tooltip 
                  contentStyle={{ backgroundColor: 'hsl(var(--card))', borderColor: 'hsl(var(--border))' }}
                  itemStyle={{ color: 'hsl(var(--primary))' }}
                />
                <Bar dataKey="count" fill="hsl(var(--primary))" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </CardContent>
      </Card>

      <Card className="bg-card border-card-border">
        <CardContent className="p-0">
          <div className="rounded-md border border-border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="font-mono">TIME</TableHead>
                  <TableHead className="font-mono">TYPE</TableHead>
                  <TableHead className="font-mono">SOURCE</TableHead>
                  <TableHead className="font-mono">DESTINATION</TableHead>
                  <TableHead className="font-mono">BSSID</TableHead>
                  <TableHead className="font-mono text-right">SIZE</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {isLoading ? (
                  <TableRow><TableCell colSpan={6} className="text-center">Loading packets...</TableCell></TableRow>
                ) : packets?.length === 0 ? (
                  <TableRow><TableCell colSpan={6} className="text-center">No packets matched filter.</TableCell></TableRow>
                ) : (
                  packets?.map((pkt) => (
                    <TableRow key={pkt.id} className="h-10">
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {new Date(pkt.timestamp).toLocaleTimeString([], { hour12: false, fractionalSecondDigits: 3 })}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className={`font-mono text-[10px] ${getTypeColor(pkt.type)}`}>
                          {pkt.type.toUpperCase()}
                        </Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{pkt.srcMac}</TableCell>
                      <TableCell className="font-mono text-xs">{pkt.dstMac}</TableCell>
                      <TableCell className="font-mono text-xs">{pkt.bssid}</TableCell>
                      <TableCell className="text-right font-mono text-xs">{pkt.size} B</TableCell>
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
