import { useState } from "react";
import { useListClients } from "@workspace/api-client-react";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Search } from "lucide-react";
import { formatDistanceToNow } from "date-fns";

export default function Clients() {
  const { data: clients, isLoading } = useListClients();
  const [search, setSearch] = useState("");

  const filteredClients = clients?.filter(c => 
    c.mac.toLowerCase().includes(search.toLowerCase()) || 
    (c.vendor && c.vendor.toLowerCase().includes(search.toLowerCase())) ||
    (c.associatedSsid && c.associatedSsid.toLowerCase().includes(search.toLowerCase()))
  );

  const getStatusBadge = (status: string) => {
    switch (status) {
      case "associated": return <Badge variant="outline" className="bg-green-500/10 text-green-500 border-green-500/20">ASSOCIATED</Badge>;
      case "probing": return <Badge variant="outline" className="bg-yellow-500/10 text-yellow-500 border-yellow-500/20">PROBING</Badge>;
      case "idle": return <Badge variant="outline" className="bg-gray-500/10 text-gray-500 border-gray-500/20">IDLE</Badge>;
      default: return <Badge variant="outline">UNKNOWN</Badge>;
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary">CLIENTS</h1>
      </div>

      <Card className="bg-card border-card-border">
        <CardHeader className="pb-3">
          <div className="flex items-center space-x-2">
            <Search className="w-4 h-4 text-muted-foreground" />
            <Input 
              placeholder="Filter by MAC, Vendor, or AP..." 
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
                  <TableHead className="font-mono">MAC / VENDOR</TableHead>
                  <TableHead className="font-mono">STATUS</TableHead>
                  <TableHead className="font-mono">ASSOCIATED AP</TableHead>
                  <TableHead className="font-mono">PROBES</TableHead>
                  <TableHead className="font-mono">RSSI</TableHead>
                  <TableHead className="font-mono text-right">PACKETS</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {isLoading ? (
                  <TableRow><TableCell colSpan={6} className="text-center">Loading...</TableCell></TableRow>
                ) : filteredClients?.length === 0 ? (
                  <TableRow><TableCell colSpan={6} className="text-center">No clients found.</TableCell></TableRow>
                ) : (
                  filteredClients?.map((client) => (
                    <TableRow key={client.mac}>
                      <TableCell>
                        <div className="font-mono text-sm">{client.mac}</div>
                        <div className="text-xs text-muted-foreground truncate max-w-[200px]">{client.vendor || 'Unknown Vendor'}</div>
                      </TableCell>
                      <TableCell>{getStatusBadge(client.status)}</TableCell>
                      <TableCell>
                        {client.associatedSsid ? (
                          <div className="font-medium">{client.associatedSsid}</div>
                        ) : (
                          <span className="text-muted-foreground text-xs italic">Unassociated</span>
                        )}
                        {client.associatedBssid && (
                          <div className="font-mono text-xs text-muted-foreground">{client.associatedBssid}</div>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1 max-w-[200px]">
                          {client.probeRequests?.slice(0, 3).map((probe, i) => (
                            <Badge key={i} variant="secondary" className="text-[10px] font-mono">{probe}</Badge>
                          ))}
                          {client.probeRequests && client.probeRequests.length > 3 && (
                            <Badge variant="secondary" className="text-[10px] font-mono">+{client.probeRequests.length - 3}</Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-sm">{client.rssi} dBm</TableCell>
                      <TableCell className="text-right font-mono">{client.packetCount}</TableCell>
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
