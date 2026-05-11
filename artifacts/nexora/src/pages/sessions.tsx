import { useListSessions } from "@workspace/api-client-react";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { formatDistance } from "date-fns";
import { History, PlayCircle, CheckCircle } from "lucide-react";

export default function Sessions() {
  const { data: sessions, isLoading } = useListSessions();

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary flex items-center gap-3">
          <History className="h-8 w-8" />
          SESSION HISTORY
        </h1>
      </div>

      <Card className="bg-card border-card-border">
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="font-mono">SESSION ID</TableHead>
                <TableHead className="font-mono">STARTED</TableHead>
                <TableHead className="font-mono">DURATION</TableHead>
                <TableHead className="font-mono text-right">PACKETS</TableHead>
                <TableHead className="font-mono text-right">NETWORKS</TableHead>
                <TableHead className="font-mono">STATUS</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {isLoading ? (
                <TableRow><TableCell colSpan={6} className="text-center">Loading history...</TableCell></TableRow>
              ) : sessions?.length === 0 ? (
                <TableRow><TableCell colSpan={6} className="text-center text-muted-foreground">No sessions recorded.</TableCell></TableRow>
              ) : (
                sessions?.map(session => (
                  <TableRow key={session.id}>
                    <TableCell className="font-mono font-medium">{session.name}</TableCell>
                    <TableCell className="font-mono text-sm text-muted-foreground">
                      {new Date(session.startedAt).toLocaleString()}
                    </TableCell>
                    <TableCell className="font-mono text-sm">
                      {session.duration}s
                    </TableCell>
                    <TableCell className="text-right font-mono">{session.packetCount}</TableCell>
                    <TableCell className="text-right font-mono">{session.networkCount}</TableCell>
                    <TableCell>
                      {session.status === 'active' ? (
                        <Badge className="bg-primary/20 text-primary hover:bg-primary/30 font-mono">
                          <PlayCircle className="w-3 h-3 mr-1" /> ACTIVE
                        </Badge>
                      ) : session.status === 'completed' ? (
                        <Badge variant="outline" className="text-muted-foreground font-mono">
                          <CheckCircle className="w-3 h-3 mr-1" /> COMPLETED
                        </Badge>
                      ) : (
                        <Badge variant="destructive" className="font-mono">ERROR</Badge>
                      )}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
