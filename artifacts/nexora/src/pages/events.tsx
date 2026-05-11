import { useListEvents } from "@workspace/api-client-react";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Info, AlertTriangle, ShieldAlert, Activity } from "lucide-react";

export default function Events() {
  const { data: events, isLoading } = useListEvents({ limit: 100 });

  const getEventIcon = (severity: string) => {
    switch (severity) {
      case "critical": return <ShieldAlert className="h-4 w-4 text-red-500" />;
      case "warning": return <AlertTriangle className="h-4 w-4 text-yellow-500" />;
      default: return <Info className="h-4 w-4 text-cyan-500" />;
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary flex items-center gap-3">
          <Activity className="h-8 w-8" />
          EVENT TIMELINE
        </h1>
      </div>

      <Card className="bg-card border-card-border">
        <CardContent className="p-0">
          <div className="divide-y divide-border">
            {isLoading ? (
              <div className="p-8 text-center text-muted-foreground font-mono">Loading events...</div>
            ) : events?.length === 0 ? (
              <div className="p-8 text-center text-muted-foreground font-mono">No events recorded.</div>
            ) : (
              events?.map((event) => (
                <div key={event.id} className="p-4 flex gap-4 hover:bg-muted/50 transition-colors">
                  <div className="flex-shrink-0 mt-1">
                    {getEventIcon(event.severity)}
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-baseline justify-between gap-2 mb-1">
                      <h4 className="text-sm font-medium font-mono text-foreground truncate">
                        {event.message}
                      </h4>
                      <span className="text-xs font-mono text-muted-foreground whitespace-nowrap">
                        {new Date(event.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                    <div className="flex items-center gap-3 text-xs text-muted-foreground font-mono mt-2">
                      <Badge variant="outline" className="text-[10px]">{event.type.toUpperCase()}</Badge>
                      {event.bssid && <span>BSSID: {event.bssid}</span>}
                      {event.mac && <span>MAC: {event.mac}</span>}
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
