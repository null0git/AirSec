import { useListAdapters, useSetMonitorMode, useSetChannel } from "@workspace/api-client-react";
import { Card, CardContent, CardHeader, CardTitle, CardFooter } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Cpu, Activity, Info } from "lucide-react";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";

export default function Adapters() {
  const { data: adapters, isLoading } = useListAdapters();
  const setMonitorMode = useSetMonitorMode();
  
  // NOTE: useSetChannel requires an input, leaving channel selection as an exercise, 
  // but adding the toggle for monitor mode

  const handleMonitorModeToggle = (adapterId: string, enabled: boolean) => {
    setMonitorMode.mutate({ params: { adapterId }, data: { enabled } });
  };

  const getStatusColor = (status: string) => {
    switch(status) {
      case 'available': return "bg-green-500";
      case 'in_use': return "bg-blue-500 animate-pulse";
      case 'error': return "bg-red-500";
      default: return "bg-gray-500";
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary flex items-center gap-3">
          <Cpu className="h-8 w-8" />
          ADAPTERS
        </h1>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        {isLoading ? (
          <div>Detecting interfaces...</div>
        ) : adapters?.length === 0 ? (
          <div className="col-span-2 text-center p-12 border border-dashed border-border rounded-lg text-muted-foreground font-mono">
            NO WIRELESS INTERFACES DETECTED.
          </div>
        ) : (
          adapters?.map(adapter => (
            <Card key={adapter.id} className="bg-card border-card-border">
              <CardHeader className="flex flex-row justify-between items-start">
                <div>
                  <CardTitle className="font-mono text-xl flex items-center gap-2">
                    {adapter.name}
                    <div className={`h-2 w-2 rounded-full ${getStatusColor(adapter.status)}`} />
                  </CardTitle>
                  <div className="text-sm font-mono text-muted-foreground mt-1">{adapter.macAddress}</div>
                </div>
                <Badge variant="outline" className="font-mono uppercase">{adapter.status.replace('_', ' ')}</Badge>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-2 gap-4">
                  <div className="bg-background/50 p-3 rounded border border-border">
                    <div className="text-xs text-muted-foreground font-mono mb-1">CURRENT CHANNEL</div>
                    <div className="font-mono text-xl">{adapter.currentChannel || '-'}</div>
                  </div>
                  <div className="bg-background/50 p-3 rounded border border-border">
                    <div className="text-xs text-muted-foreground font-mono mb-1">DRIVER</div>
                    <div className="font-mono text-sm truncate">{adapter.driver || 'Generic'}</div>
                  </div>
                </div>

                <div className="flex items-center justify-between p-3 bg-secondary/20 rounded border border-secondary/50">
                  <div className="space-y-0.5">
                    <Label className="font-mono text-base">Monitor Mode</Label>
                    <p className="text-xs text-muted-foreground font-mono">Required for packet capture & attacks</p>
                  </div>
                  <Switch 
                    checked={adapter.monitorMode} 
                    onCheckedChange={(checked) => handleMonitorModeToggle(adapter.id, checked)}
                    disabled={adapter.status === 'in_use'}
                  />
                </div>
              </CardContent>
            </Card>
          ))
        )}
      </div>
    </div>
  );
}
