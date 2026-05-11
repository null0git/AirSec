import { useListAlerts, useDismissAlert } from "@workspace/api-client-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { ShieldAlert, AlertTriangle, AlertCircle, X } from "lucide-react";

export default function Alerts() {
  const { data: alerts, isLoading } = useListAlerts();
  const dismissAlert = useDismissAlert();

  const handleDismiss = (alertId: string) => {
    dismissAlert.mutate({ params: { alertId } });
  };

  const getAlertColor = (severity: string) => {
    switch (severity) {
      case "critical": return "bg-red-500/10 border-red-500/30 text-red-500";
      case "high": return "bg-orange-500/10 border-orange-500/30 text-orange-500";
      case "medium": return "bg-yellow-500/10 border-yellow-500/30 text-yellow-500";
      default: return "bg-blue-500/10 border-blue-500/30 text-blue-500";
    }
  };

  const getAlertIcon = (severity: string) => {
    switch (severity) {
      case "critical": return <ShieldAlert className="h-5 w-5" />;
      case "high": return <AlertTriangle className="h-5 w-5" />;
      default: return <AlertCircle className="h-5 w-5" />;
    }
  };

  const activeAlerts = alerts?.filter(a => !a.dismissed) || [];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary">ACTIVE ALERTS</h1>
      </div>

      <div className="space-y-4">
        {isLoading ? (
          <div>Loading alerts...</div>
        ) : activeAlerts.length === 0 ? (
          <div className="text-center p-12 border border-dashed border-border rounded-lg text-muted-foreground font-mono">
            ALL CLEAR. NO ACTIVE ALERTS.
          </div>
        ) : (
          activeAlerts.map(alert => (
            <Card key={alert.id} className={`border ${getAlertColor(alert.severity)}`}>
              <CardContent className="p-4 flex items-start gap-4">
                <div className="mt-1">
                  {getAlertIcon(alert.severity)}
                </div>
                <div className="flex-1">
                  <div className="flex items-center justify-between mb-1">
                    <h3 className="font-bold font-mono">{alert.title}</h3>
                    <span className="text-xs opacity-70 font-mono">
                      {new Date(alert.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="text-sm opacity-90 mb-3">{alert.description}</p>
                  <div className="flex items-center gap-4 text-xs font-mono opacity-80">
                    {alert.bssid && <span>BSSID: {alert.bssid}</span>}
                    {alert.mac && <span>MAC: {alert.mac}</span>}
                  </div>
                </div>
                <Button 
                  variant="ghost" 
                  size="icon" 
                  className="opacity-50 hover:opacity-100"
                  onClick={() => handleDismiss(alert.id)}
                >
                  <X className="h-4 w-4" />
                </Button>
              </CardContent>
            </Card>
          ))
        )}
      </div>
    </div>
  );
}
