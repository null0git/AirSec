import { useGetSecurityPosture } from "@workspace/api-client-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { ShieldCheck, ShieldAlert, AlertTriangle, AlertCircle, Info } from "lucide-react";
import { Progress } from "@/components/ui/progress";

export default function Security() {
  const { data: posture, isLoading } = useGetSecurityPosture();

  const getGradeColor = (grade: string) => {
    if (grade.startsWith('A')) return "text-green-500 drop-shadow-[0_0_8px_rgba(34,197,94,0.5)]";
    if (grade.startsWith('B')) return "text-blue-500 drop-shadow-[0_0_8px_rgba(59,130,246,0.5)]";
    if (grade.startsWith('C')) return "text-yellow-500 drop-shadow-[0_0_8px_rgba(234,179,8,0.5)]";
    if (grade.startsWith('D')) return "text-orange-500 drop-shadow-[0_0_8px_rgba(249,115,22,0.5)]";
    return "text-red-500 drop-shadow-[0_0_8px_rgba(239,68,68,0.5)]";
  };

  const getSeverityIcon = (severity: string) => {
    switch (severity) {
      case "critical": return <ShieldAlert className="h-5 w-5 text-red-500" />;
      case "high": return <AlertTriangle className="h-5 w-5 text-orange-500" />;
      case "medium": return <AlertCircle className="h-5 w-5 text-yellow-500" />;
      default: return <Info className="h-5 w-5 text-blue-500" />;
    }
  };

  if (isLoading) {
    return <div>Analyzing environment...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary">SECURITY POSTURE</h1>
      </div>

      <div className="grid gap-6 md:grid-cols-3">
        <Card className="col-span-1 bg-card border-card-border flex flex-col items-center justify-center p-6">
          <div className="text-muted-foreground font-mono mb-4">ENVIRONMENT GRADE</div>
          <div className={`text-8xl font-black font-mono ${getGradeColor(posture?.grade || 'F')}`}>
            {posture?.grade || '-'}
          </div>
          <div className="mt-6 w-full space-y-2">
            <div className="flex justify-between text-xs font-mono">
              <span>Risk Score</span>
              <span>{posture?.overallScore || 0}/100</span>
            </div>
            <Progress value={100 - (posture?.overallScore || 0)} className="h-2" />
          </div>
        </Card>

        <Card className="col-span-2 bg-card border-card-border">
          <CardHeader>
            <CardTitle className="font-mono">Threat Overview</CardTitle>
            <CardDescription>Summary of discovered vulnerabilities in range</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-2 gap-4">
              <div className="bg-background/50 p-4 rounded-lg border border-border">
                <div className="text-2xl font-mono font-bold text-red-500">{posture?.openNetworks?.length || 0}</div>
                <div className="text-xs text-muted-foreground font-mono mt-1">OPEN NETWORKS</div>
              </div>
              <div className="bg-background/50 p-4 rounded-lg border border-border">
                <div className="text-2xl font-mono font-bold text-orange-500">{posture?.weakEncryption?.length || 0}</div>
                <div className="text-xs text-muted-foreground font-mono mt-1">WEAK ENCRYPTION (WEP/WPA)</div>
              </div>
              <div className="bg-background/50 p-4 rounded-lg border border-border">
                <div className="text-2xl font-mono font-bold text-yellow-500">{posture?.wpsEnabled?.length || 0}</div>
                <div className="text-xs text-muted-foreground font-mono mt-1">WPS ENABLED</div>
              </div>
              <div className="bg-background/50 p-4 rounded-lg border border-border">
                <div className="text-2xl font-mono font-bold text-blue-500">{posture?.hiddenSsids?.length || 0}</div>
                <div className="text-xs text-muted-foreground font-mono mt-1">HIDDEN SSIDS</div>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      <h2 className="text-xl font-bold font-mono text-foreground mt-8 mb-4 border-b border-border pb-2">RISK ITEMS</h2>
      <div className="space-y-4">
        {posture?.riskItems?.length === 0 ? (
          <div className="text-center p-8 text-muted-foreground font-mono border border-dashed border-border rounded-lg">
            No risks identified in current environment.
          </div>
        ) : (
          posture?.riskItems?.map((risk) => (
            <Card key={risk.id} className="bg-card border-card-border overflow-hidden">
              <div className="flex flex-col md:flex-row">
                <div className="p-6 md:w-1/4 border-b md:border-b-0 md:border-r border-border bg-background/30 flex flex-col justify-center">
                  <div className="flex items-center gap-2 mb-2">
                    {getSeverityIcon(risk.severity)}
                    <span className="font-mono font-bold uppercase text-sm">{risk.severity}</span>
                  </div>
                  <h3 className="font-bold text-foreground">{risk.title}</h3>
                </div>
                <div className="p-6 flex-1">
                  <p className="text-sm text-muted-foreground mb-4">{risk.description}</p>
                  
                  <div className="mb-4">
                    <span className="text-xs font-mono text-muted-foreground uppercase block mb-2">Affected Targets:</span>
                    <div className="flex flex-wrap gap-2">
                      {risk.affectedBssids.slice(0, 5).map(bssid => (
                        <Badge key={bssid} variant="secondary" className="font-mono text-xs">{bssid}</Badge>
                      ))}
                      {risk.affectedBssids.length > 5 && (
                        <Badge variant="outline" className="font-mono text-xs">+{risk.affectedBssids.length - 5} more</Badge>
                      )}
                    </div>
                  </div>

                  <div className="bg-primary/5 border border-primary/20 rounded p-3">
                    <span className="text-xs font-mono text-primary font-bold uppercase block mb-1">Recommendation:</span>
                    <p className="text-sm text-primary/80">{risk.recommendation}</p>
                  </div>
                </div>
              </div>
            </Card>
          ))
        )}
      </div>
    </div>
  );
}
