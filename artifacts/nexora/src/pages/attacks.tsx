import { useState } from "react";
import { useListAttacks, useLaunchAttack, useStopAttack, useGetActiveAttacks } from "@workspace/api-client-react";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Play, Square, ShieldAlert, Terminal } from "lucide-react";

export default function Attacks() {
  const { data: attacks, isLoading: attacksLoading } = useListAttacks();
  const { data: activeAttacks } = useGetActiveAttacks();
  const launchAttack = useLaunchAttack();
  const stopAttack = useStopAttack();

  const handleLaunch = (attackId: string) => {
    launchAttack.mutate({ params: { attackId }, data: { parameters: {} } });
  };

  const handleStop = (attackId: string) => {
    stopAttack.mutate({ params: { attackId } });
  };

  const getRiskBadge = (risk: string) => {
    switch (risk) {
      case "critical": return <Badge variant="destructive" className="font-mono">CRITICAL</Badge>;
      case "high": return <Badge className="bg-orange-500 hover:bg-orange-600 font-mono">HIGH</Badge>;
      case "medium": return <Badge className="bg-yellow-500 hover:bg-yellow-600 font-mono text-black">MEDIUM</Badge>;
      default: return <Badge variant="secondary" className="font-mono">LOW</Badge>;
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary flex items-center gap-3">
          <ShieldAlert className="h-8 w-8 text-destructive" />
          ATTACK LAB
        </h1>
      </div>
      <p className="text-muted-foreground font-mono text-sm max-w-3xl">
        WARNING: Execute modules only on authorized targets. Actions are logged to the session audit trail.
      </p>

      {activeAttacks && activeAttacks.length > 0 && (
        <Card className="bg-destructive/10 border-destructive/30">
          <CardHeader>
            <CardTitle className="text-destructive flex items-center gap-2 font-mono text-sm">
              <div className="h-2 w-2 rounded-full bg-destructive animate-pulse" />
              ACTIVE OPERATIONS
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            {activeAttacks.map(active => (
              <div key={active.attackId} className="flex items-center justify-between bg-background/50 p-4 rounded-md border border-border">
                <div>
                  <div className="font-mono font-bold text-primary">{active.name}</div>
                  <div className="text-xs font-mono text-muted-foreground mt-1">Target: {active.targetBssid || 'BROADCAST'}</div>
                </div>
                <Button variant="destructive" size="sm" onClick={() => handleStop(active.attackId)}>
                  <Square className="h-4 w-4 mr-2" /> ABORT
                </Button>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      <div className="grid gap-6 md:grid-cols-2 xl:grid-cols-3">
        {attacks?.map((module) => {
          const isActive = activeAttacks?.some(a => a.attackId === module.id);
          
          return (
            <Card key={module.id} className="bg-card border-card-border flex flex-col">
              <CardHeader>
                <div className="flex justify-between items-start mb-2">
                  <Badge variant="outline" className="font-mono text-xs">{module.category}</Badge>
                  {getRiskBadge(module.riskLevel)}
                </div>
                <CardTitle className="font-mono text-lg">{module.name}</CardTitle>
                <CardDescription className="text-xs mt-2 min-h-[40px]">{module.description}</CardDescription>
              </CardHeader>
              <CardContent className="flex-1">
                {module.requiresMonitorMode && (
                  <div className="text-xs text-orange-500 font-mono bg-orange-500/10 p-2 rounded border border-orange-500/20 mb-4">
                    Requires monitor mode adapter
                  </div>
                )}
                {/* Simplified params form for UI */}
                {module.parameters && module.parameters.length > 0 && (
                  <div className="space-y-3">
                    <div className="text-xs font-mono text-muted-foreground mb-2">REQUIRED PARAMETERS:</div>
                    {module.parameters.map(p => (
                      <div key={p.name} className="flex items-center justify-between text-xs font-mono bg-background/50 p-2 rounded">
                        <span>{p.name}</span>
                        <span className="text-muted-foreground">{p.type}</span>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
              <CardFooter className="pt-4 border-t border-border">
                {isActive ? (
                  <Button variant="destructive" className="w-full font-mono" onClick={() => handleStop(module.id)}>
                    <Square className="mr-2 h-4 w-4" /> ABORT
                  </Button>
                ) : (
                  <Button variant="secondary" className="w-full font-mono hover:bg-primary hover:text-primary-foreground transition-colors" onClick={() => handleLaunch(module.id)}>
                    <Play className="mr-2 h-4 w-4" /> LAUNCH
                  </Button>
                )}
              </CardFooter>
            </Card>
          );
        })}
      </div>
    </div>
  );
}
