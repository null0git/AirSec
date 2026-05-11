import { useEffect, useState } from "react";
import { Link, useLocation } from "wouter";
import { 
  Activity, 
  Wifi, 
  Smartphone, 
  RadioReceiver, 
  ShieldAlert, 
  ShieldCheck, 
  List, 
  Bell, 
  FileText, 
  Cpu, 
  History,
  Menu
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetTrigger } from "@/components/ui/sheet";

const NAV_ITEMS = [
  { href: "/", label: "Dashboard", icon: Activity },
  { href: "/networks", label: "Networks", icon: Wifi },
  { href: "/clients", label: "Clients", icon: Smartphone },
  { href: "/packets", label: "Packets", icon: RadioReceiver },
  { href: "/attacks", label: "Attack Lab", icon: ShieldAlert },
  { href: "/security", label: "Security", icon: ShieldCheck },
  { href: "/events", label: "Events", icon: List },
  { href: "/alerts", label: "Alerts", icon: Bell },
  { href: "/reports", label: "Reports", icon: FileText },
  { href: "/adapters", label: "Adapters", icon: Cpu },
  { href: "/sessions", label: "Sessions", icon: History },
];

export function AppLayout({ children }: { children: React.ReactNode }) {
  const [location] = useLocation();
  const [isMobileOpen, setIsMobileOpen] = useState(false);

  // Always dark mode
  useEffect(() => {
    document.documentElement.classList.add("dark");
  }, []);

  const SidebarContent = () => (
    <div className="flex flex-col h-full bg-sidebar text-sidebar-foreground border-r border-sidebar-border">
      <div className="p-6">
        <h1 className="text-2xl font-mono font-bold text-primary tracking-widest uppercase drop-shadow-[0_0_8px_rgba(0,255,255,0.5)]">
          NEXORA
        </h1>
        <p className="text-xs text-muted-foreground mt-1 font-mono">OP_CENTER // SEC_01</p>
      </div>
      <nav className="flex-1 px-4 space-y-1 overflow-y-auto">
        {NAV_ITEMS.map((item) => {
          const isActive = location === item.href;
          return (
            <Link 
              key={item.href} 
              href={item.href}
              className={`flex items-center gap-3 px-3 py-2 rounded-md text-sm font-medium transition-colors cursor-pointer ${
                isActive 
                  ? "bg-sidebar-accent text-sidebar-accent-foreground border-l-2 border-primary" 
                  : "text-muted-foreground hover:bg-sidebar-accent/50 hover:text-foreground"
              }`}
              onClick={() => setIsMobileOpen(false)}
            >
              <item.icon className="h-4 w-4" />
              {item.label}
            </Link>
          );
        })}
      </nav>
      <div className="p-4 border-t border-sidebar-border">
        <div className="flex items-center gap-2 text-xs text-muted-foreground font-mono">
          <div className="h-2 w-2 rounded-full bg-green-500 animate-pulse" />
          SYSTEM ONLINE
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex h-screen w-full bg-background text-foreground overflow-hidden">
      {/* Desktop Sidebar */}
      <div className="hidden md:flex w-64 flex-col">
        <SidebarContent />
      </div>

      {/* Mobile Sidebar & Topbar */}
      <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <header className="md:hidden flex items-center h-16 px-4 border-b border-border bg-card">
          <Sheet open={isMobileOpen} onOpenChange={setIsMobileOpen}>
            <SheetTrigger asChild>
              <Button variant="ghost" size="icon" className="mr-2">
                <Menu className="h-5 w-5" />
              </Button>
            </SheetTrigger>
            <SheetContent side="left" className="p-0 w-64 bg-sidebar border-r-sidebar-border">
              <SidebarContent />
            </SheetContent>
          </Sheet>
          <h1 className="text-xl font-mono font-bold text-primary tracking-widest drop-shadow-[0_0_8px_rgba(0,255,255,0.5)]">
            NEXORA
          </h1>
        </header>

        {/* Main Content */}
        <main className="flex-1 overflow-y-auto p-4 md:p-6 lg:p-8">
          {children}
        </main>
      </div>
    </div>
  );
}
