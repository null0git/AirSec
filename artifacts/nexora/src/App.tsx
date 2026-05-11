import { Switch, Route, Router as WouterRouter } from "wouter";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";

import { AppLayout } from "@/components/layout/AppLayout";
import Dashboard from "@/pages/dashboard";
import Networks from "@/pages/networks";
import Clients from "@/pages/clients";
import Packets from "@/pages/packets";
import Attacks from "@/pages/attacks";
import Crack from "@/pages/crack";
import Security from "@/pages/security";
import Events from "@/pages/events";
import Alerts from "@/pages/alerts";
import Reports from "@/pages/reports";
import Adapters from "@/pages/adapters";
import Sessions from "@/pages/sessions";
import NotFound from "@/pages/not-found";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
    },
  },
});

function Router() {
  return (
    <AppLayout>
      <Switch>
        <Route path="/" component={Dashboard} />
        <Route path="/networks" component={Networks} />
        <Route path="/clients" component={Clients} />
        <Route path="/packets" component={Packets} />
        <Route path="/attacks" component={Attacks} />
        <Route path="/crack" component={Crack} />
        <Route path="/security" component={Security} />
        <Route path="/events" component={Events} />
        <Route path="/alerts" component={Alerts} />
        <Route path="/reports" component={Reports} />
        <Route path="/adapters" component={Adapters} />
        <Route path="/sessions" component={Sessions} />
        <Route component={NotFound} />
      </Switch>
    </AppLayout>
  );
}

function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <WouterRouter base={import.meta.env.BASE_URL.replace(/\/$/, "")}>
          <Router />
        </WouterRouter>
        <Toaster />
      </TooltipProvider>
    </QueryClientProvider>
  );
}

export default App;
