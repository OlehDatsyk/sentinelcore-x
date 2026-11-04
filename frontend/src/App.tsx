import { lazy, Suspense } from "react";
import { Navigate, Outlet, Route, Routes, useLocation } from "react-router-dom";
import { AppLayout } from "./components/Layout";
import { Skeleton } from "./components/ui";
import { useAuth } from "./lib/auth";
import { ForgotPasswordPage, LoginPage, RegisterPage, ResetPasswordPage } from "./pages/Auth";

const Overview = lazy(() => import("./pages/Overview"));
const Monitoring = lazy(() => import("./pages/Monitoring"));
const ThreatIntel = lazy(() => import("./pages/ThreatIntel"));
const Logs = lazy(() => import("./pages/Logs"));
const LogDetail = lazy(() => import("./pages/LogDetail"));
const Incidents = lazy(() => import("./pages/Incidents"));
const IncidentDetail = lazy(() => import("./pages/IncidentDetail"));
const Analyst = lazy(() => import("./pages/Analyst"));
const Reports = lazy(() => import("./pages/Reports"));
const ReportView = lazy(() => import("./pages/ReportView"));
const Integrations = lazy(() => import("./pages/Integrations"));
const Settings = lazy(() => import("./pages/Settings"));
const NotFound = lazy(() => import("./pages/NotFound"));

function PageFallback() {
  return (
    <div className="space-y-4" role="status" aria-label="Loading page">
      <div className="grid gap-3 md:grid-cols-3"><Skeleton className="h-24" /><Skeleton className="h-24" /><Skeleton className="h-24" /></div>
      <Skeleton className="h-72" />
    </div>
  );
}

function Protected() {
  const { me, loading } = useAuth();
  const location = useLocation();
  if (loading) return <div className="flex h-screen items-center justify-center"><Skeleton className="h-2 w-40" /></div>;
  if (!me) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  return <AppLayout><Suspense fallback={<PageFallback />}><Outlet /></Suspense></AppLayout>;
}

function PublicOnly() {
  const { me, loading } = useAuth();
  if (loading) return <div className="flex h-screen items-center justify-center"><Skeleton className="h-2 w-40" /></div>;
  return me ? <Navigate to="/" replace /> : <Outlet />;
}

export default function App() {
  return (
    <Routes>
      <Route element={<PublicOnly />}>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/register" element={<RegisterPage />} />
        <Route path="/forgot-password" element={<ForgotPasswordPage />} />
        <Route path="/reset-password" element={<ResetPasswordPage />} />
      </Route>
      <Route element={<Protected />}>
        <Route index element={<Overview />} />
        <Route path="monitoring" element={<Monitoring />} />
        <Route path="intel" element={<ThreatIntel />} />
        <Route path="logs" element={<Logs />} />
        <Route path="logs/:id" element={<LogDetail />} />
        <Route path="incidents" element={<Incidents />} />
        <Route path="incidents/:id" element={<IncidentDetail />} />
        <Route path="analyst" element={<Analyst />} />
        <Route path="reports" element={<Reports />} />
        <Route path="reports/:id" element={<ReportView />} />
        <Route path="integrations" element={<Integrations />} />
        <Route path="settings" element={<Settings />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
