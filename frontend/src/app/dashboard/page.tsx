"use client";

import { FormEvent, type ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import { motion } from "framer-motion";
import Image from "next/image";
import { Background, Controls, MiniMap, ReactFlow, type Edge, type Node } from "@xyflow/react";
import {
  Activity,
  AlertTriangle,
  CalendarClock,
  Camera,
  CheckCircle2,
  ChevronDown,
  Clipboard,
  Cloud,
  Code2,
  Download,
  Eye,
  FileWarning,
  Filter,
  Globe2,
  LayoutDashboard,
  LockKeyhole,
  LogOut,
  Menu,
  Network,
  Radar,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
  type LucideIcon,
} from "lucide-react";
import { useRouter } from "next/navigation";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import {
  clearToken,
  createScan,
  createMonitoring,
  createSchedule,
  discoverSubdomains,
  downloadScanReport,
  getAttackSurface,
  getCurrentUser,
  getScans,
  getScanHistory,
  getSchedules,
  getStoredToken,
  getSubdomains,
  runWordPressIntel,
  runSafeScan,
} from "@/lib/api";
import type { AttackSurfaceGraph, Finding, Scan, ScanHistory, ScanSchedule, ScanStatus, Subdomain, User } from "@/types/api";
import { Badge, type BadgeProps } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

type Severity = "critical" | "high" | "medium" | "low" | "info";
type SortKey = "newest" | "score" | "severity" | "status";
type Frequency = "daily" | "weekly" | "monthly";

const severityOrder: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const severityVariant: Record<Severity, BadgeProps["variant"]> = {
  critical: "danger",
  high: "danger",
  medium: "warning",
  low: "secondary",
  info: "outline",
};

const statusVariant: Record<ScanStatus, BadgeProps["variant"]> = {
  pending: "warning",
  queued: "secondary",
  running: "default",
  completed: "success",
  failed: "danger",
  canceled: "outline",
};

const chartColors = ["#ef4444", "#f97316", "#f59e0b", "#14b8a6", "#94a3b8"];
const pageSize = 6;

export default function DashboardPage() {
  const router = useRouter();
  const [token] = useState<string | null>(() => getStoredToken());
  const [user, setUser] = useState<User | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [schedules, setSchedules] = useState<ScanSchedule[]>([]);
  const [name, setName] = useState("");
  const [target, setTarget] = useState("");
  const [description, setDescription] = useState("");
  const [scheduleName, setScheduleName] = useState("");
  const [scheduleTarget, setScheduleTarget] = useState("");
  const [frequency, setFrequency] = useState<Frequency>("weekly");
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | ScanStatus>("all");
  const [severityFilter, setSeverityFilter] = useState<"all" | Severity>("all");
  const [sortKey, setSortKey] = useState<SortKey>("newest");
  const [page, setPage] = useState(1);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [expandedScanId, setExpandedScanId] = useState<string | null>(null);
  const [copiedScanId, setCopiedScanId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [isLoading, setIsLoading] = useState(true);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [isScheduling, setIsScheduling] = useState(false);
  const [runningScanId, setRunningScanId] = useState<string | null>(null);
  const [exportingScanId, setExportingScanId] = useState<string | null>(null);
  const [subdomainsByScan, setSubdomainsByScan] = useState<Record<string, Subdomain[]>>({});
  const [graphsByScan, setGraphsByScan] = useState<Record<string, AttackSurfaceGraph>>({});
  const [historyByScan, setHistoryByScan] = useState<Record<string, ScanHistory[]>>({});
  const [monitoredScans, setMonitoredScans] = useState<Record<string, boolean>>({});
  const [queuedAction, setQueuedAction] = useState<string | null>(null);
  const [actionProgress, setActionProgress] = useState<Record<string, number>>({});

  const loadDashboard = useCallback(async (activeToken: string) => {
    setError("");
    const [currentUser, scanHistory, scheduleHistory] = await Promise.all([
      getCurrentUser(activeToken),
      getScans(activeToken),
      getSchedules(activeToken),
    ]);
    setUser(currentUser);
    setScans(scanHistory);
    setSchedules(scheduleHistory);
  }, []);

  useEffect(() => {
    if (!token) {
      router.replace("/login");
      return;
    }

    loadDashboard(token)
      .catch((err) => {
        clearToken();
        setError(err instanceof Error ? err.message : "Session expired");
        router.replace("/login");
      })
      .finally(() => setIsLoading(false));
  }, [loadDashboard, router, token]);

  const analytics = useMemo(() => buildAnalytics(scans), [scans]);
  const filteredScans = useMemo(
    () => filterScans(scans, query, statusFilter, severityFilter, sortKey),
    [query, scans, severityFilter, sortKey, statusFilter],
  );
  const totalPages = Math.max(1, Math.ceil(filteredScans.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const visibleScans = filteredScans.slice((currentPage - 1) * pageSize, currentPage * pageSize);

  async function handleCreateScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token) return;
    setError("");
    setNotice("");
    setIsSubmitting(true);

    try {
      const scan = await createScan(token, {
        name,
        target,
        description: description || undefined,
      });
      setScans((current) => [scan, ...current]);
      setName("");
      setTarget("");
      setDescription("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to create scan record");
    } finally {
      setIsSubmitting(false);
    }
  }

  async function handleCreateSchedule(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token) return;
    setError("");
    setNotice("");
    setIsScheduling(true);

    try {
      const schedule = await createSchedule(token, {
        name: scheduleName,
        target: scheduleTarget,
        frequency,
      });
      setSchedules((current) => [schedule, ...current]);
      setScheduleName("");
      setScheduleTarget("");
      setFrequency("weekly");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to create schedule");
    } finally {
      setIsScheduling(false);
    }
  }

  async function handleRunSafeScan(scanId: string) {
    if (!token) return;
    setError("");
    setNotice("");
    startProgress(`scan-${scanId}`, 12);
    setRunningScanId(scanId);
    setScans((current) =>
      current.map((scan) =>
        scan.id === scanId ? { ...scan, status: "running", error: null } : scan,
      ),
    );

    try {
      const response = await runSafeScan(token, scanId);
      setScans((current) =>
        current.map((scan) => (scan.id === scanId ? response.scan : scan)),
      );
      setExpandedScanId(scanId);
      finishProgress(`scan-${scanId}`);
      setNotice("Safe scan completed and results were refreshed.");
    } catch (err) {
      clearProgress(`scan-${scanId}`);
      setError(err instanceof Error ? err.message : "Safe scan failed");
      await loadDashboard(token);
    } finally {
      setRunningScanId(null);
    }
  }

  async function handleExport(scan: Scan) {
    if (!token) return;
    setError("");
    setExportingScanId(scan.id);
    try {
      const blob = await downloadScanReport(token, scan.id);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `secuscan-${scan.name.replace(/[^a-z0-9-]+/gi, "-").toLowerCase()}.pdf`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to export report");
    } finally {
      setExportingScanId(null);
    }
  }

  async function handleDiscoverSubdomains(scanId: string) {
    if (!token) return;
    setError("");
    setNotice("");
    startProgress(`subdomains-${scanId}`, 10);
    setQueuedAction(`subdomains-${scanId}`);
    try {
      await discoverSubdomains(token, scanId);
      setProgress(`subdomains-${scanId}`, 25);
      setNotice("Subdomain discovery queued. The graph will refresh as soon as the worker finishes.");
      scheduleAttackSurfaceRefresh(scanId);
    } catch (err) {
      clearProgress(`subdomains-${scanId}`);
      setError(err instanceof Error ? err.message : "Unable to queue subdomain discovery");
      setQueuedAction(null);
    }
  }

  async function handleWordPressIntel(scanId: string) {
    if (!token) return;
    setError("");
    setNotice("");
    startProgress(`wordpress-${scanId}`, 10);
    setQueuedAction(`wordpress-${scanId}`);
    try {
      await runWordPressIntel(token, scanId);
      setProgress(`wordpress-${scanId}`, 25);
      setNotice("WordPress check queued. Results refresh can take up to 30 seconds on slow sites.");
      scheduleDashboardRefresh(`wordpress-${scanId}`);
    } catch (err) {
      clearProgress(`wordpress-${scanId}`);
      setError(err instanceof Error ? err.message : "Unable to queue WordPress intelligence");
      setQueuedAction(null);
    }
  }

  async function handleCreateMonitoring(scanId: string) {
    if (!token) return;
    setError("");
    setNotice("");
    startProgress(`monitoring-${scanId}`, 25);
    setQueuedAction(`monitoring-${scanId}`);
    try {
      const schedule = await createMonitoring(token, { scan_id: scanId, frequency: "daily" });
      finishProgress(`monitoring-${scanId}`);
      setMonitoredScans((current) => ({ ...current, [scanId]: true }));
      setNotice(
        schedule.already_exists
          ? "Daily monitoring was already enabled for this scan."
          : "Daily monitoring is now enabled for this scan.",
      );
    } catch (err) {
      clearProgress(`monitoring-${scanId}`);
      setError(err instanceof Error ? err.message : "Unable to create monitoring schedule");
    } finally {
      setQueuedAction(null);
    }
  }

  function scheduleAttackSurfaceRefresh(scanId: string) {
    const actionKey = `subdomains-${scanId}`;
    const progressMarks = [45, 75, 100];
    [2500, 7000, 14000].forEach((delay, index, delays) => {
      window.setTimeout(() => {
        void refreshAttackSurface(scanId)
          .then(() => {
            setProgress(actionKey, progressMarks[index]);
            if (index === delays.length - 1) {
              finishProgress(actionKey);
              setQueuedAction((current) => (current === actionKey ? null : current));
            }
          })
          .catch((err) => {
            clearProgress(actionKey);
            setError(err instanceof Error ? err.message : "Unable to refresh attack surface data");
            setQueuedAction((current) => (current === actionKey ? null : current));
          });
      }, delay);
    });
  }

  function scheduleDashboardRefresh(actionKey: string) {
    const progressMarks = [50, 80, 100];
    [5000, 15000, 30000].forEach((delay, index, delays) => {
      window.setTimeout(() => {
        if (!token) return;
        void loadDashboard(token)
          .then(() => {
            setProgress(actionKey, progressMarks[index]);
            if (index === delays.length - 1) {
              finishProgress(actionKey);
              setQueuedAction((current) => (current === actionKey ? null : current));
              setNotice((current) =>
                current.includes("WordPress check queued")
                  ? "WordPress check finished. Review the WordPress intelligence section in the scan results."
                  : current,
              );
            }
          })
          .catch((err) => {
            clearProgress(actionKey);
            setError(err instanceof Error ? err.message : "Unable to refresh dashboard data");
            setQueuedAction((current) => (current === actionKey ? null : current));
          });
      }, delay);
    });
  }

  function startProgress(actionKey: string, value: number) {
    setActionProgress((current) => ({ ...current, [actionKey]: value }));
  }

  function setProgress(actionKey: string, value: number) {
    setActionProgress((current) => ({ ...current, [actionKey]: Math.max(current[actionKey] ?? 0, value) }));
  }

  function finishProgress(actionKey: string) {
    setActionProgress((current) => ({ ...current, [actionKey]: 100 }));
    window.setTimeout(() => clearProgress(actionKey), 1200);
  }

  function clearProgress(actionKey: string) {
    setActionProgress((current) => {
      const next = { ...current };
      delete next[actionKey];
      return next;
    });
  }

  async function refreshAttackSurface(scanId: string) {
    if (!token) return;
    const [subdomains, graph, history] = await Promise.all([
      getSubdomains(token, scanId),
      getAttackSurface(token, scanId),
      getScanHistory(token, scanId),
    ]);
    setSubdomainsByScan((current) => ({ ...current, [scanId]: subdomains }));
    setGraphsByScan((current) => ({ ...current, [scanId]: graph }));
    setHistoryByScan((current) => ({ ...current, [scanId]: history }));
  }

  async function handleCopy(scan: Scan) {
    const results = getScanResults(scan);
    if (!results) return;
    await navigator.clipboard.writeText(JSON.stringify(results, null, 2));
    setCopiedScanId(scan.id);
    window.setTimeout(() => setCopiedScanId(null), 1600);
  }

  function handleLogout() {
    clearToken();
    router.replace("/login");
  }

  if (isLoading) {
    return (
      <main className="flex min-h-screen items-center justify-center overflow-hidden px-6">
        <div className="grid-mask fixed inset-0 opacity-40" />
        <div className="relative flex items-center gap-3 rounded-lg border border-border bg-card/70 px-5 py-4 text-muted-foreground shadow-glow backdrop-blur">
          <RefreshCw className="h-4 w-4 animate-spin text-primary" />
          Loading security workspace
        </div>
      </main>
    );
  }

  return (
    <main className="min-h-screen overflow-x-hidden">
      <div className="grid-mask fixed inset-0 opacity-40" />
      <div className="fixed inset-0 bg-[radial-gradient(circle_at_20%_10%,rgba(20,184,166,0.18),transparent_28rem),radial-gradient(circle_at_90%_20%,rgba(99,102,241,0.14),transparent_24rem)]" />

      {sidebarOpen ? (
        <button
          className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-label="Close navigation overlay"
        />
      ) : null}

      <aside
        className={`fixed inset-y-0 left-0 z-40 w-72 max-w-[84vw] border-r border-border bg-background/90 p-4 shadow-2xl backdrop-blur-xl transition-transform lg:translate-x-0 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex items-center justify-between">
          <Brand />
          <Button variant="ghost" size="icon" className="lg:hidden" onClick={() => setSidebarOpen(false)}>
            <X className="h-4 w-4" />
          </Button>
        </div>

        <nav className="mt-8 space-y-2">
          {[
            ["Overview", LayoutDashboard],
            ["Scan History", Radar],
            ["Analytics", Activity],
            ["Schedules", CalendarClock],
            ["Reports", Download],
          ].map(([label, Icon]) => (
            <a
              key={label as string}
              href={`#${String(label).toLowerCase().replace(" ", "-")}`}
              className="flex items-center gap-3 rounded-md px-3 py-2 text-sm text-muted-foreground transition hover:bg-primary/10 hover:text-primary"
              onClick={() => setSidebarOpen(false)}
            >
              <Icon className="h-4 w-4" />
              {label as string}
            </a>
          ))}
        </nav>

        <div className="mt-8 rounded-lg border border-border bg-card/60 p-4">
          <p className="text-xs uppercase text-muted-foreground">Workspace</p>
          <p className="mt-2 truncate text-sm font-medium">{user?.email}</p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Badge variant="outline">{user?.role ?? "owner"}</Badge>
            <Badge variant="secondary">tenant isolated</Badge>
          </div>
        </div>
      </aside>

      <div className="relative z-10 min-w-0 lg:pl-72">
        <header className="sticky top-0 z-20 border-b border-border bg-background/72 backdrop-blur-xl">
          <div className="mx-auto flex w-full max-w-[1600px] items-center justify-between gap-3 px-4 py-3 sm:px-6 lg:px-8">
            <div className="flex min-w-0 items-center gap-3">
              <Button variant="outline" size="icon" className="lg:hidden" onClick={() => setSidebarOpen(true)}>
                <Menu className="h-4 w-4" />
              </Button>
              <div className="min-w-0">
                <p className="text-xs font-semibold uppercase text-primary">Command center</p>
                <h1 className="truncate text-lg font-semibold sm:text-xl">SecuScan AI dashboard</h1>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Button variant="outline" size="sm" onClick={() => token && loadDashboard(token)}>
                <RefreshCw className="h-4 w-4" />
                <span className="hidden sm:inline">Refresh</span>
              </Button>
              <Button variant="ghost" size="sm" onClick={handleLogout}>
                <LogOut className="h-4 w-4" />
                <span className="hidden sm:inline">Logout</span>
              </Button>
            </div>
          </div>
        </header>

        <div className="mx-auto flex w-full max-w-[1600px] flex-col gap-6 px-4 py-6 sm:px-6 lg:px-8">
          {error ? (
            <div className="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-red-200">
              {error}
            </div>
          ) : null}
          {notice ? (
            <div className="rounded-lg border border-primary/30 bg-primary/10 px-4 py-3 text-sm text-primary">
              {notice}
            </div>
          ) : null}

          <section id="overview" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard icon={ShieldCheck} label="Security score" value={`${analytics.averageScore}`} suffix="/100" />
            <MetricCard icon={Clipboard} label="Total scans" value={analytics.totalScans} />
            <MetricCard icon={ShieldAlert} label="Open findings" value={analytics.totalFindings} />
            <MetricCard icon={CalendarClock} label="Schedules" value={schedules.length} />
          </section>

          <section className="grid min-w-0 gap-6 xl:grid-cols-[minmax(0,1.35fr)_minmax(320px,0.65fr)]">
            <Card className="overflow-hidden">
              <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <CardTitle>Risk analytics</CardTitle>
                  <CardDescription>Trends, severity distribution, and recurring issue patterns.</CardDescription>
                </div>
                <Badge variant={riskVariant(analytics.riskLevel)}>{analytics.riskLevel} risk</Badge>
              </CardHeader>
              <CardContent className="grid min-w-0 gap-6 lg:grid-cols-2">
                <ChartPanel title="Scan activity">
                  <ResponsiveContainer width="100%" height={230}>
                    <AreaChart data={analytics.trends}>
                      <defs>
                        <linearGradient id="scanGradient" x1="0" x2="0" y1="0" y2="1">
                          <stop offset="5%" stopColor="#14b8a6" stopOpacity={0.65} />
                          <stop offset="95%" stopColor="#14b8a6" stopOpacity={0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid stroke="rgba(148,163,184,0.12)" vertical={false} />
                      <XAxis dataKey="date" stroke="#94a3b8" fontSize={12} />
                      <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                      <Tooltip contentStyle={tooltipStyle} />
                      <Area dataKey="scans" stroke="#14b8a6" fill="url(#scanGradient)" strokeWidth={2} />
                    </AreaChart>
                  </ResponsiveContainer>
                </ChartPanel>
                <ChartPanel title="Severity mix">
                  <ResponsiveContainer width="100%" height={230}>
                    <PieChart>
                      <Pie data={analytics.severityChart} dataKey="value" nameKey="name" innerRadius={58} outerRadius={88} paddingAngle={3}>
                        {analytics.severityChart.map((entry, index) => (
                          <Cell key={entry.name} fill={chartColors[index % chartColors.length]} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={tooltipStyle} />
                    </PieChart>
                  </ResponsiveContainer>
                </ChartPanel>
                <ChartPanel title="Common issues">
                  <ResponsiveContainer width="100%" height={230}>
                    <BarChart data={analytics.commonIssues} layout="vertical" margin={{ left: 8, right: 10 }}>
                      <CartesianGrid stroke="rgba(148,163,184,0.12)" horizontal={false} />
                      <XAxis type="number" stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                      <YAxis type="category" dataKey="name" stroke="#94a3b8" fontSize={12} width={120} />
                      <Tooltip contentStyle={tooltipStyle} />
                      <Bar dataKey="count" fill="#2dd4bf" radius={[0, 6, 6, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </ChartPanel>
                <div className="rounded-lg border border-border bg-background/30 p-4">
                  <ScoreRing score={analytics.averageScore} grade={analytics.grade} />
                </div>
              </CardContent>
            </Card>

            <div className="grid gap-6">
              <ScanForm
                name={name}
                target={target}
                description={description}
                isSubmitting={isSubmitting}
                onNameChange={setName}
                onTargetChange={setTarget}
                onDescriptionChange={setDescription}
                onSubmit={handleCreateScan}
              />
              <ScheduleForm
                name={scheduleName}
                target={scheduleTarget}
                frequency={frequency}
                schedules={schedules}
                isSubmitting={isScheduling}
                onNameChange={setScheduleName}
                onTargetChange={setScheduleTarget}
                onFrequencyChange={setFrequency}
                onSubmit={handleCreateSchedule}
              />
            </div>
          </section>

          <section id="scan-history" className="min-w-0">
            <Card className="overflow-hidden">
              <CardHeader className="space-y-4">
                <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                  <div>
                    <CardTitle>Scan history</CardTitle>
                    <CardDescription>Search, filter, export, and review passive scan findings.</CardDescription>
                  </div>
                  <Badge variant="secondary">{filteredScans.length} visible</Badge>
                </div>
                <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_160px_160px_160px]">
                  <div className="relative min-w-0">
                    <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
                    <Input
                      className="pl-9"
                      value={query}
                      onChange={(event) => {
                        setQuery(event.target.value);
                        setPage(1);
                      }}
                      placeholder="Search domain, scan name, finding..."
                    />
                  </div>
                  <SelectLike
                    icon={Filter}
                    value={statusFilter}
                    onChange={(value) => {
                      setStatusFilter(value as "all" | ScanStatus);
                      setPage(1);
                    }}
                    options={["all", "pending", "running", "completed", "failed"]}
                  />
                  <SelectLike
                    icon={ShieldAlert}
                    value={severityFilter}
                    onChange={(value) => {
                      setSeverityFilter(value as "all" | Severity);
                      setPage(1);
                    }}
                    options={["all", "critical", "high", "medium", "low", "info"]}
                  />
                  <SelectLike
                    icon={ChevronDown}
                    value={sortKey}
                    onChange={(value) => {
                      setSortKey(value as SortKey);
                      setPage(1);
                    }}
                    options={["newest", "score", "severity", "status"]}
                  />
                </div>
              </CardHeader>
              <CardContent>
                {visibleScans.length === 0 ? (
                  <EmptyState />
                ) : (
                  <div className="grid min-w-0 gap-4">
                    {visibleScans.map((scan, index) => (
                      <motion.div
                        key={scan.id}
                        initial={{ opacity: 0, y: 10 }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ delay: index * 0.03 }}
                      >
                        <ScanCard
                          scan={scan}
                          expanded={expandedScanId === scan.id}
                          copied={copiedScanId === scan.id}
                          running={runningScanId === scan.id}
                          exporting={exportingScanId === scan.id}
                          queuedAction={queuedAction}
                          actionProgress={actionProgress}
                          subdomains={subdomainsByScan[scan.id] ?? []}
                          graph={graphsByScan[scan.id]}
                          history={historyByScan[scan.id] ?? []}
                          monitored={Boolean(monitoredScans[scan.id])}
                          onToggle={() => {
                            const nextExpanded = expandedScanId === scan.id ? null : scan.id;
                            setExpandedScanId(nextExpanded);
                            if (nextExpanded) {
                              void refreshAttackSurface(scan.id).catch((err) => {
                                setError(err instanceof Error ? err.message : "Unable to load attack surface data");
                              });
                            }
                          }}
                          onRun={() => handleRunSafeScan(scan.id)}
                          onCopy={() => handleCopy(scan)}
                          onExport={() => handleExport(scan)}
                          onDiscover={() => handleDiscoverSubdomains(scan.id)}
                          onWordPressIntel={() => handleWordPressIntel(scan.id)}
                          onMonitor={() => handleCreateMonitoring(scan.id)}
                        />
                      </motion.div>
                    ))}
                    <div className="flex flex-col items-center justify-between gap-3 pt-2 sm:flex-row">
                      <p className="text-sm text-muted-foreground">
                        Page {currentPage} of {totalPages}
                      </p>
                      <div className="flex gap-2">
                        <Button variant="outline" size="sm" disabled={page === 1} onClick={() => setPage((current) => Math.max(1, current - 1))}>
                          Previous
                        </Button>
                        <Button variant="outline" size="sm" disabled={page === totalPages} onClick={() => setPage((current) => Math.min(totalPages, current + 1))}>
                          Next
                        </Button>
                      </div>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </section>
        </div>
      </div>
    </main>
  );
}

function Brand() {
  return (
    <div className="flex items-center gap-3">
      <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-primary/40 bg-primary/10 text-primary shadow-glow">
        <ShieldCheck className="h-5 w-5" />
      </div>
      <div>
        <p className="text-sm font-semibold text-primary">SecuScan AI</p>
        <p className="text-xs text-muted-foreground">Passive security SaaS</p>
      </div>
    </div>
  );
}

function ScanForm(props: {
  name: string;
  target: string;
  description: string;
  isSubmitting: boolean;
  onNameChange: (value: string) => void;
  onTargetChange: (value: string) => void;
  onDescriptionChange: (value: string) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Radar className="h-5 w-5 text-primary" />New safe scan</CardTitle>
        <CardDescription>Run passive checks only: headers, TLS, DNS, metadata, email posture, and public signals.</CardDescription>
      </CardHeader>
      <CardContent>
        <form className="space-y-4" onSubmit={props.onSubmit}>
          <Field id="scan-name" label="Scan name" value={props.name} onChange={props.onNameChange} placeholder="External attack surface review" />
          <Field id="target" label="Target" value={props.target} onChange={props.onTargetChange} placeholder="https://example.com" />
          <div className="space-y-2">
            <Label htmlFor="description">Description</Label>
            <Textarea id="description" value={props.description} onChange={(event) => props.onDescriptionChange(event.target.value)} placeholder="Scope notes, owner, approval reference" />
          </div>
          <Button className="w-full" disabled={props.isSubmitting}>
            <Sparkles className="h-4 w-4" />
            {props.isSubmitting ? "Creating" : "Create scan"}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

function ScheduleForm(props: {
  name: string;
  target: string;
  frequency: Frequency;
  schedules: ScanSchedule[];
  isSubmitting: boolean;
  onNameChange: (value: string) => void;
  onTargetChange: (value: string) => void;
  onFrequencyChange: (value: Frequency) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  return (
    <Card id="schedules">
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><CalendarClock className="h-5 w-5 text-primary" />Recurring scans</CardTitle>
        <CardDescription>Daily, weekly, or monthly schedules backed by the API scheduler model.</CardDescription>
      </CardHeader>
      <CardContent>
        <form className="space-y-4" onSubmit={props.onSubmit}>
          <Field id="schedule-name" label="Schedule name" value={props.name} onChange={props.onNameChange} placeholder="Weekly perimeter scan" />
          <Field id="schedule-target" label="Target" value={props.target} onChange={props.onTargetChange} placeholder="https://example.com" />
          <SelectLike icon={CalendarClock} value={props.frequency} onChange={(value) => props.onFrequencyChange(value as Frequency)} options={["daily", "weekly", "monthly"]} />
          <Button className="w-full" variant="outline" disabled={props.isSubmitting}>
            <CalendarClock className="h-4 w-4" />
            {props.isSubmitting ? "Scheduling" : "Add schedule"}
          </Button>
        </form>
        <div className="mt-4 space-y-2">
          {props.schedules.slice(0, 3).map((schedule) => (
            <div key={schedule.id} className="rounded-md border border-border bg-background/30 p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="truncate font-medium">{schedule.name}</span>
                <Badge variant="outline">{schedule.frequency}</Badge>
              </div>
              <p className="mt-1 truncate text-muted-foreground">{schedule.target}</p>
              <p className="mt-1 text-muted-foreground">Next: {schedule.next_run_at ? formatDate(schedule.next_run_at) : "not set"}</p>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

function Field(props: { id: string; label: string; value: string; placeholder: string; onChange: (value: string) => void }) {
  return (
    <div className="space-y-2">
      <Label htmlFor={props.id}>{props.label}</Label>
      <Input id={props.id} value={props.value} onChange={(event) => props.onChange(event.target.value)} placeholder={props.placeholder} required />
    </div>
  );
}

function ScanCard(props: {
  scan: Scan;
  expanded: boolean;
  copied: boolean;
  running: boolean;
  exporting: boolean;
  queuedAction: string | null;
  actionProgress: Record<string, number>;
  subdomains: Subdomain[];
  graph?: AttackSurfaceGraph;
  history: ScanHistory[];
  monitored: boolean;
  onToggle: () => void;
  onRun: () => void;
  onCopy: () => void;
  onExport: () => void;
  onDiscover: () => void;
  onWordPressIntel: () => void;
  onMonitor: () => void;
}) {
  const results = getScanResults(props.scan);
  const findings = getFindings(results);
  const topSeverity = getTopSeverity(findings);
  const score = props.scan.score ?? getScore(results);
  const grade = props.scan.grade ?? getGrade(results);
  const activeProgress = getActiveProgress(props.scan.id, props.actionProgress);

  return (
    <div className="min-w-0 rounded-lg border border-border bg-card/70 p-4 shadow-sm backdrop-blur transition hover:border-primary/35 hover:shadow-glow">
      <div className="flex flex-col gap-4 xl:flex-row xl:items-start xl:justify-between">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="min-w-0 truncate text-base font-semibold">{props.scan.name}</h3>
            <Badge variant={statusVariant[props.scan.status]}>{props.scan.status}</Badge>
            {topSeverity ? <Badge variant={severityVariant[topSeverity]}>{topSeverity}</Badge> : null}
          </div>
          <p className="mt-1 truncate font-mono text-xs text-muted-foreground">{props.scan.target}</p>
          <p className="mt-2 text-xs text-muted-foreground">{formatDate(props.scan.created_at)}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <ScorePill score={score} grade={grade} />
          <Button variant="outline" size="sm" onClick={props.onToggle}>
            <Eye className="h-4 w-4" />
            {props.expanded ? "Hide" : "Details"}
          </Button>
          <Button variant="outline" size="sm" onClick={props.onRun} disabled={props.running}>
            <Radar className="h-4 w-4" />
            {props.running ? `${props.actionProgress[`scan-${props.scan.id}`] ?? 0}%` : "Run safe"}
          </Button>
          <Button variant="ghost" size="sm" onClick={props.onDiscover} disabled={props.queuedAction === `subdomains-${props.scan.id}`}>
            <Network className="h-4 w-4" />
            {props.queuedAction === `subdomains-${props.scan.id}` ? `${props.actionProgress[`subdomains-${props.scan.id}`] ?? 0}%` : "Discover"}
          </Button>
          <Button variant="ghost" size="sm" onClick={props.onWordPressIntel} disabled={props.queuedAction === `wordpress-${props.scan.id}`}>
            <Globe2 className="h-4 w-4" />
            {props.queuedAction === `wordpress-${props.scan.id}` ? `${props.actionProgress[`wordpress-${props.scan.id}`] ?? 0}%` : "WP check"}
          </Button>
          <Button variant="ghost" size="sm" onClick={props.onMonitor} disabled={props.monitored || props.queuedAction === `monitoring-${props.scan.id}`}>
            <CalendarClock className="h-4 w-4" />
            {props.monitored ? "Monitored" : props.queuedAction === `monitoring-${props.scan.id}` ? `${props.actionProgress[`monitoring-${props.scan.id}`] ?? 0}%` : "Monitor"}
          </Button>
          <Button variant="ghost" size="sm" onClick={props.onCopy} disabled={!results}>
            <Clipboard className="h-4 w-4" />
            {props.copied ? "Copied" : "Copy"}
          </Button>
          <Button variant="ghost" size="sm" onClick={props.onExport} disabled={!results || props.exporting}>
            <Download className="h-4 w-4" />
            {props.exporting ? "Exporting" : "PDF"}
          </Button>
        </div>
      </div>
      {activeProgress ? <ActionProgressBar label={activeProgress.label} percent={activeProgress.percent} /> : null}
      {props.expanded ? (
        <div className="mt-4 space-y-4">
          <AttackSurfacePanel subdomains={props.subdomains} graph={props.graph} history={props.history} />
          {results ? <ScanResults results={results} findings={findings} /> : <EmptyInline />}
        </div>
      ) : null}
    </div>
  );
}

function ActionProgressBar({ label, percent }: { label: string; percent: number }) {
  return (
    <div className="mt-4 rounded-md border border-primary/25 bg-primary/10 p-3">
      <div className="flex items-center justify-between gap-3 text-xs">
        <span className="font-medium text-primary">{label}</span>
        <span className="font-mono text-primary">{percent}%</span>
      </div>
      <div className="mt-2 h-2 overflow-hidden rounded-full bg-background/70">
        <div className="h-full rounded-full bg-primary transition-all duration-500" style={{ width: `${percent}%` }} />
      </div>
    </div>
  );
}

function AttackSurfacePanel({
  subdomains,
  graph,
  history,
}: {
  subdomains: Subdomain[];
  graph?: AttackSurfaceGraph;
  history: ScanHistory[];
}) {
  const nodes = useMemo<Node[]>(
    () =>
      (graph?.nodes ?? []).map((node, index) => ({
        id: node.id,
        position: { x: (index % 4) * 210, y: Math.floor(index / 4) * 120 },
        data: { label: `${node.label}\n${node.type}` },
        style: {
          background: severityColor(node.severity),
          border: "1px solid rgba(148,163,184,0.35)",
          borderRadius: 8,
          color: "hsl(180 31% 95%)",
          fontSize: 12,
          minWidth: 150,
          padding: 10,
          whiteSpace: "pre-line",
        },
      })),
    [graph],
  );
  const edges = useMemo<Edge[]>(
    () =>
      (graph?.edges ?? []).map((edge) => ({
        id: edge.id,
        source: edge.source,
        target: edge.target,
        label: edge.label,
        animated: edge.severity === "high" || edge.severity === "critical",
      })),
    [graph],
  );
  const latestHistory = history[0];

  return (
    <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_320px]">
      <div className="rounded-lg border border-border bg-background/30 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Network className="h-4 w-4 text-primary" />
            <p className="text-sm font-semibold">Attack surface</p>
          </div>
          <Badge variant="outline">{nodes.length} assets</Badge>
        </div>
        {nodes.length ? (
          <div className="h-72 overflow-hidden rounded-md border border-border bg-black/20">
            <ReactFlow nodes={nodes} edges={edges} fitView proOptions={{ hideAttribution: true }}>
              <Background color="rgba(148,163,184,0.18)" />
              <MiniMap pannable zoomable />
              <Controls />
            </ReactFlow>
          </div>
        ) : (
          <div className="rounded-md border border-dashed border-border bg-black/20 p-4 text-sm text-muted-foreground">
            Queue subdomain discovery to populate the asset graph.
          </div>
        )}
      </div>
      <div className="grid gap-3">
        <div className="rounded-lg border border-border bg-background/30 p-4">
          <p className="text-sm font-semibold">Subdomains</p>
          <div className="mt-3 space-y-2">
            {subdomains.slice(0, 5).map((subdomain) => (
              <div key={subdomain.id} className="rounded-md border border-border bg-card/40 p-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-medium">{subdomain.hostname}</span>
                  <Badge variant={riskVariant(subdomain.risk_level ?? "low")}>{subdomain.risk_level ?? "low"}</Badge>
                </div>
                <p className="mt-1 truncate text-muted-foreground">{subdomain.technologies?.join(", ") || "No technology signal"}</p>
              </div>
            ))}
            {!subdomains.length ? <p className="text-sm text-muted-foreground">No subdomains discovered yet.</p> : null}
          </div>
        </div>
        <div className="rounded-lg border border-border bg-background/30 p-4">
          <p className="text-sm font-semibold">Latest snapshot</p>
          <p className="mt-2 text-sm text-muted-foreground">
            {latestHistory
              ? `${latestHistory.asset_count} assets, ${latestHistory.finding_count} findings`
              : "No history snapshot yet."}
          </p>
        </div>
      </div>
    </div>
  );
}

function ScanResults({ results, findings }: { results: Record<string, unknown>; findings: Finding[] }) {
  const modules = getModules(results);
  const aiSummary = modules.find((item) => item.module === "ai_security_summary");
  const jsIntel = modules.find((item) => item.module === "javascript_intelligence");
  const exposure = modules.find((item) => item.module === "exposure_discovery");
  const cloud = modules.find((item) => item.module === "cloud_saas_detection");
  const screenshot = modules.find((item) => item.module === "screenshot_service");
  const sections = [
    ["JavaScript Intelligence", "javascript_intelligence", Code2],
    ["Sensitive Files & Panels", "exposure_discovery", FileWarning],
    ["Cloud/SaaS Intelligence", "cloud_saas_detection", Cloud],
    ["Screenshot", "screenshot_service", Camera],
    ["SSL/TLS", "ssl_analysis", LockKeyhole],
    ["HTTP Headers", "http_headers", Shield],
    ["Browser Security", "browser_security", ShieldAlert],
    ["DNS", "dns_analysis", Globe2],
    ["Email Security", "email_security", Network],
    ["Technologies", "technology_fingerprinting", Sparkles],
    ["Public Metadata", "public_metadata", Activity],
    ["Vulnerabilities", "passive_vulnerability_analysis", AlertTriangle],
  ] as const;

  return (
    <div className="space-y-4">
      <AiSummaryCard module={aiSummary} />
      <div className="grid gap-3 xl:grid-cols-3">
        <JavaScriptIntelCard module={jsIntel} />
        <ExposureCard module={exposure} />
        <CloudCard module={cloud} />
      </div>
      <ScreenshotCard module={screenshot} />
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        {(["critical", "high", "medium", "low", "info"] as Severity[]).map((severity) => (
          <div key={severity} className="rounded-md border border-border bg-background/30 p-3">
            <p className="text-xs capitalize text-muted-foreground">{severity}</p>
            <p className="mt-1 text-2xl font-semibold">{findings.filter((finding) => finding.severity === severity).length}</p>
          </div>
        ))}
      </div>
      <div className="grid gap-3 xl:grid-cols-2">
        {sections.map(([title, moduleName, Icon]) => (
          <ResultSection key={moduleName} title={title} icon={Icon} module={modules.find((item) => item.module === moduleName)} />
        ))}
      </div>
      <details className="rounded-lg border border-border bg-background/30 p-4">
        <summary className="cursor-pointer text-sm font-medium">Raw JSON</summary>
        <pre className="mt-4 max-h-80 overflow-auto rounded-md bg-black/40 p-3 text-xs leading-relaxed text-muted-foreground">
          {JSON.stringify(results, null, 2)}
        </pre>
      </details>
    </div>
  );
}

function AiSummaryCard({ module }: { module?: Record<string, unknown> }) {
  const data = isRecord(module?.data) ? module.data : {};
  const summary = typeof data.summary === "string" ? data.summary : "Run a scan to generate an attack surface summary.";
  const remediation = Array.isArray(data.remediation_plan) ? data.remediation_plan.slice(0, 4) : [];

  return (
    <div className="rounded-lg border border-primary/25 bg-primary/10 p-4 shadow-glow">
      <div className="flex items-center gap-2">
        <Sparkles className="h-4 w-4 text-primary" />
        <p className="text-sm font-semibold text-primary">AI Security Summary</p>
      </div>
      <p className="mt-3 text-sm leading-6 text-foreground">{summary}</p>
      {remediation.length ? (
        <div className="mt-3 grid gap-2">
          {remediation.map((item, index) => (
            <div key={`${item}-${index}`} className="rounded-md border border-border bg-background/30 p-2 text-xs text-muted-foreground">
              {String(item)}
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}

function JavaScriptIntelCard({ module }: { module?: Record<string, unknown> }) {
  const data = isRecord(module?.data) ? module.data : {};
  const secrets = Array.isArray(data.secrets) ? data.secrets : [];
  const endpoints = Array.isArray(data.endpoints) ? data.endpoints : [];
  const scripts = Array.isArray(data.scripts_analyzed) ? data.scripts_analyzed : [];

  return (
    <SignalCard
      icon={Code2}
      title="JavaScript intelligence"
      metric={`${secrets.length} secrets`}
      detail={`${scripts.length} scripts, ${endpoints.length} endpoints`}
      variant={secrets.length ? "danger" : endpoints.length ? "warning" : "success"}
    />
  );
}

function ExposureCard({ module }: { module?: Record<string, unknown> }) {
  const data = isRecord(module?.data) ? module.data : {};
  const files = Array.isArray(data.sensitive_files) ? data.sensitive_files.filter(isRecord) : [];
  const panels = Array.isArray(data.admin_panels) ? data.admin_panels.filter(isRecord) : [];
  const exposedFiles = files.filter((item) => item.exposed).length;
  const detectedPanels = panels.filter((item) => item.detected).length;

  return (
    <SignalCard
      icon={FileWarning}
      title="Exposure discovery"
      metric={`${exposedFiles} files`}
      detail={`${detectedPanels} panels detected`}
      variant={exposedFiles ? "danger" : detectedPanels ? "warning" : "success"}
    />
  );
}

function CloudCard({ module }: { module?: Record<string, unknown> }) {
  const data = isRecord(module?.data) ? module.data : {};
  const detections = Array.isArray(data.detections) ? data.detections.filter(isRecord) : [];
  const providers = detections.map((item) => item.provider).filter(Boolean).join(", ");

  return (
    <SignalCard
      icon={Cloud}
      title="Cloud/SaaS signals"
      metric={`${detections.length} providers`}
      detail={providers || "No strong provider signals"}
      variant={detections.length ? "secondary" : "outline"}
    />
  );
}

function ScreenshotCard({ module }: { module?: Record<string, unknown> }) {
  const data = isRecord(module?.data) ? module.data : {};
  const image = typeof data.image_base64 === "string" ? data.image_base64 : null;
  const title = typeof data.title === "string" ? data.title : "Homepage screenshot";
  if (!image) {
    return null;
  }

  return (
    <div className="rounded-lg border border-border bg-background/30 p-4">
      <div className="mb-3 flex items-center gap-2">
        <Camera className="h-4 w-4 text-primary" />
        <p className="text-sm font-semibold">{title}</p>
      </div>
      <Image
        unoptimized
        width={1440}
        height={960}
        className="max-h-[420px] w-full rounded-md border border-border object-cover object-top"
        src={`data:image/png;base64,${image}`}
        alt="Homepage screenshot"
      />
    </div>
  );
}

function SignalCard({
  icon: Icon,
  title,
  metric,
  detail,
  variant,
}: {
  icon: LucideIcon;
  title: string;
  metric: string;
  detail: string;
  variant: BadgeProps["variant"];
}) {
  return (
    <div className="rounded-lg border border-border bg-background/30 p-4">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Icon className="h-4 w-4 text-primary" />
          <p className="text-sm font-medium">{title}</p>
        </div>
        <Badge variant={variant}>{metric}</Badge>
      </div>
      <p className="mt-3 truncate text-sm text-muted-foreground">{detail}</p>
    </div>
  );
}

function ResultSection({ title, icon: Icon, module }: { title: string; icon: LucideIcon; module?: Record<string, unknown> }) {
  const findings = Array.isArray(module?.findings) ? (module.findings as Finding[]) : [];
  const data = isRecord(module?.data) ? module.data : {};

  return (
    <details open className="rounded-lg border border-border bg-background/30 p-4">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-3">
        <span className="flex min-w-0 items-center gap-2 text-sm font-semibold">
          <Icon className="h-4 w-4 shrink-0 text-primary" />
          <span className="truncate">{title}</span>
        </span>
        <Badge variant={findings.length ? "warning" : "success"}>{findings.length} findings</Badge>
      </summary>
      <div className="mt-4 space-y-3">
        {findings.length ? (
          findings.map((finding, index) => <FindingRow key={`${finding.title}-${index}`} finding={finding} />)
        ) : (
          <div className="rounded-md border border-emerald-500/20 bg-emerald-500/10 p-3 text-sm text-emerald-200">
            No notable issue detected in this section.
          </div>
        )}
        {Object.keys(data).length ? <KeyValue data={data} /> : null}
      </div>
    </details>
  );
}

function FindingRow({ finding }: { finding: Finding }) {
  const severity = finding.severity ?? "info";
  return (
    <div className="rounded-md border border-border bg-card/50 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={severityVariant[severity]}>{severity}</Badge>
        <p className="font-medium">{finding.title}</p>
      </div>
      {finding.description ? <p className="mt-2 text-sm text-muted-foreground">{finding.description}</p> : null}
      {finding.evidence ? <p className="mt-2 break-words font-mono text-xs text-muted-foreground">Evidence: {finding.evidence}</p> : null}
      {finding.recommendation ? <p className="mt-2 text-sm text-primary">Recommendation: {finding.recommendation}</p> : null}
    </div>
  );
}

function KeyValue({ data }: { data: Record<string, unknown> }) {
  return (
    <div className="grid gap-2 text-xs">
      {Object.entries(data).slice(0, 8).map(([key, value]) => (
        <div key={key} className="grid gap-2 rounded-md border border-border bg-black/20 p-2 sm:grid-cols-[150px_minmax(0,1fr)]">
          <span className="font-medium text-muted-foreground">{key}</span>
          <span className="min-w-0 break-words font-mono text-muted-foreground">{formatValue(value)}</span>
        </div>
      ))}
    </div>
  );
}

function MetricCard({ icon: Icon, label, value, suffix }: { icon: LucideIcon; label: string; value: string | number; suffix?: string }) {
  return (
    <Card>
      <CardContent className="flex items-center justify-between gap-4 p-5">
        <div className="min-w-0">
          <p className="text-sm text-muted-foreground">{label}</p>
          <p className="mt-2 truncate text-3xl font-semibold">{value}<span className="text-base text-muted-foreground">{suffix}</span></p>
        </div>
        <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg border border-primary/30 bg-primary/10 text-primary">
          <Icon className="h-5 w-5" />
        </div>
      </CardContent>
    </Card>
  );
}

function ScoreRing({ score, grade }: { score: number; grade: string }) {
  const circumference = 2 * Math.PI * 48;
  const offset = circumference - (score / 100) * circumference;
  return (
    <div className="flex h-full min-h-[230px] items-center justify-center">
      <div className="relative h-40 w-40">
        <svg className="h-full w-full -rotate-90" viewBox="0 0 120 120">
          <circle cx="60" cy="60" r="48" fill="none" stroke="rgba(148,163,184,0.18)" strokeWidth="10" />
          <motion.circle
            cx="60"
            cy="60"
            r="48"
            fill="none"
            stroke="#2dd4bf"
            strokeLinecap="round"
            strokeWidth="10"
            strokeDasharray={circumference}
            initial={{ strokeDashoffset: circumference }}
            animate={{ strokeDashoffset: offset }}
            transition={{ duration: 0.9 }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-4xl font-semibold">{score}</span>
          <span className="text-sm text-muted-foreground">Grade {grade}</span>
        </div>
      </div>
    </div>
  );
}

function ScorePill({ score, grade }: { score: number | null; grade: string | null }) {
  return (
    <div className="flex items-center gap-2 rounded-md border border-border bg-background/40 px-3 py-2 text-sm">
      <CheckCircle2 className="h-4 w-4 text-primary" />
      <span>{score ?? "--"}</span>
      <span className="text-muted-foreground">/100</span>
      {grade ? <Badge variant="outline">{grade}</Badge> : null}
    </div>
  );
}

function ChartPanel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="min-w-0 rounded-lg border border-border bg-background/30 p-4">
      <p className="mb-3 text-sm font-medium">{title}</p>
      {children}
    </div>
  );
}

function SelectLike(props: { icon: LucideIcon; value: string; options: string[]; onChange: (value: string) => void }) {
  const Icon = props.icon;
  return (
    <div className="relative">
      <Icon className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
      <select
        className="h-10 w-full rounded-md border border-input bg-background px-9 py-2 text-sm text-foreground outline-none transition focus-visible:ring-2 focus-visible:ring-ring"
        value={props.value}
        onChange={(event) => props.onChange(event.target.value)}
      >
        {props.options.map((option) => <option key={option} value={option}>{option}</option>)}
      </select>
    </div>
  );
}

function EmptyState() {
  return (
    <div className="rounded-lg border border-dashed border-border bg-background/30 p-10 text-center">
      <Shield className="mx-auto h-10 w-10 text-primary" />
      <p className="mt-3 font-medium">No scans match this view</p>
      <p className="mt-2 text-sm text-muted-foreground">Adjust filters or create a new passive scan.</p>
    </div>
  );
}

function EmptyInline() {
  return (
    <div className="rounded-md border border-dashed border-border bg-background/30 p-4 text-sm text-muted-foreground">
      Run the safe scan to populate visual findings, score, and exportable report data.
    </div>
  );
}

function buildAnalytics(scans: Scan[]) {
  const findings = scans.flatMap((scan) => getFindings(getScanResults(scan)));
  const completed = scans.filter((scan) => scan.status === "completed");
  const averageScore = completed.length
    ? Math.round(completed.reduce((sum, scan) => sum + (scan.score ?? getScore(getScanResults(scan)) ?? 0), 0) / completed.length)
    : 100;
  const grade = scoreToGrade(averageScore);
  const severityChart = (["critical", "high", "medium", "low", "info"] as Severity[]).map((severity) => ({
    name: severity,
    value: findings.filter((finding) => finding.severity === severity).length,
  }));
  const issueCounts = new Map<string, number>();
  findings.forEach((finding) => issueCounts.set(finding.title ?? "Unknown finding", (issueCounts.get(finding.title ?? "Unknown finding") ?? 0) + 1));
  const commonIssues = Array.from(issueCounts.entries())
    .map(([name, count]) => ({ name: name.length > 24 ? `${name.slice(0, 24)}...` : name, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 5);
  const trends = buildTrends(scans);

  return {
    averageScore,
    grade,
    riskLevel: scoreToRisk(averageScore),
    totalScans: scans.length,
    totalFindings: findings.length,
    severityChart,
    commonIssues: commonIssues.length ? commonIssues : [{ name: "No findings", count: 0 }],
    trends,
  };
}

function buildTrends(scans: Scan[]) {
  const buckets = new Map<string, number>();
  scans.forEach((scan) => {
    const date = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" }).format(new Date(scan.created_at));
    buckets.set(date, (buckets.get(date) ?? 0) + 1);
  });
  return Array.from(buckets.entries()).slice(-8).map(([date, scans]) => ({ date, scans }));
}

function filterScans(scans: Scan[], query: string, status: "all" | ScanStatus, severity: "all" | Severity, sortKey: SortKey) {
  const needle = query.trim().toLowerCase();
  return scans
    .filter((scan) => {
      const results = getScanResults(scan);
      const findings = getFindings(results);
      const haystack = `${scan.name} ${scan.target} ${findings.map((finding) => `${finding.title} ${finding.category}`).join(" ")}`.toLowerCase();
      const matchesQuery = !needle || haystack.includes(needle);
      const matchesStatus = status === "all" || scan.status === status;
      const matchesSeverity = severity === "all" || findings.some((finding) => finding.severity === severity);
      return matchesQuery && matchesStatus && matchesSeverity;
    })
    .sort((a, b) => {
      if (sortKey === "score") return (a.score ?? 0) - (b.score ?? 0);
      if (sortKey === "severity") return severityOrder[getTopSeverity(getFindings(getScanResults(b))) ?? "info"] - severityOrder[getTopSeverity(getFindings(getScanResults(a))) ?? "info"];
      if (sortKey === "status") return a.status.localeCompare(b.status);
      return new Date(b.created_at).getTime() - new Date(a.created_at).getTime();
    });
}

function getScanResults(scan: Scan) {
  return scan.results ?? scan.result ?? null;
}

function getModules(results: Record<string, unknown> | null) {
  return Array.isArray(results?.modules) ? (results.modules.filter(isRecord) as Record<string, unknown>[]) : [];
}

function getFindings(results: Record<string, unknown> | null): Finding[] {
  return getModules(results).flatMap((module) =>
    Array.isArray(module.findings)
      ? module.findings.filter(isRecord).map((finding) => ({
          title: typeof finding.title === "string" ? finding.title : "Untitled finding",
          severity: normalizeSeverity(finding.severity),
          category: typeof finding.category === "string" ? finding.category : "general",
          description: typeof finding.description === "string" ? finding.description : undefined,
          evidence: typeof finding.evidence === "string" ? finding.evidence : null,
          recommendation: typeof finding.recommendation === "string" ? finding.recommendation : undefined,
        }))
      : [],
  );
}

function getTopSeverity(findings: Finding[]) {
  return findings.reduce<Severity | null>((top, finding) => {
    const severity = finding.severity ?? "info";
    return !top || severityOrder[severity] > severityOrder[top] ? severity : top;
  }, null);
}

function getScore(results: Record<string, unknown> | null) {
  const score = isRecord(results?.security_score) ? results.security_score.score : null;
  return typeof score === "number" ? score : null;
}

function getGrade(results: Record<string, unknown> | null) {
  const grade = isRecord(results?.security_score) ? results.security_score.grade : null;
  return typeof grade === "string" ? grade : null;
}

function getActiveProgress(scanId: string, progress: Record<string, number>) {
  const actions = [
    [`scan-${scanId}`, "Safe scan running"],
    [`subdomains-${scanId}`, "Discovering subdomains"],
    [`wordpress-${scanId}`, "Checking WordPress signals"],
    [`monitoring-${scanId}`, "Saving monitoring schedule"],
  ] as const;
  for (const [key, label] of actions) {
    if (progress[key] !== undefined) {
      return { label, percent: progress[key] };
    }
  }
  return null;
}

function scoreToGrade(score: number) {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function scoreToRisk(score: number) {
  if (score >= 75) return "low";
  if (score >= 60) return "medium";
  if (score >= 40) return "high";
  return "critical";
}

function riskVariant(risk: string): BadgeProps["variant"] {
  if (risk === "critical" || risk === "high") return "danger";
  if (risk === "medium") return "warning";
  return "success";
}

function normalizeSeverity(value: unknown): Severity {
  return value === "critical" || value === "high" || value === "medium" || value === "low" || value === "info"
    ? value
    : "info";
}

function severityColor(value: string) {
  const severity = normalizeSeverity(value);
  if (severity === "critical" || severity === "high") return "rgba(239,68,68,0.34)";
  if (severity === "medium") return "rgba(245,158,11,0.32)";
  if (severity === "low") return "rgba(20,184,166,0.26)";
  return "rgba(51,65,85,0.86)";
}

function formatDate(value: string) {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));
}

function formatValue(value: unknown) {
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return String(value);
  if (value === null || value === undefined) return "None";
  return JSON.stringify(value, null, 2);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const tooltipStyle = {
  background: "hsl(222 39% 8%)",
  border: "1px solid hsl(217 26% 19%)",
  borderRadius: "8px",
  color: "hsl(180 31% 95%)",
};
