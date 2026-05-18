"use client";

import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import {
  Activity,
  ClipboardList,
  LogOut,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  TerminalSquare,
  type LucideIcon,
} from "lucide-react";

import {
  clearToken,
  createScan,
  getCurrentUser,
  getScans,
  getStoredToken,
  runSafeScan,
} from "@/lib/api";
import type { Scan, ScanStatus, User } from "@/types/api";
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
import { Separator } from "@/components/ui/separator";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";

const statusVariant: Record<ScanStatus, BadgeProps["variant"]> = {
  pending: "warning",
  queued: "secondary",
  running: "default",
  completed: "success",
  failed: "danger",
  canceled: "outline",
};

export default function DashboardPage() {
  const router = useRouter();
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<User | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [name, setName] = useState("");
  const [target, setTarget] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState("");
  const [isLoading, setIsLoading] = useState(true);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [runningScanId, setRunningScanId] = useState<string | null>(null);

  const loadDashboard = useCallback(
    async (activeToken: string) => {
      setError("");
      const [currentUser, scanHistory] = await Promise.all([
        getCurrentUser(activeToken),
        getScans(activeToken),
      ]);
      setUser(currentUser);
      setScans(scanHistory);
    },
    [],
  );

  useEffect(() => {
    const storedToken = getStoredToken();
    if (!storedToken) {
      router.replace("/login");
      return;
    }

    setToken(storedToken);
    loadDashboard(storedToken)
      .catch((err) => {
        clearToken();
        setError(err instanceof Error ? err.message : "Session expired");
        router.replace("/login");
      })
      .finally(() => setIsLoading(false));
  }, [loadDashboard, router]);

  const stats = useMemo(
    () => ({
      total: scans.length,
      pending: scans.filter((scan) => scan.status === "pending").length,
      active: scans.filter((scan) => ["queued", "running"].includes(scan.status)).length,
    }),
    [scans],
  );

  async function handleCreateScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token) {
      return;
    }

    setError("");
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

  function handleLogout() {
    clearToken();
    router.replace("/login");
  }

  async function handleRunSafeScan(scanId: string) {
    if (!token) {
      return;
    }

    setError("");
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
    } catch (err) {
      setError(err instanceof Error ? err.message : "Safe scan failed");
      await loadDashboard(token);
    } finally {
      setRunningScanId(null);
    }
  }

  if (isLoading) {
    return (
      <main className="flex min-h-screen items-center justify-center">
        <div className="flex items-center gap-3 text-muted-foreground">
          <RefreshCw className="h-4 w-4 animate-spin text-primary" />
          Loading security workspace
        </div>
      </main>
    );
  }

  return (
    <main className="min-h-screen">
      <div className="grid-mask fixed inset-0 opacity-50" />
      <div className="relative z-10 mx-auto flex w-full max-w-7xl flex-col gap-6 px-5 py-6 lg:px-8">
        <header className="flex flex-col gap-4 rounded-lg border border-border bg-card/70 p-4 backdrop-blur md:flex-row md:items-center md:justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-md border border-primary/40 bg-primary/10 text-primary">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <p className="text-sm font-semibold text-primary">SecuScan AI</p>
              <h1 className="text-xl font-semibold tracking-normal">
                Cybersecurity dashboard
              </h1>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Badge variant="outline">{user?.email}</Badge>
            <Button variant="outline" size="sm" onClick={() => token && loadDashboard(token)}>
              <RefreshCw className="h-4 w-4" />
              Refresh
            </Button>
            <Button variant="ghost" size="sm" onClick={handleLogout}>
              <LogOut className="h-4 w-4" />
              Logout
            </Button>
          </div>
        </header>

        {error ? (
          <div className="rounded-md border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-red-200">
            {error}
          </div>
        ) : null}

        <section className="grid gap-4 md:grid-cols-3">
          <MetricCard icon={ClipboardList} label="Total records" value={stats.total} />
          <MetricCard icon={ShieldAlert} label="Pending review" value={stats.pending} />
          <MetricCard icon={Activity} label="Active queue" value={stats.active} />
        </section>

        <section className="grid gap-6 lg:grid-cols-[420px_1fr]">
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <Radar className="h-5 w-5 text-primary" />
                <CardTitle>Submit scan record</CardTitle>
              </div>
              <CardDescription>
                Create the scan request metadata. Scanner execution is not enabled yet.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form className="space-y-4" onSubmit={handleCreateScan}>
                <div className="space-y-2">
                  <Label htmlFor="scan-name">Scan name</Label>
                  <Input
                    id="scan-name"
                    value={name}
                    onChange={(event) => setName(event.target.value)}
                    placeholder="External attack surface review"
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="target">Target</Label>
                  <Input
                    id="target"
                    value={target}
                    onChange={(event) => setTarget(event.target.value)}
                    placeholder="https://example.com or 10.0.0.0/24"
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="description">Description</Label>
                  <Textarea
                    id="description"
                    value={description}
                    onChange={(event) => setDescription(event.target.value)}
                    placeholder="Scope notes, business owner, or approval reference"
                  />
                </div>
                <Button className="w-full" disabled={isSubmitting}>
                  <TerminalSquare className="h-4 w-4" />
                  {isSubmitting ? "Creating record" : "Create scan record"}
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex items-center justify-between gap-3">
                <div>
                  <CardTitle>Scan history</CardTitle>
                  <CardDescription>
                    Submitted records and lifecycle state.
                  </CardDescription>
                </div>
                <Badge variant="secondary">{scans.length} records</Badge>
              </div>
            </CardHeader>
            <CardContent>
              {scans.length === 0 ? (
                <div className="rounded-md border border-dashed border-border bg-background/30 p-8 text-center">
                  <p className="text-sm font-medium text-foreground">No scans submitted</p>
                  <p className="mt-2 text-sm text-muted-foreground">
                    Create a scan record to begin building the queue.
                  </p>
                </div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Name</TableHead>
                      <TableHead>Target</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Created</TableHead>
                      <TableHead className="text-right">Action</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {scans.map((scan) => (
                      <TableRow key={scan.id}>
                        <TableCell>
                          <div className="font-medium text-foreground">{scan.name}</div>
                          {scan.description ? (
                            <div className="mt-1 max-w-xs truncate text-xs text-muted-foreground">
                              {scan.description}
                            </div>
                          ) : null}
                        </TableCell>
                        <TableCell className="max-w-xs truncate font-mono text-xs text-muted-foreground">
                          {scan.target}
                        </TableCell>
                        <TableCell>
                          <Badge variant={statusVariant[scan.status]}>
                            {scan.status}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-muted-foreground">
                          {new Intl.DateTimeFormat(undefined, {
                            dateStyle: "medium",
                            timeStyle: "short",
                          }).format(new Date(scan.created_at))}
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => handleRunSafeScan(scan.id)}
                            disabled={runningScanId === scan.id}
                          >
                            <Radar className="h-4 w-4" />
                            {runningScanId === scan.id ? "Running" : "Run safe"}
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </section>

        <Separator />
        <p className="pb-4 text-xs text-muted-foreground">
          Scanner engines are intentionally not implemented. This dashboard
          submits metadata to the secured FastAPI API only.
        </p>
      </div>
    </main>
  );
}

function MetricCard({
  icon: Icon,
  label,
  value,
}: {
  icon: LucideIcon;
  label: string;
  value: number;
}) {
  return (
    <Card>
      <CardContent className="flex items-center justify-between p-5">
        <div>
          <p className="text-sm text-muted-foreground">{label}</p>
          <p className="mt-2 text-3xl font-semibold tracking-normal">{value}</p>
        </div>
        <div className="flex h-11 w-11 items-center justify-center rounded-md border border-primary/30 bg-primary/10 text-primary">
          <Icon className="h-5 w-5" />
        </div>
      </CardContent>
    </Card>
  );
}
