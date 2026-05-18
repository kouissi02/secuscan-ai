"use client";

import { FormEvent, useState } from "react";
import { useRouter } from "next/navigation";
import { Eye, LockKeyhole, Radar, ShieldCheck } from "lucide-react";

import { login, registerUser, storeToken } from "@/lib/api";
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

export default function LoginPage() {
  const router = useRouter();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [error, setError] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setIsSubmitting(true);

    try {
      if (mode === "register") {
        await registerUser({ email, password, full_name: fullName });
      }

      const token = await login(email, password);
      storeToken(token.access_token);
      router.push("/dashboard");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <main className="grid min-h-screen overflow-hidden lg:grid-cols-[1.05fr_0.95fr]">
      <section className="relative hidden border-r border-border bg-background/60 p-10 lg:block">
        <div className="grid-mask absolute inset-0 opacity-80" />
        <div className="relative z-10 flex h-full flex-col justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-md border border-primary/40 bg-primary/10 text-primary">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <p className="text-sm font-semibold text-primary">SecuScan AI</p>
              <p className="text-xs text-muted-foreground">Command center</p>
            </div>
          </div>

          <div className="max-w-xl">
            <div className="mb-6 inline-flex items-center gap-2 rounded-md border border-primary/25 bg-primary/10 px-3 py-1 text-xs font-medium text-primary">
              <Radar className="h-3.5 w-3.5" />
              Secure access gateway
            </div>
            <h1 className="text-5xl font-semibold leading-none tracking-normal text-foreground">
              Monitor assets, queue scans, and review security history.
            </h1>
            <p className="mt-5 max-w-lg text-base leading-7 text-muted-foreground">
              The frontend is ready for authenticated operators. Scan records
              can be submitted and tracked, while scanner execution remains
              intentionally offline for this phase.
            </p>
          </div>

          <div className="grid grid-cols-3 gap-3 text-sm">
            {["JWT", "FastAPI", "PostgreSQL"].map((item) => (
              <div
                key={item}
                className="rounded-md border border-border bg-card/70 px-4 py-3 text-muted-foreground"
              >
                {item}
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="flex min-h-screen items-center justify-center px-5 py-12">
        <Card className="w-full max-w-md">
          <CardHeader>
            <div className="mb-4 flex h-11 w-11 items-center justify-center rounded-md border border-primary/40 bg-primary/10 text-primary lg:hidden">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <CardTitle>{mode === "login" ? "Sign in" : "Create account"}</CardTitle>
            <CardDescription>
              Access the SecuScan AI security dashboard.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form className="space-y-4" onSubmit={handleSubmit}>
              {mode === "register" ? (
                <div className="space-y-2">
                  <Label htmlFor="fullName">Full name</Label>
                  <Input
                    id="fullName"
                    autoComplete="name"
                    value={fullName}
                    onChange={(event) => setFullName(event.target.value)}
                    placeholder="Security analyst"
                  />
                </div>
              ) : null}

              <div className="space-y-2">
                <Label htmlFor="email">Email</Label>
                <Input
                  id="email"
                  type="email"
                  autoComplete="email"
                  value={email}
                  onChange={(event) => setEmail(event.target.value)}
                  placeholder="analyst@company.com"
                  required
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="password">Password</Label>
                <div className="relative">
                  <LockKeyhole className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
                  <Input
                    id="password"
                    type="password"
                    autoComplete={mode === "login" ? "current-password" : "new-password"}
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    className="pl-9"
                    minLength={12}
                    required
                  />
                </div>
              </div>

              {error ? (
                <div className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-red-200">
                  {error}
                </div>
              ) : null}

              <Button className="w-full" disabled={isSubmitting}>
                <Eye className="h-4 w-4" />
                {isSubmitting
                  ? "Authorizing"
                  : mode === "login"
                    ? "Sign in"
                    : "Create and sign in"}
              </Button>
            </form>

            <Separator className="my-6" />

            <Button
              type="button"
              variant="ghost"
              className="w-full"
              onClick={() => {
                setError("");
                setMode(mode === "login" ? "register" : "login");
              }}
            >
              {mode === "login"
                ? "Need an account? Create one"
                : "Already have an account? Sign in"}
            </Button>
          </CardContent>
        </Card>
      </section>
    </main>
  );
}
