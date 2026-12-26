"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Lock, Shield } from "lucide-react";
import { controlPlaneApi, ControlPlaneApiError } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await controlPlaneApi.login(email.trim(), password);
      router.push("/");
      router.refresh();
    } catch (err: unknown) {
      setError(
        err instanceof ControlPlaneApiError
          ? `${err.errorCode}: ${err.message}`
          : "Authentication failed.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="max-w-md mx-auto mt-10 bg-white border border-slate-200 rounded-lg p-6 space-y-5">
      <div className="flex items-center gap-3">
        <div className="p-2 rounded-md bg-slate-900 text-teal-400">
          <Shield className="w-5 h-5" />
        </div>
        <div>
          <h1 className="text-lg font-semibold text-slate-900">Operator Sign In</h1>
          <p className="text-xs text-slate-600">
            Authenticates against Control Plane RBAC (`viewer`, `operator`, `approver`,
            `security_admin`) using an HttpOnly JWT session cookie.
          </p>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="bg-red-50 border border-red-200 text-red-800 px-3.5 py-2.5 rounded-md text-xs font-mono"
        >
          {error}
        </div>
      )}

      <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
        <div>
          <label htmlFor="login-email" className="block text-xs font-medium text-slate-700 mb-1">
            Admin Email
          </label>
          <input
            id="login-email"
            type="email"
            required
            autoComplete="username"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="approver@corp.example"
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-teal-500"
          />
        </div>

        <div>
          <label htmlFor="login-password" className="block text-xs font-medium text-slate-700 mb-1">
            Password (min 12 chars)
          </label>
          <input
            id="login-password"
            type="password"
            required
            minLength={12}
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-teal-500"
          />
        </div>

        <button
          id="btn-operator-login"
          type="submit"
          disabled={submitting}
          className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium bg-slate-900 text-white rounded-md hover:bg-slate-800 disabled:opacity-50"
        >
          <Lock className="w-4 h-4 text-teal-400" />
          {submitting ? "Signing in..." : "Sign In with RBAC Session"}
        </button>
      </form>

      <div className="border-t border-slate-200 pt-3 text-[11px] text-slate-500 leading-relaxed">
        The signed HS256 JWT is stored strictly inside a server-set{" "}
        <span className="font-mono">HttpOnly; SameSite=Lax</span> cookie and forwarded server-side
        to the Control Plane API. It is never exposed to client JavaScript.
      </div>
    </div>
  );
}
