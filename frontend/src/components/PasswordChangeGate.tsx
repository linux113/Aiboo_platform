import { useState, type FormEvent } from "react";
import api from "../utils/api";

export default function PasswordChangeGate({ onChanged, onLogout }: { onChanged: () => void; onLogout: () => void }) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const submit = async (event: FormEvent) => {
    event.preventDefault(); setError("");
    if (newPassword !== confirmPassword) return setError("New passwords do not match.");
    if (newPassword.length < 8 || !/[A-Za-z]/.test(newPassword) || !/[0-9]/.test(newPassword)) return setError("Use at least 8 characters, including a letter and a number.");
    setSaving(true);
    try {
      await api.post("/auth/change-password", { currentPassword, newPassword });
      localStorage.removeItem("aiboo_must_change_pw");
      onChanged();
    } catch (err: any) { setError(err?.response?.data?.message || "Could not change password."); }
    finally { setSaving(false); }
  };
  return <main className="flex min-h-screen items-center justify-center bg-[#020617] px-4 text-slate-100">
    <form onSubmit={submit} className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/70 p-6 shadow-xl">
      <p className="text-[10px] uppercase tracking-[0.2em] text-amber-300">Account security</p>
      <h1 className="mt-2 text-xl font-semibold">Set a new password</h1>
      <p className="mt-2 text-sm leading-6 text-slate-400">This is a temporary administrator password. Change it before using the company workspace.</p>
      {error && <div role="alert" className="mt-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
      <label className="mt-5 block text-xs text-slate-300">Temporary password<input autoComplete="current-password" type="password" required value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm text-white" /></label>
      <label className="mt-3 block text-xs text-slate-300">New password<input autoComplete="new-password" type="password" required minLength={8} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm text-white" /></label>
      <label className="mt-3 block text-xs text-slate-300">Confirm new password<input autoComplete="new-password" type="password" required minLength={8} value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 text-sm text-white" /></label>
      <div className="mt-5 flex gap-3"><button disabled={saving} className="flex-1 rounded-lg bg-cyan-400 px-4 py-2.5 text-sm font-bold text-slate-950 disabled:opacity-50">{saving ? "Saving…" : "Change password"}</button><button type="button" onClick={onLogout} className="rounded-lg border border-slate-700 px-4 py-2.5 text-sm">Sign out</button></div>
    </form>
  </main>;
}
