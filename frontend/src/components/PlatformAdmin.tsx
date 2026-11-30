import { useEffect, useState } from "react";
import api from "../utils/api";

type Features = { windowsAgent: boolean; linuxAgent: boolean; reports: boolean; playbooks: boolean; responseActions: boolean; customIntegrations: boolean };
type Plan = {
  code: string; name: string; description: string; monthlyAmountPaise: number | null; yearlyAmountPaise: number | null;
  limits: { endpoints: number | null; users: number | null }; features: Features; enabled: boolean; publicSignup: boolean;
};
type PlanDraft = {
  monthly: string; yearly: string; description: string; endpoints: string; users: string;
  features: Features; enabled: boolean; publicSignup: boolean;
};
type Company = {
  id: string; name: string; slug: string; billingEmail: string; ownerName: string; ownerEmail: string; ownerActive: boolean;
  status: string; accessState: string; graceUntil: string | null; registeredAt: string | null; planName: string; planCode: string;
  billingCycle: string; subscriptionStatus: string; paidThrough: string | null; pendingAmountPaise: number | null;
};
type SecretNotice = { title: string; email: string; password: string; note: string } | null;

const FEATURE_LABELS: Array<[keyof Features, string]> = [
  ["windowsAgent", "Windows agent"], ["linuxAgent", "Linux agent"], ["reports", "Reports"],
  ["playbooks", "Playbooks"], ["responseActions", "Response actions"], ["customIntegrations", "Custom integrations"],
];
const toRupees = (paise: number | null) => paise == null ? "" : String(paise / 100);
const toPaise = (rupees: string) => rupees.trim() === "" ? null : Math.round(Number(rupees) * 100);
const dateLabel = (value: string | null) => value ? new Date(value).toLocaleDateString("en-IN", { year: "numeric", month: "short", day: "numeric" }) : "—";
const label = (value: string) => value.replace(/_/g, " ");
const initialDraft = (plan: Plan): PlanDraft => ({
  monthly: toRupees(plan.monthlyAmountPaise), yearly: toRupees(plan.yearlyAmountPaise), description: plan.description || "",
  endpoints: plan.limits?.endpoints == null ? "" : String(plan.limits.endpoints),
  users: plan.limits?.users == null ? "" : String(plan.limits.users),
  features: {
    windowsAgent: plan.features?.windowsAgent ?? true, linuxAgent: plan.features?.linuxAgent ?? true,
    reports: plan.features?.reports ?? true, playbooks: plan.features?.playbooks ?? false,
    responseActions: plan.features?.responseActions ?? false, customIntegrations: plan.features?.customIntegrations ?? false,
  },
  enabled: plan.enabled !== false, publicSignup: plan.publicSignup !== false,
});
const asLimit = (value: string) => value.trim() === "" ? null : Number(value);

export default function PlatformAdmin({ name, onLogout }: { name: string; onLogout: () => void }) {
  const [plans, setPlans] = useState<Plan[]>([]);
  const [companies, setCompanies] = useState<Company[]>([]);
  const [drafts, setDrafts] = useState<Record<string, PlanDraft>>({});
  const [loading, setLoading] = useState(true);
  const [companiesLoading, setCompaniesLoading] = useState(true);
  const [saving, setSaving] = useState("");
  const [error, setError] = useState("");
  const [companyError, setCompanyError] = useState("");
  const [notice, setNotice] = useState("");
  const [secretNotice, setSecretNotice] = useState<SecretNotice>(null);
  const [newCompany, setNewCompany] = useState({ companyName: "", ownerName: "", email: "", planCode: "", billingCycle: "monthly" });
  const [creating, setCreating] = useState(false);
  const [companyPlanDrafts, setCompanyPlanDrafts] = useState<Record<string, string>>({});
  const [companyAction, setCompanyAction] = useState("");

  const loadPlans = async () => {
    const { data } = await api.get("/platform/plans");
    const rows: Plan[] = data?.plans || [];
    setPlans(rows);
    setDrafts(Object.fromEntries(rows.map((plan) => [plan.code, initialDraft(plan)])));
    setLoading(false);
  };
  const loadCompanies = async () => {
    setCompaniesLoading(true); setCompanyError("");
    try {
      const { data } = await api.get("/platform/organizations");
      const rows: Company[] = data?.organizations || [];
      setCompanies(rows);
      setCompanyPlanDrafts(Object.fromEntries(rows.map((company) => [company.id, company.planCode || ""])));
    } catch (err: any) {
      setCompanyError(err?.response?.data?.message || "Could not load registered companies.");
    } finally { setCompaniesLoading(false); }
  };
  useEffect(() => {
    loadPlans().catch((err) => { setError(err?.response?.data?.message || "Could not load plans."); setLoading(false); });
    loadCompanies();
  }, []);

  const updateDraft = (code: string, patch: Partial<PlanDraft>) => setDrafts((all) => ({ ...all, [code]: { ...all[code], ...patch } }));
  const savePlan = async (plan: Plan) => {
    const draft = drafts[plan.code];
    if (!draft) return;
    if (!window.confirm(`Save changes to ${plan.name}? Feature and limit changes apply immediately to current company subscriptions; prices do not alter existing paid-through dates.`)) return;
    const monthly = toPaise(draft.monthly); const yearly = toPaise(draft.yearly);
    const endpoints = asLimit(draft.endpoints); const users = asLimit(draft.users);
    if ([monthly, yearly].some((n) => n !== null && (!Number.isSafeInteger(n) || n < 100))) return setError("Enter prices of at least ₹1, or leave a price blank.");
    if ([endpoints, users].some((n) => n !== null && (!Number.isSafeInteger(n) || n < 1 || n > 1000000))) return setError("Endpoint and user limits must be positive whole numbers, or blank for custom/unlimited.");
    setSaving(plan.code); setError(""); setNotice("");
    try {
      await api.put(`/platform/plans/${plan.code}/pricing`, { monthly, yearly });
      await api.put(`/platform/plans/${plan.code}/configuration`, {
        description: draft.description, endpoints, users, features: draft.features, enabled: draft.enabled, publicSignup: draft.publicSignup,
      });
      setNotice(`${plan.name} pricing, limits, and features saved. Configuration changes apply immediately.`);
      await loadPlans();
    } catch (err: any) { setError(err?.response?.data?.message || "Could not save plan configuration."); }
    finally { setSaving(""); }
  };

  const createCompany = async (event: React.FormEvent) => {
    event.preventDefault(); setCreating(true); setCompanyError(""); setSecretNotice(null);
    try {
      const { data } = await api.post("/platform/organizations", newCompany);
      setSecretNotice({ title: `One-time admin password for ${data.owner.email}`, email: data.owner.email, password: data.temporaryPassword, note: data.warning });
      setNotice(`Created ${data.organization.name} as a pending-payment company. No subscription access was granted.`);
      setNewCompany({ companyName: "", ownerName: "", email: "", planCode: "", billingCycle: "monthly" });
      await loadCompanies();
    } catch (err: any) { setCompanyError(err?.response?.data?.message || "Could not create company."); }
    finally { setCreating(false); }
  };
  const companyStatus = async (company: Company, status: "active" | "suspended") => {
    const question = status === "suspended"
      ? `Suspend ${company.name}? This immediately blocks company and agent access, but does not cancel or alter its paid-through date.`
      : `Reactivate ${company.name} only if its subscription is still paid or within its 3-day grace period?`;
    if (!window.confirm(question)) return;
    setCompanyAction(`${company.id}:status`); setCompanyError("");
    try { await api.patch(`/platform/organizations/${company.id}/status`, { status }); await loadCompanies(); }
    catch (err: any) { setCompanyError(err?.response?.data?.message || "Could not update company status."); }
    finally { setCompanyAction(""); }
  };
  const assignPlan = async (company: Company) => {
    const planCode = companyPlanDrafts[company.id];
    if (!planCode || planCode === company.planCode) return;
    const plan = plans.find((row) => row.code === planCode);
    if (!window.confirm(`Assign ${plan?.name || planCode} to ${company.name}? This is a Super Admin override, applies immediately, preserves the existing end date, and does not collect payment.`)) return;
    setCompanyAction(`${company.id}:plan`); setCompanyError("");
    try { await api.patch(`/platform/organizations/${company.id}/plan`, { planCode, billingCycle: company.billingCycle || "monthly" }); await loadCompanies(); }
    catch (err: any) { setCompanyError(err?.response?.data?.message || "Could not assign plan."); }
    finally { setCompanyAction(""); }
  };
  const setOwnerActive = async (company: Company, active: boolean) => {
    const verb = active ? "enable" : "disable";
    if (!window.confirm(`${verb[0].toUpperCase()}${verb.slice(1)} ${company.ownerEmail}? Disabling the final active company admin is blocked.`)) return;
    setCompanyAction(`${company.id}:owner-status`); setCompanyError("");
    try { await api.patch(`/platform/organizations/${company.id}/admin-status`, { active }); await loadCompanies(); }
    catch (err: any) { setCompanyError(err?.response?.data?.message || `Could not ${verb} owner admin.`); }
    finally { setCompanyAction(""); }
  };
  const resetOwnerPassword = async (company: Company) => {
    if (!window.confirm(`Generate a one-time temporary password for ${company.ownerEmail}? The owner will need to change it at next sign-in.`)) return;
    setCompanyAction(`${company.id}:password`); setCompanyError(""); setSecretNotice(null);
    try {
      const { data } = await api.post(`/platform/organizations/${company.id}/admin-password-reset`);
      setSecretNotice({ title: `One-time admin password for ${data.owner.email}`, email: data.owner.email, password: data.temporaryPassword, note: data.warning });
    } catch (err: any) { setCompanyError(err?.response?.data?.message || "Could not reset owner password."); }
    finally { setCompanyAction(""); }
  };

  return <div className="min-h-screen bg-[#020617] px-4 py-8 text-slate-100 sm:px-8">
    <header className="mx-auto flex max-w-7xl items-center justify-between gap-4 border-b border-slate-800 pb-5">
      <div><p className="text-[10px] uppercase tracking-[0.22em] text-cyan-400">AiBoO Platform</p><h1 className="mt-1 text-2xl font-semibold">Super Admin</h1><p className="mt-1 text-xs text-slate-500">Signed in as {name}. Company, subscription, and plan controls.</p></div>
      <button onClick={onLogout} className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs font-semibold text-red-200">Log out</button>
    </header>
    <main className="mx-auto max-w-7xl py-6">
      {error && <div className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
      {notice && <div className="mb-4 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-200">{notice}</div>}
      {secretNotice && <div className="mb-5 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4" role="alert">
        <div className="flex flex-wrap items-center justify-between gap-3"><div><h2 className="font-semibold text-amber-100">{secretNotice.title}</h2><p className="mt-1 text-xs text-amber-200">{secretNotice.note}</p></div><button onClick={() => setSecretNotice(null)} className="rounded border border-amber-300/30 px-3 py-1.5 text-xs">Close / cleared</button></div>
        <div className="mt-3 flex flex-wrap items-center gap-2"><code className="rounded bg-slate-950 px-3 py-2 text-sm text-white">{secretNotice.password}</code><button onClick={() => navigator.clipboard?.writeText(`${secretNotice.email}\n${secretNotice.password}`)} className="rounded-lg border border-amber-300/30 px-3 py-2 text-xs">Copy once</button></div>
      </div>}

      <section>
        <div className="mb-4"><h2 className="text-lg font-semibold">Plan catalog and entitlements</h2><p className="mt-1 text-xs text-slate-400">Pricing is INR. Blank limits mean custom/unlimited. Limit and feature changes apply immediately to existing subscriptions.</p></div>
        {loading ? <p className="text-sm text-slate-500">Loading plan settings…</p> : <div className="grid gap-4 xl:grid-cols-3">
          {plans.map((plan) => {
            const draft = drafts[plan.code];
            if (!draft) return null;
            return <section key={plan.code} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
              <div className="flex items-center justify-between"><h3 className="font-semibold">{plan.name}</h3><span className="rounded-full bg-slate-800 px-2 py-1 text-[9px] uppercase tracking-wide text-slate-400">{plan.code}</span></div>
              <label className="mt-3 block text-[10px] uppercase tracking-wider text-slate-500">Description<textarea value={draft.description} maxLength={500} onChange={(e) => updateDraft(plan.code, { description: e.target.value })} className="mt-1 min-h-16 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white" /></label>
              <div className="mt-3 grid grid-cols-2 gap-3">
                <label className="text-[10px] uppercase tracking-wider text-slate-500">Monthly · ₹<input inputMode="decimal" value={draft.monthly} onChange={(e) => updateDraft(plan.code, { monthly: e.target.value })} placeholder="Custom" className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white" /></label>
                <label className="text-[10px] uppercase tracking-wider text-slate-500">Yearly · ₹<input inputMode="decimal" value={draft.yearly} onChange={(e) => updateDraft(plan.code, { yearly: e.target.value })} placeholder="Custom" className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white" /></label>
                <label className="text-[10px] uppercase tracking-wider text-slate-500">Endpoint limit<input inputMode="numeric" value={draft.endpoints} onChange={(e) => updateDraft(plan.code, { endpoints: e.target.value })} placeholder="Custom / unlimited" className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white" /></label>
                <label className="text-[10px] uppercase tracking-wider text-slate-500">User limit<input inputMode="numeric" value={draft.users} onChange={(e) => updateDraft(plan.code, { users: e.target.value })} placeholder="Custom / unlimited" className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white" /></label>
              </div>
              <fieldset className="mt-4"><legend className="text-[10px] uppercase tracking-wider text-slate-500">Features</legend><div className="mt-2 grid grid-cols-2 gap-2">{FEATURE_LABELS.map(([key, text]) => <label key={key} className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={draft.features[key]} onChange={(e) => updateDraft(plan.code, { features: { ...draft.features, [key]: e.target.checked } })} className="accent-cyan-400" />{text}</label>)}</div></fieldset>
              <div className="mt-4 flex flex-wrap gap-4 border-t border-slate-800 pt-3 text-xs text-slate-300"><label className="flex items-center gap-2"><input type="checkbox" checked={draft.enabled} onChange={(e) => updateDraft(plan.code, { enabled: e.target.checked })} className="accent-cyan-400" />Plan enabled</label><label className="flex items-center gap-2"><input type="checkbox" checked={draft.publicSignup} onChange={(e) => updateDraft(plan.code, { publicSignup: e.target.checked })} className="accent-cyan-400" />Public signup</label></div>
              <button disabled={saving === plan.code} onClick={() => savePlan(plan)} className="mt-4 w-full rounded-lg bg-cyan-400 px-3 py-2 text-xs font-bold text-slate-950 disabled:opacity-50">{saving === plan.code ? "Saving…" : "Save plan configuration"}</button>
            </section>;
          })}
        </div>}
      </section>

      <section className="mt-10">
        <div className="mb-4 flex flex-wrap items-end justify-between gap-3"><div><h2 className="text-lg font-semibold">Registered companies</h2><p className="mt-1 text-xs text-slate-400">{companies.length} company{companies.length === 1 ? "" : "ies"} · status and plan overrides are logged</p></div><button onClick={loadCompanies} disabled={companiesLoading} className="rounded-lg border border-slate-700 px-3 py-2 text-xs font-semibold disabled:opacity-50">{companiesLoading ? "Refreshing…" : "Refresh companies"}</button></div>
        <form onSubmit={createCompany} className="mb-4 grid gap-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4 md:grid-cols-6">
          <div className="md:col-span-6"><h3 className="text-sm font-semibold">Create a company and owner admin</h3><p className="mt-1 text-[11px] text-slate-400">Creates a pending-payment workspace. It does not grant paid access or charge a payment method.</p></div>
          <input required minLength={2} maxLength={160} placeholder="Company name" value={newCompany.companyName} onChange={(e) => setNewCompany({ ...newCompany, companyName: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm md:col-span-2" />
          <input required minLength={2} maxLength={120} placeholder="Owner admin name" value={newCompany.ownerName} onChange={(e) => setNewCompany({ ...newCompany, ownerName: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm md:col-span-2" />
          <input required type="email" placeholder="Owner / billing email" value={newCompany.email} onChange={(e) => setNewCompany({ ...newCompany, email: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm md:col-span-2" />
          <select value={newCompany.planCode} onChange={(e) => setNewCompany({ ...newCompany, planCode: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"><option value="">Choose plan later</option>{plans.filter((plan) => plan.enabled).map((plan) => <option key={plan.code} value={plan.code}>{plan.name}</option>)}</select>
          <select value={newCompany.billingCycle} onChange={(e) => setNewCompany({ ...newCompany, billingCycle: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"><option value="monthly">Monthly</option><option value="yearly">Yearly</option></select>
          <button disabled={creating} className="rounded-lg bg-cyan-400 px-4 py-2 text-xs font-bold text-slate-950 disabled:opacity-50 md:col-span-2">{creating ? "Creating…" : "Create pending company"}</button>
        </form>
        {companyError && <div className="mb-3 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-200">{companyError}</div>}
        <div className="overflow-x-auto rounded-xl border border-slate-800"><table className="min-w-[1300px] w-full text-left text-xs">
          <thead className="bg-slate-900 text-[10px] uppercase tracking-wider text-slate-400"><tr><th className="px-3 py-3">Company / billing</th><th className="px-3 py-3">Owner admin</th><th className="px-3 py-3">Plan</th><th className="px-3 py-3">Status / access</th><th className="px-3 py-3">Registered</th><th className="px-3 py-3">Paid through</th><th className="px-3 py-3">Platform actions</th></tr></thead>
          <tbody className="divide-y divide-slate-800 bg-slate-950/70">
            {companiesLoading ? <tr><td colSpan={7} className="px-4 py-8 text-center text-slate-500">Loading companies…</td></tr>
              : companies.length === 0 ? <tr><td colSpan={7} className="px-4 py-8 text-center text-slate-500">No registered companies in this database.</td></tr>
                : companies.map((company) => <tr key={company.id} className="align-top hover:bg-slate-900/50">
                  <td className="px-3 py-3"><div className="font-semibold text-white">{company.name}</div><div className="mt-1 text-slate-400">{company.billingEmail}</div><div className="mt-1 text-[10px] text-slate-600">{company.slug}</div></td>
                  <td className="px-3 py-3"><div className="text-slate-200">{company.ownerName || "—"}</div><div className="mt-1 text-slate-500">{company.ownerEmail || "—"}</div><div className={`mt-1 ${company.ownerActive ? "text-emerald-400" : "text-amber-300"}`}>{company.ownerActive ? "Account enabled" : "Account disabled"}</div><button disabled={companyAction === `${company.id}:password`} onClick={() => resetOwnerPassword(company)} className="mt-2 text-cyan-300 underline disabled:opacity-50">{companyAction === `${company.id}:password` ? "Resetting…" : "Reset owner password"}</button><button disabled={companyAction === `${company.id}:owner-status`} onClick={() => setOwnerActive(company, !company.ownerActive)} className="ml-3 mt-2 text-slate-400 underline disabled:opacity-50">{companyAction === `${company.id}:owner-status` ? "Saving…" : company.ownerActive ? "Disable owner" : "Enable owner"}</button></td>
                  <td className="px-3 py-3"><div className="text-slate-200">{company.planName || "No plan"}{company.planCode ? ` · ${company.planCode}` : ""}</div><div className="mt-1 capitalize text-slate-500">{company.billingCycle || "—"}</div>{company.pendingAmountPaise != null && <div className="mt-1 text-slate-500">Pending: ₹{(company.pendingAmountPaise / 100).toFixed(2)}</div>}<div className="mt-2 flex gap-1"><select aria-label={`Plan for ${company.name}`} value={companyPlanDrafts[company.id] || ""} onChange={(e) => setCompanyPlanDrafts((all) => ({ ...all, [company.id]: e.target.value }))} className="max-w-28 rounded border border-slate-700 bg-slate-950 px-1 py-1 text-[10px]"><option value="">Choose plan</option>{plans.filter((plan) => plan.enabled).map((plan) => <option key={plan.code} value={plan.code}>{plan.name}</option>)}</select><button disabled={!companyPlanDrafts[company.id] || companyPlanDrafts[company.id] === company.planCode || companyAction === `${company.id}:plan`} onClick={() => assignPlan(company)} className="rounded bg-slate-800 px-2 py-1 text-[10px] text-cyan-200 disabled:opacity-40">Assign</button></div></td>
                  <td className="px-3 py-3"><span className={`inline-flex rounded-full border px-2 py-1 capitalize ${company.accessState === "active" ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200" : company.accessState === "grace" ? "border-amber-500/30 bg-amber-500/10 text-amber-200" : "border-slate-700 bg-slate-800/70 text-slate-300"}`}>{label(company.status)}</span><div className="mt-1 capitalize text-slate-500">Access: {label(company.accessState)}</div>{company.graceUntil && <div className="mt-1 text-amber-300">Grace until {dateLabel(company.graceUntil)}</div>}</td>
                  <td className="px-3 py-3 text-slate-300">{dateLabel(company.registeredAt)}</td><td className="px-3 py-3 text-slate-300">{dateLabel(company.paidThrough)}</td>
                  <td className="px-3 py-3"><button disabled={companyAction === `${company.id}:status`} onClick={() => companyStatus(company, company.status === "suspended" ? "active" : "suspended")} className={`rounded-lg border px-2 py-1.5 text-[10px] disabled:opacity-50 ${company.status === "suspended" ? "border-emerald-500/30 text-emerald-200" : "border-red-500/30 text-red-200"}`}>{companyAction === `${company.id}:status` ? "Saving…" : company.status === "suspended" ? "Reactivate if eligible" : "Suspend access"}</button></td>
                </tr>)}
          </tbody>
        </table></div>
      </section>
    </main>
  </div>;
}
