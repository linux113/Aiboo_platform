import { useEffect, useState } from "react";
import api from "../utils/api";

type Plan = {
  code: string;
  name: string;
  description: string;
  monthlyAmountPaise: number | null;
  yearlyAmountPaise: number | null;
  limits: { endpoints: number | null; users: number | null };
  enabled: boolean;
};

type Company = {
  id: string;
  name: string;
  slug: string;
  billingEmail: string;
  ownerName: string;
  ownerEmail: string;
  status: string;
  registeredAt: string | null;
  planName: string;
  planCode: string;
  billingCycle: string;
  subscriptionStatus: string;
  paidThrough: string | null;
  pendingAmountPaise: number | null;
};

const toRupees = (paise: number | null) => paise == null ? "" : String(paise / 100);
const toPaise = (rupees: string) => rupees.trim() === "" ? null : Math.round(Number(rupees) * 100);
const dateLabel = (value: string | null) => value
  ? new Date(value).toLocaleDateString("en-IN", { year: "numeric", month: "short", day: "numeric" })
  : "—";
const statusLabel = (value: string) => value.replace(/_/g, " ");

export default function PlatformAdmin({ name, onLogout }: { name: string; onLogout: () => void }) {
  const [plans, setPlans] = useState<Plan[]>([]);
  const [companies, setCompanies] = useState<Company[]>([]);
  const [drafts, setDrafts] = useState<Record<string, { monthly: string; yearly: string }>>({});
  const [loading, setLoading] = useState(true);
  const [companiesLoading, setCompaniesLoading] = useState(true);
  const [saving, setSaving] = useState("");
  const [error, setError] = useState("");
  const [companyError, setCompanyError] = useState("");
  const [notice, setNotice] = useState("");

  const loadPlans = async () => {
    const { data } = await api.get("/platform/plans");
    const rows = data?.plans || [];
    setPlans(rows);
    setDrafts(Object.fromEntries(rows.map((plan: Plan) => [plan.code, {
      monthly: toRupees(plan.monthlyAmountPaise), yearly: toRupees(plan.yearlyAmountPaise),
    }])));
    setLoading(false);
  };

  const loadCompanies = async () => {
    setCompaniesLoading(true);
    setCompanyError("");
    try {
      const { data } = await api.get("/platform/organizations");
      setCompanies(data?.organizations || []);
    } catch (err: any) {
      setCompanyError(err?.response?.data?.message || "Could not load registered companies.");
    } finally {
      setCompaniesLoading(false);
    }
  };

  useEffect(() => {
    loadPlans().catch((err) => { setError(err?.response?.data?.message || "Could not load plans."); setLoading(false); });
    loadCompanies();
  }, []);

  const save = async (plan: Plan) => {
    setSaving(plan.code); setError(""); setNotice("");
    try {
      const draft = drafts[plan.code];
      const monthly = toPaise(draft.monthly);
      const yearly = toPaise(draft.yearly);
      if ([monthly, yearly].some((n) => n !== null && (!Number.isSafeInteger(n) || n < 100))) throw new Error("Enter a valid price of at least ₹1, or leave the field blank.");
      await api.put(`/platform/plans/${plan.code}/pricing`, { monthly, yearly });
      setNotice(`${plan.name} prices saved.`);
      await loadPlans();
    } catch (err: any) {
      setError(err?.message || err?.response?.data?.message || "Could not save pricing.");
    } finally { setSaving(""); }
  };

  return <div className="min-h-screen bg-[#020617] px-4 py-8 text-slate-100 sm:px-8">
    <header className="mx-auto flex max-w-6xl items-center justify-between gap-4 border-b border-slate-800 pb-5">
      <div><p className="text-[10px] uppercase tracking-[0.22em] text-cyan-400">AiBoO Platform</p><h1 className="mt-1 text-2xl font-semibold">Super Admin</h1><p className="mt-1 text-xs text-slate-500">Signed in as {name}. Platform controls and registered company overview.</p></div>
      <button onClick={onLogout} className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs font-semibold text-red-200">Log out</button>
    </header>
    <main className="mx-auto max-w-6xl py-6">
      <section>
        <div className="mb-5"><h2 className="text-lg font-semibold">Subscription plan pricing</h2><p className="mt-1 text-xs text-slate-400">Set INR prices in rupees. Blank means custom quote / unavailable for online checkout. Prices are stored in paise.</p></div>
        {error && <div className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
        {notice && <div className="mb-4 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-200">{notice}</div>}
        {loading ? <p className="text-sm text-slate-500">Loading plan settings…</p> : <div className="grid gap-4 md:grid-cols-3">
          {plans.map((plan) => <section key={plan.code} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
            <div className="flex items-center justify-between"><h3 className="font-semibold">{plan.name}</h3><span className="rounded-full bg-slate-800 px-2 py-1 text-[9px] uppercase tracking-wide text-slate-400">{plan.code}</span></div>
            <p className="mt-2 min-h-10 text-xs leading-5 text-slate-400">{plan.description}</p>
            <div className="mt-3 text-[11px] text-slate-300">{plan.limits.endpoints ?? "Custom"} endpoints · {plan.limits.users ?? "custom"} users</div>
            <label className="mt-4 block text-[10px] uppercase tracking-wider text-slate-500">Monthly price · ₹
              <input inputMode="decimal" value={drafts[plan.code]?.monthly ?? ""} onChange={(e) => setDrafts((d) => ({ ...d, [plan.code]: { ...d[plan.code], monthly: e.target.value } }))} placeholder="Custom" className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white outline-none focus:border-cyan-500" />
            </label>
            <label className="mt-3 block text-[10px] uppercase tracking-wider text-slate-500">Yearly price · ₹
              <input inputMode="decimal" value={drafts[plan.code]?.yearly ?? ""} onChange={(e) => setDrafts((d) => ({ ...d, [plan.code]: { ...d[plan.code], yearly: e.target.value } }))} placeholder="Custom" className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white outline-none focus:border-cyan-500" />
            </label>
            <button disabled={saving === plan.code} onClick={() => save(plan)} className="mt-4 w-full rounded-lg bg-cyan-400 px-3 py-2 text-xs font-bold text-slate-950 disabled:opacity-50">{saving === plan.code ? "Saving…" : "Save prices"}</button>
          </section>)}
        </div>}
      </section>

      <section className="mt-10">
        <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
          <div><h2 className="text-lg font-semibold">Registered companies</h2><p className="mt-1 text-xs text-slate-400">Read-only billing and workspace overview · {companies.length} company{companies.length === 1 ? "" : "ies"}</p></div>
          <button onClick={loadCompanies} disabled={companiesLoading} className="rounded-lg border border-slate-700 px-3 py-2 text-xs font-semibold text-slate-200 disabled:opacity-50">{companiesLoading ? "Refreshing…" : "Refresh companies"}</button>
        </div>
        {companyError && <div className="mb-3 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-200">{companyError}</div>}
        <div className="overflow-x-auto rounded-xl border border-slate-800">
          <table className="min-w-[950px] w-full text-left text-xs">
            <thead className="bg-slate-900 text-[10px] uppercase tracking-wider text-slate-400">
              <tr><th className="px-4 py-3">Company / billing email</th><th className="px-4 py-3">Owner</th><th className="px-4 py-3">Plan</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Registered</th><th className="px-4 py-3">Paid through</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-800 bg-slate-950/70">
              {companiesLoading ? <tr><td colSpan={6} className="px-4 py-8 text-center text-slate-500">Loading companies…</td></tr>
                : companies.length === 0 ? <tr><td colSpan={6} className="px-4 py-8 text-center text-slate-500">No registered companies in this database.</td></tr>
                  : companies.map((company) => {
                    const active = company.status === "active" && company.subscriptionStatus === "active";
                    const statusStyle = active
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
                      : company.status === "pending_payment"
                        ? "border-amber-500/30 bg-amber-500/10 text-amber-200"
                        : "border-slate-700 bg-slate-800/70 text-slate-300";
                    return <tr key={company.id} className="align-top hover:bg-slate-900/50">
                      <td className="px-4 py-3"><div className="font-semibold text-white">{company.name}</div><div className="mt-1 text-slate-400">{company.billingEmail}</div><div className="mt-1 text-[10px] text-slate-600">{company.slug}</div></td>
                      <td className="px-4 py-3"><div className="text-slate-200">{company.ownerName || "—"}</div><div className="mt-1 text-slate-500">{company.ownerEmail || "—"}</div></td>
                      <td className="px-4 py-3"><div className="text-slate-200">{company.planName || "No plan"}{company.planCode ? ` · ${company.planCode}` : ""}</div><div className="mt-1 capitalize text-slate-500">{company.billingCycle || "—"}</div>{company.pendingAmountPaise != null && <div className="mt-1 text-slate-500">Pending: ₹{(company.pendingAmountPaise / 100).toFixed(2)}</div>}</td>
                      <td className="px-4 py-3"><span className={`inline-flex rounded-full border px-2 py-1 capitalize ${statusStyle}`}>{statusLabel(company.status)}</span>{company.subscriptionStatus && company.subscriptionStatus !== company.status && <div className="mt-1 capitalize text-slate-500">Billing: {statusLabel(company.subscriptionStatus)}</div>}</td>
                      <td className="px-4 py-3 text-slate-300">{dateLabel(company.registeredAt)}</td>
                      <td className="px-4 py-3 text-slate-300">{dateLabel(company.paidThrough)}</td>
                    </tr>;
                  })}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  </div>;
}
