import { useCallback, useEffect, useState } from "react";
import axios from "axios";
import { getToken } from "../utils/api";

const base = String(import.meta.env.VITE_VIGIL_API_URL || "").trim().replace(/\/$/, "");
const client = base ? axios.create({ baseURL: `${base}/api/v1`, timeout: 12000 }) : null;
const auth = () => ({ Authorization: `Bearer ${getToken() || ""}` });
type Item = { id: string; name: string; [key: string]: any };
type ResourceKind = "sites" | "cameras" | "zones" | "schedules" | "rules";
const labelFor: Record<ResourceKind, string> = { sites: "Site", cameras: "Camera", zones: "Zone", schedules: "Schedule", rules: "Rule" };
const editableFields: Record<ResourceKind, string[]> = {
  sites: ["name", "timezone_name"],
  cameras: ["name", "transport", "inference_fps", "enabled"],
  zones: ["name", "polygon", "sensitivity", "enabled"],
  schedules: ["name", "windows"],
  rules: ["schedule_id", "name", "classes", "mode", "dwell_seconds", "cooldown_seconds", "minimum_confidence", "enabled"],
};
const collectionPath = (kind: ResourceKind) => `/${kind}`;

export default function VigilConfiguration({ onSaved }: { onSaved: () => void }) {
  const [sites, setSites] = useState<Item[]>([]);
  const [cameras, setCameras] = useState<Item[]>([]);
  const [zones, setZones] = useState<Item[]>([]);
  const [schedules, setSchedules] = useState<Item[]>([]);
  const [rules, setRules] = useState<Item[]>([]);
  const [expanded, setExpanded] = useState(false);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [editing, setEditing] = useState<{ kind: ResourceKind; item: Item } | null>(null);
  const [editJson, setEditJson] = useState("");
  const [streamUpdate, setStreamUpdate] = useState({ main: "", sub: "" });
  const role = (() => {
    try {
      const token = getToken();
      if (!token) return "";
      return String(JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))).role || "").toLowerCase();
    } catch { return ""; }
  })();
  const canWrite = role === "admin" || role === "analyst";
  const [siteName, setSiteName] = useState("");
  const [timezone, setTimezone] = useState("Asia/Kolkata");
  const [camera, setCamera] = useState({ site_id: "", name: "", main_stream_url: "", inference_fps: 5 });
  const [zone, setZone] = useState({ camera_id: "", name: "", polygon: "[[0.1,0.1],[0.9,0.1],[0.9,0.9],[0.1,0.9]]" });
  const [schedule, setSchedule] = useState({ site_id: "", name: "", timezone_name: "Asia/Kolkata", windows: "[{\"day\":\"mon\",\"start\":\"09:00\",\"end\":\"17:00\"}]" });
  const [rule, setRule] = useState({ zone_id: "", name: "", mode: "always_restricted", schedule_id: "", dwell_seconds: 1.5, cooldown_seconds: 60, minimum_confidence: 0.5 });

  const refresh = useCallback(async () => {
    if (!client) return;
    try {
      const headers = { Authorization: auth().Authorization };
      const [siteData, cameraData, zoneData, scheduleData, ruleData] = await Promise.all([
        client.get<Item[]>("/sites", { headers }), client.get<Item[]>("/cameras", { headers }),
        client.get<Item[]>("/zones", { headers }), client.get<Item[]>("/schedules", { headers }),
        client.get<Item[]>("/rules", { headers }),
      ]);
      setSites(siteData.data); setCameras(cameraData.data); setZones(zoneData.data); setSchedules(scheduleData.data); setRules(ruleData.data);
      setCamera((current) => ({ ...current, site_id: current.site_id || siteData.data[0]?.id || "" }));
      setZone((current) => ({ ...current, camera_id: current.camera_id || cameraData.data[0]?.id || "" }));
      setSchedule((current) => ({ ...current, site_id: current.site_id || siteData.data[0]?.id || "", timezone_name: siteData.data[0]?.timezone_name || current.timezone_name }));
      setRule((current) => ({ ...current, zone_id: current.zone_id || zoneData.data[0]?.id || "", schedule_id: current.schedule_id || scheduleData.data[0]?.id || "" }));
    } catch { setError("Could not load VIGIL configuration."); }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);

  const submit = async (path: string, payload: Record<string, unknown>, onSuccess: () => void) => {
    if (!client || !canWrite) return;
    setSaving(true); setError("");
    try {
      await client.post(path, payload, { headers: auth() });
      onSuccess();
      await refresh();
      onSaved();
    } catch (failure: any) {
      const detail = failure?.response?.data?.detail;
      setError(typeof detail === "string" ? detail : "Configuration was rejected. Check required fields and permissions.");
    } finally { setSaving(false); }
  };

  const resources: Record<ResourceKind, Item[]> = { sites, cameras, zones, schedules, rules };
  const startEdit = (kind: ResourceKind, item: Item) => {
    setEditing({ kind, item });
    setStreamUpdate({ main: "", sub: "" });
    const patch = Object.fromEntries(editableFields[kind].filter((field) => field in item).map((field) => [field, item[field]]));
    setEditJson(JSON.stringify(patch, null, 2));
    setError("");
  };
  const saveEdit = async () => {
    if (!client || !editing || !canWrite) return;
    let patch: Record<string, unknown>;
    try {
      const parsed = JSON.parse(editJson);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error();
      patch = Object.fromEntries(Object.entries(parsed).filter(([key]) => editableFields[editing.kind].includes(key)));
      if (editing.kind === "cameras") {
        if (streamUpdate.main.trim()) patch.main_stream_url = streamUpdate.main.trim();
        if (streamUpdate.sub.trim()) patch.sub_stream_url = streamUpdate.sub.trim();
      }
    } catch { setError("Edit data must be a JSON object containing valid editable fields."); return; }
    setSaving(true); setError("");
    try {
      await client.patch(`${collectionPath(editing.kind)}/${encodeURIComponent(editing.item.id)}`, patch, { headers: auth() });
      setEditing(null); setEditJson(""); setStreamUpdate({ main: "", sub: "" }); await refresh(); onSaved();
    } catch (failure: any) {
      const detail = failure?.response?.data?.detail;
      setError(typeof detail === "string" ? detail : "Update was rejected. Check dependencies and fields.");
    } finally { setSaving(false); }
  };
  const deleteResource = async (kind: ResourceKind, item: Item) => {
    if (!client || !canWrite) return;
    if (!window.confirm(`Delete ${labelFor[kind].toLowerCase()} “${item.name}”? This cannot be undone.`)) return;
    setSaving(true); setError("");
    try {
      await client.delete(`${collectionPath(kind)}/${encodeURIComponent(item.id)}`, { headers: auth() });
      if (editing?.item.id === item.id) setEditing(null);
      await refresh(); onSaved();
    } catch (failure: any) {
      const detail = failure?.response?.data?.detail;
      setError(typeof detail === "string" ? detail : "Delete was rejected. Remove dependent resources first.");
    } finally { setSaving(false); }
  };

  if (!client) return null;
  return <div className="mt-4 rounded-xl border border-slate-800 bg-slate-900/30">
    <button type="button" onClick={() => setExpanded((value) => !value)} className="flex w-full items-center justify-between px-3 py-3 text-left">
      <span><span className="text-xs font-semibold uppercase tracking-wider text-slate-300">VIGIL configuration</span><span className="ml-2 text-[10px] text-slate-500">Sites · cameras · zones · schedules · rules</span></span>
      <span className="text-slate-500">{expanded ? "−" : "+"}</span>
    </button>
    {expanded && <div className="border-t border-slate-800 p-3">
      {!canWrite && <p className="mb-3 text-xs text-slate-500">Your role is read-only. Ask a workspace admin or analyst to change monitoring configuration.</p>}
      {error && <p role="alert" className="mb-3 rounded-lg border border-amber-800 bg-amber-950/30 p-2 text-xs text-amber-200">{error}</p>}
      <div className="grid gap-3 lg:grid-cols-2">
        <form onSubmit={(e) => { e.preventDefault(); void submit("/sites", { name: siteName, timezone_name: timezone }, () => setSiteName("")); }} className="rounded-lg border border-slate-800 p-3">
          <h4 className="mb-2 text-xs font-semibold">Add site</h4><div className="grid gap-2 sm:grid-cols-2">
            <input required minLength={2} maxLength={160} value={siteName} onChange={(e) => setSiteName(e.target.value)} placeholder="Site name" className="field" disabled={!canWrite || saving} />
            <input required value={timezone} onChange={(e) => setTimezone(e.target.value)} placeholder="IANA timezone" className="field" disabled={!canWrite || saving} />
          </div><button disabled={!canWrite || saving} className="action">Create site</button>
        </form>
        <form onSubmit={(e) => { e.preventDefault(); void submit("/cameras", camera, () => setCamera((value) => ({ ...value, name: "", main_stream_url: "" }))); }} className="rounded-lg border border-slate-800 p-3">
          <h4 className="mb-2 text-xs font-semibold">Add camera securely</h4><div className="grid gap-2 sm:grid-cols-2">
            <select required value={camera.site_id} onChange={(e) => setCamera({ ...camera, site_id: e.target.value })} className="field" disabled={!canWrite || saving}><option value="">Choose site</option>{sites.map((site) => <option key={site.id} value={site.id}>{site.name}</option>)}</select>
            <input required value={camera.name} onChange={(e) => setCamera({ ...camera, name: e.target.value })} placeholder="Camera name" className="field" disabled={!canWrite || saving} />
            <input required type="password" autoComplete="new-password" value={camera.main_stream_url} onChange={(e) => setCamera({ ...camera, main_stream_url: e.target.value })} placeholder="RTSP(S) URL · sent only to VIGIL" className="field sm:col-span-2" disabled={!canWrite || saving} />
            <select value={camera.inference_fps} onChange={(e) => setCamera({ ...camera, inference_fps: Number(e.target.value) })} className="field" disabled={!canWrite || saving}>{[1, 2, 3, 5, 8, 10].map((fps) => <option key={fps} value={fps}>{fps} inference fps</option>)}</select>
          </div><p className="mt-2 text-[10px] text-slate-500">Stream credentials are encrypted by VIGIL and not returned. Use a trusted HTTPS or same-origin proxy.</p><button disabled={!canWrite || saving || !camera.site_id} className="action">Add camera</button>
        </form>
        <form onSubmit={(e) => { e.preventDefault(); let polygon: unknown; try { polygon = JSON.parse(zone.polygon); } catch { setError("Zone polygon must be valid JSON coordinates."); return; } void submit("/zones", { camera_id: zone.camera_id, name: zone.name, polygon }, () => setZone((value) => ({ ...value, name: "" }))); }} className="rounded-lg border border-slate-800 p-3">
          <h4 className="mb-2 text-xs font-semibold">Create normalized polygon zone</h4><div className="grid gap-2">
            <select required value={zone.camera_id} onChange={(e) => setZone({ ...zone, camera_id: e.target.value })} className="field" disabled={!canWrite || saving}><option value="">Choose camera</option>{cameras.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select>
            <input required value={zone.name} onChange={(e) => setZone({ ...zone, name: e.target.value })} placeholder="Zone name" className="field" disabled={!canWrite || saving} />
            <textarea required value={zone.polygon} onChange={(e) => setZone({ ...zone, polygon: e.target.value })} aria-label="Normalized polygon points" className="field min-h-16 font-mono text-[10px]" disabled={!canWrite || saving} />
          </div><button disabled={!canWrite || saving || !zone.camera_id} className="action">Save zone</button>
        </form>
        <form onSubmit={(e) => { e.preventDefault(); let windows: unknown; try { windows = JSON.parse(schedule.windows); } catch { setError("Schedule windows must be valid JSON."); return; } void submit("/schedules", { site_id: schedule.site_id, name: schedule.name, timezone_name: schedule.timezone_name, windows }, () => setSchedule((value) => ({ ...value, name: "" }))); }} className="rounded-lg border border-slate-800 p-3">
          <h4 className="mb-2 text-xs font-semibold">Add weekly schedule</h4><div className="grid gap-2">
            <select required value={schedule.site_id} onChange={(e) => { const site = sites.find((item) => item.id === e.target.value); setSchedule({ ...schedule, site_id: e.target.value, timezone_name: site?.timezone_name || schedule.timezone_name }); }} className="field" disabled={!canWrite || saving}><option value="">Choose site</option>{sites.map((site) => <option key={site.id} value={site.id}>{site.name} · {site.timezone_name}</option>)}</select>
            <input required value={schedule.name} onChange={(e) => setSchedule({ ...schedule, name: e.target.value })} placeholder="Schedule name" className="field" disabled={!canWrite || saving} />
            <textarea required value={schedule.windows} onChange={(e) => setSchedule({ ...schedule, windows: e.target.value })} aria-label="Weekly schedule windows JSON" className="field min-h-16 font-mono text-[10px]" disabled={!canWrite || saving} />
          </div><button disabled={!canWrite || saving || !schedule.site_id} className="action">Save schedule</button>
        </form>
        <form onSubmit={(e) => { e.preventDefault(); const payload: Record<string, unknown> = { zone_id: rule.zone_id, name: rule.name, mode: rule.mode, dwell_seconds: Number(rule.dwell_seconds), cooldown_seconds: Number(rule.cooldown_seconds), minimum_confidence: Number(rule.minimum_confidence), classes: ["person"] }; if (rule.mode === "restricted_outside_hours") payload.schedule_id = rule.schedule_id; void submit("/rules", payload, () => setRule((value) => ({ ...value, name: "" }))); }} className="rounded-lg border border-slate-800 p-3 lg:col-span-2">
          <h4 className="mb-2 text-xs font-semibold">Create restricted-zone rule</h4><div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <select required value={rule.zone_id} onChange={(e) => setRule({ ...rule, zone_id: e.target.value })} className="field" disabled={!canWrite || saving}><option value="">Choose zone</option>{zones.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select>
            <input required value={rule.name} onChange={(e) => setRule({ ...rule, name: e.target.value })} placeholder="Rule name" className="field" disabled={!canWrite || saving} />
            <select value={rule.mode} onChange={(e) => setRule({ ...rule, mode: e.target.value })} className="field" disabled={!canWrite || saving}><option value="always_restricted">Always restricted</option><option value="restricted_outside_hours">Restricted outside schedule</option></select>
            <select required={rule.mode === "restricted_outside_hours"} value={rule.schedule_id} onChange={(e) => setRule({ ...rule, schedule_id: e.target.value })} className="field" disabled={!canWrite || saving || rule.mode !== "restricted_outside_hours"}><option value="">Choose schedule</option>{schedules.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select>
            <label className="text-[10px] text-slate-500">Dwell sec<input type="number" min="0" max="3600" step="0.1" value={rule.dwell_seconds} onChange={(e) => setRule({ ...rule, dwell_seconds: Number(e.target.value) })} className="field mt-1 w-full" disabled={!canWrite || saving} /></label>
            <label className="text-[10px] text-slate-500">Cooldown sec<input type="number" min="0" max="86400" value={rule.cooldown_seconds} onChange={(e) => setRule({ ...rule, cooldown_seconds: Number(e.target.value) })} className="field mt-1 w-full" disabled={!canWrite || saving} /></label>
            <label className="text-[10px] text-slate-500">Minimum confidence<input type="number" min="0" max="1" step="0.01" value={rule.minimum_confidence} onChange={(e) => setRule({ ...rule, minimum_confidence: Number(e.target.value) })} className="field mt-1 w-full" disabled={!canWrite || saving} /></label>
          </div><p className="mt-2 text-[10px] text-slate-500">Phase 1 classes: person. Vehicle classes are supported by API and will be exposed after detector/model review.</p><button disabled={!canWrite || saving || !rule.zone_id || (rule.mode === "restricted_outside_hours" && !rule.schedule_id)} className="action">Save rule</button>
        </form>
      </div>
      <details className="mt-4 rounded-lg border border-slate-800 p-3">
        <summary className="cursor-pointer text-xs font-semibold">Manage existing configuration · edit/delete</summary>
        <div className="mt-3 grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {(Object.keys(resources) as ResourceKind[]).map((kind) => <div key={kind} className="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
            <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">{labelFor[kind]}s ({resources[kind].length})</h4>
            <div className="max-h-48 space-y-2 overflow-auto">
              {resources[kind].length === 0 && <p className="text-[10px] text-slate-600">None configured.</p>}
              {resources[kind].map((item) => <div key={item.id} className="flex items-center justify-between gap-2 rounded border border-slate-800 px-2 py-1.5">
                <div className="min-w-0"><p className="truncate text-[10px] font-medium">{item.name || item.id}</p><p className="truncate text-[9px] text-slate-600">{kind === "cameras" ? `${item.status} · ${item.inference_fps} fps` : `${item.id.slice(0, 12)} · ${item.enabled === false ? "disabled" : "enabled"}`}</p></div>
                <div className="flex shrink-0 gap-1"><button type="button" onClick={() => startEdit(kind, item)} disabled={!canWrite || saving} className="rounded border border-slate-700 px-2 py-1 text-[9px] disabled:opacity-40">Edit</button><button type="button" onClick={() => void deleteResource(kind, item)} disabled={!canWrite || saving} className="rounded border border-red-900/70 px-2 py-1 text-[9px] text-red-300 disabled:opacity-40">Delete</button></div>
              </div>)}
            </div>
          </div>)}
        </div>
        {editing && <div className="mt-3 rounded-lg border border-cyan-900/70 bg-slate-950/60 p-3">
          <div className="flex items-center justify-between gap-2"><p className="text-xs font-semibold">Edit {labelFor[editing.kind].toLowerCase()}: {editing.item.name}</p><button type="button" onClick={() => { setEditing(null); setEditJson(""); setStreamUpdate({ main: "", sub: "" }); }} className="text-xs text-slate-400">Close</button></div>
          <p className="mt-1 text-[10px] text-slate-500">Only editable fields are accepted. Camera stream URLs are never returned; leave these blank to keep existing encrypted credentials unchanged.</p>
          {editing.kind === "cameras" && <div className="mt-2 grid gap-2 sm:grid-cols-2"><input type="password" autoComplete="new-password" value={streamUpdate.main} onChange={(e) => setStreamUpdate((value) => ({ ...value, main: e.target.value }))} placeholder="Replace main RTSP/RTSPS URL (optional)" aria-label="Replacement main camera stream URL" className="field" disabled={!canWrite || saving} /><input type="password" autoComplete="new-password" value={streamUpdate.sub} onChange={(e) => setStreamUpdate((value) => ({ ...value, sub: e.target.value }))} placeholder="Replace sub RTSP/RTSPS URL (optional)" aria-label="Replacement sub camera stream URL" className="field" disabled={!canWrite || saving} /></div>}
          <textarea value={editJson} onChange={(e) => setEditJson(e.target.value)} aria-label="Editable configuration JSON" className="field mt-2 min-h-36 w-full font-mono text-[10px]" disabled={!canWrite || saving} />
          <button type="button" onClick={() => void saveEdit()} disabled={!canWrite || saving} className="action">{saving ? "Saving…" : "Save changes"}</button>
        </div>}
      </details>
      <p className="mt-3 text-[10px] text-slate-500">Changes are tenant-scoped, entitlement-checked, and audited. Detector workers remain disabled until explicitly enabled by operations.</p>
    </div>}
    <style>{`.field{border:1px solid rgb(51 65 85);border-radius:.5rem;background:rgb(2 6 23);padding:.5rem .65rem;font-size:.7rem;color:rgb(226 232 240);min-width:0}.action{margin-top:.6rem;border-radius:.5rem;background:rgb(8 145 178);padding:.45rem .7rem;font-size:.65rem;font-weight:600;color:white}.action:disabled{opacity:.4}`}</style>
  </div>;
}
