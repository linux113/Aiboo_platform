import { useCallback, useEffect, useMemo, useState } from "react";
import axios from "axios";
import { getToken } from "../utils/api";
import VigilConfiguration from "./VigilConfiguration";
import VigilLivePlayer from "./VigilLivePlayer";

const configuredBase = String(import.meta.env.VITE_VIGIL_API_URL || "").trim().replace(/\/$/, "");
const api = configuredBase ? axios.create({ baseURL: `${configuredBase}/api/v1`, timeout: 12000 }) : null;

type Camera = {
  id: string; name: string; site_id: string; enabled: boolean; status: string;
  last_frame_at?: string | null; effective_fps?: number | null; stream_width?: number | null; stream_height?: number | null;
};
type Event = {
  event_id: string; event_type: string; severity: string; occurred_at: string;
  site_id: string; camera_id: string; zone_id: string; acknowledged: boolean;
  classification?: string | null; operator_note?: string | null;
  evidence?: { snapshot: boolean; clip: boolean };
  payload?: { reason?: string; object?: { class?: string; confidence?: number } };
};
type Incident = {
  id: string; site_id: string; camera_id: string; zone_id?: string | null; status: string;
  classification?: string | null; first_event_at: string; last_event_at: string; note?: string | null;
};
type Site = { id: string; name: string; timezone_name: string; enabled: boolean };
type DeadLetter = { event_id: string; camera_id: string; zone_id: string; delivery_attempts: number; last_delivery_error?: string | null };
type AuditEntry = { id: string; actor_id: string; action: string; resource_type: string; created_at: string; details?: Record<string, unknown> };

type Dashboard = { cameras: Camera[]; events: Event[]; incidents: Incident[]; sites: Site[]; audit: AuditEntry[]; deadLetters: DeadLetter[] };
const empty: Dashboard = { cameras: [], events: [], incidents: [], sites: [], audit: [], deadLetters: [] };

function bearer(): string | undefined {
  const token = getToken();
  return token && token !== "undefined" ? `Bearer ${token}` : undefined;
}

function roleFromToken(): string {
  try {
    const token = getToken();
    if (!token) return "";
    const payload = JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
    return String(payload.role || "").toLowerCase();
  } catch { return ""; }
}

function timeLabel(value?: string | null): string {
  if (!value) return "Never";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Unknown" : date.toLocaleString();
}

export default function VigilOperator() {
  const [data, setData] = useState<Dashboard>(empty);
  const [selected, setSelected] = useState<string>("");
  const [mediaUrl, setMediaUrl] = useState<string>("");
  const [mediaKind, setMediaKind] = useState<"snapshot" | "clip" | "">("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [busyDelivery, setBusyDelivery] = useState("");
  const role = roleFromToken();
  const readOnly = !["admin", "analyst"].includes(role);
  const activeEvent = useMemo(() => data.events.find((event) => event.event_id === selected) || null, [data.events, selected]);

  useEffect(() => () => { if (mediaUrl) URL.revokeObjectURL(mediaUrl); }, [mediaUrl]);

  const load = useCallback(async () => {
    if (!api || !bearer()) return;
    try {
      const headers = { Authorization: bearer()! };
      const [cameras, events, incidents, sites, audit, deadLetters] = await Promise.all([
        api.get<Camera[]>("/cameras", { headers }), api.get<Event[]>("/events?limit=100", { headers }),
        api.get<Incident[]>("/incidents?limit=100", { headers }), api.get<Site[]>("/sites", { headers }),
        roleFromToken() === "admin" ? api.get<AuditEntry[]>("/audit?limit=20", { headers }) : Promise.resolve({ data: [] as AuditEntry[] }),
        api.get<DeadLetter[]>("/deliveries/dead-letter?limit=100", { headers }),
      ]);
      setData({ cameras: cameras.data, events: events.data, incidents: incidents.data, sites: sites.data, audit: audit.data, deadLetters: deadLetters.data });
      setError("");
      setSelected((current) => current || events.data[0]?.event_id || "");
    } catch (failure: any) {
      setError(failure?.response?.status === 401 ? "Your AiBoO session expired. Sign in again." : "VIGIL service is unavailable or your session lacks access.");
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), 15000);
    return () => window.clearInterval(timer);
  }, [load]);

  useEffect(() => {
    let objectUrl = "";
    setMediaUrl("");
    setMediaKind("");
    if (!api || !activeEvent) return;
    const controller = new AbortController();
    const getEvidence = async (kind: "snapshot" | "clip") => {
      try {
        const response = await api!.get(`/events/${encodeURIComponent(activeEvent.event_id)}/evidence/${kind}`, {
          headers: { Authorization: bearer()! }, responseType: "blob", signal: controller.signal,
        });
        objectUrl = URL.createObjectURL(response.data);
        setMediaUrl(objectUrl);
        setMediaKind(kind);
      } catch { /* evidence is optional and may have expired */ }
    };
    if (activeEvent.evidence?.snapshot) void getEvidence("snapshot");
    else if (activeEvent.evidence?.clip) void getEvidence("clip");
    return () => { controller.abort(); if (objectUrl) URL.revokeObjectURL(objectUrl); };
  }, [activeEvent]);

  const updateEvent = async (eventId: string, patch: Record<string, unknown>) => {
    if (!api || readOnly) return;
    setBusy(true);
    try {
      await api.patch(`/events/${encodeURIComponent(eventId)}`, patch, { headers: { Authorization: bearer()! } });
      await load();
    } catch { setError("Could not save event disposition."); }
    finally { setBusy(false); }
  };

  const replayDelivery = async (eventId: string) => {
    if (!api || readOnly) return;
    setBusyDelivery(eventId);
    try {
      await api.post(`/deliveries/${encodeURIComponent(eventId)}/replay`, {}, { headers: { Authorization: bearer()! } });
      await load();
    } catch { setError("Could not replay the event. Check subscription access and delivery configuration."); }
    finally { setBusyDelivery(""); }
  };

  const updateIncident = async (incidentId: string, status: string) => {
    if (!api || readOnly) return;
    setBusy(true);
    try {
      await api.patch(`/incidents/${encodeURIComponent(incidentId)}`, { status }, { headers: { Authorization: bearer()! } });
      await load();
    } catch { setError("Could not update the incident."); }
    finally { setBusy(false); }
  };

  if (!configuredBase) return null;
  const online = data.cameras.filter((camera) => camera.status === "online").length;
  const openIncidents = data.incidents.filter((incident) => incident.status !== "closed").length;

  return (
    <section className="mb-4 rounded-2xl border border-cyan-900/60 bg-slate-950/90 p-4 text-slate-100 shadow-xl">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-[0.24em] text-cyan-400">VIGIL · Restricted-Zone Intelligence</p>
          <h2 className="mt-1 text-lg font-semibold">Camera operations & incident review</h2>
          <p className="mt-1 text-xs text-slate-400">Identity-free object events · per-camera temporary tracking · no cross-camera association</p>
        </div>
        <button onClick={() => void load()} className="rounded-lg border border-slate-700 px-3 py-2 text-xs hover:border-cyan-500" disabled={busy}>Refresh</button>
      </div>
      {error && <div role="alert" className="mt-3 rounded-lg border border-amber-700/60 bg-amber-950/30 p-2 text-xs text-amber-200">{error}</div>}
      <div className="mt-4 grid grid-cols-2 gap-2 md:grid-cols-4">
        <Metric label="Cameras online" value={`${online} / ${data.cameras.length}`} />
        <Metric label="Enabled sites" value={data.sites.filter((site) => site.enabled).length} />
        <Metric label="Open incidents" value={openIncidents} />
        <Metric label="Events in view" value={data.events.length} />
      </div>
      <VigilConfiguration onSaved={load} />

      <div className="mt-4 grid gap-4 xl:grid-cols-[1.1fr_1.4fr]">
        <div className="min-w-0">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Camera health</h3>
          <div className="max-h-56 overflow-auto rounded-xl border border-slate-800">
            {data.cameras.length === 0 && <p className="p-3 text-xs text-slate-500">No VIGIL cameras configured.</p>}
            {data.cameras.map((camera) => <div key={camera.id} className="flex items-center justify-between gap-3 border-b border-slate-800/70 px-3 py-2 last:border-0">
              <div className="min-w-0"><p className="truncate text-xs font-medium">{camera.name}</p><p className="text-[10px] text-slate-500">Site {camera.site_id.slice(0, 8)} · {camera.stream_width || "—"}×{camera.stream_height || "—"} · {camera.effective_fps?.toFixed(1) || "—"} fps</p></div>
              <span className={`shrink-0 rounded-full px-2 py-1 text-[10px] ${camera.status === "online" ? "bg-emerald-950 text-emerald-300" : camera.status === "error" ? "bg-red-950 text-red-300" : "bg-slate-800 text-slate-400"}`}>{camera.status}</span>
            </div>)}
          </div>
          <VigilLivePlayer cameras={data.cameras} />
          <h3 className="mb-2 mt-4 text-xs font-semibold uppercase tracking-wider text-slate-400">Incident timeline</h3>
          <div className="max-h-56 space-y-2 overflow-auto">
            {data.incidents.length === 0 && <p className="rounded-xl border border-slate-800 p-3 text-xs text-slate-500">No grouped incidents.</p>}
            {data.incidents.map((incident) => <div key={incident.id} className="rounded-xl border border-slate-800 bg-slate-900/40 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2"><span className="text-xs font-medium">Zone {incident.zone_id?.slice(0, 8) || "—"} · camera {incident.camera_id.slice(0, 8)}</span>
                <select aria-label="Incident status" value={incident.status} disabled={readOnly || busy} onChange={(event) => void updateIncident(incident.id, event.target.value)} className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[10px]">
                  {["open", "investigating", "closed"].map((status) => <option key={status} value={status}>{status}</option>)}
                </select>
              </div><p className="mt-1 text-[10px] text-slate-500">First {timeLabel(incident.first_event_at)} · Last {timeLabel(incident.last_event_at)}</p>
            </div>)}
          </div>
          {data.deadLetters.length > 0 && <><h3 className="mb-2 mt-4 text-xs font-semibold uppercase tracking-wider text-amber-300">AiBoO delivery dead letters</h3><div className="max-h-48 space-y-2 overflow-auto">
            {data.deadLetters.map((item) => <div key={item.event_id} className="rounded-xl border border-amber-900/60 bg-amber-950/20 p-3"><div className="flex items-center justify-between gap-2"><span className="text-[11px]">Event {item.event_id.slice(0, 12)} · {item.delivery_attempts} attempts</span><span className="text-[10px] text-amber-300">{item.last_delivery_error || "Delivery failed"}</span></div><p className="mt-1 text-[10px] text-slate-500">Camera {item.camera_id.slice(0, 10)} · zone {item.zone_id.slice(0, 10)}</p><button onClick={() => void replayDelivery(item.event_id)} disabled={readOnly || busyDelivery === item.event_id} className="mt-2 rounded bg-amber-800/60 px-2 py-1 text-[10px] disabled:opacity-40">{busyDelivery === item.event_id ? "Replaying…" : "Replay delivery"}</button></div>)}
          </div></>}
          {roleFromToken() === "admin" && <><h3 className="mb-2 mt-4 text-xs font-semibold uppercase tracking-wider text-slate-400">Recent audit trail</h3><div className="max-h-40 overflow-auto rounded-xl border border-slate-800">
            {data.audit.length === 0 && <p className="p-3 text-xs text-slate-500">No audit entries.</p>}
            {data.audit.map((entry) => <div key={entry.id} className="border-b border-slate-800/70 px-3 py-2 last:border-0"><p className="text-[11px] font-medium">{entry.action} · {entry.resource_type}</p><p className="text-[10px] text-slate-500">{timeLabel(entry.created_at)} · actor {entry.actor_id.slice(0, 8)}</p></div>)}
          </div></>}
        </div>

        <div className="min-w-0">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Restricted-zone events</h3>
          <div className="max-h-[29rem] space-y-2 overflow-auto pr-1">
            {data.events.length === 0 && <p className="rounded-xl border border-slate-800 p-4 text-xs text-slate-500">Events will appear here when an enabled worker detects a qualifying zone entry.</p>}
            {data.events.map((event) => <article key={event.event_id} className={`rounded-xl border p-3 ${selected === event.event_id ? "border-cyan-700 bg-cyan-950/20" : "border-slate-800 bg-slate-900/30"}`}>
              <button onClick={() => setSelected(event.event_id)} className="w-full text-left">
                <div className="flex flex-wrap items-center justify-between gap-2"><span className="text-xs font-semibold">{event.payload?.object?.class || "Object"} entered restricted zone</span><time className="text-[10px] text-slate-500">{timeLabel(event.occurred_at)}</time></div>
                <p className="mt-1 text-[11px] text-slate-400">Camera {event.camera_id.slice(0, 12)} · zone {event.zone_id.slice(0, 12)} · confidence {Math.round((event.payload?.object?.confidence || 0) * 100)}%</p>
                <p className="mt-1 text-[11px] text-slate-400">{event.payload?.reason || "Restricted-zone entry"}</p>
              </button>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <span className={`rounded px-2 py-1 text-[10px] ${event.acknowledged ? "bg-emerald-950 text-emerald-300" : "bg-amber-950 text-amber-300"}`}>{event.acknowledged ? "Acknowledged" : "Needs review"}</span>
                {event.evidence?.snapshot && <button onClick={() => setSelected(event.event_id)} className="rounded border border-slate-700 px-2 py-1 text-[10px]">Snapshot</button>}
                {event.evidence?.clip && <EvidenceButton eventId={event.event_id} kind="clip" onReady={(url) => { setSelected(event.event_id); setMediaUrl(url); setMediaKind("clip"); }} />}
                <select aria-label="Event classification" value={event.classification || ""} disabled={readOnly || busy} onChange={(e) => void updateEvent(event.event_id, { classification: e.target.value || null })} className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[10px]">
                  <option value="">Unclassified</option><option value="genuine">Genuine</option><option value="false_positive">False positive</option><option value="needs_investigation">Investigate</option>
                </select>
                {!event.acknowledged && <button onClick={() => void updateEvent(event.event_id, { acknowledged: true })} disabled={readOnly || busy} className="rounded bg-cyan-900/70 px-2 py-1 text-[10px] disabled:opacity-40">Acknowledge</button>}
              </div>
            </article>)}
          </div>
          {activeEvent && (mediaUrl || activeEvent.evidence?.snapshot || activeEvent.evidence?.clip) && <div className="mt-3 rounded-xl border border-slate-800 bg-black/40 p-3">
            <p className="mb-2 text-[10px] uppercase tracking-wider text-slate-500">Encrypted evidence · authorized access · retention applies</p>
            {mediaUrl && mediaKind === "snapshot" && <img src={mediaUrl} alt="Restricted-zone event snapshot" className="max-h-72 w-full rounded-lg object-contain" />}
            {mediaUrl && mediaKind === "clip" && <video src={mediaUrl} controls className="max-h-72 w-full rounded-lg" />}
            {!mediaUrl && <div className="flex gap-2">{activeEvent.evidence?.snapshot && <EvidenceButton eventId={activeEvent.event_id} kind="snapshot" onReady={(url) => { setMediaUrl(url); setMediaKind("snapshot"); }} />}{activeEvent.evidence?.clip && <EvidenceButton eventId={activeEvent.event_id} kind="clip" onReady={(url) => { setMediaUrl(url); setMediaKind("clip"); }} />}</div>}
          </div>}
        </div>
      </div>
      <p className="mt-4 border-t border-slate-800 pt-3 text-[10px] text-slate-500">Evidence is tenant-authorized, encrypted at rest, audited on access, and purged after the configured retention period. No face/identity recognition or cross-camera tracking is used.</p>
    </section>
  );
}

function Metric({ label, value }: { label: string; value: string | number }) {
  return <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-3"><p className="text-[10px] uppercase tracking-wider text-slate-500">{label}</p><p className="mt-1 text-lg font-semibold text-cyan-200">{value}</p></div>;
}

function EvidenceButton({ eventId, kind, onReady }: { eventId: string; kind: "snapshot" | "clip"; onReady: (url: string) => void }) {
  const [loading, setLoading] = useState(false);
  const fetchEvidence = async () => {
    if (!api) return;
    setLoading(true);
    try {
      const response = await api.get(`/events/${encodeURIComponent(eventId)}/evidence/${kind}`, {
        headers: { Authorization: bearer()! }, responseType: "blob",
      });
      onReady(URL.createObjectURL(response.data));
    } catch { /* cleared or expired evidence is reported by server */ }
    finally { setLoading(false); }
  };
  return <button onClick={() => void fetchEvidence()} disabled={loading} className="rounded border border-slate-700 px-2 py-1 text-[10px] disabled:opacity-50">{loading ? "Loading…" : kind === "snapshot" ? "View snapshot" : "Play clip"}</button>;
}
