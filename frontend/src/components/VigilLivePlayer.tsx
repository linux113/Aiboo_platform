import { useEffect, useRef, useState } from "react";
import type Hls from "hls.js";
import { getToken } from "../utils/api";

const base = String(import.meta.env.VITE_VIGIL_API_URL || "").trim().replace(/\/$/, "");
const apiBase = base ? `${base}/api/v1` : "";
type Camera = { id: string; name: string; enabled: boolean };
type LiveSession = { token: string; manifest_url: string; expires_in: number };

function bearer() {
  const token = getToken();
  return token && token !== "undefined" ? `Bearer ${token}` : "";
}

export default function VigilLivePlayer({ cameras }: { cameras: Camera[] }) {
  const enabledCameras = cameras.filter((camera) => camera.enabled);
  const [cameraId, setCameraId] = useState("");
  const [session, setSession] = useState<LiveSession | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const videoRef = useRef<HTMLVideoElement>(null);
  const tokenRef = useRef("");
  tokenRef.current = session?.token || "";

  useEffect(() => {
    if (!enabledCameras.some((camera) => camera.id === cameraId)) {
      setCameraId(enabledCameras[0]?.id || "");
      setSession(null);
    }
  }, [cameraId, enabledCameras]);

  const requestSession = async (id: string) => {
    if (!apiBase || !id) return;
    const response = await fetch(`${apiBase}/cameras/${encodeURIComponent(id)}/live-session`, {
      method: "POST",
      headers: { Authorization: bearer(), "Content-Type": "application/json" },
      cache: "no-store",
    });
    if (!response.ok) throw new Error("VIGIL could not authorize this live stream.");
    const value = await response.json() as LiveSession;
    setSession(value);
  };

  const start = async () => {
    if (!cameraId) return;
    setLoading(true); setError(""); setSession(null);
    try { await requestSession(cameraId); }
    catch (failure) { setError(failure instanceof Error ? failure.message : "Could not start live view."); }
    finally { setLoading(false); }
  };

  useEffect(() => {
    if (!session || !cameraId || !videoRef.current) return;
    let active = true;
    let hls: Hls | null = null;
    void import("hls.js/light").then(({ default: HlsPlayer }) => {
      if (!active) return;
      if (!HlsPlayer.isSupported()) {
        setError("This browser does not support secure HLS playback. Use a browser with MediaSource Extensions enabled.");
        setSession(null);
        return;
      }
      setError("");
      const instance = new HlsPlayer({
        enableWorker: true,
        lowLatencyMode: true,
        xhrSetup: (xhr) => {
          // The short-lived grant is sent as an Authorization header, never in the
          // playlist URL, browser history, referrer, or proxy access log.
          xhr.setRequestHeader("Authorization", `Bearer ${tokenRef.current}`);
        },
      });
      instance.on(HlsPlayer.Events.ERROR, (_event, data) => {
        if (data.fatal) setError("Live stream stopped. Check camera connectivity and request a new session.");
      });
      hls = instance;
      const manifest = session.manifest_url.startsWith("http")
        ? session.manifest_url
        : new URL(`${apiBase}${session.manifest_url}`, window.location.origin).toString();
      instance.loadSource(manifest);
      instance.attachMedia(videoRef.current!);
    }).catch(() => setError("Secure live-player module could not be loaded."));
    return () => { active = false; hls?.destroy(); };
  }, [cameraId, session?.manifest_url]);

  useEffect(() => {
    if (!session || !cameraId) return;
    const renewAfter = Math.max(30, Math.floor(session.expires_in * 0.7));
    const timer = window.setTimeout(() => {
      void requestSession(cameraId).catch(() => setError("Live-view authorization expired. Start the stream again."));
    }, renewAfter * 1000);
    return () => window.clearTimeout(timer);
  }, [cameraId, session]);

  const stop = () => { setSession(null); setError(""); };
  const activeName = enabledCameras.find((camera) => camera.id === cameraId)?.name;

  return <section className="mt-3 rounded-xl border border-slate-800 bg-slate-900/40 p-3">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div><h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">Live camera view</h3><p className="mt-1 text-[10px] text-slate-500">Authenticated, short-lived access · media is proxied through VIGIL</p></div>
      <div className="flex gap-2">
        <select aria-label="Select live camera" value={cameraId} onChange={(event) => { setCameraId(event.target.value); setSession(null); setError(""); }} className="max-w-48 rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-[10px] text-slate-200">
          {enabledCameras.length === 0 && <option value="">No enabled cameras</option>}
          {enabledCameras.map((camera) => <option key={camera.id} value={camera.id}>{camera.name}</option>)}
        </select>
        {!session ? <button type="button" onClick={() => void start()} disabled={!cameraId || loading} className="rounded bg-cyan-800 px-3 py-1.5 text-[10px] font-semibold disabled:opacity-40">{loading ? "Connecting…" : "Start live"}</button> : <button type="button" onClick={stop} className="rounded border border-slate-700 px-3 py-1.5 text-[10px]">Stop</button>}
      </div>
    </div>
    {error && <p role="alert" className="mt-2 text-[10px] text-amber-300">{error}</p>}
    {session && <div className="mt-3 overflow-hidden rounded-lg bg-black">
      <video ref={videoRef} controls autoPlay muted playsInline className="max-h-[28rem] w-full" aria-label={`Live view ${activeName || "camera"}`} />
    </div>}
  </section>;
}
