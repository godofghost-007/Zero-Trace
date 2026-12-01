import { useEffect, useState } from "react";
import { Cable, KeyRound, PlugZap, Save, ShieldCheck, TriangleAlert } from "lucide-react";
import { Panel, StateTag } from "@/components/DemoPrimitives";
import { apiRequest, useApiResource } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { EngineSettings, EngineTestResult, GuardLLMSettings } from "@/lib/liveEngine";

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : "The request failed.";
}

export default function EngineConnection() {
  const { user } = useAuth();
  const canAdmin = user?.role === "admin";
  const query = useApiResource<EngineSettings>("/settings/engine", 0);
  const [baseUrl, setBaseUrl] = useState("http://127.0.0.1:8765");
  const [mode, setMode] = useState<"demo" | "live">("demo");
  const [apiKey, setApiKey] = useState("");
  const [settings, setSettings] = useState<EngineSettings | null>(null);
  const [testResult, setTestResult] = useState<EngineTestResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const guardQuery = useApiResource<GuardLLMSettings>("/settings/guard", 0);
  const [guardEnabled, setGuardEnabled] = useState(false);
  const [guardProviderUrl, setGuardProviderUrl] = useState("https://api.openai.com/v1/chat/completions");
  const [guardModel, setGuardModel] = useState("gpt-4o-mini");
  const [guardApiKey, setGuardApiKey] = useState("");
  const [guardSettings, setGuardSettings] = useState<GuardLLMSettings | null>(null);
  const [guardBusy, setGuardBusy] = useState(false);
  const [guardError, setGuardError] = useState<string | null>(null);
  const [guardNotice, setGuardNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!query.data) return;
    setSettings(query.data);
    setBaseUrl(query.data.baseUrl);
    setMode(query.data.mode);
  }, [query.data]);

  useEffect(() => {
    if (!guardQuery.data) return;
    setGuardSettings(guardQuery.data);
    setGuardEnabled(guardQuery.data.enabled);
    setGuardProviderUrl(guardQuery.data.providerUrl);
    setGuardModel(guardQuery.data.model);
  }, [guardQuery.data]);

  const saveGuard = async (clearApiKey = false) => {
    setGuardBusy(true);
    setGuardError(null);
    setGuardNotice(null);
    try {
      const saved = await apiRequest<GuardLLMSettings>("/settings/guard", {
        method: "PUT",
        body: JSON.stringify({
          enabled: guardEnabled,
          providerUrl: guardProviderUrl,
          model: guardModel,
          apiKey:
            guardApiKey,
          clearApiKey,
        }),
      });
      setGuardSettings(saved);
      setGuardEnabled(saved.enabled);
      setGuardProviderUrl(saved.providerUrl);
      setGuardModel(saved.model);
      setGuardApiKey("");
      setGuardNotice(
        clearApiKey
          ? "Guard LLM API key cleared; using the local keyword script."
          : saved.enabled && saved.apiKeyConfigured
            ? "Trace Guard LLM API saved. Live Guard inspection will use this API instead of the local keyword script."
            : "Trace Guard settings saved. Local keyword script remains active until enabled with an API key.",
      );
    } catch (reason) {
      setGuardError(messageOf(reason));
    } finally {
      setGuardBusy(false);
    }
  };

  const save = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const saved = await apiRequest<EngineSettings>("/settings/engine", {
        method: "PUT",
        body: JSON.stringify({ baseUrl, mode, apiKey }),
      });
      setSettings(saved);
      setBaseUrl(saved.baseUrl);
      setMode(saved.mode);
      setApiKey("");
      setNotice("Connection settings saved.");
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      setBusy(false);
    }
  };

  const test = async () => {
    setTesting(true);
    setError(null);
    setTestResult(null);
    try {
      const result = await apiRequest<EngineTestResult>("/engine/test", {
        method: "POST",
        body: "{}",
      });
      setTestResult(result);
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      setTesting(false);
    }
  };

  return <>
    <div className="data-banner">
      <ShieldCheck size={18} />
      <span>
        <b>Two modes, one boundary.</b>
        <small>Demo mode keeps every page on fixtures. Live mode lets ZeroTrace run allowlisted reads through the loopback engine. The engine must be running on this machine.</small>
      </span>
      <StateTag tone={settings?.mode === "live" ? "green" : "neutral"}>{settings ? settings.mode.toUpperCase() : "LOADING"}</StateTag>
    </div>

    <div className="two-column">
      <Panel
        title="Live engine connection"
        subtitle="The Flask API validates the URL, keeps the key, and proxies requests to the engine."
        tag="LOOPBACK ONLY"
      >
        {query.error && <div className="console-alert"><TriangleAlert size={15} /><span>{query.error}</span></div>}
        <div className="field-grid">
          <div className="field field-wide">
            <label htmlFor="engine-url">Engine base URL</label>
            <input
              id="engine-url"
              value={baseUrl}
              onChange={(event) => setBaseUrl(event.target.value)}
              placeholder="http://127.0.0.1:8765"
              spellCheck={false}
              autoComplete="off"
            />
            <small>Only loopback hosts are accepted: 127.0.0.1, ::1, or localhost.</small>
          </div>
          <div className="field">
            <label htmlFor="engine-key">API key</label>
            <input
              id="engine-key"
              type="password"
              value={apiKey}
              onChange={(event) => setApiKey(event.target.value)}
              placeholder={settings?.apiKeyConfigured ? "Saved key — leave blank to keep" : "Enter the engine API key"}
              autoComplete="new-password"
              spellCheck={false}
            />
            <small>{settings?.apiKeyConfigured ? `Configured (${settings.apiKeyHint ?? "hidden"}).` : "No key saved yet."} Leave blank to keep the current key.</small>
          </div>
          <div className="field">
            <label htmlFor="engine-mode">Dashboard mode</label>
            <select id="engine-mode" value={mode} onChange={(event) => setMode(event.target.value === "live" ? "live" : "demo")}>
              <option value="demo">Demo — fixtures only</option>
              <option value="live">Live — loopback engine</option>
            </select>
            <small>This is a UI preference stored next to the connection settings.</small>
          </div>
        </div>
        <div className="form-actions">
          <button className="button button-primary" onClick={() => void save()} disabled={busy || !canAdmin}>
            <Save size={15} />{busy ? "Saving…" : "Save settings"}
          </button>
          <button className="button button-ghost" onClick={() => void test()} disabled={testing}>
            <PlugZap size={15} />{testing ? "Testing…" : "Test connection"}
          </button>
        </div>
        {!canAdmin && <div className="small-warning">Only an admin can change the engine connection. Operator and viewer sessions can inspect and test it.</div>}
        {notice && <div className="console-alert success" role="status"><ShieldCheck size={15} /><span>{notice}</span></div>}
        {error && <div className="console-alert" role="alert"><TriangleAlert size={15} /><span>{error}</span></div>}
        {testResult && <div className={`console-alert ${testResult.ok ? "info" : ""}`} role="status">
          {testResult.ok ? <Cable size={15} /> : <TriangleAlert size={15} />}
          <span>
            {testResult.ok
              ? `Connected in ${testResult.latencyMs} ms to ${testResult.service ?? "the live engine"}.`
              : testResult.message ?? "The live engine could not be reached."}
            {testResult.ok && testResult.profiles?.length ? ` Profiles: ${testResult.profiles.join(", ")}.` : ""}
          </span>
        </div>}
      </Panel>

      <Panel title="Connection record" subtitle="What the server currently holds. The raw key is never included." tag="REDACTED">
        <div className="kv-list">
          <div className="kv-row"><span>MODE</span><b>{settings?.mode ?? "—"}</b></div>
          <div className="kv-row"><span>BASE URL</span><b>{settings?.baseUrl ?? "—"}</b></div>
          <div className="kv-row"><span>API KEY</span><b>{settings?.apiKeyConfigured ? `Configured · ${settings.apiKeyHint ?? "hidden"}` : "Not configured"}</b></div>
          <div className="kv-row"><span>UPDATED</span><b>{settings?.updatedAt ? new Date(settings.updatedAt).toLocaleString() : "Using defaults"}</b></div>
          <div className="kv-row"><span>STORAGE</span><b>instance/engine-settings.json · 0600 where supported</b></div>
        </div>
        <div className="small-warning">
          <KeyRound size={15} />
          <span>The browser sends only same-origin requests to Flask. Flask attaches the API key when it calls the engine. The key is never embedded in the built UI or returned by the settings API.</span>
        </div>
      </Panel>
    </div>

    <Panel title="Trace Guard LLM API" subtitle="Optional OpenAI-compatible API key for Trace Guard prompt inspection. When enabled with a key, Trace Guard uses this API instead of the local keyword script." tag={guardSettings?.enabled && guardSettings?.apiKeyConfigured ? "LLM API ACTIVE" : "LOCAL SCRIPT"}>
      {guardQuery.error && <div className="console-alert"><TriangleAlert size={15} /><span>{guardQuery.error}</span></div>}
      <div className="field-grid">
        <div className="field field-wide">
          <label htmlFor="guard-provider-url">Provider chat completions URL</label>
          <input
            id="guard-provider-url"
            value={guardProviderUrl}
            onChange={(event) => setGuardProviderUrl(event.target.value)}
            placeholder="https://api.openai.com/v1/chat/completions"
            spellCheck={false}
            autoComplete="off"
          />
          <small>Accepts HTTPS URLs (or HTTP on localhost/127.0.0.1 for local Ollama/vLLM).</small>
        </div>
        <div className="field">
          <label htmlFor="guard-model">Model</label>
          <input
            id="guard-model"
            value={guardModel}
            onChange={(event) => setGuardModel(event.target.value)}
            placeholder="gpt-4o-mini"
            spellCheck={false}
          />
          <small>Model identifier sent to the provider endpoint.</small>
        </div>
        <div className="field">
          <label htmlFor="guard-api-key">LLM API key</label>
          <input
            id="guard-api-key"
            type="password"
            value={guardApiKey}
            onChange={(event) => setGuardApiKey(event.target.value)}
            placeholder={guardSettings?.apiKeyConfigured ? "Saved key — leave blank to keep" : "Paste your provider API key"}
            autoComplete="new-password"
            spellCheck={false}
          />
          <small>{guardSettings?.apiKeyConfigured ? `Configured (${guardSettings.apiKeyHint ?? "hidden"}).` : "No key saved yet."} Stored server-side in instance/guard-settings.json.</small>
        </div>
      </div>
      <label className="confirm-check">
        <input
          type="checkbox"
          checked={guardEnabled}
          onChange={(event) => setGuardEnabled(event.target.checked)}
          disabled={guardBusy || !canAdmin}
        />
        <span>
          <b>Use this LLM API in Trace Guard instead of the built-in keyword script.</b>
          <small>Uncheck to fall back to the built-in offline keyword/regex &amp; PII detector.</small>
        </span>
      </label>
      <div className="form-actions">
        <button className="button button-primary" type="button" onClick={() => void saveGuard(false)} disabled={guardBusy || !canAdmin}>
          <Save size={15} />{guardBusy ? "Saving…" : "Save Guard API"}
        </button>
        {guardSettings?.apiKeyConfigured && (
          <button className="button button-ghost" type="button" onClick={() => void saveGuard(true)} disabled={guardBusy || !canAdmin}>
            Clear key
          </button>
        )}
      </div>
      {guardNotice && <div className="console-alert success" role="status"><ShieldCheck size={15} /><span>{guardNotice}</span></div>}
      {guardError && <div className="console-alert" role="alert"><TriangleAlert size={15} /><span>{guardError}</span></div>}
    </Panel>

    <Panel title="Start the live engine" subtitle="Run this from the repository root. It binds to loopback only and uses the same default key as the dashboard." tag="TERMINAL">
      <div className="kv-list">
        <div className="kv-row"><span>COMMAND</span><b><code>python -m scripts.live_engine</code></b></div>
        <div className="kv-row"><span>DEFAULT URL</span><b><code>http://127.0.0.1:8765</code></b></div>
        <div className="kv-row"><span>OVERRIDE KEY</span><b><code>ZEROTRACE_ENGINE_API_KEY</code> (set it for both processes)</b></div>
        <div className="kv-row"><span>PROFILES</span><b>TLS metadata is always available. Nmap and Subfinder appear only when their binaries are installed.</b></div>
      </div>
      <div className="small-warning">
        <ShieldCheck size={15} />
        <span>The engine authenticates every API call, binds to 127.0.0.1, and only accepts targets inside an operator-created scope. Scans are bounded; there is no exploitation, brute force, or automatic remediation.</span>
      </div>
    </Panel>
  </>;
}
