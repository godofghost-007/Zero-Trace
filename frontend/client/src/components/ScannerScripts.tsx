import { useEffect, useState } from "react";
import { Save } from "lucide-react";
import { Panel } from "@/components/DemoPrimitives";
import { apiRequest, useApiResource } from "@/lib/api";

type ScannerConfig = {
  nmap: { enabled: boolean; args: string; script: string };
  subfinder: { enabled: boolean; args: string; script: string };
};

export default function ScannerScripts() {
  const [refresh, setRefresh] = useState(0);
  const query = useApiResource<ScannerConfig>("/engine/scanner-config", refresh);
  const [nmapArgs, setNmapArgs] = useState("");
  const [subfinderArgs, setSubfinderArgs] = useState("");
  const [nmapScript, setNmapScript] = useState("");
  const [subfinderScript, setSubfinderScript] = useState("");
  const [nmapEnabled, setNmapEnabled] = useState(false);
  const [subfinderEnabled, setSubfinderEnabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!query.data) return;
    setNmapArgs(query.data.nmap.args ?? "");
    setSubfinderArgs(query.data.subfinder.args ?? "");
    setNmapScript(query.data.nmap.script ?? "");
    setSubfinderScript(query.data.subfinder.script ?? "");
    setNmapEnabled(Boolean(query.data.nmap.enabled));
    setSubfinderEnabled(Boolean(query.data.subfinder.enabled));
  }, [query.data]);

  const save = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiRequest<ScannerConfig>("/engine/scanner-config", {
        method: "PUT",
        body: JSON.stringify({
          nmap: { enabled: nmapEnabled, args: nmapArgs, script: nmapScript },
          subfinder: { enabled: subfinderEnabled, args: subfinderArgs, script: subfinderScript },
        }),
      });
      setRefresh((value) => value + 1);
      setNotice("Scanner configuration saved. Inbuilt scripts are used until a custom template is enabled.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Save failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel title="Scanner scripts" subtitle="Override the inbuilt nmap or subfinder invocation with your own argument template. Leave disabled to keep the inbuilt, bounded behaviour." tag="CUSTOM SCRIPTS">
      {query.error && <div className="console-alert" role="alert"><span>{query.error}</span></div>}
      {error && <div className="console-alert" role="alert"><span>{error}</span></div>}
      {notice && <div className="console-alert success" role="status"><span>{notice}</span></div>}
      <div className="form-grid" style={{ display: "grid", gap: 12, marginTop: 10 }}>
        <div>
          <label style={{ display: "block", fontSize: 10, marginBottom: 4 }}>Nmap arguments</label>
          <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 4 }}>
            <input type="checkbox" checked={nmapEnabled} onChange={(e) => setNmapEnabled(e.target.checked)} />
            <span style={{ fontSize: 10 }}>Enable custom nmap template</span>
          </div>
          <textarea
            value={nmapArgs}
            onChange={(e) => setNmapArgs(e.target.value)}
            rows={3}
            style={{ width: "100%", fontFamily: "monospace", fontSize: 10 }}
            placeholder="-sV --script vuln --script-timeout 20s -p 80,443"
          />
          <label style={{ display: "block", fontSize: 10, marginTop: 8, marginBottom: 4 }}>Custom Python script (optional, runs instead of nmap when enabled)</label>
          <input type="file" accept=".py" onChange={(e) => {
            const file = e.target.files?.[0];
            if (!file) return;
            const reader = new FileReader();
            reader.onload = () => setNmapScript(String(reader.result ?? ""));
            reader.readAsText(file);
          }} />
          <textarea
            value={nmapScript}
            onChange={(e) => setNmapScript(e.target.value)}
            rows={6}
            style={{ width: "100%", fontFamily: "monospace", fontSize: 10, marginTop: 4 }}
            placeholder={"import sys, json\nprint(json.dumps({'assets': [sys.argv[1]], 'services': [], 'warnings': []}))"}
          />
        </div>
        <div>
          <label style={{ display: "block", fontSize: 10, marginBottom: 4 }}>Subfinder arguments</label>
          <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 4 }}>
            <input type="checkbox" checked={subfinderEnabled} onChange={(e) => setSubfinderEnabled(e.target.checked)} />
            <span style={{ fontSize: 10 }}>Enable custom subfinder template</span>
          </div>
          <textarea
            value={subfinderArgs}
            onChange={(e) => setSubfinderArgs(e.target.value)}
            rows={3}
            style={{ width: "100%", fontFamily: "monospace", fontSize: 10 }}
            placeholder="-d example.com -all -silent -json"
          />
          <label style={{ display: "block", fontSize: 10, marginTop: 8, marginBottom: 4 }}>Custom Python script (optional, runs instead of subfinder when enabled)</label>
          <input type="file" accept=".py" onChange={(e) => {
            const file = e.target.files?.[0];
            if (!file) return;
            const reader = new FileReader();
            reader.onload = () => setSubfinderScript(String(reader.result ?? ""));
            reader.readAsText(file);
          }} />
          <textarea
            value={subfinderScript}
            onChange={(e) => setSubfinderScript(e.target.value)}
            rows={6}
            style={{ width: "100%", fontFamily: "monospace", fontSize: 10, marginTop: 4 }}
            placeholder={"import sys, json\nprint(json.dumps({'assets': ['a.example.com'], 'warnings': []}))"}
          />
        </div>
      </div>
      <div className="form-actions" style={{ marginTop: 10 }}>
        <button className="button button-primary" type="button" onClick={() => void save()} disabled={busy}>
          <Save size={15} /> {busy ? "Saving…" : "Save scanner scripts"}
        </button>
        <span style={{ fontSize: 9, color: "#8a7d66" }}>
          Templates are argument lists only (no shell). Until enabled, the inbuilt bounded scripts run.
        </span>
      </div>
    </Panel>
  );
}
