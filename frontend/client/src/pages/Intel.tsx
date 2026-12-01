import { useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  BrainCircuit,
  Check,
  CircleAlert,
  Copy,
  Crosshair,
  Database,
  Download,
  FileCode2,
  Gauge,
  Play,
  RefreshCcw,
  ShieldCheck,
  Terminal,
  Workflow,
} from "lucide-react";
import { Link } from "wouter";
import { CodeLabel, PageHeading, Panel, StateTag } from "@/components/DemoPrimitives";
import { apiRequest, useApiResource } from "@/lib/api";
import { downloadJson, safeFilename } from "@/lib/download";
import { useSelectedTarget } from "@/lib/selectedTarget";
import {
  type EngineStatus,
  type FindingList,
  type IntelFinding,
  type RemediationItem,
  type RemediationList,
  type TargetRecord,
  type TargetRecordList,
} from "@/lib/liveEngine";

const PAGE_SIZE = 10;

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : "The request failed.";
}

function servicePort(finding: IntelFinding): { port: number; protocol: string } {
  const parts = finding.service_id.split(":");
  const port = Number(parts.at(-1));
  const protocol = parts.at(-2) ?? "tcp";
  return { port: Number.isFinite(port) ? port : 0, protocol };
}

function cvssOf(finding: IntelFinding): number {
  return Number(finding.priority.inputs.cvss ?? 0) * 10;
}

function epssOf(finding: IntelFinding): number {
  return Number(finding.priority.inputs.epss ?? 0);
}

function kevOf(finding: IntelFinding): boolean {
  return Number(finding.priority.inputs.kev ?? 0) >= 1;
}

function useFindings(refreshKey: number) {
  const [items, setItems] = useState<IntelFinding[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    let active = true;
    const load = async () => {
      setLoading(true);
      setError(null);
      try {
        const first = await apiRequest<FindingList>("/engine/intel/findings?page=1&pageSize=100");
        const collected = [...first.items];
        const pages = Math.min(first.pagination.totalPages, 5);
        for (let page = 2; page <= pages; page += 1) {
          const next = await apiRequest<FindingList>(`/engine/intel/findings?page=${page}&pageSize=100`);
          collected.push(...next.items);
        }
        if (active) setItems(collected);
      } catch (reason) {
        if (active) setError(messageOf(reason));
      } finally {
        if (active) setLoading(false);
      }
    };
    void load();
    return () => { active = false; };
  }, [refreshKey, revision]);

  return { items, loading, error, refresh: () => setRevision((value) => value + 1) };
}

export default function Intel() {
  const { selection, revision } = useSelectedTarget();
  const [refresh, setRefresh] = useState(0);
  const [page, setPage] = useState(0);
  const [assetPage, setAssetPage] = useState(0);
  const [queuePage, setQueuePage] = useState(0);
  const [selectedQueueId, setSelectedQueueId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [correlating, setCorrelating] = useState(false);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [fromDate, setFromDate] = useState("");
  const [toDate, setToDate] = useState("");
  const remediationPath = useMemo(() => {
    const params = new URLSearchParams();
    if (fromDate) params.set("from", fromDate);
    if (toDate) params.set("to", toDate);
    const qs = params.toString();
    return qs ? `/engine/remediation?${qs}` : "/engine/remediation";
  }, [fromDate, toDate]);
  const remediationQuery = useApiResource<RemediationList>(
    remediationPath,
    revision + refresh,
  );
  const queue = remediationQuery.data?.items ?? [];
  const recordsQuery = useApiResource<TargetRecordList>("/engine/records", revision + refresh);
  const statusQuery = useApiResource<EngineStatus>("/engine/status", revision + refresh);
  const findingsState = useFindings(revision + refresh);
  const status = statusQuery.data;
  const records = recordsQuery.data?.items ?? [];
  const record: TargetRecord | null = selection
    ? records.find((item) => item.target === selection.target && item.scopeId === selection.scopeId)
      ?? records.find((item) => item.target === selection.target)
      ?? null
    : null;
  const assets = useMemo(() => new Set(record?.scans.flatMap((scan) => scan.assets) ?? []), [record]);
  const tlsFindings = useMemo(
    () => record?.scans.flatMap((scan) => scan.tlsFindings ?? []) ?? [],
    [record],
  );
  const webExposures = useMemo(
    () =>
      record?.scans
        .filter((scan) => scan.profileId === "web_exposure_v1")
        .flatMap((scan) => scan.services) ?? [],
    [record],
  );
  const findings = useMemo(() => {
    if (!selection) return [];
    return findingsState.items.filter((finding) => assets.size === 0
      ? finding.asset_id === selection.target || finding.asset_id.endsWith(`.${selection.target}`)
      : assets.has(finding.asset_id));
  }, [assets, findingsState.items, selection]);
  const grouped = useMemo(() => {
    const map = new Map<string, IntelFinding[]>();
    for (const finding of findings) {
      const list = map.get(finding.asset_id) ?? [];
      list.push(finding);
      map.set(finding.asset_id, list);
    }
    return [...map.entries()].sort(([left], [right]) => left.localeCompare(right));
  }, [findings]);
  const pages = Math.max(1, Math.ceil(findings.length / PAGE_SIZE));
  const safePage = Math.min(page, pages - 1);
  const pagedFindings = findings.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE);
  const assetPages = Math.max(1, Math.ceil(grouped.length / PAGE_SIZE));
  const safeAssetPage = Math.min(assetPage, assetPages - 1);
  const pagedGrouped = grouped.slice(safeAssetPage * PAGE_SIZE, (safeAssetPage + 1) * PAGE_SIZE);
  const queuePages = Math.max(1, Math.ceil(queue.length / PAGE_SIZE));
  const safeQueuePage = Math.min(queuePage, queuePages - 1);
  const pagedQueue = queue.slice(safeQueuePage * PAGE_SIZE, (safeQueuePage + 1) * PAGE_SIZE);
  const selectedItem = queue.find((item) => item.remediationId === selectedQueueId) ?? queue[0] ?? null;
  const intel = status?.intel;

  const correlate = async () => {
    if (!selection) return;
    if (findings.length === 0) {
      setError("No matched findings for this target yet. Wait for Nmap and the Intel feeds, then refresh.");
      return;
    }
    setCorrelating(true);
    setError(null);
    try {
      let added = 0;
      for (const finding of findings) {
        const { port, protocol } = servicePort(finding);
        if (queue.some((item) =>
          item.scopeId === selection.scopeId &&
          item.target === selection.target &&
          item.protocol === protocol &&
          item.port === port &&
          item.cveId === finding.cve_id,
        )) continue;
        await apiRequest<RemediationItem>("/engine/remediation", {
          method: "POST",
          body: JSON.stringify({
            scopeId: selection.scopeId,
            target: selection.target,
            assetId: finding.asset_id,
            serviceId: finding.service_id,
            cveId: finding.cve_id,
            protocol,
            port,
          }),
        });
        added += 1;
      }
      setRefresh((value) => value + 1);
      setSelectedQueueId(null);
      setNotice(
        `${added} remediation script(s) queued on the engine. Each CVE has its own script.`,
      );
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      setCorrelating(false);
    }
  };

  const copyScript = async (item: RemediationItem) => {
    try {
      await navigator.clipboard.writeText(item.script);
      setNotice(`Copied the ${item.cveId} script.`);
    } catch {
      setError("Clipboard access is unavailable. Select the script text and copy it manually.");
    }
  };

  const runRemediation = async (item: RemediationItem) => {
    setRunningId(item.remediationId);
    setError(null);
    try {
      const updated = await apiRequest<RemediationItem>(
        `/engine/remediation/${item.remediationId}/run`,
        {
          method: "POST",
          body: JSON.stringify({ confirm: true }),
        },
      );
      setRefresh((value) => value + 1);
      setSelectedQueueId(updated.remediationId);
      const result = updated.lastRun;
      if (result?.ok) {
        setNotice(
          `Applied inbound block for ${item.protocol}/${item.port} on this host (${result.durationMs} ms).`,
        );
      } else {
        setError(
          result?.message ?? "The firewall command did not succeed. Review the output below.",
        );
      }
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      setRunningId(null);
    }
  };

  const deleteRemediation = async (item: RemediationItem) => {
    if (!window.confirm(`Delete the remediation record for ${item.cveId}?`)) return;
    setRunningId(item.remediationId);
    setError(null);
    try {
      await apiRequest<{ deleted: string }>(
        `/engine/remediation/${item.remediationId}`,
        { method: "DELETE" },
      );
      setRefresh((value) => value + 1);
      setSelectedQueueId(null);
      setNotice(`Deleted the remediation record for ${item.cveId}.`);
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      setRunningId(null);
    }
  };
  const revertRemediation = async (item: RemediationItem) => {
    setRunningId(item.remediationId);
    setError(null);
    try {
      const updated = await apiRequest<RemediationItem>(
        `/engine/remediation/${item.remediationId}/revert`,
        {
          method: "POST",
          body: JSON.stringify({ confirm: true }),
        },
      );
      setRefresh((value) => value + 1);
      setSelectedQueueId(updated.remediationId);
      const result = updated.lastRun;
      if (result?.ok) {
        setNotice(`Reverted the inbound block for ${item.protocol}/${item.port}.`);
      } else {
        setError(result?.message ?? "Revert did not succeed. Review the output below.");
      }
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      setRunningId(null);
    }
  };

  return <>
    <PageHeading
      eyebrow="INTEL GUARD / 02 · CORRELATION"
      title="Intel Guard"
      description="Asset-to-vulnerability correlation for the selected target. Priority uses only CVE, NVD CVSS, EPSS, and KEV."
      actions={
        <div className="form-actions">
          <StateTag tone={findings.length > 0 ? "green" : "neutral"}>{findings.length} FINDING(S)</StateTag>
          <button className="button button-ghost button-small" type="button" onClick={() => { setRefresh((value) => value + 1); findingsState.refresh(); }}>
            <RefreshCcw size={14} /> Refresh
          </button>
        </div>
      }
    />

    {!selection ? (
      <Panel title="No target selected" subtitle="Run a saved target from ZeroTrace first." tag="START AT 00">
        <div className="empty-console">
          <Crosshair size={22} />
          <b>Intel Guard is waiting for a target</b>
          <p>The selected target and its discovered assets are shared with this page.</p>
          <Link href="/" className="button button-primary">Open ZeroTrace <ArrowRight size={15} /></Link>
        </div>
      </Panel>
    ) : (
      <>
        <div className="data-banner">
          <BrainCircuit size={18} />
          <span>
            <b>{selection.target} · {selection.scopeId}</b>
            <small>{assets.size} discovered asset(s) · {findings.length} matched finding(s). Feeds: NVD {intel?.facts?.toLocaleString() ?? "—"} facts · EPSS {intel?.epssRecords?.toLocaleString() ?? "—"} · KEV {intel?.kevRecords?.toLocaleString() ?? "—"}.</small>
          </span>
          <CodeLabel>NVD · EPSS · KEV</CodeLabel>
        </div>

        {findingsState.error && <div className="console-alert" role="alert"><CircleAlert size={15} /><span>{findingsState.error}</span></div>}
        {recordsQuery.error && <div className="console-alert" role="alert"><CircleAlert size={15} /><span>{recordsQuery.error}</span></div>}

        <div className="two-column">
          <Panel title="Asset to vulnerability" subtitle="Every discovered asset with its matched CVE count and exposed ports." tag="ASSET MAP">
            {grouped.length === 0 ? (
              <div className="empty-console">
                <Database size={22} />
                <b>{findingsState.loading ? "Reading correlated findings" : "No findings for this target"}</b>
                <p>Intel correlation runs after Nmap finishes. If feeds are still loading, refresh in a moment.</p>
              </div>
            ) : (
              <>
                <div className="asset-vuln-list">
                {pagedGrouped.map(([asset, list]) => {
                  const ports = [...new Set(list.map((finding) => {
                    const { port, protocol } = servicePort(finding);
                    return `${protocol}/${port}`;
                  }))];
                  return (
                    <div className="asset-vuln-card" key={asset}>
                      <div className="asset-vuln-head">
                        <div><span>ASSET</span><b>{asset}</b></div>
                        <StateTag tone={list.some(kevOf) ? "red" : "amber"}>{list.length} CVE(S)</StateTag>
                      </div>
                      <div className="asset-vuln-ports">
                        {ports.map((port) => <CodeLabel key={port}>{port}</CodeLabel>)}
                      </div>
                      <small>{list.some(kevOf) ? "KEV present" : "No KEV"}</small>
                    </div>
                  );
                })}
                </div>
                {assetPages > 1 && <div className="form-actions">
                  <button className="button button-ghost button-small" type="button" onClick={() => setAssetPage(Math.max(0, safeAssetPage - 1))} disabled={safeAssetPage === 0}>Previous</button>
                  <span className="pagination-label">{safeAssetPage + 1} / {assetPages}</span>
                  <button className="button button-ghost button-small" type="button" onClick={() => setAssetPage(Math.min(assetPages - 1, safeAssetPage + 1))} disabled={safeAssetPage === assetPages - 1}>Next</button>
                </div>}
              </>
            )}
          </Panel>

          <Panel title="Priority factors" subtitle="Only these four factors are shown, as requested." tag="CVSS · EPSS · KEV">
            {findings.length === 0 ? (
              <div className="empty-console"><Gauge size={22} /><b>No priority factors yet</b><p>Findings appear after the Nmap profile completes and feeds are available.</p></div>
            ) : (
              <>
                <div className="priority-list">
                  {pagedFindings.map((finding) => {
                    const { port, protocol } = servicePort(finding);
                    return (
                      <div className="priority-card" key={`${finding.service_id}:${finding.cve_id}`}>
                        <div className="priority-head">
                          <div><span>CVE</span><b>{finding.cve_id}</b></div>
                          <StateTag tone={kevOf(finding) ? "red" : "amber"}>{kevOf(finding) ? "KEV" : "NOT KEV"}</StateTag>
                        </div>
                        <div className="priority-meta"><CodeLabel>{finding.asset_id}</CodeLabel><CodeLabel>{protocol}/{port}</CodeLabel></div>
                        <div className="priority-factors">
                          <div><span>CVE</span><b>{finding.cve_id}</b></div>
                          <div><span>NVD (CVSS)</span><b>{cvssOf(finding).toFixed(1)}</b></div>
                          <div><span>EPSS</span><b>{(epssOf(finding) * 100).toFixed(1)}%</b></div>
                          <div><span>KEV</span><b>{kevOf(finding) ? "Yes" : "No"}</b></div>
                        </div>
                      </div>
                    );
                  })}
                </div>
                {pages > 1 && <div className="form-actions">
                  <button className="button button-ghost button-small" type="button" onClick={() => setPage(Math.max(0, safePage - 1))} disabled={safePage === 0}>Previous</button>
                  <span className="pagination-label">{safePage + 1} / {pages}</span>
                  <button className="button button-ghost button-small" type="button" onClick={() => setPage(Math.min(pages - 1, safePage + 1))} disabled={safePage === pages - 1}>Next</button>
                </div>}
              </>
            )}
          </Panel>
        </div>

        <div className="two-column">
          <Panel title="TLS metadata" subtitle="Certificate details collected by the TLS metadata service." tag="TLS">
            {tlsFindings.length === 0 ? (
              <div className="empty-console compact">
                <ShieldCheck size={20} />
                <b>No TLS metadata yet</b>
                <p>TLS metadata appears after the TLS metadata profile runs for this target.</p>
              </div>
            ) : (
              <div className="priority-list">
                {tlsFindings.map((finding, index) => (
                  <div className="priority-card" key={`${finding.subject}-${index}`}>
                    <div className="priority-head">
                      <div><span>SUBJECT</span><b>{finding.subject || "—"}</b></div>
                      <StateTag tone={finding.status === "valid" ? "green" : finding.status === "expired" ? "red" : "amber"}>
                        {(finding.status || "unknown").toUpperCase()}
                      </StateTag>
                    </div>
                    <div className="priority-meta">
                      <CodeLabel>issuer: {finding.issuer || "—"}</CodeLabel>
                      <CodeLabel>expires: {finding.expires_at || "—"}</CodeLabel>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>

          <Panel title="Web exposure" subtitle="Publicly reachable sensitive paths (.git, .env) detected by Web Exposure." tag={`${webExposures.length} EXPOSED`}>
            {webExposures.length === 0 ? (
              <div className="empty-console compact">
                <ShieldCheck size={20} />
                <b>No exposed paths recorded</b>
                <p>Run Web Exposure from ZeroTrace to check for publicly readable .git or .env files.</p>
              </div>
            ) : (
              <div className="priority-list">
                {webExposures.map((item, index) => (
                  <div className="priority-card" key={`${item.asset}-${item.port}-${item.product}-${index}`}>
                    <div className="priority-head">
                      <div><span>PATH</span><b>{item.product ?? "exposed"}</b></div>
                      <StateTag tone="red">EXPOSED</StateTag>
                    </div>
                    <div className="priority-meta">
                      <CodeLabel>{item.asset}</CodeLabel>
                      <CodeLabel>{item.protocol}/{item.port}</CodeLabel>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>

        <Panel title="Correlation" subtitle="Build one firewall script per CVE and keep it in the remediation queue. Scripts are generated, never auto-run." tag="REMEDIATION QUEUE">
          <div className="correlation-bar">
            <div>
              <b>{findings.length} matched CVE(s)</b>
              <small>Correlation creates a queue item named by CVE. Multiple CVEs produce multiple scripts.</small>
            </div>
            <button className="button button-primary" type="button" onClick={() => void correlate()} disabled={findings.length === 0 || correlating}>
              <Workflow size={15} /> {correlating ? "Queuing…" : "Correlation"}
            </button>
          </div>
          {error && <div className="console-alert" role="alert"><CircleAlert size={15} /><span>{error}</span></div>}
          {notice && <div className="console-alert success" role="status"><Check size={15} /><span>{notice}</span></div>}

          <div className="remediation-layout">
            <div className="remediation-queue">
              <div className="remediation-queue-head"><b>Remediation queue</b><CodeLabel>{queue.length} SCRIPT(S)</CodeLabel></div>
              <div className="form-actions" style={{ marginBottom: 8 }}>
                <input type="date" value={fromDate} onChange={(e) => setFromDate(e.target.value)} className="button button-ghost button-small" />
                <input type="date" value={toDate} onChange={(e) => setToDate(e.target.value)} className="button button-ghost button-small" />
                {(fromDate || toDate) && <button className="button button-ghost button-small" type="button" onClick={() => { setFromDate(""); setToDate(""); }}>Clear</button>}
              </div>
              {queue.length === 0 ? (
                <div className="empty-console compact"><Terminal size={20} /><b>Queue empty</b><p>Click Correlation to generate scripts from the findings above.</p></div>
              ) : pagedQueue.map((item) => (
                <button
                  className={`remediation-item ${selectedItem?.remediationId === item.remediationId ? "remediation-item-active" : ""}`}
                  type="button"
                  key={item.remediationId}
                  onClick={() => setSelectedQueueId(item.remediationId)}
                >
                  <div><span>CVE</span><b>{item.cveId}</b><small>{item.target} · {item.protocol}/{item.port}</small></div>
                  <StateTag tone={item.status === "applied" ? "green" : item.status === "failed" ? "red" : item.status === "reverted" ? "neutral" : "amber"}>{item.status === "applied" ? "APPLIED" : item.status === "failed" ? "FAILED" : item.status === "reverted" ? "REVERTED" : "QUEUED"}</StateTag>
                </button>
              ))}
              {queuePages > 1 && <div className="form-actions">
                <button className="button button-ghost button-small" type="button" onClick={() => setQueuePage(Math.max(0, safeQueuePage - 1))} disabled={safeQueuePage === 0}>Previous</button>
                <span className="pagination-label">{safeQueuePage + 1} / {queuePages}</span>
                <button className="button button-ghost button-small" type="button" onClick={() => setQueuePage(Math.min(queuePages - 1, safeQueuePage + 1))} disabled={safeQueuePage === queuePages - 1}>Next</button>
              </div>}
            </div>

            <div className="script-viewer">
              {selectedItem ? (
                <>
                  <div className="script-viewer-head">
                    <div><span>SCRIPT</span><b>{selectedItem.cveId}</b><small>{selectedItem.target} · {selectedItem.protocol}/{selectedItem.port}</small></div>
                    <div className="form-actions">
                      <button className="button button-ghost button-small" type="button" onClick={() => void copyScript(selectedItem)}><Copy size={14} /> Copy</button>
                      <button className="button button-ghost button-small" type="button" onClick={() => downloadJson(`zerotrace-${safeFilename(selectedItem.cveId)}-remediation.json`, selectedItem)}><Download size={14} /> Download</button>
                    </div>
                  </div>
                  <pre className="script-block"><code>{selectedItem.script}</code></pre>
                  <div className="script-run">
                    <div>
                      <b>Run</b>
                      <small>
                        {selectedItem.status === "applied"
                          ? "Applied on this host. Click Revert to undo."
                          : selectedItem.status === "reverted"
                            ? "Reverted. Click Run to apply again."
                            : "Runs a real firewall block on the host running ZeroTrace. Admin only, requires confirmation."}
                      </small>
                    </div>
                    <div className="form-actions">
                      <button
                        className="button button-primary"
                        type="button"
                        onClick={() => void runRemediation(selectedItem)}
                        disabled={runningId !== null || selectedItem.status === "applied"}
                      >
                        <Play size={15} />{runningId === selectedItem.remediationId ? "Running…" : selectedItem.status === "applied" ? "Applied" : "Run"}
                      </button>
                      <button
                        className="button button-ghost button-small"
                        type="button"
                        onClick={() => void revertRemediation(selectedItem)}
                        disabled={runningId !== null || selectedItem.status !== "applied"}
                      >
                        Revert
                      </button>
                      <button
                        className="button button-ghost button-small"
                        type="button"
                        onClick={() => void deleteRemediation(selectedItem)}
                        disabled={runningId !== null}
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                  {selectedItem.lastRun && (
                    <div className={`console-alert ${selectedItem.lastRun.ok ? "success" : ""}`} role="status">
                      <Terminal size={15} />
                      <span>
                        <b>{selectedItem.lastRun.ok ? "Command succeeded" : "Command failed"}</b>
                        {" · "}{selectedItem.lastRun.durationMs} ms · exit {selectedItem.lastRun.exitCode ?? "—"}
                        {selectedItem.lastRun.stdout ? <><br /><code>{selectedItem.lastRun.stdout}</code></> : null}
                        {selectedItem.lastRun.stderr ? <><br /><code>{selectedItem.lastRun.stderr}</code></> : null}
                      </span>
                    </div>
                  )}
                  <div className="small-warning">
                    <ShieldCheck size={15} />
                    <span>
                      Run applies an inbound block on the machine running ZeroTrace only. The script above is for applying the same block on the target host manually; ZeroTrace never contacts the target to change it.
                    </span>
                  </div>
                </>
              ) : (
                <div className="empty-console"><FileCode2 size={22} /><b>Select a queued CVE</b><p>The generated firewall script appears here with a dry-run button.</p></div>
              )}
            </div>
          </div>
        </Panel>
      </>
    )}
  </>;
}
