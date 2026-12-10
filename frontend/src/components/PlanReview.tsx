import { useEffect, useState } from "react";
import { api } from "../api";
import { type FilteredPlan, filterPlan } from "../tofuPlan";
import type { AccessCompareResult, AccessKind, PlanReviewResult, PolicyReview, RoleReview } from "../types";
import { AccessGrid, type CompareSides } from "./PolicyCompare";

const KIND: Record<AccessKind, [label: string, tone: string, help: string]> = {
  widens: ["Widens", "different", "More access than before"],
  narrows: ["Narrows", "unknown", "Less access than before"],
  mixed: ["Mixed", "different", "More access in some ways and less in others, or a change that can’t be ranked"],
  formatting: ["Formatting", "unknown", "The text changes, the access doesn’t"],
  unknown: ["Can’t judge", "different", "Only known when the plan is applied, or it doesn’t parse"],
};
const LOOK: AccessKind[] = ["widens", "mixed", "unknown"];

const caps = (c: string[] | null) => (c === null ? "—" : c.length ? c.join(", ") : "nothing");
const show = (v: unknown): string =>
  v === null || v === undefined || (Array.isArray(v) && !v.length) ? "—"
    : Array.isArray(v) ? v.map(String).join(", ")
    : typeof v === "object" ? JSON.stringify(v) : String(v);
const plural = (n: number, what: string) => `${n} ${what}${n === 1 ? "" : "s"}`;

/** What an OpenTofu plan does to access. The plan is filtered here: only allow-listed fields are sent. */
export function PlanReview({ sides }: { sides: CompareSides }) {
  const conns = (["left", "right"] as const).flatMap((s) => (sides[s] ? [{ side: s, ...sides[s]! }] : []));
  const [picked, setPicked] = useState<"left" | "right" | "none">("left");
  const [file, setFile] = useState<{ name: string; data: FilteredPlan } | null>(null);
  const [result, setResult] = useState<PlanReviewResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const conn = picked === "none" ? undefined : conns.find((c) => c.side === picked) ?? conns[0];

  async function choose(f: File) {
    setError(null);
    setResult(null);
    setFile(null);
    try {
      setFile({ name: f.name, data: filterPlan(await f.text(), await api.planFields()) });
    } catch (e) {
      setError((e as Error).message);
    }
  }

  useEffect(() => {
    if (!file) return;
    let live = true;
    setBusy(true);
    setError(null);
    setResult(null);
    api.reviewPlan(file.data.plan, conn?.conn_id)
      .then((r) => { if (live) setResult(r); })
      .catch((e) => { if (live) setError(e.message); })
      .finally(() => { if (live) setBusy(false); });
    return () => { live = false; };
  }, [file, conn?.conn_id]);

  const items = result ? [...result.policies, ...result.roles] : [];
  const changes = items.filter((i) => i.kind !== "formatting").length;
  const look = items.filter((i) => LOOK.includes(i.kind)).length;
  return (
    <div className="plan-review">
      <div className="card policies-head">
        <div className="subtle">
          Says what an OpenTofu or Terraform plan does to access: who could do what, before and after. Make the file
          with <code>tofu plan -out plan.out</code>, then <code>tofu show -json plan.out &gt; plan.json</code>. Only
          policies, auth roles and similar are sent to the server; every other value in the plan, secrets included,
          stays in this browser.
        </div>
        <div className="field-row" role="group" aria-label="Check against">
          <span className="subtle">Check against</span>
          {conns.map((c) => (
            <button key={c.side} type="button" className="chip" aria-pressed={conn?.side === c.side} onClick={() => setPicked(c.side)}>
              <span className={`side-dot ${c.side}`} /> {c.label}
            </button>
          ))}
          <button type="button" className="chip" aria-pressed={!conn} onClick={() => setPicked("none")}
                  title="Compare what the policies and roles mean, without reading a Vault">No Vault</button>
          {!conns.length && <span className="subtle">Sign in to the plan’s Vault to see the secrets it affects.</span>}
          <span className="spacer" />
          <label className="btn primary file-btn">
            {busy && <span className="spinner" />} {file ? "Choose another plan…" : "Choose a plan…"}
            <input type="file" accept="application/json,.json" aria-label="Choose an OpenTofu plan" hidden
                   onChange={(e) => { const f = e.target.files?.[0]; if (f) choose(f); e.target.value = ""; }} />
          </label>
        </div>
      </div>

      {error && <div className="notice error" role="alert">{error}</div>}
      {file && result && (
        <>
          <div className="results-head plan-review-summary" role="status">
            <strong>{changes ? `${plural(changes, "change")} in access` : "No change in access"}</strong>
            {changes > 0 && <span className="subtle">{look ? `${look} to look at: access widens or can’t be judged` : "nothing widens"}</span>}
            <span className="spacer" />
            <span className="subtle">
              <span className="mono">{file.name}</span>{result.tool_version && `, OpenTofu or Terraform ${result.tool_version}`}
              {file.data.dropped > 0 && `. ${plural(file.data.dropped, "other change")} not sent`}
            </span>
          </div>
          {result.findings.length > 0 && (
            <div className="notice warn"><ul>{result.findings.map((f) => <li key={f}>{f}</li>)}</ul></div>
          )}
          <div className="card">
            {!items.length && <div className="empty">This plan doesn’t change any Vault policies or roles.</div>}
            {result.policies.map((p) => (
              <PolicyRow key={`${conn?.conn_id}${p.address}`} policy={p} result={result} connId={conn?.conn_id} texts={file.data.texts[p.address]} />
            ))}
            {result.roles.map((r) => <RoleRow key={`${conn?.conn_id}${r.address}`} role={r} />)}
          </div>
          {(result.notes.length > 0 || (result.vault?.notes.length ?? 0) > 0) && (
            <details className="card findings" open>
              <summary>Notes{result.vault && <span className="subtle">checked against {result.vault.addr}{result.vault.product && ` (${result.vault.product} ${result.vault.version ?? ""})`}</span>}</summary>
              <ul>{[...result.notes, ...(result.vault?.notes ?? [])].map((n) => <li key={n} className="subtle">{n}</li>)}</ul>
            </details>
          )}
        </>
      )}
    </div>
  );
}

function Row({ kind, title, address, state, children }: {
  kind: AccessKind; title: string; address: string; state: string; children: React.ReactNode;
}) {
  const [open, setOpen] = useState(LOOK.includes(kind));
  const [label, tone, help] = KIND[kind];
  return (
    <div className="secret policy-pair">
      <div className="secret-head-row">
        <button type="button" className="pair-head" aria-expanded={open} onClick={() => setOpen(!open)}>
          <span className="caret">▸</span>
          <span className="mono pair-name">{title}</span>
          <span className="subtle mono">{address}</span>
          {state && <span className="subtle">{state}</span>}
          <span className="spacer" />
          <span className={`badge ${tone}`} title={help}>{label}</span>
        </button>
      </div>
      {open && <div className="keys">{children}</div>}
    </div>
  );
}

const stateOf = (created: boolean, deleted: boolean) => (created ? "new" : deleted ? "deleted" : "");

function PolicyRow({ policy: p, result, connId, texts }: {
  policy: PolicyReview; result: PlanReviewResult; connId?: string; texts?: { before: string; after: string };
}) {
  const [grid, setGrid] = useState<{ mount: string; access: AccessCompareResult } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const checked = !!result.vault?.product && (!p.namespace || p.namespace.replace(/^\/|\/$/g, "") === (result.vault.namespace ?? "").replace(/^\/|\/$/g, ""));
  const mounts = [...new Set(p.secrets.map((s) => s.mount))];

  async function secretBySecret(mount: string) {
    if (!connId || !texts) return;
    setBusy(mount);
    setError(null);
    try {
      const side = { conn_id: connId, mount, prefix: "", name: p.name };
      setGrid({ mount, access: await api.compareAccess({ ...side, text: texts.before }, { ...side, text: texts.after }) });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  return (
    <Row kind={p.kind} title={p.name} address={p.address} state={stateOf(p.created, p.deleted)}>
      {p.kind === "formatting" && <div className="subtle">Only the text changes: the policy allows the same as before.</div>}
      {p.kind === "unknown" && <div className="subtle">This policy’s text is only known when the plan is applied, or it doesn’t parse.</div>}
      {p.rules.length > 0 && (
        <table className="plan-keys rule-diff">
          <thead><tr><th>Path</th><th>Before</th><th>After</th></tr></thead>
          <tbody>
            {p.rules.map((r) => (
              <tr key={r.path} className={r.change}>
                <td className="mono">{r.path}</td>
                <td className="mono">{caps(r.left)}{r.left_extra && <span className="type-tag" title={JSON.stringify(r.left_extra)}>+ fields</span>}</td>
                <td className="mono">{caps(r.right)}{r.right_extra && <span className="type-tag" title={JSON.stringify(r.right_extra)}>+ fields</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {p.secrets.length > 0 && (
        <ul className="review-effects">
          {p.secrets.map((s) => (
            <li key={s.mount + s.column}>
              <span className="mono">{s.mount}</span>: {s.label}
              {s.gained > 0 && <> gained on {s.at_least && "at least "}<strong>{plural(s.gained, "secret")}</strong></>}
              {s.gained > 0 && s.lost > 0 && ","}
              {s.lost > 0 && <> lost on {s.at_least && "at least "}<strong>{plural(s.lost, "secret")}</strong></>}
            </li>
          ))}
        </ul>
      )}
      {checked && (
        <div className="subtle">
          {p.granted_by.length > 0 ? <>Granted by {p.granted_by.map((g) => <span key={g} className="mono grant">{g}</span>)}</>
            : result.vault?.holders_complete ? "Nothing in this Vault or the plan grants it." : "Nothing your token can see grants it."}
          {p.granted_by.length > 0 && !result.vault?.holders_complete && " and maybe others your token can’t see"}
        </div>
      )}
      {texts && mounts.length > 0 && (
        <div className="secret-actions">
          {mounts.map((m) => (
            <button key={m} type="button" className="btn small" disabled={busy !== null} onClick={() => secretBySecret(m)}>
              {busy === m && <span className="spinner" />} Show each secret on {m}
            </button>
          ))}
        </div>
      )}
      {error && <div className="notice error">{error}</div>}
      {grid && <AccessGrid key={grid.mount} access={grid.access} legend="before / after" />}
    </Row>
  );
}

function RoleRow({ role: r }: { role: RoleReview }) {
  const replaced = r.actions.length > 1;
  return (
    <Row kind={r.kind} title={r.key} address={r.address}
         state={replaced ? "replaced" : stateOf(r.actions[0] === "create", r.actions[0] === "delete")}>
      {r.findings.map((f) => (
        <div key={f.message} className={`notice ${f.level === "error" ? "error" : f.level === "warn" ? "warn" : "info"}`}>{f.message}</div>
      ))}
      {r.kind === "unknown" && <div className="subtle">Some of its fields are only known when the plan is applied.</div>}
      {r.fields.length > 0 && (
        <table className="plan-keys rule-diff">
          <thead><tr><th>Field</th><th>Before</th><th>After</th></tr></thead>
          <tbody>
            {r.fields.map((f) => (
              <tr key={f.field}><td>{f.label}</td><td className="mono">{show(f.before)}</td><td className="mono">{show(f.after)}</td></tr>
            ))}
          </tbody>
        </table>
      )}
    </Row>
  );
}
