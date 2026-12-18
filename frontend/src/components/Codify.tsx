import { useEffect, useState } from "react";
import { api, download as saveBlob, type ApiError } from "../api";
import type { CodifyResult } from "../types";
import type { CompareSides } from "./PolicyCompare";

const KINDS: [string, string][] = [
  ["mounts", "Secrets engines"], ["auth", "Auth methods"], ["policies", "Policies"], ["roles", "Auth roles"],
  ["pki", "PKI roles"], ["database", "Database connections and roles"], ["transit", "Transit keys"],
  ["system", "System settings and groups"], ["users", "Userpass users"],
];
/** Ticked to begin with: userpass users only when asked for, for what they mean for passwords */
const DEFAULT_KINDS = KINDS.map(([k]) => k).filter((k) => k !== "users");
const COUNTED: [string, string][] = [...KINDS, ["namespaces", "Namespaces"]];

function save(base64: string, name: string) {
  const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/zip" }));
  const a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** One Vault's structure as OpenTofu, with import blocks that adopt it. Read-only. */
export function Codify({ sides }: { sides: CompareSides }) {
  const [open, setOpen] = useState(false);
  const [side, setSide] = useState<"left" | "right">("left");
  const [kinds, setKinds] = useState<Set<string>>(new Set(DEFAULT_KINDS));
  const [ignore, setIgnore] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scriptBusy, setScriptBusy] = useState(false);
  const [done, setDone] = useState<{ result: CodifyResult; label: string } | null>(null);
  const [children, setChildren] = useState(false);  // whether the chosen Vault has namespaces below this one
  const [withChildren, setWithChildren] = useState(false);
  const available = (["left", "right"] as const).filter((s) => sides[s]);
  const from = sides[side] ? side : available[0];
  const connId = from ? sides[from]!.conn_id : null;
  useEffect(() => {
    setChildren(false);
    if (!connId || !open) return;
    let live = true;
    api.namespaces(connId).then((d) => live && setChildren(d.supported && d.namespaces.length > 0)).catch(() => {});
    return () => { live = false; };
  }, [connId, open]);
  if (!from) return null;

  async function download() {
    const { conn_id, label } = sides[from]!;
    setBusy(true); setError(null); setDone(null);
    try {
      const result = await api.configCodify(conn_id, [...kinds], ignore.split("\n").map((l) => l.trim()).filter(Boolean),
                                            children && withChildren);
      if (result.zip) save(result.zip, `${label.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "vault"}-opentofu.zip`);
      setDone({ result, label });
    } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  }
  async function downloadScript() {
    setScriptBusy(true); setError(null);
    try {
      const { blob, name } = await api.policyExportScript(sides[from]!.conn_id);
      saveBlob(blob, name);
    } catch (e) {
      setError((e as ApiError).status === 409 ? "Nothing to download: no policies or roles to export." : (e as Error).message);
    } finally { setScriptBusy(false); }
  }
  const counts = done ? COUNTED.filter(([k]) => done.result.counts[k]).map(([k, l]) => `${l}: ${done.result.counts[k]}`) : [];
  return (
    <section className="card codify" aria-label="Download as OpenTofu">
      <button type="button" className="pair-head" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span className="caret">▸</span> <strong>Download as OpenTofu</strong>
        <span className="subtle">Bring one Vault under OpenTofu or Terraform, without changing it</span>
      </button>
      {open && (
        <div className="codify-body">
          <div className="subtle">Resources with <span className="mono">import</span> blocks: the first plan imports everything and changes nothing. Needs OpenTofu or Terraform 1.11 or newer.
            Secrets aren’t included: each one Vault doesn’t return becomes a variable.</div>
          <label className="field inline"><span>Vault</span>
            <select aria-label="Vault to download" value={from} onChange={(e) => setSide(e.target.value as "left" | "right")}>
              {available.map((s) => <option key={s} value={s}>{sides[s]!.label} ({s})</option>)}
            </select></label>
          <div className="codify-kinds" role="group" aria-label="What to include">
            {KINDS.map(([k, l]) => (
              <label key={k} className="inline-check chip-like"><input type="checkbox" checked={kinds.has(k)} onChange={(e) => setKinds((old) => {
                const n = new Set(old); if (e.target.checked) n.add(k); else n.delete(k); return n; })} /> {l}</label>
            ))}
          </div>
          {kinds.has("users") && (
            <div className="notice warn" role="note">
              <strong>Userpass users and their passwords.</strong> Vault never returns a password, so none is in the download, and
              OpenTofu needs one for every user: <span className="mono">tofu plan</span> asks for each. Adopting a user doesn’t change
              its password. But any later change to a user through OpenTofu also sets its password to the one given, so give the real
              one, or a new one you mean to set. That includes the user you sign in with, if it’s in this method: deleting its block
              deletes the user. <span className="mono">README.md</span> says more.
            </div>
          )}
          {children && (
            <label className="inline-check"><input type="checkbox" checked={withChildren} onChange={(e) => setWithChildren(e.target.checked)} />
              {" "}Include child namespaces <span className="subtle">(each in a folder of its own, with its own state; leave one out with <span className="mono">sys/namespaces/team-a</span>)</span></label>
          )}
          <label className="field"><span>Leave out <span className="subtle">(one per line, with everything under it, * allowed)</span></span>
            <textarea className="mono" rows={3} aria-label="Objects to leave out" placeholder={"pki-dev\nauth/jwt/role/ci-*\npolicy:test-*"} value={ignore}
                      onChange={(e) => setIgnore(e.target.value)} /></label>
          <div className="field-row"><button type="button" className="btn primary" onClick={download} disabled={busy || !kinds.size}>
            {busy && <span className="spinner" />} Download</button>
            <button type="button" className="btn" onClick={downloadScript} disabled={scriptBusy}
                    title="A zip with one .hcl file per policy and apply.sh, which writes the policies and auth roles with the vault CLI">
              {scriptBusy && <span className="spinner" />} Download policies and roles as HCL and script</button></div>
          {error && <div className="notice error" role="alert">{error}</div>}
          {done && (done.result.zip ? (
            <div className="notice info" role="status">Downloaded from {done.label}. {counts.join(", ")}. <span className="mono">README.md</span> in it says how to check the plan
              {done.result.secrets > 0 && `, and lists ${done.result.secrets} secret${done.result.secrets === 1 ? "" : "s"} Vault doesn’t return`}.</div>
          ) : <div className="notice warn" role="status">Nothing to download: no objects match in {done.label}.</div>)}
          {done && done.result.missing.length > 0 && <div className="notice warn">Some objects couldn’t be read, as {done.label} is missing rights: {done.result.missing.join(", ")}.</div>}
          {done && done.result.left_out.length > 0 && (
            <details><summary>Not included ({done.result.left_out.length})</summary>
              <ul>{done.result.left_out.map((x) => <li key={x.path + x.reason}><span className="mono">{x.path}</span> {x.reason}</li>)}</ul></details>
          )}
        </div>
      )}
    </section>
  );
}
