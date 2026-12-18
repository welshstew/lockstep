import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import type {
  AppConfig, ApplyResult, ChangePlan, ExportProtection, ExportResult, ExportSkipped, ImportPreview, ImportRules, LoadedFile,
  LoadedVaultFile, Profile, SectionPreview, SectionResult, Transform, VaultExportResult, VaultPick,
} from "../types";
import { FileLoader, FileSummary, VaultFileSummary } from "./FileLoader";
import { formatValue } from "./ValueCell";
import { downloadUndo, downloadUndoPlan, vaultUndoWrites } from "../plans";
import { CopyButton } from "./CopyButton";
import { MaskedSecret } from "./MaskedSecret";

type VaultSide = { conn_id: string; mount: string; prefix: string };
export interface SideOption {
  side: "left" | "right"; label: string; ref: VaultSide | null; exportMode?: "any" | "encrypted" | "off";
  namespace?: string | null; // the connection's namespace (Vault Enterprise, OpenBao)
  exportProtection?: ExportProtection[]; // how an encrypted export from here may be protected
}

interface Props {
  config: AppConfig;
  reveal: boolean;
  files: LoadedFile[];
  onFile: (f: LoadedFile) => void;
  sides: SideOption[];
  profiles: Profile[];
}

const RULES_SCHEMA = "https://getlockstep.cloud/schemas/lockstep-import-rules-v1.json";

export function TransferView(props: Props) {
  return (
    <div className="transfer">
      <ExportPanel {...props} />
      {props.config.read_only
        ? <section className="card transfer-card" aria-label="Import"><h2>Import into a Vault</h2><p className="subtle">This Lockstep server is read-only, so importing is turned off.</p></section>
        : <ImportPanel {...props} />}
    </div>
  );
}

// --------------------------------------------------------------------------- shared rule inputs

type KeyRule = { key: string; path: string };

function IgnoreInputs({ paths, keys, onPaths, onKeys, id }: {
  paths: string; keys: KeyRule[]; onPaths: (v: string) => void; onKeys: (v: KeyRule[]) => void; id: string;
}) {
  return (
    <>
      <label className="field"><span>Leave out secrets <span className="subtle">(one glob per line, e.g. <code>legacy/**</code>)</span></span>
        <textarea className="mono" rows={2} value={paths} aria-label={`${id}: ignored paths`}
                  onChange={(e) => onPaths(e.target.value)} placeholder={"legacy/**\ntmp/*"} /></label>
      <div className="field"><span>Leave out keys</span>
        {keys.map((k, i) => (
          <div className="row rule-row" key={i}>
            <input className="grow mono" type="text" value={k.key} placeholder="key pattern, e.g. *_token" aria-label={`${id}: ignored key ${i + 1}`}
                   onChange={(e) => onKeys(keys.map((x, j) => (j === i ? { ...x, key: e.target.value } : x)))} />
            <span className="subtle">under</span>
            <input className="grow mono" type="text" value={k.path} placeholder="** (everywhere)" aria-label={`${id}: ignored key ${i + 1} path`}
                   onChange={(e) => onKeys(keys.map((x, j) => (j === i ? { ...x, path: e.target.value } : x)))} />
            <button type="button" className="btn ghost icon small" aria-label={`Remove ignored key ${i + 1}`}
                    onClick={() => onKeys(keys.filter((_, j) => j !== i))}>✕</button>
          </div>
        ))}
        <div><button type="button" className="btn small" onClick={() => onKeys([...keys, { key: "", path: "" }])}>＋ Add key rule</button></div>
      </div>
    </>
  );
}

const lines = (s: string) => s.split("\n").map((l) => l.trim()).filter(Boolean);
const keyRules = (ks: KeyRule[]) => ks.filter((k) => k.key.trim()).map((k) => ({ key: k.key.trim(), path: k.path.trim() || "**" }));

function download(name: string, data: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// --------------------------------------------------------------------------- export

function ExportPanel({ config, sides, profiles }: Props) {
  const usable = sides.filter((s) => s.ref);
  const [from, setFrom] = useState<"left" | "right">(usable[0]?.side ?? "left");
  const [paths, setPaths] = useState("");
  const [keys, setKeys] = useState<KeyRule[]>([]);
  const [protect, setProtect] = useState<"key" | "passphrase" | "age" | "none">("key");
  const [pass, setPass] = useState("");
  const [pass2, setPass2] = useState("");
  const [teams, setTeams] = useState<string[]>([]);
  const [ageKeys, setAgeKeys] = useState("");
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<ExportResult | null>(null);
  const [what, setWhat] = useState<"mount" | "vault">("mount");
  const [include, setInclude] = useState("");
  const [exclude, setExclude] = useState("");
  const [childNs, setChildNs] = useState(false);
  const [vprogress, setVprogress] = useState<{ mounts: number; current: string } | null>(null);
  const [vdone, setVdone] = useState<VaultExportResult | null>(null);
  const source = usable.find((s) => s.side === from) ?? usable[0];
  const mode = source?.exportMode ?? config.export_mode ?? "encrypted";
  // The ways this source allows: a choice it doesn't allow falls back to the first it does
  const allowed: ExportProtection[] = source?.exportProtection ?? config.export_protection ?? ["key", "passphrase", "age", "teams"];
  const ok = (v: "key" | "passphrase" | "age" | "none") => v === "none" ? mode === "any"
    : v === "age" ? allowed.includes("age") || allowed.includes("teams") : allowed.includes(v);
  const teamsOnly = !allowed.includes("age");
  const firstOk = (["key", "passphrase", "age"] as const).find(ok) ?? "key";
  const chosen = (mode === "encrypted" && protect === "none") || !ok(protect) ? firstOk : protect;
  const noWay = mode !== "any" && !(["key", "passphrase", "age"] as const).some(ok);
  const offEverywhere = usable.length > 0 ? usable.every((s) => (s.exportMode ?? config.export_mode) === "off") : config.export_mode === "off";

  if (offEverywhere) {
    return <section className="card transfer-card"><h2>Export</h2><p className="subtle">Exporting is turned off on this Lockstep server.</p></section>;
  }

  async function run() {
    if (!source?.ref) return;
    setBusy(true);
    setError(null);
    setDone(null);
    setVdone(null);
    try {
      const how = chosen;
      setProgress(null);
      setVprogress(null);
      const rules = { ignore_paths: lines(paths), ignore_keys: keyRules(keys) };
      const protect = how === "passphrase" ? { passphrase: pass } : how === "age" ? { teams, recipients: teamsOnly ? [] : lines(ageKeys) } : {};
      if (what === "vault") {
        const r = await api.vaultExportStream({ conn_id: source.ref.conn_id, include: lines(include), exclude: lines(exclude),
                                                namespaces: childNs, rules, encrypt: how !== "none", ...protect }, setVprogress);
        download(r.filename, r.file);
        setVdone(r);
      } else {
        const r = await api.exportStream(source.ref, rules, how !== "none", protect, setProgress);
        download(r.filename, r.file);
        setDone(r);
      }
      setPass("");
      setPass2("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
      setProgress(null);
      setVprogress(null);
    }
  }

  return (
    <section className="card transfer-card" aria-label="Export">
      <h2>Export a secret engine</h2>
      <p className="subtle">{what === "vault"
        ? "Every KV mount you choose, with values, custom metadata and each mount's settings, in one file: to move a Vault's secrets to another. It's imported here, mount by mount."
        : "Every secret under a mount (and prefix), with its values and version, in one file: for a backup, a migration, or to compare or import elsewhere."}</p>
      {usable.length === 0 ? (
        <div className="notice info">Connect a Vault and choose a mount on the left or right side above first.</div>
      ) : (
        <>
          <label className="field"><span>Export from</span>
            <select value={source?.side} onChange={(e) => setFrom(e.target.value as "left" | "right")} aria-label="Export from">
              {usable.map((s) => <option key={s.side} value={s.side}>{s.side === "left" ? "◧ " : ""}{s.label}{s.side === "right" ? " ◨" : ""}</option>)}
            </select>
          </label>
          <fieldset className="field protect">
            <legend>What to export</legend>
            <label className="inline-check">
              <input type="radio" name="export-what" checked={what === "mount"} onChange={() => setWhat("mount")} />
              This mount <span className="subtle">({source?.ref ? `${source.ref.mount}${source.ref.prefix ? `/${source.ref.prefix}` : ""}` : "none chosen"})</span>
            </label>
            <label className="inline-check">
              <input type="radio" name="export-what" checked={what === "vault"} onChange={() => setWhat("vault")} />
              Many mounts (a Vault export) <span className="subtle">(every KV mount of this Vault you choose, in one file)</span>
            </label>
          </fieldset>
          {what === "vault" && (
            <>
              <div className="row">
                <label className="field grow"><span>Mounts to export <span className="subtle">(one glob per line; empty for every KV mount)</span></span>
                  <textarea className="mono" rows={2} value={include} onChange={(e) => setInclude(e.target.value)}
                            aria-label="Mounts to export" placeholder={"app-*\nsecret"} /></label>
                <label className="field grow"><span>Leave out mounts <span className="subtle">(one glob per line)</span></span>
                  <textarea className="mono" rows={2} value={exclude} onChange={(e) => setExclude(e.target.value)}
                            aria-label="Leave out mounts" placeholder="*-sandbox" /></label>
              </div>
              <label className="inline-check">
                <input type="checkbox" checked={childNs} onChange={(e) => setChildNs(e.target.checked)} />
                Include child namespaces <span className="subtle">(Vault Enterprise and OpenBao: the same mounts in every namespace below this one)</span>
              </label>
            </>
          )}
          {profiles.some((p) => p.rules.ignore_paths.length || p.rules.ignore_keys.length) && (
            <label className="field"><span>Start from a profile's ignore rules <span className="subtle">(optional)</span></span>
              <select value="" onChange={(e) => {
                const p = profiles.find((x) => x.name === e.target.value);
                if (!p) return;
                setPaths(p.rules.ignore_paths.join("\n"));
                setKeys(p.rules.ignore_keys.map((k) => ({ key: k.key, path: k.path })));
              }}>
                <option value="">Choose…</option>
                {profiles.map((p) => <option key={p.name} value={p.name}>{p.name}</option>)}
              </select>
            </label>
          )}
          <IgnoreInputs id="Export" paths={paths} keys={keys} onPaths={setPaths} onKeys={setKeys} />
          <fieldset className="field protect" disabled={mode === "off"}>
            <legend>Protect the file with</legend>
            {([["key", "A one-time key", "shown once after the export"],
               ["passphrase", "A passphrase", "that you choose and share yourself"],
               ["age", teamsOnly ? "A team's age keys" : "age public keys", "whoever holds a matching age key opens it, in Lockstep or with age -d"],
               ["none", "Nothing (plain text)", mode === "any" ? "" : "this Lockstep server requires encryption"]] as const).map(([v, l, hint]) => (
              <label className="inline-check" key={v}>
                <input type="radio" name="export-protect" value={v} checked={chosen === v}
                       disabled={!ok(v)} onChange={() => setProtect(v)} />
                {l} {hint && <span className="subtle">({hint})</span>}
                {v !== "none" && !ok(v) && <span className="subtle"> (not allowed here)</span>}
              </label>
            ))}
          </fieldset>
          {noWay && <div className="notice warn">This Lockstep server allows no way of protecting an export from {source?.label}: ask an admin.</div>}
          {chosen === "passphrase" && (
            <div className="row">
              <label className="field grow"><span>Passphrase <span className="subtle">(at least 12 characters)</span></span>
                <input type="password" value={pass} onChange={(e) => setPass(e.target.value)} autoComplete="new-password" aria-label="Passphrase" /></label>
              <label className="field grow"><span>The same again</span>
                <input type="password" value={pass2} onChange={(e) => setPass2(e.target.value)} autoComplete="new-password" aria-label="Passphrase again" /></label>
            </div>
          )}
          {chosen === "age" && (
            <>
              {(config.export_teams ?? []).length > 0 && (
                <div className="field"><span>Teams</span>
                  {(config.export_teams ?? []).map((t) => (
                    <label className="inline-check" key={t.name}>
                      <input type="checkbox" checked={teams.includes(t.name)}
                             onChange={(e) => setTeams(e.target.checked ? [...teams, t.name] : teams.filter((n) => n !== t.name))} />
                      {t.name} <span className="subtle">({t.keys} key{t.keys === 1 ? "" : "s"})</span>
                    </label>
                  ))}
                </div>
              )}
              {teamsOnly ? (
                (config.export_teams ?? []).length === 0
                  && <div className="notice warn">Exports from here may only be encrypted to a team, and this Lockstep server has none (LOCKSTEP_EXPORT_RECIPIENTS).</div>
              ) : (
                <label className="field"><span>{(config.export_teams ?? []).length ? "More age public keys" : "age public keys"} <span className="subtle">(one per line, age1…)</span></span>
                  <textarea className="mono" rows={2} value={ageKeys} onChange={(e) => setAgeKeys(e.target.value)} aria-label="age public keys" placeholder="age1…" /></label>
              )}
            </>
          )}
          {mode === "off" && <div className="notice info">Exporting from {source?.label} is turned off on this Lockstep server.</div>}
          {chosen === "none" && mode === "any" && (
            <div className="notice warn" role="alert">
              Without encryption the file holds every value in plain text. Anyone who gets the file can read them.
            </div>
          )}
          {error && <div className="notice error" role="alert">{error}</div>}
          <div className="row"><button type="button" className="btn primary" onClick={run}
            disabled={busy || !source || mode === "off" || noWay || (chosen === "passphrase" && (pass.length < 12 || pass !== pass2))
                      || (chosen === "age" && !teams.length && (teamsOnly || !lines(ageKeys).length))}>
            {busy && <span className="spinner" />} Export and download
          </button>
          {busy && progress && progress.total > 0 && (
            <span className="subtle" role="status">Read {progress.done} of {progress.total} secrets…</span>
          )}
          {busy && vprogress && (
            <span className="subtle" role="status">Reading <span className="mono">{vprogress.current}</span> ({vprogress.mounts} mount{vprogress.mounts === 1 ? "" : "s"} done)…</span>
          )}</div>
        </>
      )}
      {done && (
        <div className="export-done" role="status">
          <div>
            Downloaded <span className="mono">{done.filename}</span>: {done.secrets} secret{done.secrets === 1 ? "" : "s"}, {done.keys} key{done.keys === 1 ? "" : "s"}.
            {done.skipped.ignored_paths + done.skipped.ignored_keys > 0 && ` Left out by your rules: ${done.skipped.ignored_paths} secret(s), ${done.skipped.ignored_keys} key(s).`}
          </div>
          {(done.skipped.unreadable.length > 0 || done.skipped.denied_folders.length > 0 || done.skipped.truncated) && (
            <div className="notice warn">
              Not exported: {[done.skipped.unreadable.length && `${done.skipped.unreadable.length} unreadable secret(s)`,
                              done.skipped.denied_folders.length && `folders you can't list (${done.skipped.denied_folders.join(", ")})`,
                              done.skipped.truncated && "secrets beyond the listing limit"].filter(Boolean).join("; ")}.
            </div>
          )}
          {done.scheme === "passphrase" && <div className="subtle">Encrypted with your passphrase. Share it apart from the file.</div>}
          {done.scheme === "age" && (
            <div className="subtle">Encrypted to {(done.file.recipients as string[] | undefined)?.length ?? 0} age key(s). Their holders open it in Lockstep, or with <code>jq -r .ciphertext {done.filename} | age -d -i key.txt</code>.</div>
          )}
          {done.key && <KeyBox k={done.key} onHide={() => setDone({ ...done, key: null })} />}
        </div>
      )}
      {vdone && (
        <div className="export-done" role="status">
          <div>
            Downloaded <span className="mono">{vdone.filename}</span>: {plural(vdone.mounts, "mount")}
            {vdone.namespaces > 1 ? ` in ${plural(vdone.namespaces, "namespace")}` : ""}, {plural(vdone.secrets, "secret")}, {plural(vdone.keys, "key")}.
          </div>
          {vdone.sections.filter((x) => problemsOf(x.skipped)).map((x) => (
            <div key={`${x.namespace}/${x.mount}`} className="notice warn">
              <span className="mono">{where(x.namespace, x.mount)}</span>: not exported: {problemsOf(x.skipped)}.
            </div>
          ))}
          {vdone.denied.mounts.length > 0 && <div className="notice warn">Mounts you can’t read: <span className="mono">{vdone.denied.mounts.join(", ")}</span></div>}
          {vdone.denied.namespaces.length > 0 && <div className="notice warn">Namespaces you can’t list: <span className="mono">{vdone.denied.namespaces.join(", ")}</span></div>}
          {vdone.settings_unread.length > 0 && (
            <div className="subtle">Settings you can’t read, so an import creates these with Vault’s defaults: <span className="mono">{vdone.settings_unread.join(", ")}</span></div>
          )}
          {vdone.scheme === "passphrase" && <div className="subtle">Encrypted with your passphrase. Share it apart from the file.</div>}
          {vdone.scheme === "age" && <div className="subtle">Encrypted to {(vdone.file.recipients as string[] | undefined)?.length ?? 0} age key(s).</div>}
          {vdone.key && <KeyBox k={vdone.key} onHide={() => setVdone({ ...vdone, key: null })} />}
        </div>
      )}
    </section>
  );
}

const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;
const where = (ns: string, mount: string) => [ns, mount].filter(Boolean).join("/");
const problemsOf = (sk: ExportSkipped) => [sk.unreadable.length && `${sk.unreadable.length} unreadable secret(s)`,
  sk.denied_folders.length && `folders you can’t list (${sk.denied_folders.join(", ")})`,
  sk.truncated && "secrets beyond the listing limit"].filter(Boolean).join("; ");

function KeyBox({ k, onHide }: { k: string; onHide: () => void }) {
  return (
    <div className="key-box">
      <strong>Your one-time key</strong>
      <MaskedSecret text={k} label="Export key" className="mono key-text" />
      <div className="row">
        <CopyButton text={k} label="Copy key" className="btn small" />
        <span className="subtle">Shown once and never stored. Keep it apart from the file: without it the file can’t be opened.</span>
      </div>
      <button type="button" className="btn ghost small" onClick={onHide}>I’ve saved the key: hide it</button>
    </div>
  );
}

// --------------------------------------------------------------------------- import

const OPS: { op: Transform["op"]; label: string }[] = [
  { op: "replace", label: "Replace text" }, { op: "prefix", label: "Add prefix" }, { op: "suffix", label: "Add suffix" },
  { op: "upper", label: "UPPERCASE" }, { op: "lower", label: "lowercase" },
];
const newTransform = (): Transform => ({ op: "replace", target: "values", find: "", with: "", path: "**", key: "*" });

function ImportPanel({ reveal, files, onFile, sides }: Props) {
  const usable = sides.filter((s) => s.ref);
  const [fileId, setFileId] = useState<string | null>(null);
  const [to, setTo] = useState<"left" | "right">(usable.find((s) => s.side === "right")?.side ?? usable[0]?.side ?? "right");
  const [paths, setPaths] = useState("");
  const [keys, setKeys] = useState<KeyRule[]>([]);
  const [transforms, setTransforms] = useState<Transform[]>([]);
  const [deleteMissing, setDeleteMissing] = useState(false);
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [applied, setApplied] = useState<ApplyResult | null>(null);
  const [undoFile, setUndoFile] = useState<string | null>(null);
  const [vfile, setVfile] = useState<LoadedVaultFile | null>(null);
  const [picks, setPicks] = useState<(VaultPick & { on: boolean })[]>([]);
  const [createMounts, setCreateMounts] = useState(false);
  // The preview remembers the connection it planned against: apply goes there or nowhere
  const [vpreview, setVpreview] = useState<{ sections: SectionPreview[]; picks: VaultPick[]; connId: string; label: string } | null>(null);
  const [vapplied, setVapplied] = useState<SectionResult[] | null>(null);
  const rulesFile = useRef<HTMLInputElement>(null);
  const file = files.find((f) => f.id === fileId) ?? null;
  const target = usable.find((s) => s.side === to) ?? usable[0];

  const rules = (): ImportRules => ({ ignore_paths: lines(paths), ignore_keys: keyRules(keys), transforms });
  const stale = () => { setPreview(null); setApplied(null); setConfirmed(false); setVpreview(null); setVapplied(null); };
  const openVault = (f: LoadedVaultFile) => {
    setVfile(f);
    setFileId(null);
    setPicks(f.vault.sections.map((x) => ({ namespace: x.namespace, mount: x.mount, target_namespace: x.namespace, target_mount: x.mount, on: true })));
    stale();
  };
  const setPick = (i: number, patch: Partial<VaultPick & { on: boolean }>) => { setPicks(picks.map((p, j) => (j === i ? { ...p, ...patch } : p))); stale(); };
  const chosenPicks = (): VaultPick[] => picks.filter((p) => p.on).map(({ on: _on, ...p }) => p);
  const vbody = (ps: VaultPick[], connId: string) => ({ export: vfile!.vault, name: vfile!.name, conn_id: connId, picks: ps, rules: rules(),
                                                        create_mounts: createMounts, delete_missing: deleteMissing });
  const targetConn = target?.ref?.conn_id ?? null;
  // A different connection on the target side makes the preview meaningless
  useEffect(() => { setVpreview(null); setVapplied(null); setConfirmed(false); }, [targetConn]);

  async function runVaultPreview() {
    if (!vfile || !target?.ref) return;
    const ps = chosenPicks();
    setBusy(true); setError(null); setVapplied(null); setConfirmed(false);
    const connId = target.ref.conn_id;
    try { setVpreview({ sections: (await api.vaultImportPreview(vbody(ps, connId), reveal)).sections, picks: ps, connId, label: target.label }); }
    catch (e) { setError((e as Error).message); setVpreview(null); }
    finally { setBusy(false); }
  }

  async function runVaultImport() {
    if (!vfile || !vpreview || target?.ref?.conn_id !== vpreview.connId) return;
    const expected = vpreview.sections.map((x) => x.state !== "existing" ? {}
      : Object.fromEntries(x.plans.filter((p) => p.status === "ready").map((p) => [p.path, p.target.state === "absent" ? null : p.target.version])));
    setBusy(true); setError(null);
    try { setVapplied((await api.vaultImportApply(vbody(vpreview.picks, vpreview.connId), expected)).sections); }
    catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }
  const setT = (i: number, patch: Partial<Transform>) => { setTransforms(transforms.map((t, j) => (j === i ? { ...t, ...patch } : t))); stale(); };
  const move = (i: number, d: -1 | 1) => {
    const n = [...transforms];
    [n[i], n[i + d]] = [n[i + d], n[i]];
    setTransforms(n);
    stale();
  };

  async function runPreview() {
    if (!file || !target?.ref) return;
    setBusy(true); setError(null); setApplied(null); setConfirmed(false);
    try { setPreview(await api.importPreview(file.doc, file.name, rules(), target.ref, reveal, deleteMissing)); }
    catch (e) { setError((e as Error).message); setPreview(null); }
    finally { setBusy(false); }
  }

  async function runImport() {
    if (!file || !target?.ref || !preview) return;
    const ready = preview.plans.filter((p) => p.status === "ready");
    setBusy(true); setError(null);
    setUndoFile(null);
    try {
      setApplied(await api.importApply(file.doc, file.name, rules(), target.ref,
        Object.fromEntries(ready.map((p) => [p.path, p.target.state === "absent" ? null : p.target.version])), deleteMissing));
    } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }

  const ready = preview?.plans.filter((p) => p.status === "ready") ?? [];
  const writes = preview?.plans.filter((p) => p.action !== "delete") ?? [];
  const counts = writes.reduce<Record<string, number>>((n, p) => ({ ...n, [p.status]: (n[p.status] ?? 0) + 1 }), {});
  const toDelete = ready.filter((p) => p.action === "delete").length;
  const toWrite = ready.length - toDelete;
  const blocked = (preview?.plans ?? []).filter((p) => !["ready", "noop"].includes(p.status)).length;
  const deleted = applied?.results.filter((r) => r.action === "delete" && r.status === "applied").length ?? 0;
  const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;

  return (
    <section className="card transfer-card" aria-label="Import">
      <h2>Import into a Vault</h2>
      <p className="subtle">Write an export into a mount, after leaving out and changing what you choose. Like copying: values are merged into each target secret with check-and-set, and keys only on the target are kept, unless you choose to delete what isn’t in the file.</p>

      <h3 className="editor-h">1. File</h3>
      {vfile ? (
        <div className="conn-chip file-chip"><span className="dot ok" /><div className="who"><VaultFileSummary f={vfile} /></div>
          <button type="button" className="btn ghost small" onClick={() => { setVfile(null); stale(); }}>Change</button></div>
      ) : file ? (
        <div className="conn-chip file-chip"><span className="dot ok" /><div className="who"><FileSummary f={file} /></div>
          <button type="button" className="btn ghost small" onClick={() => { setFileId(null); stale(); }}>Change</button></div>
      ) : (
        <div className="row">
          {files.length > 0 && (
            <select value="" aria-label="Opened files" onChange={(e) => { if (e.target.value) { setFileId(e.target.value); stale(); } }}>
              <option value="">An opened file…</option>
              {files.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
            </select>
          )}
          <FileLoader onLoaded={(f) => { onFile(f); setFileId(f.id); stale(); }} onVault={openVault} />
        </div>
      )}

      <h3 className="editor-h">2. Target</h3>
      {usable.length === 0 ? <div className="notice info">Connect a Vault and choose a mount on the left or right side above.</div> : (
        <select value={target?.side} aria-label="Import into" onChange={(e) => { setTo(e.target.value as "left" | "right"); stale(); }}>
          {usable.map((s) => <option key={s.side} value={s.side}>{s.side === "left" ? "◧ " : ""}{s.label}{s.side === "right" ? " ◨" : ""}</option>)}
        </select>
      )}
      {vfile && (
        <>
          <p className="subtle">A Vault export names its own mounts: the side’s mount is ignored, and each mount goes where the table says. Namespaces are relative to the one you signed in to{target?.namespace ? <> (<span className="mono">{target.namespace}</span>)</> : ""}; Lockstep never creates namespaces.</p>
          <table className="vx-picks">
            <thead><tr><th>Import</th><th>From the file</th><th>Into namespace</th><th>Into mount</th></tr></thead>
            <tbody>
              {picks.map((p, i) => {
                const src = where(p.namespace, p.mount);
                const sec = vfile.vault.sections[i];
                return (
                  <tr key={src} className={p.on ? "" : "off"}>
                    <td><input type="checkbox" checked={p.on} aria-label={`Import ${src}`} onChange={(e) => setPick(i, { on: e.target.checked })} /></td>
                    <td><span className="mono">{src}</span> <span className="subtle">KV v{sec.kv_version} · {plural(sec.export.secrets.length, "secret")}</span></td>
                    <td><input className="mono narrow" type="text" value={p.target_namespace} disabled={!p.on} placeholder={target?.namespace ? `(${target.namespace})` : "(the one you signed in to)"}
                               aria-label={`Target namespace for ${src}`} onChange={(e) => setPick(i, { target_namespace: e.target.value })} /></td>
                    <td><input className="mono" type="text" value={p.target_mount} disabled={!p.on}
                               aria-label={`Target mount for ${src}`} onChange={(e) => setPick(i, { target_mount: e.target.value })} /></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <label className="inline-check">
            <input type="checkbox" checked={createMounts} onChange={(e) => { setCreateMounts(e.target.checked); stale(); }} />
            Create missing mounts <span className="subtle">(as KV v2, with the exported description and settings; existing mounts keep theirs)</span>
          </label>
        </>
      )}

      <h3 className="editor-h">3. Rules <span className="subtle">(optional)</span></h3>
      <IgnoreInputs id="Import" paths={paths} keys={keys} onPaths={(v) => { setPaths(v); stale(); }} onKeys={(v) => { setKeys(v); stale(); }} />
      <div className="field"><span>Transforms <span className="subtle">(applied in order, after leaving things out; text values only)</span></span>
        {transforms.map((t, i) => (
          <div className="transform-row" key={i} role="group" aria-label={`Transform ${i + 1}`}>
            <select value={t.op} aria-label={`Transform ${i + 1} operation`} onChange={(e) => setT(i, { op: e.target.value as Transform["op"] })}>
              {OPS.map((o) => <option key={o.op} value={o.op}>{o.label}</option>)}
            </select>
            <span className="subtle">in</span>
            <select value={t.target} aria-label={`Transform ${i + 1} applies to`} onChange={(e) => setT(i, { target: e.target.value as Transform["target"] })}>
              <option value="values">values</option><option value="keys">key names</option><option value="paths">paths</option>
            </select>
            {t.op === "replace" && <input className="mono" type="text" value={t.find} placeholder="find" aria-label={`Transform ${i + 1} find`} onChange={(e) => setT(i, { find: e.target.value })} />}
            {["replace", "prefix", "suffix"].includes(t.op) && (
              <input className="mono" type="text" value={t.with} placeholder={t.op === "replace" ? "replace with" : "text"}
                     aria-label={`Transform ${i + 1} ${t.op === "replace" ? "replace with" : "text"}`} onChange={(e) => setT(i, { with: e.target.value })} />
            )}
            <span className="subtle">for paths</span>
            <input className="mono narrow" type="text" value={t.path} aria-label={`Transform ${i + 1} path filter`} onChange={(e) => setT(i, { path: e.target.value || "**" })} />
            {t.target !== "paths" && <>
              <span className="subtle">keys</span>
              <input className="mono narrow" type="text" value={t.key} aria-label={`Transform ${i + 1} key filter`} onChange={(e) => setT(i, { key: e.target.value || "*" })} />
            </>}
            <span className="transform-tools">
              <button type="button" className="btn ghost icon small" disabled={i === 0} aria-label={`Move transform ${i + 1} up`} onClick={() => move(i, -1)}>↑</button>
              <button type="button" className="btn ghost icon small" disabled={i === transforms.length - 1} aria-label={`Move transform ${i + 1} down`} onClick={() => move(i, 1)}>↓</button>
              <button type="button" className="btn ghost icon small" aria-label={`Remove transform ${i + 1}`} onClick={() => { setTransforms(transforms.filter((_, j) => j !== i)); stale(); }}>✕</button>
            </span>
          </div>
        ))}
        <div className="row">
          <button type="button" className="btn small" onClick={() => { setTransforms([...transforms, newTransform()]); stale(); }}>＋ Add transform</button>
          <span className="spacer" />
          <button type="button" className="btn ghost small" onClick={() => download("lockstep-import-rules.json", { $schema: RULES_SCHEMA, ...rules() })}>Save rules</button>
          <button type="button" className="btn ghost small" onClick={() => rulesFile.current?.click()}>Load rules</button>
          <input ref={rulesFile} type="file" accept="application/json,.json" hidden aria-label="Rules file" onChange={async (e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (!f) return;
            try {
              const r = JSON.parse(await f.text()) as Partial<ImportRules>;
              setPaths((r.ignore_paths ?? []).join("\n"));
              setKeys((r.ignore_keys ?? []).map((k) => ({ key: k.key, path: k.path ?? "**" })));
              setTransforms((r.transforms ?? []).map((t) => ({ ...newTransform(), ...t })));
              stale();
            } catch { setError("That rules file isn't valid JSON."); }
          }} />
        </div>
      </div>

      <h3 className="editor-h">4. Delete what isn’t in the file <span className="subtle">(optional)</span></h3>
      <label className="inline-check">
        <input type="checkbox" checked={deleteMissing} onChange={(e) => { setDeleteMissing(e.target.checked); stale(); }} />
        Make the target match the file: remove keys the file doesn’t have, and delete secrets under the target that aren’t in it
      </label>
      {deleteMissing && (
        <div className="notice warn">
          Secrets are soft-deleted (<span className="mono">vault kv undelete</span> restores them) and removed keys stay in the version history.
          To protect a secret, add it to the file with no data: <span className="mono">{'{"path": "…", "keep": true}'}</span>.
          The preview lists everything before anything changes.
        </div>
      )}

      {error && <div className="notice error" role="alert">{error}</div>}
      <div className="row">
        <button type="button" className="btn primary" disabled={busy || !(file || vfile) || !target?.ref || (vfile !== null && !picks.some((p) => p.on))}
                onClick={vfile ? runVaultPreview : runPreview}>
          {busy && !preview && !vpreview && <span className="spinner" />} Preview import
        </button>
      </div>

      {vfile && vpreview && !vapplied && (
        <VaultPreview sections={vpreview.sections} reveal={reveal} deleteMissing={deleteMissing} targetLabel={vpreview.label}
                      confirmed={confirmed} onConfirm={setConfirmed} busy={busy} onImport={runVaultImport} />
      )}
      {vfile && vapplied && <VaultApplied sections={vapplied} onError={setError} />}
      {!vfile && preview && !applied && (
        <div className="import-preview">
          <div className="notice info">
            {preview.prepared.secrets} secret{preview.prepared.secrets === 1 ? "" : "s"} after the rules
            {preview.prepared.ignored_paths + preview.prepared.ignored_keys > 0 && ` (left out: ${preview.prepared.ignored_paths} secret(s), ${preview.prepared.ignored_keys} key(s))`}
            {preview.prepared.paths_changed + preview.prepared.keys_changed + preview.prepared.values_changed > 0 &&
              `; changed: ${preview.prepared.paths_changed} path(s), ${preview.prepared.keys_changed} key name(s), ${preview.prepared.values_changed} value(s)`}.
            {" "}{counts.ready ?? 0} to write, {counts.noop ?? 0} already the same
            {deleteMissing && `, ${toDelete} to delete`}
            {blocked > 0 && `, ${blocked} can’t be done`}.
            {preview.prepared.kept > 0 && ` ${plural(preview.prepared.kept, "secret")} kept as they are.`}
          </div>
          {toDelete > 0 && <div className="notice warn">{plural(toDelete, "secret")} on the target {toDelete === 1 ? "isn’t" : "aren’t"} in the file and will be deleted.</div>}
          {preview.warnings.map((w) => <div key={w} className="notice warn">{w}</div>)}
          {preview.prepared.problems.map((p) => <div key={p.path} className="notice error">Left out <span className="mono">{p.path}</span>: {p.message}</div>)}
          <PlanList plans={preview.plans.filter((p) => p.status !== "noop")} reveal={reveal} />
          {ready.length > 0 && (
            <div className="row">
              <label className="confirm"><input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
                {toWrite > 0 ? `Write ${plural(toWrite, "secret")}` : ""}{toWrite > 0 && toDelete > 0 ? " and " : ""}{toDelete > 0 ? `${toWrite > 0 ? "delete" : "Delete"} ${plural(toDelete, "secret")}` : ""} {toDelete > 0 ? "in" : "to"} <strong>{target?.label}</strong></label>
              <span className="spacer" />
              <button type="button" className="btn primary" disabled={!confirmed || busy} onClick={runImport}>{busy && <span className="spinner" />} Import</button>
            </div>
          )}
        </div>
      )}
      {!vfile && applied && (
        <div className="import-preview" role="status">
          <div className={`notice ${applied.summary.applied ? "info" : "warn"}`}>
            {applied.summary.applied - deleted} written{deleted > 0 && `, ${deleted} deleted`}{applied.summary.conflict + applied.summary.denied + applied.summary.error > 0 &&
              `, ${applied.summary.conflict + applied.summary.denied + applied.summary.error} not written`}.
          </div>
          <ul className="plan-list">
            {applied.results.map((r) => (
              <li key={r.path} className="plan"><div className="plan-head"><span className="mono">{r.target}</span>
                <span className={`badge ${r.status === "applied" ? "equal" : r.status === "noop" ? "unknown" : r.status === "conflict" ? "different" : "error"}`}>
                  {r.action === "delete" && r.status === "applied" ? "Deleted" : { applied: "Written", noop: "No change", conflict: "Conflict: not written", denied: "Denied", invalid: "Skipped", error: "Failed", skipped: "Not attempted" }[r.status]}
                </span></div>
                <div className="subtle">{r.status !== "applied" ? r.message : r.action === "delete" ? `v${r.old_version} deleted` : `v${r.old_version ?? "—"} → v${r.new_version} · ${r.keys.join(", ")}`}</div></li>
            ))}
          </ul>
          {applied.summary.applied > 0 && (
            <div className="row">
              <button type="button" className="btn ghost" disabled={Boolean(undoFile)}
                      title="A signed file that puts back what the import wrote and deleted, for you or someone else to apply in Sync plans"
                      onClick={async () => { try { setUndoFile(await downloadUndoPlan(applied.results)); } catch (e) { setError((e as Error).message); } }}>
                {undoFile ? `Undo plan saved as ${undoFile}` : "Make an undo plan"}</button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}

const STATE_LABEL = { existing: "Existing mount", new: "New mount (KV v2)", skipped: "Skipped" } as const;

function SectionHead({ s }: { s: { namespace: string; mount: string; target_namespace: string; target_mount: string } }) {
  const src = where(s.namespace, s.mount);
  const dst = where(s.target_namespace, s.target_mount);
  return <span className="mono">{src === dst ? src : <>{src} <span className="dir-r">→</span> {dst}</>}</span>;
}

function VaultPreview({ sections, reveal, deleteMissing, targetLabel, confirmed, onConfirm, busy, onImport }: {
  sections: SectionPreview[]; reveal: boolean; deleteMissing: boolean; targetLabel: string;
  confirmed: boolean; onConfirm: (v: boolean) => void; busy: boolean; onImport: () => void;
}) {
  const live = sections.filter((x) => x.state === "existing");
  const ready = live.flatMap((x) => x.plans.filter((p) => p.status === "ready"));
  const dels = ready.filter((p) => p.action === "delete").length;
  const writes = ready.length - dels + sections.filter((x) => x.state === "new").reduce((a, x) => a + (x.prepared?.secrets ?? 0), 0);
  const same = live.reduce((a, x) => a + x.plans.filter((p) => p.status === "noop" && p.action !== "delete").length, 0);
  const blocked = live.reduce((a, x) => a + x.plans.filter((p) => !["ready", "noop"].includes(p.status)).length, 0);
  const labels = live.reduce((a, x) => a + x.labels.length, 0);
  const created = sections.filter((x) => x.state === "new").length;
  const skipped = sections.filter((x) => x.state === "skipped").length;
  const actions = [writes && `write ${plural(writes, "secret")}`, dels && `delete ${plural(dels, "secret")}`,
                   labels && `restore ${plural(labels, "label")}`, created && `create ${plural(created, "mount")}`].filter(Boolean) as string[];
  const what = actions.length > 1 ? `${actions.slice(0, -1).join(", ")} and ${actions[actions.length - 1]}` : actions[0] ?? "";
  return (
    <div className="import-preview">
      <div className="notice info">
        {writes} to write, {same} already the same{deleteMissing && `, ${dels} to delete`}{labels > 0 && `, ${plural(labels, "label")} to restore`}
        {blocked > 0 && `, ${blocked} can’t be done`}{created > 0 && `, ${plural(created, "mount")} to create`}{skipped > 0 && `, ${plural(skipped, "mount")} skipped`}.
      </div>
      {dels > 0 && <div className="notice warn">{plural(dels, "secret")} on the target {dels === 1 ? "isn’t" : "aren’t"} in the file and will be deleted.</div>}
      {sections.map((x) => (
        <div key={where(x.namespace, x.mount)} className="vx-section">
          <div className="section-head plan-head"><SectionHead s={x} />
            <span className={`badge ${x.state === "new" ? "equal" : x.state === "skipped" ? "error" : "unknown"}`}>{STATE_LABEL[x.state]}</span></div>
          {x.state === "skipped" && <div className="subtle">{x.reason}</div>}
          {x.state === "new" && <div className="subtle">{plural(x.prepared?.secrets ?? 0, "secret")} will be written into the new mount.</div>}
          {x.warnings.map((w) => <div key={w} className="notice warn">{w}</div>)}
          {x.prepared?.problems.map((p) => <div key={p.path} className="notice error">Left out <span className="mono">{p.path}</span>: {p.message}</div>)}
          {x.labels.length > 0 && <div className="subtle">Custom metadata restored on {plural(x.labels.length, "unchanged secret")}: <span className="mono">{x.labels.join(", ")}</span></div>}
          {x.state === "existing" && <PlanList plans={x.plans.filter((p) => p.status !== "noop")} reveal={reveal} />}
        </div>
      ))}
      {actions.length > 0 && (
        <div className="row">
          <label className="confirm"><input type="checkbox" checked={confirmed} onChange={(e) => onConfirm(e.target.checked)} />
            {what[0].toUpperCase() + what.slice(1)} in <strong>{targetLabel}</strong></label>
          <span className="spacer" />
          <button type="button" className="btn primary" disabled={!confirmed || busy} onClick={onImport}>{busy && <span className="spinner" />} Import</button>
        </div>
      )}
    </div>
  );
}

function VaultApplied({ sections, onError }: { sections: SectionResult[]; onError: (message: string | null) => void }) {
  const [undoFile, setUndoFile] = useState<string | null>(null);
  const undo = vaultUndoWrites(sections);
  const results = sections.flatMap((x) => x.result?.results ?? []);
  const deleted = results.filter((r) => r.action === "delete" && r.status === "applied").length;
  const written = results.filter((r) => r.status === "applied").length - deleted;
  const notWritten = results.filter((r) => !["applied", "noop"].includes(r.status)).length + sections.reduce((a, x) => a + x.not_written.length, 0);
  const created = sections.filter((x) => x.created).length;
  const labels = sections.reduce((a, x) => a + x.labels_restored, 0);
  const failed = sections.filter((x) => x.error).length + sections.reduce((a, x) => a + x.labels_failed.length, 0);
  const parts = [created && `${plural(created, "mount")} created`, `${plural(written, "secret")} written`, deleted && `${deleted} deleted`,
                 labels && `${plural(labels, "label")} restored`, notWritten && `${notWritten} not written`].filter(Boolean);
  return (
    <div className="import-preview" role="status">
      <div className={`notice ${failed || notWritten ? "warn" : "info"}`}>{parts.join(", ")}.</div>
      {sections.map((x) => {
        const res = x.result?.results ?? [];
        const wrote = res.some((r) => r.status === "applied") || x.labels_restored > 0;
        const missed = res.some((r) => !["applied", "noop"].includes(r.status)) || x.not_written.length > 0 || x.labels_failed.length > 0;
        const [badge, label] = x.error ? ["error", "Not imported"] : missed ? ["different", wrote ? "Partly written" : "Not written"]
          : wrote ? ["equal", x.created ? "Created and written" : "Written"] : ["unknown", x.created ? "Created, nothing to write" : "Nothing to write"];
        return (
        <div key={where(x.namespace, x.mount)} className="vx-section">
          <div className="section-head plan-head"><SectionHead s={x} />
            <span className={`badge ${badge}`}>{label}</span></div>
          {x.error && <div className="notice error">{x.error}</div>}
          {x.not_written.map((r) => <div key={r.path} className="subtle"><span className="mono">{r.path}</span>: not written: {r.message}</div>)}
          {x.labels_failed.length > 0 && <div className="notice warn">Custom metadata not written on <span className="mono">{x.labels_failed.join(", ")}</span></div>}
          {(x.result?.results ?? []).filter((r) => r.status !== "applied").map((r) => (
            <div key={r.path} className="subtle"><span className="mono">{r.path}</span>: {r.message}</div>
          ))}
        </div>
        );
      })}
      {undo.length > 0 && (
        <div className="row">
          <button type="button" className="btn ghost" disabled={Boolean(undoFile)}
                  title="A signed file that puts back the secrets this import wrote and deleted, for you or someone else to apply in Sync plans"
                  onClick={async () => { onError(null); try { setUndoFile(await downloadUndo(undo)); } catch (e) { onError((e as Error).message); } }}>
            {undoFile ? `Undo plan saved as ${undoFile}` : "Make an undo plan"}</button>
          {(created > 0 || labels > 0) && <span className="subtle">Secrets only: {[created && "created mounts stay", labels && "custom metadata isn’t put back"].filter(Boolean).join(", and ")}.</span>}
        </div>
      )}
    </div>
  );
}

const PLAN_LABEL: Record<string, string> = {
  ready: "Will be written", delete: "Will be deleted", noop: "Already the same", conflict: "Changed", denied: "No permission", invalid: "Can’t import", error: "Error",
};

function PlanList({ plans, reveal }: { plans: ChangePlan[]; reveal: boolean }) {
  if (!plans.length) return <div className="subtle">Nothing to do: the target already matches.</div>;
  return (
    <ul className="plan-list">
      {plans.map((p) => (
        <li key={p.path} className={`plan ${p.status}`}>
          <div className="plan-head">
            <span className="mono"><span className="muted">{p.source.path}</span> <span className="dir-r">→</span> {p.target.name} · {p.target.mount}/{p.target.path}</span>
            <span className={`badge ${p.status === "ready" && p.action !== "delete" ? "equal" : p.status === "conflict" || p.status === "ready" ? "different" : "error"}`}>
              {PLAN_LABEL[p.status === "ready" && p.action === "delete" ? "delete" : p.status]}</span>
          </div>
          <div className="subtle">{p.action === "delete" ? `Not in the file: target v${p.target.version ?? "—"} is soft-deleted`
            : p.target.state === "absent" ? "New secret on the target" : `Target v${p.target.version ?? "—"} → v${(p.target.version ?? 0) + 1}`}</div>
          {p.problems.map((m) => <div key={m} className="notice error">{m}</div>)}
          {p.warnings.map((m) => <div key={m} className="notice warn">{m}</div>)}
          <table className="plan-keys"><tbody>
            {p.keys.filter((k) => k.action !== "unchanged").map((k) => (
              <tr key={k.key} className={k.action}>
                <td className="mono">{k.key}</td>
                <td><span className={`action ${k.action}`}>{k.action}</span>{k.type_change && <span className="type-tag">type changes</span>}</td>
                {reveal && <td className="mono vals">{k.action === "remove" ? <s>{formatValue(k.target_value, false)}</s>
                  : <>{k.action === "update" && <><s>{formatValue(k.target_value, k.type_change)}</s> → </>}{formatValue(k.source_value, k.type_change)}</>}</td>}
              </tr>
            ))}
          </tbody></table>
        </li>
      ))}
    </ul>
  );
}
