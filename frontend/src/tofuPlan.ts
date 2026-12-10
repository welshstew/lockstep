// An OpenTofu plan (`tofu show -json plan.out`) holds every sensitive value in plain text, Vault
// secrets included. This keeps only the resource types and fields the server says a review reads,
// so nothing else in the file ever leaves the browser.

export interface PlanFields {
  provider_suffix: string;
  types: Record<string, string[]>;
}

export interface FilteredPlan {
  plan: Record<string, unknown>; // safe to upload
  kept: number; // changes a review reads
  dropped: number; // other changes, left out
  texts: Record<string, { before: string; after: string }>; // policy texts by resource address
}

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj | null => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : null);
const str = (v: unknown) => (typeof v === "string" ? v : "");

const pick = (v: unknown, fields: string[]): Obj | null => {
  const o = obj(v);
  return o && Object.fromEntries(fields.filter((f) => Object.hasOwn(o, f)).map((f) => [f, o[f]]));
};

/** Of the provider blocks, only which are Vault's and the namespace each sets, if it's a constant. */
function vaultProviders(doc: Obj): Obj {
  const out: Obj = {};
  for (const [key, v] of Object.entries(obj(obj(doc.configuration)?.provider_config) ?? {})) {
    const p = obj(v);
    if (p?.name !== "vault") continue;
    const ns = obj(obj(p.expressions)?.namespace);
    out[key] = { name: "vault", ...(ns ? { expressions: { namespace: typeof ns.constant_value === "string" ? { constant_value: ns.constant_value } : {} } } : {}) };
  }
  return out;
}

export function filterPlan(text: string, fields: PlanFields): FilteredPlan {
  let doc: Obj | null;
  try { doc = obj(JSON.parse(text)); } catch {
    throw new Error("That file isn’t JSON. Make one with: tofu plan -out plan.out, then tofu show -json plan.out > plan.json");
  }
  if (doc && !("resource_changes" in doc) && !("planned_values" in doc)) {
    throw new Error("values" in doc
      ? "That’s OpenTofu state, not a plan. Make a plan with: tofu plan -out plan.out, then tofu show -json plan.out > plan.json"
      : "That file isn’t an OpenTofu plan. Make one with: tofu plan -out plan.out, then tofu show -json plan.out > plan.json");
  }
  const raw = doc?.resource_changes ?? [];
  if (!doc || !Array.isArray(raw)) throw new Error("That file isn’t what tofu show -json writes.");

  const changes: Obj[] = [];
  const texts: FilteredPlan["texts"] = {};
  let dropped = 0;
  for (const item of raw) {
    const rc = obj(item), ch = obj(rc?.change);
    const type = str(rc?.type), address = str(rc?.address);
    const actions = Array.isArray(ch?.actions) ? ch.actions.filter((a) => typeof a === "string") : [];
    if (["no-op", "read", "forget"].includes(actions.join())) continue; // nothing changes
    if (!rc || !ch || (rc.mode ?? "managed") !== "managed" || rc.deposed || !Object.hasOwn(fields.types, type)
        || !str(rc.provider_name).endsWith(fields.provider_suffix)) { dropped++; continue; }
    const allowed = fields.types[type];
    const before = pick(ch.before, [...allowed, "namespace"]), after = pick(ch.after, [...allowed, "namespace"]);
    const unknown = obj(ch.after_unknown);
    changes.push({
      address, type, mode: "managed", provider_name: str(rc.provider_name),
      change: { actions, before, after,
                after_unknown: Object.fromEntries(allowed.filter((f) => unknown?.[f] === true).map((f) => [f, true])) },
    });
    if (type === "vault_policy") texts[address] = { before: str(before?.policy), after: str(after?.policy) };
  }
  return {
    plan: { format_version: str(doc.format_version), terraform_version: str(doc.terraform_version),
            resource_changes: changes, configuration: { provider_config: vaultProviders(doc) } },
    kept: changes.length, dropped, texts,
  };
}
