// Vault Enterprise and OpenBao namespaces: a connection signed in to one is named with it everywhere,
// so two namespaces of one Vault (team-a and org/team-a) are never shown alike.

const clean = (ns: string | null | undefined) => (ns ?? "").replace(/^\/+|\/+$/g, "");

/** "Vault B", or "Vault B · namespace org/team-a" */
export function connName(c: { name: string; namespace: string | null }): string {
  const ns = clean(c.namespace);
  return ns ? `${c.name} · namespace ${ns}` : c.name;
}

/** A path within a namespace, written as Vault's CLI and UI show it: "org/team-a/secret/" */
export function withNamespace(ns: string | null | undefined, path: string): string {
  const n = clean(ns);
  return n ? `${n}/${path}` : path;
}
