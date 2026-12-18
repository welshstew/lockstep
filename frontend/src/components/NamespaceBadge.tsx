/** Marks a connection that's in a namespace (Vault Enterprise, OpenBao). Nothing for the root namespace. */
export function NamespaceBadge({ ns }: { ns: string | null | undefined }) {
  const n = (ns ?? "").replace(/^\/+|\/+$/g, "");
  if (!n) return null;
  return (
    <span className="ns-badge" title={`Namespace ${n}: everything here is inside it`}>
      <span className="ns-badge-k">namespace</span> <span className="mono">{n}</span>
    </span>
  );
}
