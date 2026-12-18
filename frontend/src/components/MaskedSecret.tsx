import { useState } from "react";

/** A one-time secret (an export key, a wrapping token): masked until shown, like values in a
 * comparison. Copying doesn't need it shown. */
export function MaskedSecret({ text, label, className = "mono share-token" }: { text: string; label: string; className?: string }) {
  const [shown, setShown] = useState(false);
  return (
    <span className="masked-secret">
      <code className={className} aria-label={label}>{shown ? text : "••••••••••••"}</code>
      <button type="button" className="btn ghost small" aria-pressed={shown}
              aria-label={`${shown ? "Hide" : "Show"} ${label.toLowerCase()}`} onClick={() => setShown(!shown)}>
        {shown ? "Hide" : "Show"}
      </button>
    </span>
  );
}
