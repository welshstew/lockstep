import { useEffect, useRef, useState } from "react";

/** Copy text to the clipboard: false when the browser doesn't allow it (no permission, or not a
 * secure page). */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/** A Copy button that says whether it worked. */
export function CopyButton({ text, label = "Copy", className = "btn ghost small", disabled, title }: {
  text: string; label?: string; className?: string; disabled?: boolean; title?: string;
}) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return (
    <button type="button" className={className} disabled={disabled}
            title={state === "failed" ? "The browser didn’t allow copying: select the text and copy it yourself" : title}
            onClick={async () => {
              const ok = await copyText(text);
              setState(ok ? "copied" : "failed");
              window.clearTimeout(timer.current);
              timer.current = window.setTimeout(() => setState("idle"), ok ? 1500 : 4000);
            }}>
      {state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : label}
    </button>
  );
}
