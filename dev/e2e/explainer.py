"""Record the explainer video's picture: drive the real app against the seeded dev Vaults, one
scene per narration line, and save the frames with their times. scripts/make-explainer.py
makes the narration, runs this, and puts picture, sound and captions together.

    VIDEO_DIR/plan.json      in:  [{"id", "seconds", "captions": [[start, end, text], ...]}, ...]
    VIDEO_DIR/frames/*.jpg   out: frames from Chrome's screencast (1920x1080)
    VIDEO_DIR/timeline.json  out: each scene's start and end (epoch seconds), and every frame's time

Like screenshots.py it only reads, except for staging a copy it never applies.
"""

from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright

from screenshots import BASE, api, compare, row, scroll_to, sign_in

DIR = Path(os.environ.get("VIDEO_DIR", "/video"))
VIEWPORT = {"width": 1280, "height": 720}  # at device scale 1.5: 1920x1080 frames
LEAD = 0.3  # seconds of picture before the narration starts

# A visible cursor and the captions, drawn by the page itself (headless Chrome shows no cursor;
# the captions follow a schedule in sessionStorage, so they survive navigations).
OVERLAY = r"""
(() => {
  const install = () => {
    if (document.getElementById('vid-cursor') || !document.body) return;
    const st = document.createElement('style');
    st.textContent = `
      #vid-cursor { position: fixed; z-index: 2147483647; left: 0; top: 0; width: 22px; height: 22px;
        pointer-events: none; transition: transform .55s cubic-bezier(.3,.7,.2,1); transform: translate(640px, 760px); }
      #vid-cursor svg { filter: drop-shadow(0 1px 2px rgba(0,0,0,.45)); }
      .vid-ripple { position: fixed; z-index: 2147483646; width: 34px; height: 34px; margin: -17px 0 0 -17px;
        border-radius: 50%; border: 3px solid #4f6bed; pointer-events: none; animation: vid-r .5s ease-out forwards; }
      @keyframes vid-r { from { transform: scale(.3); opacity: 1 } to { transform: scale(1.4); opacity: 0 } }
      #vid-cap { position: fixed; z-index: 2147483645; left: 50%; bottom: 28px; transform: translateX(-50%);
        max-width: 960px; padding: 10px 20px; border-radius: 10px; background: rgba(16,18,24,.86); color: #fff;
        font: 500 22px/1.35 system-ui, -apple-system, "Segoe UI", sans-serif; text-align: center;
        pointer-events: none; opacity: 0; transition: opacity .2s; }
      #vid-cap.on { opacity: 1; }`;
    document.head.appendChild(st);
    const c = document.createElement('div');
    c.id = 'vid-cursor';
    c.innerHTML = '<svg viewBox="0 0 24 24" width="22" height="22"><path d="M3 2l7 19 2.6-7.6L20 11z" fill="#111" stroke="#fff" stroke-width="1.6" stroke-linejoin="round"/></svg>';
    const last = sessionStorage.getItem('vid-cursor-at');
    if (last) c.style.transform = last;
    document.body.appendChild(c);
    const cap = document.createElement('div');
    cap.id = 'vid-cap';
    document.body.appendChild(cap);
    setInterval(() => {
      let sched = [];
      try { sched = JSON.parse(sessionStorage.getItem('vid-captions') || '[]'); } catch (e) {}
      const now = Date.now() / 1000;
      const hit = sched.find(([a, b]) => now >= a && now < b);
      const text = hit ? hit[2] : '';
      if (cap.textContent !== text && text) cap.textContent = text;
      cap.classList.toggle('on', !!text);
    }, 80);
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', install); else install();
})();
"""


class Recorder:
    def __init__(self, page: Page):
        self.page = page
        self.frames: list[tuple[float, str]] = []
        (DIR / "frames").mkdir(parents=True, exist_ok=True)
        self.cdp = page.context.new_cdp_session(page)
        self.cdp.on("Page.screencastFrame", self._frame)
        self.cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 92, "maxWidth": 1920, "maxHeight": 1080})

    def _frame(self, ev: dict) -> None:
        ts = ev["metadata"].get("timestamp") or time.time()
        name = f"{len(self.frames):06d}.jpg"
        (DIR / "frames" / name).write_bytes(base64.b64decode(ev["data"]))
        self.frames.append((ts, name))
        self.cdp.send("Page.screencastFrameAck", {"sessionId": ev["sessionId"]})

    def stop(self) -> None:
        self.cdp.send("Page.stopScreencast")


def pause(page: Page, seconds: float) -> None:
    page.wait_for_timeout(int(seconds * 1000))  # not time.sleep: frames arrive on Playwright's loop


def point(page: Page, locator) -> None:
    """Glide the cursor to the middle of an element."""
    locator.scroll_into_view_if_needed()
    box = locator.bounding_box()
    x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
    page.evaluate("""([x, y]) => { const c = document.getElementById('vid-cursor'); if (!c) return;
        const t = `translate(${x}px, ${y}px)`; c.style.transform = t; sessionStorage.setItem('vid-cursor-at', t); }""", [x, y])
    pause(page, 0.65)


def click(page: Page, locator) -> None:
    point(page, locator)
    box = locator.bounding_box()
    page.evaluate("""([x, y]) => { const r = document.createElement('div'); r.className = 'vid-ripple';
        r.style.left = x + 'px'; r.style.top = y + 'px'; document.body.appendChild(r); setTimeout(() => r.remove(), 600); }""",
                  [box["x"] + box["width"] / 2, box["y"] + box["height"] / 2])
    locator.click()


def choose(page: Page, select, label: str) -> None:
    point(page, select)
    select.select_option(label=label)


# ---------------------------------------------------------------- the scenes
# Each scene: setup (not in the video) and then what's shown while its narration plays.

def setup_intro(page: Page) -> None:
    page.goto(BASE)
    for c in api(page, "GET", "/api/connections"):
        api(page, "DELETE", f"/api/connections/{c['id']}")
    page.evaluate("localStorage.clear(); localStorage.setItem('lockstep.view', 'compare')")
    page.reload()
    expect(page.get_by_text("This Vault offers").first).to_be_visible()


def intro(page: Page) -> None:
    pause(page, 1.5)
    point(page, page.locator(".sides .side-card").first)
    pause(page, 1.2)
    point(page, page.locator(".sides .side-card").nth(1))


def setup_compare(page: Page) -> None:
    sign_in(page, "app-config")
    expect(page.get_by_role("button", name="Compare", exact=True)).to_be_visible()


def compare_scene(page: Page) -> None:
    pause(page, 1.2)
    click(page, page.get_by_role("button", name="Compare", exact=True))
    expect(page.locator(".secret").first).to_be_visible()
    pause(page, 0.8)
    scroll_to(page.locator(".results-head"), 12)
    pause(page, 1.0)
    point(page, page.locator(".secret .badge").first)


def detail(page: Page) -> None:
    r = row(page, "payments/db")
    click(page, r.locator(".secret-head"))
    expect(r.locator(".key-row").first).to_be_visible()
    pause(page, 0.5)
    scroll_to(r, 40)
    pause(page, 0.6)
    point(page, r.locator(".key-row").filter(has_text="password").first)


def copy_review(page: Page) -> None:
    r = row(page, "payments/db")
    click(page, r.get_by_role("button", name="Copy password from left to right"))
    expect(page.locator(".changeset-bar")).to_be_visible()
    pause(page, 1.2)
    click(page, page.get_by_role("button", name="Review & apply…"))
    expect(page.locator("dialog.review .plan").first).to_be_visible()
    pause(page, 2.0)
    point(page, page.locator("dialog.review").get_by_role("button", name="Save as plan"))


def setup_profile(page: Page) -> None:
    page.locator("dialog.review").get_by_role("button", name="Cancel").click()
    sign_in(page, "app-config")
    compare(page)


def profile(page: Page) -> None:
    choose(page, page.locator("section.profile-bar").get_by_role("combobox"), "Prod ↔ staging services")
    pause(page, 0.4)
    click(page, page.get_by_role("button", name="Compare", exact=True))
    expect(page.locator(".secret").first).to_be_visible()
    click(page, page.locator(".chip", has_text="Everything"))
    db = page.locator(".secret").filter(has=page.locator(".map-l", has_text="services/billing/prod/db"))
    click(page, db.locator(".secret-head"))
    expect(db.locator(".key-row.ignored")).to_have_count(1)
    scroll_to(page.locator(".profile-bar"))
    pause(page, 0.5)
    point(page, db.locator(".key-row.ignored"))


def setup_matrix(page: Page) -> None:
    for c in api(page, "GET", "/api/connections"):
        api(page, "DELETE", f"/api/connections/{c['id']}")
    a = api(page, "POST", "/api/connections", {"preset_id": 0, "auth": {"method": "userpass", "username": "bob", "password": "password"}})
    b = api(page, "POST", "/api/connections", {"preset_id": 1, "auth": {"method": "userpass", "username": "bob", "password": "password"}})
    page.evaluate("localStorage.setItem('lockstep.view', 'compare')")
    page.evaluate("s => localStorage.setItem('lockstep.sides', JSON.stringify(s))",
                  [{"connId": a["id"], "mount": "apps-baseline", "prefix": ""}, {"connId": b["id"], "mount": "apps", "prefix": ""}])
    page.goto(BASE)
    page.get_by_role("tab", name="Matrix", exact=True).click()
    setup = page.get_by_label("Environment matrix setup")
    setup.get_by_label("Baseline name").fill("release")
    setup.get_by_label("Environment 1 name").fill("dev")
    setup.get_by_label("Environment 1 profile").select_option(label="Release ↔ dev: apps (ELP rename)")
    setup.get_by_role("button", name="Add environment").click()
    env2 = setup.locator(".matrix-env").nth(1)
    setup.get_by_label("Environment 2 name").fill("test")
    env2.locator(".field", has_text="KV secret engine").locator("select").select_option(value="apps")
    setup.get_by_label("Environment 2 profile").select_option(label="Release ↔ test: apps")
    page.evaluate("window.scrollTo(0, 0)")


def matrix(page: Page) -> None:
    setup = page.get_by_label("Environment matrix setup")
    click(page, setup.get_by_role("button", name="Compare all"))
    grid = page.get_by_label("Environment matrix", exact=True)
    expect(grid.locator("tbody tr").first).to_be_visible()
    pause(page, 0.4)
    scroll_to(grid, 12)
    pause(page, 0.8)
    point(page, grid.locator("tbody tr").filter(has_text="batch_size").locator("td.mcell").first)


def setup_expiry(page: Page) -> None:
    sign_in(page, "certs")
    page.get_by_role("tab", name="Certificate expiry").click()
    expect(page.get_by_role("button", name="Scan for certificates")).to_be_visible()
    page.evaluate("window.scrollTo(0, 0)")


def expiry(page: Page) -> None:
    click(page, page.get_by_role("button", name="Scan for certificates"))
    expect(page.locator(".expiry-table tbody tr").first).to_be_visible()
    pause(page, 0.5)
    scroll_to(page.locator(".tiles"), 12)
    pause(page, 0.6)
    point(page, page.locator(".tile", has_text="Expired or not yet valid"))


END_CARD = """<!doctype html><html><head><meta charset="utf-8"><style>
  html, body { margin: 0; height: 100%; background: #f7f8fa; color: #16181d;
    font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
  main { height: 100%; display: grid; place-content: center; justify-items: center; gap: 18px; text-align: center; }
  h1 { margin: 0; font-size: 64px; letter-spacing: -1px; }
  p { margin: 0; font-size: 26px; color: #4a4f5c; }
  .url { font-size: 30px; font-weight: 600; color: #4f6bed; margin-top: 10px; }
  code { font: 500 20px ui-monospace, Menlo, monospace; background: #fff; border: 1px solid #dde1e8;
    border-radius: 8px; padding: 10px 16px; color: #16181d; }
</style></head><body><main>
  <svg viewBox="0 0 64 64" width="96" height="96"><rect width="64" height="64" rx="14" fill="#16181d"/>
    <rect x="14" y="14" width="15" height="36" rx="3" fill="#4f6bed"/><rect x="35" y="14" width="15" height="36" rx="3" fill="#e0864a"/></svg>
  <h1>Lockstep</h1>
  <p>Compare, inspect and sync secrets across Vault and OpenBao</p>
  <code>lockstep compare --baseline base.json&nbsp;&nbsp;·&nbsp;&nbsp;uses: welshstew/lockstep@v1.0.0</code>
  <div class="url">demo.getlockstep.cloud</div>
  <p style="font-size:20px">getlockstep.cloud · github.com/welshstew/lockstep</p>
</main></body></html>"""


def setup_end(page: Page) -> None:
    page.goto(f"{BASE}/healthz")  # same origin, so sessionStorage (captions) carries over
    page.set_content(END_CARD)
    page.evaluate(OVERLAY)
    page.evaluate("document.getElementById('vid-cursor')?.remove()")  # nothing to point at


def end(page: Page) -> None:
    pause(page, 1.0)


SCENES = {
    "intro": (setup_intro, intro), "compare": (setup_compare, compare_scene), "detail": (None, detail),
    "copy": (None, copy_review), "profile": (setup_profile, profile), "matrix": (setup_matrix, matrix),
    "expiry": (setup_expiry, expiry), "end": (setup_end, end),
}


def main() -> None:
    plan = json.loads((DIR / "plan.json").read_text())
    timeline = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        ctx = browser.new_context(viewport=VIEWPORT, device_scale_factor=1.5, color_scheme="light")
        ctx.add_init_script(OVERLAY)
        page = ctx.new_page()
        page.set_default_timeout(20000)
        page.goto(BASE)
        rec = Recorder(page)
        for scene in plan:
            setup, show = SCENES[scene["id"]]
            if setup:
                setup(page)
            pause(page, 0.3)  # let the set-up screen paint before the scene starts
            t0 = time.time()
            page.evaluate("s => sessionStorage.setItem('vid-captions', JSON.stringify(s))",
                          [[t0 + LEAD + a, t0 + LEAD + b, text] for a, b, text in scene["captions"]])
            show(page)
            left = t0 + scene["seconds"] - time.time()
            if left > 0:
                pause(page, left)
            timeline.append({"id": scene["id"], "start": t0, "end": time.time()})
            print(f"{scene['id']}: {time.time() - t0:.1f}s (narration {scene['seconds']:.1f}s)", flush=True)
        page.evaluate("sessionStorage.removeItem('vid-captions')")
        pause(page, 0.3)
        rec.stop()
        ctx.close()
        browser.close()
    (DIR / "timeline.json").write_text(json.dumps({"scenes": timeline, "frames": rec.frames}))


if __name__ == "__main__":
    main()
