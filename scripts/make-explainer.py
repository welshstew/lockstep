#!/usr/bin/env python3
"""Make the explainer video: narration from ElevenLabs, picture recorded from the local demo stack
(dev/e2e/explainer.py), captions drawn in the page, put together with ffmpeg.

    python3 scripts/make-explainer.py --voices          # list your ElevenLabs voices
    python3 scripts/make-explainer.py --sample --voice ID  # the first line only, to try a voice
    python3 scripts/make-explainer.py                   # the whole video

Needs ELEVENLABS_API_KEY (in .env), ffmpeg, and the dev stack up with fresh data
(podman compose up -d --build && podman compose run --rm --build seed).
Output in reports/explainer/: lockstep-explainer.mp4 and lockstep-explainer.srt.
Narration is cached by its text, so a re-run only asks ElevenLabs for lines that changed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "reports" / "explainer"
VOICE = os.environ.get("ELEVENLABS_VOICE", "onwK4e9ZLuTAKqWW03F9")  # Daniel, a stock voice (free plan); try others with --sample
MODEL = os.environ.get("ELEVENLABS_MODEL", "eleven_multilingual_v2")
LEAD, TAIL = 0.3, 0.7  # picture before and after each line

# (scene, what's said, the caption if it differs)
NARRATION = [
    ("intro", "This is Lockstep. It compares secrets across HashiCorp Vault and OpenBao clusters, "
              "and it never shows you a value unless you ask.", None),
    ("compare", "Sign in to two Vaults, pick a secrets engine on each, and press Compare. "
                "Every secret is marked equal, different, or only on one side.", None),
    ("detail", "Open a secret to see which keys differ. The values stay masked, because Lockstep compares them on the server.", None),
    ("copy", "Copy a key across, and nothing is written yet. You review the change first, then apply it, "
             "or save it as a plan for someone else to approve.", None),
    ("profile", "Environments rarely share the same paths. A profile pairs prod with staging, rewrites values like host names, "
                "and ignores what's meant to differ.", None),
    ("matrix", "The Matrix holds your last release against every environment at once, and lists what's out of line in just one of them first.", None),
    ("expiry", "Lockstep also finds the certificates in your secrets, even inside keystores, and shows what expires when.", None),
    ("end", "The same checks run from the command line, a Kubernetes job, or a GitHub Action, so drift fails your build "
            "instead of production. Try the live demo at demo dot get lockstep dot cloud.",
     "The same checks run from the command line, a Kubernetes job, or a GitHub Action, so drift fails your build "
     "instead of production. Try the live demo at demo.getlockstep.cloud."),
]


def key() -> str:
    k = os.environ.get("ELEVENLABS_API_KEY")
    if not k:
        env = ROOT / ".env"
        for line in env.read_text().splitlines() if env.is_file() else []:
            if line.startswith("ELEVENLABS_API_KEY="):
                k = line.split("=", 1)[1].strip().strip('"')
    if not k:
        sys.exit("Put ELEVENLABS_API_KEY=… in .env")
    return k


def eleven(path: str, body: dict | None = None) -> bytes:
    req = urllib.request.Request(f"https://api.elevenlabs.io/v1/{path}", method="POST" if body else "GET",
                                 data=json.dumps(body).encode() if body else None,
                                 headers={"xi-api-key": key(), "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        sys.exit(f"ElevenLabs {path.split('?')[0]}: {e.code} {e.read()[:300].decode(errors='replace')}")


def voices() -> None:
    for v in json.loads(eleven("voices"))["voices"]:
        labels = ", ".join(f"{k}: {x}" for k, x in (v.get("labels") or {}).items())
        print(f"{v['voice_id']}  {v['name']:<22} {v.get('category', ''):<12} {labels}")


def speak(text: str, voice: str) -> Path:
    h = hashlib.sha256(f"{voice}|{MODEL}|{text}".encode()).hexdigest()[:16]
    path = OUT / "audio" / f"{h}.mp3"
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(eleven(f"text-to-speech/{voice}?output_format=mp3_44100_128", {
            "text": text, "model_id": MODEL,
            "voice_settings": {"stability": 0.55, "similarity_boost": 0.75, "style": 0.1, "use_speaker_boost": True}}))
    return path


def seconds(path: Path) -> float:
    out = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)],
                         capture_output=True, text=True, check=True).stdout
    return float(out)


def chunks(text: str, width: int = 88) -> list[str]:
    """Caption lines: sentences, split again at commas when long."""
    out = []
    for sentence in re.split(r"(?<=[.!?])\s+", text.strip()):
        parts, cur = re.split(r"(?<=,)\s+", sentence), ""
        for p in parts:
            if cur and len(cur) + len(p) + 1 > width:
                out.append(cur)
                cur = p
            else:
                cur = f"{cur} {p}".strip()
        if cur:
            out.append(cur)
    return out


def captions(text: str, dur: float) -> list[list]:
    """Each caption line on screen for its share of the line's length, in seconds from its start."""
    lines = chunks(text)
    total = sum(len(x) for x in lines)
    t, out = 0.0, []
    for x in lines:
        d = dur * len(x) / total
        out.append([round(t, 3), round(t + d, 3), x])
        t += d
    return out


def srt_time(t: float) -> str:
    ms = int(round(t * 1000))
    return f"{ms // 3600000:02d}:{ms // 60000 % 60:02d}:{ms // 1000 % 60:02d},{ms % 1000:03d}"


def record(plan: list[dict]) -> dict:
    shutil.rmtree(OUT / "frames", ignore_errors=True)
    (OUT / "plan.json").write_text(json.dumps(plan))
    env = {**os.environ, "PATH": f"/opt/podman/bin:{os.environ['PATH']}"}
    subprocess.run(["podman", "compose", "--profile", "docs", "run", "--rm", "--build", "--no-deps",
                    "-e", "VIDEO_DIR=/video", "-v", f"{OUT}:/video:Z", "screenshots", "python", "/e2e/explainer.py"],
                   cwd=ROOT, env=env, check=True)
    return json.loads((OUT / "timeline.json").read_text())


def assemble(plan: list[dict], timeline: dict, audio: list[Path]) -> None:
    frames = timeline["frames"]  # [[epoch, name], ...] in order
    lines, starts, t = [], [], 0.0
    for sc in timeline["scenes"]:
        a, b = sc["start"], sc["end"]
        inside = [f for f in frames if a < f[0] < b]
        before = [f for f in frames if f[0] <= a]
        seq = ([[a, before[-1][1]]] if before else []) + inside
        starts.append(t)
        for i, (ts, name) in enumerate(seq):
            nxt = seq[i + 1][0] if i + 1 < len(seq) else b
            lines += [f"file 'frames/{name}'", f"duration {max(nxt - ts, 0.001):.4f}"]
        t += b - a
    lines.append(f"file 'frames/{seq[-1][1]}'")  # the concat demuxer ignores the last duration otherwise
    (OUT / "frames.txt").write_text("\n".join(lines) + "\n")

    # Narration placed at each scene's start in the cut video
    inputs, delays = [], []
    for i, (p, s0) in enumerate(zip(audio, starts)):
        inputs += ["-i", str(p)]
        ms = int((s0 + LEAD) * 1000)
        delays.append(f"[{i + 1}:a]adelay={ms}|{ms}[a{i}]")
    mix = ";".join(delays) + ";" + "".join(f"[a{i}]" for i in range(len(audio))) + \
        f"amix=inputs={len(audio)}:normalize=0,loudnorm=I=-16:TP=-1.5:LRA=11,apad[a]"
    final = OUT / "lockstep-explainer.mp4"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(OUT / "frames.txt"), *inputs,
                    "-filter_complex", mix, "-map", "0:v", "-map", "[a]",
                    "-vf", "fps=30,scale=1920:1080:flags=lanczos,format=yuv420p",
                    "-c:v", "libx264", "-preset", "slow", "-crf", "20", "-c:a", "aac", "-b:a", "160k",
                    "-shortest", "-movflags", "+faststart", str(final)], cwd=OUT, check=True)

    srt, n = [], 1
    for sc, s0 in zip(plan, starts):
        for a, b, text in sc["captions"]:
            srt += [str(n), f"{srt_time(s0 + LEAD + a)} --> {srt_time(s0 + LEAD + b)}", text, ""]
            n += 1
    (OUT / "lockstep-explainer.srt").write_text("\n".join(srt))
    print(f"wrote {final} ({seconds(final):.1f}s) and lockstep-explainer.srt")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--voices", action="store_true", help="list the voices on the account")
    ap.add_argument("--sample", action="store_true", help="narrate the first line only")
    ap.add_argument("--voice", default=VOICE, help="ElevenLabs voice id (or ELEVENLABS_VOICE)")
    args = ap.parse_args()
    if args.voices:
        return voices()
    if not args.voice:
        sys.exit("Choose a voice: --voice ID (see --voices)")
    if args.sample:
        p = speak(NARRATION[0][1], args.voice)
        print(f"sample: {p} ({seconds(p):.1f}s)")
        return
    audio = [speak(text, args.voice) for _, text, _ in NARRATION]
    plan = []
    for (scene, text, caption), p in zip(NARRATION, audio):
        d = seconds(p)
        plan.append({"id": scene, "seconds": LEAD + d + TAIL, "captions": captions(caption or text, d)})
    print("narration:", f"{sum(s['seconds'] for s in plan):.1f}s")
    assemble(plan, record(plan), audio)


if __name__ == "__main__":
    main()
