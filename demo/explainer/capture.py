#!/usr/bin/env python3
"""Render demo/explainer/index.html to a silent mp4.

Motion is driven by window.renderAt(t), so each frame is seeked rather than
played in real time. Preview keyframes with --preview before a full render.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

import websockets

HERE = Path(__file__).resolve().parent
HTML = HERE / "index.html"
FPS = 30
DURATION = 78.0
WIDTH = 1920
HEIGHT = 1080

PREVIEWS = (3.5, 48.5, 54.5, 59.5, 64.0, 73.0)


class Cdp:
    def __init__(self, ws: websockets.ClientConnection) -> None:
        self.ws = ws
        self._next = 0

    async def call(self, method: str, params: dict | None = None) -> dict:
        self._next += 1
        message_id = self._next
        payload: dict = {"id": message_id, "method": method}
        if params is not None:
            payload["params"] = params
        await self.ws.send(json.dumps(payload))
        while True:
            raw = await self.ws.recv()
            data = json.loads(raw)
            if data.get("id") != message_id:
                continue
            if "error" in data:
                raise RuntimeError(f"{method} failed: {data['error']}")
            result = data.get("result", {})
            if not isinstance(result, dict):
                raise RuntimeError(f"{method} returned a non-object result")
            return result


def chrome_ready(port: int) -> dict | None:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=0.4) as response:
            body = json.loads(response.read().decode("utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(body, dict):
        return None
    return body


def open_page(port: int, url: str) -> dict:
    encoded = urllib.parse.quote(url, safe="")
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/json/new?{encoded}",
        method="PUT",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        body = json.loads(response.read().decode("utf-8"))
    if not isinstance(body, dict) or "webSocketDebuggerUrl" not in body:
        raise RuntimeError(f"Chrome did not return a page target: {body}")
    return body


async def shoot(cdp: Cdp, t: float, dest: Path) -> None:
    await cdp.call(
        "Runtime.evaluate",
        {
            "expression": (
                "new Promise((resolve) => {"
                f"window.renderAt({t:.4f});"
                "requestAnimationFrame(() => resolve(true));"
                "})"
            ),
            "awaitPromise": True,
        },
    )
    shot = await cdp.call(
        "Page.captureScreenshot",
        {
            "format": "png",
            "fromSurface": True,
            "captureBeyondViewport": False,
            "clip": {"x": 0, "y": 0, "width": WIDTH, "height": HEIGHT, "scale": 1},
        },
    )
    data = shot.get("data")
    if not isinstance(data, str):
        raise RuntimeError("Screenshot payload was empty")
    dest.write_bytes(base64.b64decode(data))


async def run(preview: bool, output: Path) -> None:
    port = 9337
    profile = Path("/tmp/pqc-explainer-chrome")
    if profile.exists():
        shutil.rmtree(profile)
    profile.mkdir(parents=True)
    chrome = subprocess.Popen(
        [
            "google-chrome",
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            "--mute-audio",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--allow-file-access-from-files",
            "--force-device-scale-factor=1",
            f"--window-size={WIDTH},{HEIGHT}",
            f"--remote-debugging-port={port}",
            f"--user-data-dir={profile}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        version = None
        for _ in range(80):
            version = chrome_ready(port)
            if version is not None:
                break
            if chrome.poll() is not None:
                raise RuntimeError("Chrome exited before the debugging port opened")
            await asyncio.sleep(0.1)
        if version is None:
            raise RuntimeError("Chrome debugging port did not open")

        page_url = HTML.as_uri() + "?capture=1"
        page = open_page(port, page_url)
        ws_url = page["webSocketDebuggerUrl"]
        if not isinstance(ws_url, str):
            raise RuntimeError("Page websocket URL missing")

        async with websockets.connect(ws_url, max_size=64 * 1024 * 1024) as ws:
            cdp = Cdp(ws)
            await cdp.call("Page.enable")
            await cdp.call("Runtime.enable")
            await cdp.call(
                "Emulation.setDeviceMetricsOverride",
                {
                    "width": WIDTH,
                    "height": HEIGHT,
                    "deviceScaleFactor": 1,
                    "mobile": False,
                },
            )
            await cdp.call(
                "Runtime.evaluate",
                {
                    "expression": "document.fonts.ready",
                    "awaitPromise": True,
                },
            )
            if preview:
                out_dir = HERE / "preview"
                if out_dir.exists():
                    shutil.rmtree(out_dir)
                out_dir.mkdir()
                for t in PREVIEWS:
                    dest = out_dir / f"t-{t:05.1f}.png"
                    await shoot(cdp, t, dest)
                    print(f"preview {dest.name}", flush=True)
                return

            frame_dir = Path("/tmp/pqc-explainer-frames")
            if frame_dir.exists():
                shutil.rmtree(frame_dir)
            frame_dir.mkdir()
            frame_count = int(DURATION * FPS)
            started = time.monotonic()
            for index in range(frame_count):
                t = index / FPS
                await shoot(cdp, t, frame_dir / f"frame_{index + 1:05d}.png")
                if index % 30 == 0:
                    elapsed = time.monotonic() - started
                    rate = (index + 1) / elapsed if elapsed else 0
                    print(f"frame {index + 1}/{frame_count}  {rate:.1f} fps", flush=True)
            encode = [
                "ffmpeg",
                "-y",
                "-framerate",
                str(FPS),
                "-i",
                str(frame_dir / "frame_%05d.png"),
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-crf",
                "18",
                "-movflags",
                "+faststart",
                str(output),
            ]
            subprocess.run(encode, check=True)
            shutil.rmtree(frame_dir)
            print(f"wrote {output}", flush=True)
    finally:
        chrome.terminate()
        try:
            chrome.wait(timeout=5)
        except subprocess.TimeoutExpired:
            chrome.kill()


def main() -> None:
    parser = argparse.ArgumentParser(description="Render the pqc.ansible explainer video.")
    parser.add_argument("--preview", action="store_true", help="Write a handful of keyframes only.")
    parser.add_argument(
        "--output",
        type=Path,
        default=HERE / "pqc-demo-explainer.mp4",
        help="Destination mp4 for a full render.",
    )
    args = parser.parse_args()
    if not HTML.is_file():
        print(f"missing {HTML}", file=sys.stderr)
        sys.exit(1)
    asyncio.run(run(args.preview, args.output))


if __name__ == "__main__":
    main()
