"""Repeatable local-only U06 matrix; no public Internet requests."""
from __future__ import annotations
import json, threading, time
from collections import Counter
from pathlib import Path
import sys
from flask import Flask, Response, redirect
from werkzeug.serving import make_server
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.browser_guard import LocalhostNavigationPolicy
OUT = ROOT / "reports" / "u06_matrix_results.json"
APP_PORT, PROBE_PORT = 5168, 5169
APP, PROBE = f"http://127.0.0.1:{APP_PORT}", f"http://127.0.0.1:{PROBE_PORT}"
seen = Counter()
origin = Flask("controlled-origin")
probe = Flask("probe-origin")

@origin.get("/uji-eksternal")
def page():
    return f"""<!doctype html><img src='{PROBE}/image.png'><script src='{PROBE}/script.js'></script><iframe src='{PROBE}/frame'></iframe><script>fetch('{PROBE}/xhr').catch(()=>null)</script><a href='/redirect-eksternal'>redirect</a>"""

@origin.get("/redirect-eksternal")
def redirect_route(): return redirect(f"{PROBE}/redirect-target", code=302)

@probe.route("/<kind>", methods=["GET"])
def resource(kind):
    seen[kind] += 1
    if kind == "image.png": return Response(b"\x89PNG\r\n\x1a\n", mimetype="image/png")
    if kind == "script.js": return Response("window.probeScriptLoaded=true", mimetype="application/javascript")
    if kind == "frame": return "controlled local frame"
    if kind == "xhr": return Response("ok", mimetype="text/plain")
    if kind == "redirect-target": return "redirect reached controlled local origin"
    return "not found", 404

class Server:
    def __init__(self, app, port): self.server=make_server("127.0.0.1",port,app,threaded=True); self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
    def __enter__(self): self.thread.start(); return self
    def __exit__(self,*args): self.server.shutdown(); self.thread.join(timeout=3)

def run_case(guarded: bool, repeats: int=3):
    counts=Counter(); policy=LocalhostNavigationPolicy(allowed_origins={("http","127.0.0.1",APP_PORT)},allowed_paths={"/uji-eksternal","/redirect-eksternal"}); blocked=[]; succeeded=[]
    with sync_playwright() as p:
        browser=p.chromium.launch(headless=True)
        context=browser.new_context()
        if guarded:
            def route_handler(route):
                url=route.request.url
                if not policy.is_allowed(url):
                    blocked.append({"url":url,"resource_type":route.request.resource_type})
                    route.abort("blockedbyclient")
                    return
                # Fetch one hop only; inspect Location before browser follows redirect.
                response=route.fetch(max_redirects=0)
                location=response.headers.get("location")
                if response.status in {301,302,303,307,308} and location:
                    from urllib.parse import urljoin
                    destination=urljoin(url,location)
                    if not policy.is_allowed(destination):
                        blocked.append({"url":destination,"resource_type":"document","reason":"external_redirect"})
                        route.fulfill(status=403,body="Blocked external redirect")
                        return
                route.fulfill(response=response)
            context.route("**/*",route_handler)
        page=context.new_page()
        page.on("request",lambda req: counts.update([req.resource_type]))
        page.on("response",lambda resp: succeeded.append({"url":resp.url,"status":resp.status}) if not policy.is_allowed(resp.url) else None)
        for _ in range(repeats):
            try: page.goto(f"{APP}/uji-eksternal",wait_until="domcontentloaded")
            except Exception: pass
            page.wait_for_timeout(150)
            try: page.evaluate("url => fetch(url).then(r=>r.text()).catch(()=>null)",f"{PROBE}/xhr")
            except Exception: pass
            try: page.goto(f"{APP}/redirect-eksternal",wait_until="domcontentloaded",timeout=1800)
            except Exception: pass
        page.wait_for_timeout(200)
        context.close(); browser.close()
    return {"mode":"guarded" if guarded else "baseline","repeats_per_kind":repeats,"requests_by_type":dict(counts),"external_attempted":len(blocked) if guarded else sum(seen.values()),"external_blocked":len(blocked),"external_succeeded":len(succeeded),"blocked_requests":blocked,"successful_out_of_allowlist_responses":succeeded}

with Server(origin,APP_PORT), Server(probe,PROBE_PORT):
    time.sleep(.2)
    seen.clear(); baseline=run_case(False)
    baseline_received=dict(seen)
    seen.clear(); guarded=run_case(True)
    guarded_received=dict(seen)
    result={"scope":"local controlled endpoints only; no public network contacted","baseline":baseline,"guarded":guarded,"baseline_probe_received":baseline_received,"guarded_probe_received":guarded_received,"repeat_test_pass":all(baseline_received.get(k,0)>=3 for k in ["image.png","script.js","frame","xhr","redirect-target"]) and guarded["external_blocked"]>=15 and guarded["external_succeeded"]==0 and not guarded_received}
OUT.write_text(json.dumps(result,indent=2),encoding="utf-8")
print(json.dumps(result,indent=2))
if not result["repeat_test_pass"]: raise SystemExit(1)
