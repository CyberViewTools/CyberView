"""Browser checks for Hoot's Ask Hoot bubble and chat panel (site/hoot.js, hoot-chat.js, hoot-worker.js, hoot-engine.js).
Called from tests/test_all.py; also runs on its own:  python3 tests/hoot_browser.py
Each check writes a deterministic data/hoot.json (the pinned fixture plus config/hoot/) into a copy of site/."""
import asyncio, datetime, json, os, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def hoot_files(site_dir, enabled=True, kb=True):
    d = os.path.join(site_dir, "data"); os.makedirs(d, exist_ok=True)
    brain = {}
    for f in ["persona", "lines", "intents", "synonyms", "faq", "report-to"]:
        brain[f.replace("-", "_")] = json.load(open(os.path.join(ROOT, "config", "hoot", f + ".json")))
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    fx = json.load(open(os.path.join(ROOT, "tests", "fixtures", "hoot", "kb.json")))
    fx["built_at"] = now
    if kb:
        json.dump({"built_at": now, "brain": brain, "kb": fx}, open(os.path.join(d, "hoot.json"), "w"))
    elif os.path.exists(os.path.join(d, "hoot.json")):
        os.remove(os.path.join(d, "hoot.json"))
    json.dump({"enabled": enabled, "mood": "calm", "built_at": now}, open(os.path.join(d, "hoot-mood.json"), "w"))
    return site_dir


async def ask(pg, q):
    await pg.fill("#hootInput", q)
    await pg.press("#hootInput", "Enter")
    for _ in range(60):
        await pg.wait_for_timeout(100)
        if await pg.locator("#hootLog .hmsg.hoot").count() >= 2 and await pg.locator("#hootLog .typing").count() == 0 and await pg.locator(".hootchips button").count() + await pg.locator("#hootLog a").count() > 0:
            break


async def run(browser, ok, serve, make_site, open_page, bundle):
    async def desktop(url):
        pg, errs = await open_page(browser, url, wait=1200)
        ok("hoot: Ask Hoot sits at the foot of the rail", await pg.locator("header.rail .askhoot").is_visible())
        bx, xl = await pg.locator("header.rail .askhoot").bounding_box(), await pg.locator("header.rail .xlink").bounding_box()
        ok("hoot: Ask Hoot is at the bottom of the rail, above X", bx["y"] > 500 and bx["y"] < xl["y"], (bx, xl))
        ok("hoot: Ask Hoot shows his face, not the full logo", await pg.get_attribute("header.rail .askhoot img", "src") == "hoot-face.svg")
        ok("hoot: the rail's Hoot is still the home link", await pg.get_attribute("header.rail a.brand", "href") == "./")
        await pg.click("header.rail .askhoot")
        await pg.wait_for_selector("#hootPanel[role=dialog]", state="visible", timeout=4000)
        ok("hoot: panel opens with a greeting", await pg.locator("#hootLog .hmsg.hoot").count() >= 1)
        ok("hoot: footer says where answers come from", "Hoot answers from CyberView's published records. His lines are written by CyberView Tools AI." in await pg.text_content("#hootPanel"))
        await ask(pg, "what is cyberview")
        ok("hoot: a finished answer is announced once (aria-busy false), never word by word", await pg.locator("#hootLog .hmsg.hoot").last.get_attribute("aria-busy") == "false")
        ok("hoot: an answer links the About page", await pg.locator("#hootLog a[href='about.html']").count() >= 1)
        box_p, box_r = await pg.locator("#hootPanel").bounding_box(), await pg.locator("header.rail").bounding_box()
        ok("hoot: the panel does not cover the rail", box_p["x"] >= box_r["x"] + box_r["width"] - 1, (box_p, box_r))
        await pg.fill("#hootInput", "<img src=x onerror=alert(1)>"); await pg.press("#hootInput", "Enter"); await pg.wait_for_timeout(1500)
        ok("hoot: typed markup shows as text", await pg.locator("#hootLog .hmsg.you").last.text_content() == "<img src=x onerror=alert(1)>")
        ok("hoot: typed markup never becomes an element", await pg.locator("#hootLog img").count() == 0)
        await pg.keyboard.press("Escape"); await pg.wait_for_timeout(300)
        ok("hoot: Escape closes the panel", await pg.locator("#hootPanel").is_hidden())
        ok("hoot: focus returns to the bubble", await pg.evaluate("document.activeElement && document.activeElement.classList.contains('askhoot')"))
        ok("hoot: nothing typed was stored", await pg.evaluate("Object.keys(localStorage).every(k => !/hoot/i.test(k) || k === 'hoot.secday') && Object.keys(sessionStorage).every(k => k === 'hoot.seen')"))
        ok("hoot: no script errors (desktop)", not errs, errs)
        await pg.context.close()
    await serve(hoot_files(make_site(bundle)), desktop)

    async def phone(url):
        pg, errs = await open_page(browser, url.replace("index.html", "vulnerabilities.html"), w=390, h=844, wait=1200)
        ok("hoot: on a phone nothing floats; Ask Hoot is not shown until More opens", await pg.locator(".askhoot:visible").count() == 0)
        await pg.click("#navBtn"); await pg.wait_for_timeout(300)
        ok("hoot: Ask Hoot is the first item in the More sheet", await pg.locator("#navSheet .askhoot").is_visible())
        ok("hoot: Ask Hoot in the sheet shows his face, not the full logo", await pg.get_attribute("#navSheet .askhoot img", "src") == "hoot-face.svg")
        await pg.click("#navSheet .askhoot")
        await pg.wait_for_selector("#hootPanel", state="visible", timeout=4000)
        ok("hoot: opening Hoot closes the More sheet", await pg.locator("#navSheet").is_hidden())
        sheet, dock = await pg.locator("#hootPanel").bounding_box(), await pg.locator("header.rail .sitenav").bounding_box()
        ok("hoot: phone sheet sits above the dock", sheet["y"] + sheet["height"] <= dock["y"] + 1, (sheet, dock))
        ok("hoot: phone has no sideways scroll", await pg.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"))
        await pg.keyboard.press("Escape"); await pg.wait_for_timeout(300)
        ok("hoot: closing Hoot on a phone returns focus to More", await pg.evaluate("document.activeElement && document.activeElement.id === 'navBtn'"))
        ok("hoot: no script errors (phone)", not errs, errs)
        await pg.context.close()
        pg, errs = await open_page(browser, url, w=390, h=844, wait=1500)
        await pg.click("#navBtn"); await pg.wait_for_timeout(300)
        ok("hoot: the map page on a phone has Ask Hoot in More", await pg.locator("#navSheet .askhoot").is_visible())
        await pg.context.close()
    await serve(hoot_files(make_site(bundle)), phone)

    async def missing(url):
        pg, errs = await open_page(browser, url, wait=1500)
        await pg.click("header.rail .askhoot")
        await pg.wait_for_selector("#hootPanel", state="visible", timeout=4000)
        await pg.wait_for_timeout(800)
        ok("hoot: without his notes he says they are being updated", "being updated" in await pg.text_content("#hootPanel"))
        ok("hoot: the map still renders without hoot.json", await pg.locator("#stage, canvas, svg").count() > 0)
        await pg.context.close()
    await serve(hoot_files(make_site(bundle), kb=False), missing)

    async def secday(url):
        ctx = await browser.new_context(viewport={"width": 1440, "height": 860})
        pg = await ctx.new_page()
        await pg.clock.set_fixed_time(datetime.datetime(2026, 11, 30, 12, 0, 0))
        said = lambda: pg.locator("div[role=status]", has_text="Computer Security Day").count()
        await pg.goto(url); await pg.wait_for_timeout(1800)
        ok("hoot: on Computer Security Day Hoot says it on the first visit", await said() == 1)
        await pg.goto(url.replace("index.html", "about.html")); await pg.wait_for_timeout(1800)
        ok("hoot: the Computer Security Day line pops up only once", await said() == 0)
        await pg.reload(); await pg.wait_for_timeout(1800)
        ok("hoot: not again after a reload either", await said() == 0)
        await ctx.close()
    await serve(hoot_files(make_site(bundle)), secday)

    async def off(url):
        pg, errs = await open_page(browser, url, wait=1200)
        ok("hoot: the off switch hides the bubble", await pg.locator(".askhoot").count() == 0)
        await pg.context.close()
    await serve(hoot_files(make_site(bundle), enabled=False), off)


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    import importlib.util
    from playwright.async_api import async_playwright
    fails, count = [], [0]
    def ok(name, cond, info=""):
        count[0] += 1
        if not cond: fails.append(name + (f" :: {info}" if info else ""))
    PORT = int(os.environ.get("CV_TEST_PORT", "8766"))
    sites = []
    def make_site(bundle):
        d = tempfile.mkdtemp(prefix="cwm-hoot-"); sites.append(d)
        shutil.copytree(os.path.join(ROOT, "site"), d, dirs_exist_ok=True)
        return d
    async def serve(dirpath, fn):
        srv = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests", "serve.py"), str(PORT)], cwd=dirpath, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.8)
        try: await fn(f"http://localhost:{PORT}/index.html")
        finally: srv.kill(); srv.wait()
    async def open_page(browser, url, w=1440, h=860, wait=1500):
        ctx = await browser.new_context(viewport={"width": w, "height": h}); pg = await ctx.new_page(); errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)[:160]))
        pg.on("console", lambda m: errs.append(m.text[:160]) if m.type == "error" and "favicon" not in m.text and "404" not in m.text else None)
        await pg.goto(url); await pg.wait_for_timeout(wait)
        return pg, errs
    async def main():
        async with async_playwright() as p:
            b = await p.chromium.launch()
            await run(b, ok, serve, make_site, open_page, None)
            await b.close()
    try: asyncio.run(main())
    finally: [shutil.rmtree(d, ignore_errors=True) for d in sites]
    print(f"{count[0]} checks")
    if fails: print("FAILED:\n- " + "\n- ".join(fails)); sys.exit(1)
    print("ALL PASS")
