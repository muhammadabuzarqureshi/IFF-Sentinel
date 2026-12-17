"""Opens the report viewer in a real browser. Needs: pip install playwright && playwright install chromium"""

import copy
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    raise unittest.SkipTest("playwright is not installed") from None

REPORT = json.loads((ROOT / "demo/before/report.json").read_text(encoding="utf-8"))


class Viewer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()

    def setUp(self):
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.errors = []
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.on("console", lambda m: m.type == "error" and self.errors.append(m.text))
        self.page.on("dialog", lambda d: self.errors.append("dialog: " + d.message))
        self.page.goto((ROOT / "visualizer/index.html").as_uri())

    def counts(self):
        return [int(self.page.inner_text(f"#count-{name}")) for name in ("pass", "fail", "error", "none")]

    def open_report(self, report):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.json"
            path.write_text(report if isinstance(report, str) else json.dumps(report), encoding="utf-8")
            self.page.set_input_files("#file", path)
            self.page.wait_for_timeout(200)

    def test_demo(self):
        self.assertEqual(self.counts(), [4, 10, 0, 0])
        self.assertIn("demo_server.py", self.page.inner_text("#findings"))
        self.page.click("#after")
        self.assertEqual(self.counts(), [14, 0, 0, 0])
        self.assertEqual(self.page.inner_text("#tab-oauth .tab-badge"), "Passed")
        self.page.click("#tab-session")
        self.page.locator(".flow-node").nth(2).press("Enter")
        self.assertEqual(self.page.inner_text("#panel-title"), "3. Logout")
        self.assertEqual(self.errors, [])

    def test_3d_view(self):
        self.page.click("#view-3d")
        self.page.wait_for_timeout(1500)
        colors = self.page.evaluate(
            """() => { const c = document.getElementById("canvas-3d");
            const d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
            const s = new Set(); for (let i = 0; i < d.length; i += 16) s.add(d[i] + "," + d[i + 1] + "," + d[i + 2]); return s.size }"""
        )
        self.assertGreater(colors, 50)
        box = self.page.locator("#canvas-3d").bounding_box()
        title = self.page.inner_text("#panel-title")
        for x in range(10, int(box["width"]), 12):  # click along the middle until another sphere opens
            self.page.mouse.click(box["x"] + x, box["y"] + box["height"] / 2)
            if self.page.inner_text("#panel-title") != title:
                break
        self.assertNotEqual(self.page.inner_text("#panel-title"), title)
        self.assertEqual(self.errors, [])

    def test_unchecked_is_never_shown_as_passed(self):
        report = copy.deepcopy(REPORT)
        report["probes"] = [{"id": "oauth_redirect_uri_manipulation", "result": "ERROR"}]
        report["findings"] = [f for f in report["findings"] if f["probe_id"] == "oauth_redirect_uri_manipulation"]
        self.open_report(report)
        self.assertEqual(self.counts(), [0, 0, 1, 13])
        badges = [self.page.inner_text(f"#tab-{name} .tab-badge") for name in ("oauth", "api_key", "session")]
        self.assertEqual(badges, ["Could not check", "Not run", "Not run"])
        self.assertIn("Not checked", self.page.inner_text("#findings"))

    def test_html_in_a_report_is_only_text(self):
        evil = "<img src=x onerror=alert(1)><script>alert(2)</script>"
        report = copy.deepcopy(REPORT)
        report.update(target=evil, git_ref=evil, timestamp=evil)
        for f in report["findings"]:
            f.update(title=evil, explanation=evil, recommendation=evil, severity=evil)
            f["ai"] = {"model": evil, "explanation": evil, "recommendation": evil}
            f["affected_code"] = {"file": evil, "line_range": [evil, evil], "snippet": evil}
        self.open_report(report)
        self.assertIn(evil, self.page.inner_text("#findings"))
        self.assertEqual(self.page.locator("main img, main script, header img").count(), 0)
        self.assertEqual(self.errors, [])

    def test_bad_files_show_a_message_and_keep_the_old_report(self):
        for bad in ("not json", "[]", '{"probes": [{"id": "new_check", "result": "PASS"}], "findings": []}',
                    '{"probes": [{"id": "session_fixation", "result": "FAIL"}], "findings": []}', '{"probes": [null], "findings": []}'):  # fmt: skip
            self.open_report(bad)
            self.assertTrue(self.page.is_visible("#message"), bad)
            self.assertEqual(self.counts(), [4, 10, 0, 0])
        self.assertEqual(self.errors, [])

    def test_fits_on_a_phone(self):
        self.page.set_viewport_size({"width": 360, "height": 740})
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 360)


if __name__ == "__main__":
    unittest.main()
