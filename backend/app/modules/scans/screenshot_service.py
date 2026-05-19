from __future__ import annotations

import base64
import logging

from app.modules.scans.target import SafeTarget
from app.modules.scans.types import ModuleResult

logger = logging.getLogger(__name__)


async def capture_homepage_screenshot(target: SafeTarget) -> ModuleResult:
    try:
        from playwright.async_api import async_playwright
    except Exception:
        return {
            "module": "screenshot_service",
            "status": "skipped",
            "data": {
                "reason": "Playwright is not installed. Install backend optional browser runtime to enable screenshots.",
                "url": target.url,
            },
            "findings": [],
        }

    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(headless=True)
            page = await browser.new_page(viewport={"width": 1440, "height": 960})
            await page.goto(target.url, wait_until="domcontentloaded", timeout=12000)
            title = await page.title()
            png = await page.screenshot(full_page=False, type="png")
            await browser.close()
    except Exception as exc:
        logger.info("Screenshot capture failed for target=%s error=%s", target.url, exc)
        return {
            "module": "screenshot_service",
            "status": "failed",
            "data": {"url": target.url, "error": str(exc)},
            "findings": [],
        }

    return {
        "module": "screenshot_service",
        "status": "completed",
        "data": {
            "url": target.url,
            "title": title,
            "mime_type": "image/png",
            "image_base64": base64.b64encode(png).decode("ascii"),
        },
        "findings": [],
    }
