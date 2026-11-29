"""Chụp dashboard GuardGate trong Grafana (D26). Chạy BÊN TRONG container Playwright, gọi bởi screenshot-grafana.sh.

Đăng nhập bằng API /login (mật khẩu đọc từ biến môi trường, không bao giờ in ra), mở dashboard ở chế độ kiosk,
chờ các panel nạp xong rồi chụp. Thoát với mã khác 0 nếu đăng nhập thất bại hoặc dashboard không tồn tại.
"""
import os
import sys

from playwright.sync_api import sync_playwright

GRAFANA = os.environ.get("GRAFANA_URL", "http://host.docker.internal:3000").rstrip("/")
PASSWORD = os.environ.get("GRAFANA_ADMIN_PASSWORD", "")
OUT = os.environ.get("OUT", "/out/grafana-security.png")
DASHBOARD = "guardgate-security"

if not PASSWORD:
    sys.exit("FAIL: GRAFANA_ADMIN_PASSWORD is not set")

with sync_playwright() as p:
    browser = p.chromium.launch()
    context = browser.new_context(viewport={"width": 1600, "height": 1000}, device_scale_factor=1)

    login = context.request.post(f"{GRAFANA}/login", data={"user": "admin", "password": PASSWORD})
    if login.status != 200:
        sys.exit(f"FAIL: Grafana login returned HTTP {login.status}")

    meta = context.request.get(f"{GRAFANA}/api/dashboards/uid/{DASHBOARD}")
    if meta.status != 200:
        sys.exit(f"FAIL: dashboard {DASHBOARD} not found (HTTP {meta.status})")

    page = context.new_page()
    page.goto(f"{GRAFANA}/d/{DASHBOARD}?orgId=1&from=now-10m&to=now&kiosk", wait_until="networkidle")
    # Khung panel xuất hiện TRƯỚC khi có dữ liệu: chờ 4 biểu đồ (uPlot dùng <canvas>) và chú thích của chúng
    page.wait_for_function(
        "document.querySelectorAll('canvas').length >= 4"
        " && document.body.innerText.includes('rate_limit_auth_ip')"
        " && document.body.innerText.includes('bad_credentials')",
        timeout=60_000)
    page.wait_for_timeout(3_000)
    # Không dùng full_page: đổi kích thước trang làm Grafana tính lại layout và vẽ lại panel đúng lúc chụp
    page.screenshot(path=OUT)
    browser.close()

print(f"screenshot saved: {OUT}")
