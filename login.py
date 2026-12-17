"""
fini/login.py — FINI 平台登录流程

支持 OpenAM SSO (ForgeRock) + 邮箱 OTP 登录。
登录流程：
    1. 导航到 FINI 目标页 → 自动跳转 OpenAM SSO
    2. 填入用户名 (idToken1) + 密码 (idToken2)
    3. 若出现「建议使用设备」页，点击 Skip this step (#idToken1_1) 跳过
    4. 等待 OTP（支持 OpenAM 原生 OTP 和 FINI 自建 OTP 页）
    5. POP3 邮箱提取 OTP 验证码
    6. SAML callback → 回到 FINI 应用
"""

from __future__ import annotations

import asyncio
import json
import logging
import poplib
import re
import time
from email import message_from_bytes
from pathlib import Path
from typing import Any

from playwright.async_api import (
    Browser,
    BrowserContext,
    Page,
    Playwright,
    Response,
    async_playwright,
)

from .config import (
    FINI_BASE_URL,
    FINI_PASSWORD,
    FINI_USER,
    MAIL_PASSWORD,
    MAIL_PORT,
    MAIL_SERVER,
    MAIL_USER,
    PASSWORD_VALID_WEBHOOK_KEY,
    is_fini_app_page,
    is_sso_login_page,
    logger,
)

from .login_webhook import send_login_alert

# ═══════════════════════════════════════════════════════════════════════════════
# Network Capture
# ═══════════════════════════════════════════════════════════════════════════════


class NetworkCapture:
    """捕获 FINI 页面所有的 XHR/fetch 响应，用于发现内部 API。"""

    def __init__(self) -> None:
        self.responses: list[dict[str, Any]] = []

    async def attach(self, page: Page) -> None:
        async def _on_response(resp: Response) -> None:
            try:
                ct = (resp.headers.get("content-type") or "").lower()
                url = resp.url
                if "json" in ct or "api" in url.lower() or "xhr" in url.lower():
                    try:
                        body = await resp.body()
                        text = body.decode("utf-8", errors="replace")
                        if len(text) > 5000:
                            text = text[:5000] + "…[truncated]"
                    except Exception:
                        text = "(body read failed)"
                    self.responses.append({
                        "url": url,
                        "status": resp.status,
                        "method": resp.request.method,
                        "content_type": ct,
                        "body": text,
                    })
            except Exception:
                pass

        page.on("response", _on_response)

    def summary(self) -> list[dict[str, Any]]:
        """返回简洁的 API 端点摘要（不含 body）。"""
        return [
            {"url": r["url"], "method": r["method"], "status": r["status"],
             "content_type": r["content_type"]}
            for r in self.responses
        ]


# ═══════════════════════════════════════════════════════════════════════════════
# OTP 提取
# ═══════════════════════════════════════════════════════════════════════════════


def _get_email_body(msg) -> str:
    """提取邮件正文（text/plain）。"""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    return payload.decode("utf-8", errors="replace")
        return ""
    payload = msg.get_payload(decode=True)
    return payload.decode("utf-8", errors="replace") if payload else ""


# FINI OTP 邮件标题关键字
_FINI_OTP_SUBJECT = "HKEX: One Time Password"


def extract_otp_from_email(timeout: int = 180) -> str:
    """轮询 POP3 邮箱，提取 FINI OTP 验证码。

    仅匹配标题包含 ``HKEX: One Time Password`` 的邮件，
    避免误取 CCASS 等其他平台的 OTP。

    Args:
        timeout: 最大等待秒数（默认 180）。

    Returns:
        4-8 位 OTP 验证码字符串。

    Raises:
        TimeoutError: 超时未收到 OTP。
    """
    start = time.monotonic()
    warned = False
    while True:
        if time.monotonic() - start > timeout:
            raise TimeoutError("OTP not received within timeout")
        try:
            conn = poplib.POP3(MAIL_SERVER, MAIL_PORT, timeout=15)
            conn.user(MAIL_USER)
            conn.pass_(MAIL_PASSWORD)
            msg_count = len(conn.list()[1])
            if msg_count > 0:
                # 从最新邮件开始倒序查找，匹配 FINI OTP 标题
                for idx in range(msg_count, 0, -1):
                    _, lines, _ = conn.retr(idx)
                    raw = b"\r\n".join(lines)
                    msg = message_from_bytes(raw)
                    subject = str(msg.get("Subject", ""))
                    logger.info("Email #%d subject: %s", idx, subject)
                    if _FINI_OTP_SUBJECT.lower() not in subject.lower():
                        continue
                    body = _get_email_body(msg)
                    codes = re.findall(r"(\d{4,8})", body)
                    if codes:
                        conn.quit()
                        logger.info(
                            "Found FINI OTP in email #%d: %s", idx, codes[0]
                        )
                        return codes[0]
                    logger.info(
                        "FINI OTP email found but no code in body, retrying"
                    )
                logger.info("No FINI OTP email found, retrying in 5s")
            conn.quit()
        except poplib.error_proto as exc:
            err_msg = str(exc)
            if "auth" in err_msg.lower() or "err" in err_msg.lower():
                logger.error("POP3 认证失败: %s", err_msg)
                raise
            if not warned:
                logger.warning("POP3 连接异常: %s (后续静默)", err_msg)
                warned = True
        except Exception as exc:
            if not warned:
                logger.warning("POP3 异常: %s (后续静默)", exc)
                warned = True
        time.sleep(5)


# ═══════════════════════════════════════════════════════════════════════════════
# 辅助函数
# ═══════════════════════════════════════════════════════════════════════════════


async def _slow_type(page: Page, element, text: str, delay: float = 0.08):
    """逐字符输入文本。"""
    await element.click()
    for ch in text:
        await page.keyboard.type(ch, delay=delay)


async def _dismiss_cookie_notice(page: Page) -> None:
    """关闭 Cookie 提示（如果存在）。"""
    try:
        close_btn = await page.query_selector(
            "button:has-text('CLOSE'), button:has-text('Close')"
        )
        if close_btn:
            await close_btn.click()
            await asyncio.sleep(1)
    except Exception:
        pass


async def _wait_for_sso_redirect(page: Page, max_attempts: int = 15) -> None:
    """等待 SSO 重定向到 OpenAM。"""
    for _ in range(max_attempts):
        await asyncio.sleep(1)
        url = page.url.lower()
        if "openam" in url or "xui" in url or "idtoken" in url:
            logger.info("Landed on OpenAM SSO: %s", page.url)
            return
        if is_fini_app_page(page.url):
            logger.info("Already on FINI: %s", page.url)
            return
    logger.warning("SSO redirect not detected, current URL: %s", page.url)


# 同一进程内相同的密码到期提醒只上报一次，避免长驻轮询任务反复告警
_PASSWORD_EXPIRY_NOTIFIED: set[str] = set()


async def _page_has_password_expiry(page: Page) -> bool:
    """当前页面是否为 OpenAM 的「密码即将到期」提醒页。"""
    try:
        return bool(await page.evaluate("""() => {
            const text = (document.body && document.body.innerText || '')
                .toUpperCase();
            return text.indexOf('PASSWORD EXPIRES') !== -1;
        }"""))
    except Exception:
        return False


async def _handle_password_expiry(
    page: Page, webhook_key: str = "", timeout: float = 15.0,
) -> bool:
    """处理 OpenAM 的「密码即将到期」提醒页。

    登录后若账号密码即将过期，OpenAM 会在 OTP 之前插入一个改密回调页
    （``PASSWORD EXPIRES IN: N DAYS M HRS`` + Old / New / Confirm Password +
    SUBMIT / CANCEL）。自动改密风险太大，正确做法是：

        1. 通过 PASSWORD_VALID_WEBHOOK_KEY 上报，提醒人工续期；
        2. 点击 CANCEL 跳过该页，继续后面的 OTP 流程。

    Args:
        page: 浏览器页面。
        webhook_key: 告警 webhook key。
        timeout: 等待该提醒页出现的秒数。

    Returns:
        True 检测到提醒页并已点击 CANCEL 跳过；False 未出现该页（无需处理）。
    """
    deadline = time.monotonic() + timeout
    notice = ""
    while time.monotonic() < deadline:
        if is_fini_app_page(page.url):
            return False
        try:
            state = await page.evaluate("""() => {
                const text = (document.body && document.body.innerText || '')
                    .toUpperCase();
                if (text.indexOf('PASSWORD EXPIRES') !== -1) {
                    const m = text.match(/PASSWORD EXPIRES[^\\n]*/);
                    return {
                        state: 'expiry',
                        notice: m ? m[0] : 'PASSWORD EXPIRES',
                    };
                }
                if (document.querySelector(
                        "input[placeholder*='OTP' i], #idToken3")) {
                    return {state: 'otp'};
                }
                return {state: 'pending'};
            }""")
        except Exception:
            state = None

        st = (state or {}).get("state")
        if st == "expiry":
            notice = (state or {}).get("notice") or "PASSWORD EXPIRES"
            break
        if st == "otp":
            return False
        await asyncio.sleep(0.5)

    if not notice:
        return False

    logger.warning("检测到密码到期提醒页: %s", notice)
    if notice not in _PASSWORD_EXPIRY_NOTIFIED:
        _PASSWORD_EXPIRY_NOTIFIED.add(notice)
        send_login_alert(
            "FINI", "账号密码即将到期",
            f"{notice}\n"
            "已自动点击 CANCEL 跳过改密页并继续 OTP 登录。\n"
            "请尽快登录 FINI 修改密码，否则到期后将无法自动登录。",
            webhook_key,
        )
    else:
        logger.info("密码到期提醒已上报过，本次不再重复发送: %s", notice)

    await _dismiss_cookie_notice(page)
    clicked = await page.evaluate("""() => {
        const btns = document.querySelectorAll("input[type='submit'], button");
        for (const b of btns) {
            const txt = (b.value || b.textContent || '').trim().toUpperCase();
            if (txt === 'CANCEL') { b.click(); return true; }
        }
        return false;
    }""")
    if not clicked:
        try:
            cancel_btn = await page.wait_for_selector("#idToken5_1", timeout=3_000)
            await cancel_btn.click()
            clicked = True
        except Exception:
            logger.exception("未找到 CANCEL 按钮，跳过密码到期提醒页失败")

    if clicked:
        logger.info("已点击 CANCEL，跳过密码到期提醒页继续登录")
        try:
            await page.wait_for_load_state("domcontentloaded", timeout=10_000)
        except Exception:
            pass
        await asyncio.sleep(1)
    return clicked


async def _skip_device_step(page: Page, timeout: float = 15.0) -> None:
    """跳过 OpenAM 登录后新增的「建议使用设备」页面。

    OpenAM 在凭据提交后可能插入一页设备绑定/验证建议，必须点击
    ``Skip this step``（``input#idToken1_1[value='Skip this step']``）
    才会继续进入 OTP 页面。

    若当前流程直接进入 OTP、密码到期提醒或 FINI 应用，本函数直接返回；
    若 timeout 内上述页面均未出现，抛 RuntimeError，避免静默卡在未知页面。
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if is_fini_app_page(page.url):
            return
        try:
            state = await page.evaluate("""() => {
                if (document.querySelector(
                        "input#idToken1_1[value='Skip this step']")) {
                    return 'skip';
                }
                if (document.querySelector(
                        "#idToken3, input[placeholder*='OTP' i]")) {
                    return 'otp';
                }
                const text = (document.body && document.body.innerText || '')
                    .toUpperCase();
                if (text.indexOf('PASSWORD EXPIRES') !== -1) {
                    return 'expiry';
                }
                return 'pending';
            }""")
        except Exception:
            # 页面正在跳转时 execution context 可能短暂失效，轮询重试即可
            await asyncio.sleep(0.5)
            continue

        if state == "skip":
            logger.info("检测到设备建议页，点击 Skip this step …")
            await page.locator(
                "input#idToken1_1[value='Skip this step']"
            ).click()
            await asyncio.sleep(1)
            return
        if state in ("otp", "expiry"):
            return
        await asyncio.sleep(0.5)

    raise RuntimeError(
        "登录后未检测到 Skip this step 设备建议页、OTP 输入框或密码到期提醒页，"
        f"当前 URL: {page.url}"
    )


async def _handle_otp(page: Page, webhook_key: str = "") -> None:
    """检测并处理 OTP 页面。

    支持两种 OTP 场景：
        a) OpenAM 原生 OTP (idToken3)
        b) FINI 自建 OTP 页（placeholder 含 OTP）
    """
    # 密码即将到期提醒页（OpenAM 改密回调）→ 上报 webhook 后点 CANCEL 跳过
    await _handle_password_expiry(page, webhook_key)
    # 密码到期页取消后可能紧接着出现设备建议页，再检查一次
    await _skip_device_step(page, timeout=10.0)

    logger.info("Waiting for OTP field …")
    otp_input = None
    for attempt in range(60):
        await asyncio.sleep(1)

        # 检查 OpenAM OTP（改密回调页上的 #idToken3 是 New Password，需排除）
        try:
            if not await _page_has_password_expiry(page):
                otp_input = await page.query_selector("#idToken3")
                if otp_input:
                    logger.info(
                        "Found OpenAM OTP field (#idToken3) on attempt %d", attempt
                    )
                    break
        except Exception:
            pass

        # 检查 FINI 自建 OTP 页
        try:
            otp_input = await page.query_selector(
                "input[placeholder*='OTP' i], input[placeholder*='Enter' i]"
            )
            if otp_input:
                logger.info("Found FINI OTP field on attempt %d", attempt)
                break
        except Exception:
            pass

        # 已经过了登录页
        if is_fini_app_page(page.url):
            logger.info("Already past login on attempt %d: %s", attempt, page.url)
            return

        if attempt % 10 == 0 and attempt > 0:
            logger.info("Still waiting for OTP (attempt %d, url=%s)", attempt, page.url)

    if otp_input:
        # 关掉 cookie notice（避免遮住按钮）
        await _dismiss_cookie_notice(page)

        # 循环：填 OTP → 点 SUBMIT → 检查是否跳转 → 没跳转则重新取
        for attempt in range(3):
            logger.info("Fetching OTP from mailbox (attempt %d) …", attempt + 1)
            try:
                otp_code = extract_otp_from_email(timeout=60)
            except TimeoutError:
                logger.exception("FINI OTP 邮件超时未收到")
                send_login_alert(
                    "FINI", "OTP 超时",
                    "60s 内未从邮箱收到 OTP 验证码。请检查邮箱是否正常接收。",
                    webhook_key,
                )
                raise
            except poplib.error_proto as exc:
                logger.exception("FINI POP3 认证失败")
                send_login_alert(
                    "FINI", "邮箱认证失败",
                    f"POP3 登录失败，请检查邮箱账号/密码: {exc}",
                    webhook_key,
                )
                raise

            logger.info("OTP received: %s", otp_code)
            await _slow_type(page, otp_input, otp_code)
            await asyncio.sleep(0.5)

            clicked = await page.evaluate("""() => {
                const btns = document.querySelectorAll('button, input[type=submit]');
                for (const b of btns) {
                    const txt = (b.textContent || b.value || '').trim();
                    if (txt === 'SUBMIT OTP' || txt === 'Submit OTP') {
                        b.click();
                        return txt;
                    }
                }
                return null;
            }""")
            if clicked:
                logger.info("Clicked: %s (attempt %d)", clicked, attempt + 1)
            else:
                logger.warning("No SUBMIT OTP button, pressing Enter")
                await page.keyboard.press("Enter")

            # 等 3 秒看是否跳转到 FINI
            await asyncio.sleep(3)
            if is_fini_app_page(page.url):
                logger.info("OTP accepted, redirected to FINI")
                return

            # 没跳转：OTP 可能错了，清空输入框再试
            logger.warning("OTP not accepted (attempt %d), retrying …", attempt + 1)
            await page.evaluate("""() => {
                const inp = document.querySelector('input[placeholder*="OTP" i], input[placeholder*="Enter" i], #idToken3');
                if (inp) inp.value = '';
            }""")
            await asyncio.sleep(2)

        logger.warning("OTP failed after 3 attempts, continuing anyway")
        send_login_alert(
            "FINI", "OTP 验证失败",
            "3 次 OTP 尝试均未成功，当前 URL: " + page.url,
            webhook_key,
        )
    else:
        logger.info("No OTP field detected, may have been remembered.")


async def _wait_for_fini_app(
    page: Page, max_attempts: int = 30, webhook_key: str = "",
) -> bool:
    """等待登录后重定向到 FINI 应用。

    Returns:
        True 已进入 FINI 应用；False 仍未到达（停留在 SSO 页面等）。
    """
    logger.info("Waiting for redirect to FINI app …")
    for i in range(max_attempts):
        await asyncio.sleep(2)
        url = page.url
        if is_fini_app_page(url):
            logger.info("[%d] On FINI: %s", i, url)
            return True
        if i % 5 == 0:
            logger.info("[%d] Still waiting … current URL: %s", i, url)
    logger.warning("Did not reach FINI app, current URL: %s", page.url)
    send_login_alert(
        "FINI", "SSO 跳转失败",
        "登录后未自动跳转到 FINI 应用页面，可能用户名/密码错误。当前 URL: " + page.url,
        webhook_key,
    )
    return False


async def _confirm_logged_in(page: Page, target: str) -> bool:
    """最终确认已登录到 FINI 应用。

    若当前 URL 不在 FINI 应用内，主动访问一次目标页再判定，
    避免 SAML 自动 POST 需要额外一次导航的偶发情况被误判为登录失败。

    Raises:
        RuntimeError: 始终停留在 SSO 登录页（登录未成功）。
    """
    if is_fini_app_page(page.url):
        return True

    target_url = f"{FINI_BASE_URL}/{target}/"
    logger.warning(
        "登录后未停留在 FINI 应用 (%s)，主动导航到 %s 再确认", page.url, target_url,
    )
    try:
        await page.goto(
            target_url, wait_until="domcontentloaded", timeout=30_000,
        )
    except Exception as exc:
        logger.warning("导航到 %s 失败: %s", target_url, exc)

    for _ in range(10):
        await asyncio.sleep(2)
        if is_fini_app_page(page.url):
            logger.info("Confirmed on FINI: %s", page.url)
            return True

    msg = (
        "FINI 登录未完成：浏览器仍停留在 SSO 登录页，会话未建立。\n"
        f"当前 URL: {page.url}\n"
        "常见原因：用户名/密码错误或已过期、OTP 未提交成功、账号被锁。"
    )
    logger.error(msg)
    raise RuntimeError(msg)


# ═══════════════════════════════════════════════════════════════════════════════
# 公开 API：登录
# ═══════════════════════════════════════════════════════════════════════════════


async def sso_login(
    page: Page,
    target: str = "ipo",
    capture: NetworkCapture | None = None,
    webhook_key: str = "",
) -> None:
    """在已有页面/会话上完成 FINI 的 SSO（含 OTP）登录流程。

    与 :func:`login_fini` 的区别：不负责创建浏览器，只执行“填凭据→跳过设备
    建议页→OTP→跳转 FINI→确认登录”。session 中途过期时可在原 page 上重跑
    本函数续期。

    Args:
        page: 浏览器页面（可位于任意 URL）。
        target: "ipo" 或 "placee"。
        capture: 可选的 NetworkCapture 实例。
        webhook_key: 告警 webhook key，默认 PASSWORD_VALID_WEBHOOK_KEY。

    Raises:
        RuntimeError: 登录未完成（表单缺失、OTP 失败或最终仍在 SSO 登录页）。
    """
    webhook_key = webhook_key or PASSWORD_VALID_WEBHOOK_KEY
    if capture:
        await capture.attach(page)

    # 已处于登录状态则直接返回
    if is_fini_app_page(page.url):
        logger.info("已登录，跳过 SSO 流程: %s", page.url)
        return

    # Step 1: 导航到 FINI 目标页（已停在 SSO 登录页时无需再跳）
    if is_sso_login_page(page.url):
        logger.info("已在 SSO 登录页，直接登录: %s", page.url)
    else:
        target_url = f"{FINI_BASE_URL}/{target}/"
        logger.info("Navigating to %s …", target_url)
        try:
            await page.goto(
                target_url, wait_until="domcontentloaded", timeout=30_000,
            )
        except Exception as e:
            logger.warning("Initial goto failed: %s", e)

    await _wait_for_sso_redirect(page)
    await _dismiss_cookie_notice(page)

    # 等登录表单出现（idToken1 或 FINI 自家 username 输入框）
    logger.info("Waiting for login form …")
    try:
        # 优先等 OpenAM 的 idToken1
        await page.wait_for_selector(
            "#idToken1, input[type='email'], input[placeholder*='ID' i], "
            "input[placeholder*='Email' i], input[placeholder*='User' i]",
            timeout=15_000,
        )
    except Exception:
        logger.warning("Login form not detected within 15s, will continue")

    logger.info("URL: %s, title: %s", page.url, await page.title())

    # Step 2: 填写凭据
    logger.info("Waiting for username field (#idToken1) …")
    try:
        username_input = await page.wait_for_selector("#idToken1", timeout=15_000)
    except Exception:
        for sel in (
            "input[type='email']", "input[name='username']",
            "input[placeholder*='ID' i]", "input[placeholder*='Email' i]",
        ):
            try:
                username_input = await page.wait_for_selector(sel, timeout=3000)
                if username_input:
                    logger.info("Found username via fallback: %s", sel)
                    break
            except Exception:
                continue
        else:
            username_input = None

    if username_input is None:
        html_snippet = await page.evaluate(
            "() => document.body?.innerHTML?.substring(0, 3000) || ''"
        )
        logger.error("Could not find username field. HTML:\n%s", html_snippet)
        send_login_alert(
            "FINI", "用户名输入框未找到",
            "SSO 页面可能未正常加载，或页面结构已变更。当前 URL: " + page.url,
            webhook_key,
        )
        raise RuntimeError("Username field not found on FINI login page")

    logger.info("Filling username: %s", FINI_USER)
    await _slow_type(page, username_input, FINI_USER)
    await asyncio.sleep(0.5)

    try:
        password_input = await page.wait_for_selector("#idToken2", timeout=5_000)
    except Exception:
        logger.exception("FINI 密码输入框 (#idToken2) 未找到")
        send_login_alert(
            "FINI", "密码输入框未找到",
            "SSO 页面可能未正常加载。当前 URL: " + page.url,
            webhook_key,
        )
        raise

    logger.info("Filling password …")
    await _slow_type(page, password_input, FINI_PASSWORD)
    await asyncio.sleep(0.5)

    try:
        login_btn = await page.wait_for_selector("#loginButton_0", timeout=5_000)
    except Exception:
        logger.exception("FINI 登录按钮 (#loginButton_0) 未找到")
        send_login_alert(
            "FINI", "登录按钮未找到",
            "SSO 页面可能未正常加载。当前 URL: " + page.url,
            webhook_key,
        )
        raise
    logger.info("Clicking LOG IN …")
    await login_btn.click()

    # Step 3: 若出现「建议使用设备」页，点击 Skip this step 跳过，否则等 OTP
    await _skip_device_step(page)

    # Step 4: OTP
    await _handle_otp(page, webhook_key)

    # Step 5: 等待重定向到 FINI 应用
    await _wait_for_fini_app(page, 30, webhook_key)
    await asyncio.sleep(3)

    # Step 6: 确认真的已登录（否则抛错，由调用方重试/告警）
    await _confirm_logged_in(page, target)

    logger.info("Final URL: %s", page.url)
    logger.info("Final title: %s", await page.title())


async def login_fini(
    headless: bool = True,
    target: str = "ipo",
    capture: NetworkCapture | None = None,
    debug_dir: Path | None = None,  # 已废弃，不再保存截图
) -> tuple[Browser, BrowserContext, Page, Playwright]:
    """登录 FINI 平台。

    Args:
        headless: 是否无头模式。
        target: "ipo" 或 "placee"。
        capture: 可选的 NetworkCapture 实例，用于捕获 API 调用。
        debug_dir: 已废弃，不再保存截图。

    Returns:
        (browser, context, page, playwright) — 已登录的浏览器实例。

    Raises:
        RuntimeError: 登录未完成（表单缺失、OTP 失败或最终仍在 SSO 登录页）。
    """
    p = await async_playwright().start()
    try:
        logger.info("尝试启动 Chrome 浏览器...")
        browser = await p.chromium.launch(
            channel="chrome",
            headless=headless,
            args=["--disable-popup-blocking"],
        )
        logger.info("Chrome 浏览器启动成功")
    except Exception as e:
        logger.warning("Chrome 启动失败 (%s)，尝试 Edge...", e)
        browser = await p.chromium.launch(
            channel="msedge",
            headless=headless,
            args=["--disable-popup-blocking"],
        )
        logger.info("Edge 浏览器启动成功")
    context = await browser.new_context(
        viewport={"width": 1440, "height": 1010},
        accept_downloads=True,
    )
    page = await context.new_page()

    try:
        await sso_login(page, target=target, capture=capture)
    except Exception:
        # 登录失败时避免残留浏览器进程
        await context.close()
        await browser.close()
        await p.stop()
        raise

    return browser, context, page, p
