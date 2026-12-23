"""从 HKEX Connect 登录后进入 ECP Download Corner，下载三类收市价文件。

下载文件：
    - CTF Closing Price File
    - Closing Price File for SSE
    - Closing Price File for SZSE

流程：
    1. 打开 https://connect.hkex.com.hk/ → OpenAM SSO（用户名/密码 + 邮箱 OTP）
    2. 左侧菜单点击 ECP → https://connect-ecp.hkex.com.hk/UI/download_corner
    3. 在 Download Corner 表格按标题定位三个文件，点击触发浏览器端解密下载
    4. 保存到本地输出目录

配置项（.env）：
    HKEX_USER / HKEX_PASSWORD          Connect 登录账号
    MAIL_WITH_USER / MAIL_PASSWORD      收 OTP 的邮箱
    MAIL_INCOMING_SERVER / _PORT        POP3 服务器（默认 pop.bestedm.net:110）
    可选 ECP_OUTPUT_DIR                 下载保存目录（默认 downloads/ecp/<日期>）
    SFTP / SFTP_USER / SFTP_PWD         SFTP 地址(host[:port])/账号/密码
    ECP_SFTP_CTF_DIR                    CTF Closing Price File 的远端目录名
    ECP_SFTP_SSE_DIR                    Closing Price File for SSE 的远端目录名
    ECP_SFTP_SZSE_DIR                   Closing Price File for SZSE 的远端目录名

每个文件下载成功后先解压，再把解压出的文件上传到 SFTP：
<远端同名目录>/<YYYYMMDD>/<解压后的文件名>。
任何一步失败都抛错并以退出码 1 结束；不使用兜底。
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import os
import poplib
import posixpath
import re
import shutil
import sys
import time
import zipfile
from email import message_from_bytes
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from playwright.async_api import (
    Browser,
    BrowserContext,
    Page,
    Playwright,
    async_playwright,
)

from log_setup import get_logger, log_file_path, setup_logging

logger = get_logger(__name__)

_ROOT = Path(__file__).resolve().parent
load_dotenv(_ROOT / ".env")

CONNECT_URL = "https://connect.hkex.com.hk/"
ECP_URL = "https://connect-ecp.hkex.com.hk"
DOWNLOAD_CORNER_URL = f"{ECP_URL}/UI/download_corner"

_CTF_SUBJECT = "CTF Closing Price File"

# 港股 16:30 收市，CTF Closing Price File 需收市后才会生成；收市前跳过该类型。
# 香港无夏令时，固定 UTC+8，避免依赖 tzdata。
_HK_TZ = dt.timezone(dt.timedelta(hours=8), "HKT")
_CTF_CLOSE_HKT = dt.time(16, 25)

TARGET_SUBJECTS = (
    _CTF_SUBJECT,
    "Closing Price File for SSE",
    "Closing Price File for SZSE",
)

# subject -> 存放远端目录名的 .env key
_SFTP_DIR_ENV_KEY = {
    "CTF Closing Price File": "ECP_SFTP_CTF_DIR",
    "Closing Price File for SSE": "ECP_SFTP_SSE_DIR",
    "Closing Price File for SZSE": "ECP_SFTP_SZSE_DIR",
}

# OTP 邮件标题：必须是 HKEX（通用 Access Management Portal），
# 不能误用 CCASS / FINI 等其他平台的 OTP。
_HKEX_OTP_SUBJECT = "hkex: one time password"


# ── 配置 ──────────────────────────────────────────────────────────────────────


def _env(key: str, default: str = "") -> str:
    return os.getenv(key, default).strip().strip('"').strip("'")


def _require_env(key: str) -> str:
    value = _env(key)
    if not value:
        raise RuntimeError(f"缺少必要配置: {key}")
    return value


def _mail_config() -> dict[str, Any]:
    return {
        "user": _require_env("MAIL_WITH_USER"),
        "password": _require_env("MAIL_PASSWORD"),
        "server": _env("MAIL_INCOMING_SERVER", "pop.bestedm.net"),
        "port": int(_env("MAIL_INCOMING_PORT", "110")),
    }


def _is_connect_app(url: str) -> bool:
    """已登录进入 Client Connect 门户（而非 SSO 登录页）。"""
    u = url.lower()
    return "connect.hkex.com.hk" in u and "connect-am" not in u and "/openam/" not in u


def _is_ecp_app(url: str) -> bool:
    return "connect-ecp.hkex.com.hk" in url.lower()


def _should_skip_before_close(subject: str, now: dt.datetime | None = None) -> bool:
    """港股收市（HKT 16:30）前，CTF Closing Price File 尚未生成，应跳过。

    仅对 CTF 类型生效；SSE/SZSE 为内地收市价文件，不受此时间限制。
    `now` 可注入以便测试；缺省取当前香港时间。
    """
    if subject != _CTF_SUBJECT:
        return False
    current = now if now is not None else dt.datetime.now(_HK_TZ)
    if current.tzinfo is None:
        current = current.replace(tzinfo=_HK_TZ)
    return current.astimezone(_HK_TZ).time() < _CTF_CLOSE_HKT


# ── OTP（POP3）────────────────────────────────────────────────────────────────


def _email_body(msg) -> str:
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    return payload.decode("utf-8", errors="replace")
        return ""
    payload = msg.get_payload(decode=True)
    return payload.decode("utf-8", errors="replace") if payload else ""


def fetch_hkex_otp(baseline_count: int, timeout: float = 180.0) -> list[tuple[int, float, str]]:
    """拉取 baseline 之后新到达的 HKEX OTP 邮件。

    返回 [(邮件编号, 时间戳, 验证码), ...]，按时间倒序（最新优先）。
    只认标题包含 ``HKEX: One Time Password`` 的邮件，避免误取 CCASS 等平台 OTP。
    """
    cfg = _mail_config()
    start = time.monotonic()
    warned = False
    while time.monotonic() - start < timeout:
        conn = None
        try:
            conn = poplib.POP3(cfg["server"], cfg["port"], timeout=15)
            conn.user(cfg["user"])
            conn.pass_(cfg["password"])
            total = len(conn.list()[1])
            if total > baseline_count:
                found: list[tuple[int, float, str]] = []
                for idx in range(total, baseline_count, -1):
                    _, lines, _ = conn.retr(idx)
                    msg = message_from_bytes(b"\r\n".join(lines))
                    subject = str(msg.get("Subject", ""))
                    if _HKEX_OTP_SUBJECT not in subject.lower():
                        continue
                    try:
                        ts = parsedate_to_datetime(str(msg.get("Date", ""))).timestamp()
                    except Exception:
                        ts = 0.0
                    codes = re.findall(r"\d{4,8}", _email_body(msg))
                    if codes:
                        found.append((idx, ts, codes[0]))
                if found:
                    found.sort(key=lambda x: x[1], reverse=True)
                    conn.quit()
                    logger.info(
                        "[OTP] 找到 %d 封新 HKEX OTP 邮件，最新编号 %d",
                        len(found), found[0][0],
                    )
                    return found
            conn.quit()
        except poplib.error_proto as exc:
            if conn:
                try:
                    conn.quit()
                except Exception:
                    pass
            err = str(exc)
            if "auth" in err.lower() or "err" in err.lower():
                logger.error("[OTP] POP3 认证失败: %s", err)
                raise
            if not warned:
                logger.warning("[OTP] POP3 异常: %s（后续静默）", err)
                warned = True
        except Exception as exc:
            if conn:
                try:
                    conn.quit()
                except Exception:
                    pass
            if not warned:
                logger.warning("[OTP] 连接异常: %s（后续静默）", exc)
                warned = True
        time.sleep(3)

    raise TimeoutError(f"等待 HKEX OTP 邮件超时（{timeout:.0f}s）")


def _mailbox_count() -> int:
    cfg = _mail_config()
    conn = poplib.POP3(cfg["server"], cfg["port"], timeout=15)
    try:
        conn.user(cfg["user"])
        conn.pass_(cfg["password"])
        return len(conn.list()[1])
    finally:
        try:
            conn.quit()
        except Exception:
            pass


# ── 登录辅助 ──────────────────────────────────────────────────────────────────


async def _dismiss_cookie(page: Page) -> None:
    try:
        btn = await page.query_selector(
            "#closeBtn, button:has-text('Close'), button:has-text('CLOSE')"
        )
        if btn:
            await btn.click()
            await asyncio.sleep(0.5)
    except Exception:
        pass


async def _page_text(page: Page) -> str:
    try:
        return await page.evaluate(
            "() => (document.body && document.body.innerText || '').toUpperCase()"
        )
    except Exception:
        return ""


async def _skip_device_step(page: Page, timeout: float = 15.0) -> None:
    """跳过 OpenAM 的「建议使用设备」页，或直接进入 OTP/应用页。"""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _is_connect_app(page.url):
            return
        try:
            state = await page.evaluate("""() => {
                if (document.querySelector(
                        "input#idToken1_1[value='Skip this step']")) return 'skip';
                if (document.querySelector(
                        "#idToken3, input[placeholder*='OTP' i]")) return 'otp';
                const text = (document.body && document.body.innerText || '')
                    .toUpperCase();
                if (text.includes('PASSWORD EXPIRES')) return 'expiry';
                return 'pending';
            }""")
        except Exception:
            await asyncio.sleep(0.5)
            continue
        if state == "skip":
            logger.info("[登录] 跳过设备建议页")
            await page.locator(
                "input#idToken1_1[value='Skip this step']"
            ).click()
            await asyncio.sleep(1)
            return
        if state in ("otp", "expiry"):
            return
        await asyncio.sleep(0.5)


async def _wait_otp_input(page: Page, timeout: float = 60.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _is_connect_app(page.url):
            return None
        try:
            inp = await page.query_selector(
                "#idToken3, input[placeholder*='OTP' i], input[placeholder*='Enter' i]"
            )
            if inp:
                return inp
        except Exception:
            pass
        await asyncio.sleep(0.5)
    raise RuntimeError(f"未出现 OTP 输入框（当前 URL: {page.url}）")


async def _submit_otp(page: Page, inp, code: str) -> None:
    await inp.click()
    await page.keyboard.type(code, delay=40)
    await asyncio.sleep(0.3)
    clicked = await page.evaluate("""() => {
        for (const b of document.querySelectorAll('button, input[type=submit]')) {
            const t = (b.textContent || b.value || '').trim();
            if (t.toUpperCase().startsWith('SUBMIT')) { b.click(); return t; }
        }
        return null;
    }""")
    if not clicked:
        await page.keyboard.press("Enter")


async def _wait_logged_in(page: Page, timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _is_connect_app(page.url):
            return True
        await asyncio.sleep(0.5)
    return False


async def _sso_login(page: Page, dumper: DebugDumper) -> None:
    """在 page 上完成 Connect 的 SSO + OTP 登录。"""
    baseline = _mailbox_count()
    logger.info("[登录] 打开 %s（OTP 邮件基线编号 %d）", CONNECT_URL, baseline)
    await page.goto(CONNECT_URL, wait_until="domcontentloaded", timeout=45_000)
    await page.wait_for_timeout(2500)
    await _dismiss_cookie(page)
    await dumper.capture(page, "01_sso_login_form")

    try:
        await page.wait_for_selector("#idToken1", timeout=20_000)
    except Exception as exc:
        raise RuntimeError(
            f"未出现登录表单（当前 URL: {page.url}）"
        ) from exc

    await page.locator("#idToken1").fill(_require_env("HKEX_USER"))
    await page.locator("#idToken2").fill(_require_env("HKEX_PASSWORD"))
    await page.locator("#loginButton_0").click()
    logger.info("[登录] 已提交账号密码")

    await _skip_device_step(page)
    await dumper.capture(page, "02_after_credentials")

    text = await _page_text(page)
    if "PASSWORD EXPIRES" in text:
        raise RuntimeError(
            "账号密码即将到期，OpenAM 要求改密；请先人工处理后再运行。"
        )

    otp_input = await _wait_otp_input(page)
    if otp_input is None:
        if await _wait_logged_in(page):
            logger.info("[登录] 无需 OTP，已登录")
            await dumper.capture(page, "03_logged_in_no_otp")
            return
        raise RuntimeError(f"登录未完成（当前 URL: {page.url}）")
    await dumper.capture(page, "03_otp_page")

    otps = fetch_hkex_otp(baseline)
    submitted: set[str] = set()
    for idx, ts, code in otps:
        if code in submitted:
            continue
        submitted.add(code)
        logger.info("[登录] 尝试 OTP（邮件编号 %d）", idx)
        await _submit_otp(page, otp_input, code)
        if await _wait_logged_in(page, timeout=20.0):
            logger.info("[登录] OTP 验证通过，进入 Client Connect")
            await dumper.capture(page, "04_connect_portal")
            return
        await dumper.capture(page, f"03_otp_rejected_{idx}")
        logger.warning("[登录] OTP 未被接受，尝试下一封")
        try:
            otp_input = await page.query_selector(
                "#idToken3, input[placeholder*='OTP' i], input[placeholder*='Enter' i]"
            )
            if otp_input:
                await otp_input.fill("")
        except Exception:
            otp_input = await _wait_otp_input(page, timeout=10.0)
    raise RuntimeError("所有 HKEX OTP 均验证失败，请检查邮箱与账号")


# ── SFTP 上传 ─────────────────────────────────────────────────────────────────


def _split_sftp_host(raw: str) -> tuple[str, int]:
    """解析 host[:port]，缺省端口 22。"""
    raw = raw.strip()
    if not raw:
        raise RuntimeError("SFTP 未配置（SFTP 为空）")
    if ":" in raw:
        host, _, port_str = raw.rpartition(":")
        try:
            port = int(port_str)
        except ValueError as exc:
            raise RuntimeError(f"SFTP 端口不是数字: {raw}") from exc
        return host, port
    return raw, 22


def _ensure_remote_dir(sftp, remote_dir: str) -> None:
    """逐级创建远端目录（相对路径按 SFTP 登录根解析）。"""
    parts = [p for p in remote_dir.replace("\\", "/").split("/") if p]
    cur = ""
    for part in parts:
        cur = f"{cur}/{part}" if cur else part
        try:
            sftp.stat(cur)
        except OSError:
            sftp.mkdir(cur)
            logger.info("[SFTP] 创建远端目录: %s", cur)


def _upload_to_sftp(local_path: Path, remote_dir: str) -> str:
    """上传本地文件到 SFTP 的 <remote_dir>/<同名文件>，返回远端路径。

    远端同名文件已存在时跳过（不覆盖）；连接/上传失败直接抛错。
    """
    import paramiko

    host, port = _split_sftp_host(_require_env("SFTP"))
    user = _require_env("SFTP_USER")
    pwd = _require_env("SFTP_PWD")
    remote_path = posixpath.join(remote_dir, local_path.name)

    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            hostname=host, port=port, username=user, password=pwd,
            look_for_keys=False, allow_agent=False, timeout=30,
        )
        sftp = client.open_sftp()
        try:
            _ensure_remote_dir(sftp, remote_dir)
            try:
                sftp.stat(remote_path)
            except OSError:
                sftp.put(str(local_path), remote_path)
                logger.info("[SFTP] 上传成功: %s (%d 字节)", remote_path, local_path.stat().st_size)
            else:
                logger.info("[SFTP] 远端已存在同名文件，跳过: %s", remote_path)
            size = sftp.stat(remote_path).st_size
        finally:
            sftp.close()
    except Exception as exc:
        logger.error(
            "[SFTP] 上传失败 (%s -> %s): %s: %s",
            local_path.name, remote_path, type(exc).__name__, exc,
        )
        raise
    finally:
        client.close()

    if size != local_path.stat().st_size:
        raise RuntimeError(
            f"[SFTP] 上传大小不一致: 远端 {size} != 本地 {local_path.stat().st_size} ({remote_path})"
        )
    return remote_path


# ── 解压 ──────────────────────────────────────────────────────────────────────


def _extract_zip(zip_path: Path, dest_dir: Path) -> list[Path]:
    """把 zip 安全解压到 dest_dir，返回解压出的文件列表（按压缩包内顺序）。

    跳过目录项；拒绝 zip-slip（成员路径逃出 dest_dir）；解压文件为空直接抛错。
    任何一步失败都抛错，不静默跳过。
    """
    extracted: list[Path] = []
    dest_root = dest_dir.resolve()
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = (dest_root / info.filename).resolve()
            if target != dest_root and dest_root not in target.parents:
                raise RuntimeError(
                    f"[解压] zip 成员路径越界，拒绝解压: {info.filename} ({zip_path})"
                )
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, target.open("wb") as out:
                shutil.copyfileobj(src, out)
            size = target.stat().st_size
            if size == 0:
                raise RuntimeError(f"[解压] 解压文件为空: {target}")
            logger.info("[解压] %s -> %s (%d 字节)", info.filename, target, size)
            extracted.append(target)
    if not extracted:
        raise RuntimeError(f"[解压] zip 内没有可解压的文件: {zip_path}")
    return extracted


# ── 导航与下载 ────────────────────────────────────────────────────────────────


async def _open_download_corner(page: Page, dumper: DebugDumper) -> None:
    """从 Client Connect 左侧菜单点击 ECP，进入 Download Corner。"""
    if not _is_connect_app(page.url):
        raise RuntimeError(f"未登录 Client Connect（当前 URL: {page.url}）")

    links = await page.evaluate("""() => Array.from(document.querySelectorAll('a'))
        .map(a => ({text: (a.textContent||'').trim(), href: a.getAttribute('href')||''}))""")
    ecp_href = None
    for link in links:
        if link["href"].rstrip("/") == ECP_URL:
            ecp_href = link["href"]
            break
        if link["text"].lower().strip() == "ecp" and "hkex.com.hk" in link["href"]:
            ecp_href = link["href"]
            break
    if not ecp_href:
        raise RuntimeError("Client Connect 左侧菜单未找到 ECP 链接")
    logger.info("[导航] 点击左侧菜单 ECP: %s", ecp_href)

    target = ecp_href if ecp_href.startswith("http") else f"https://connect.hkex.com.hk{ecp_href}"
    await page.goto(target, wait_until="domcontentloaded", timeout=45_000)
    await page.wait_for_timeout(4000)

    # 点击 ECP 后正常会直接进入 /UI/download_corner；
    # 若落在 ECP 首页则显式跳转一次，不吞掉异常。
    if "download_corner" not in page.url.lower():
        if not _is_ecp_app(page.url):
            raise RuntimeError(f"点击 ECP 后未进入 ECP（当前 URL: {page.url}）")
        logger.info("[导航] 显式跳转到 Download Corner")
        await page.goto(DOWNLOAD_CORNER_URL, wait_until="domcontentloaded", timeout=45_000)
        await page.wait_for_timeout(4000)

    if "download_corner" not in page.url.lower():
        raise RuntimeError(f"未进入 Download Corner（当前 URL: {page.url}）")
    logger.info("[导航] 已进入 Download Corner: %s", page.url)
    await dumper.capture(page, "05_download_corner_loaded")


async def _wait_subject(page: Page, subject: str, timeout: float = 30_000):
    """返回标题单元格（精确的 subject 文本），因同名只出现一次。"""
    logger.info("[下载] 定位文件: %s", subject)
    locator = page.get_by_text(subject, exact=True)
    try:
        await locator.first.wait_for(state="visible", timeout=timeout)
    except Exception as exc:
        raise RuntimeError(f"Download Corner 未找到文件: {subject}") from exc
    count = await locator.count()
    if count != 1:
        raise RuntimeError(f"文件标题匹配数量异常: {subject} -> {count}")
    return locator.first


async def _download_one(
    page: Page, subject: str, out_dir: Path, dumper: DebugDumper
) -> dict[str, Any]:
    """点击文件标题触发浏览器端解密下载，保存并校验。"""
    cell = await _wait_subject(page, subject)
    safe_name = re.sub(r"[^A-Za-z0-9]+", "_", subject).strip("_")

    # 读取同一行的 "Time"（页面发布时间，HK Time）与 "Last Available Date"（下载日期）
    row = cell.locator("xpath=ancestor::tr[1]")
    cells = await row.locator("td").all_inner_texts()
    if len(cells) < 3:
        raise RuntimeError(f"文件行结构异常: {subject} -> {cells}")
    publish_time = cells[0].strip()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})?", publish_time):
        raise RuntimeError(f"文件发布时间解析失败: {subject} -> {publish_time!r}")
    date_str = cells[-1].strip()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date_str):
        raise RuntimeError(f"文件 Last Available Date 解析失败: {subject} -> {date_str!r}")
    logger.info("[下载] 文件页面发布时间: %s -> %s (HK Time)", subject, publish_time)

    await dumper.capture(page, f"06_row_{safe_name}")
    async with page.expect_download(timeout=60_000) as download_info:
        await cell.click()
    download = await download_info.value

    day_dir = out_dir / date_str.replace("-", "")
    day_dir.mkdir(parents=True, exist_ok=True)
    dest = day_dir / download.suggested_filename
    await download.save_as(str(dest))

    size = dest.stat().st_size
    if size == 0:
        raise RuntimeError(f"下载文件为空: {dest}")
    # ECP 文件均为 zip 压缩包，校验魔数
    if not dest.read_bytes()[:2] == b"PK":
        raise RuntimeError(f"下载文件不是 zip: {dest}")
    logger.info("[下载] 完成: %s (%d 字节)", dest, size)

    # 下载成功后解压，把解压出的文件（而非 zip 本身）上传 SFTP：
    # <远端同名目录>/<YYYYMMDD>/<解压后的文件名>
    extracted = _extract_zip(dest, day_dir)
    sftp_dir_key = _SFTP_DIR_ENV_KEY.get(subject)
    if not sftp_dir_key:
        raise RuntimeError(f"未配置 SFTP 远端目录映射: {subject}")
    remote_dir = posixpath.join(_require_env(sftp_dir_key), date_str.replace("-", ""))
    remote_paths: list[str] = []
    for local_file in extracted:
        remote_paths.append(_upload_to_sftp(local_file, remote_dir))
        logger.info("[下载] 解压文件上传完成: %s -> %s", local_file.name, remote_paths[-1])

    return {
        "subject": subject,
        "publish_time": publish_time,
        "date": date_str,
        "path": str(dest),
        "bytes": size,
        "sftp": remote_paths,
    }


def _output_dir() -> Path:
    value = _env("ECP_OUTPUT_DIR") or "downloads/ecp"
    return Path(value)


def _headed_user_agent(channel: str, version: str) -> str:
    """构造与有头模式一致的 User-Agent，去掉无头模式特有的 HeadlessChrome 标记。

    HKEX 的 SSO / ECP 对 HeadlessChrome UA 与有头 Chrome/Edge UA 行为不同
    （无头模式会失败、有头模式正常），因此两种模式统一使用有头 UA。
    纯字符串构造，不额外创建 context/page，避免生产环境 Chrome 在该步卡死。
    """
    major = version.split(".")[0]
    ua = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        f"(KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
    )
    if channel == "msedge":
        ua += f" Edg/{major}.0.0.0"
    return ua


# ── 调试 dump（可选）──────────────────────────────────────────────────────────


_SENSITIVE_JSON_KEYS = {
    "token", "refreshtoken", "tokenkey", "password", "pass", "authorization",
    "clientpublickey", "webpublickey", "sessionpublickey", "publickey",
}


def _redact(obj: Any) -> Any:
    """递归脱敏 API 响应里的 token / 密钥字段，便于安全留存。"""
    if isinstance(obj, dict):
        return {
            k: ("<redacted>" if k.lower() in _SENSITIVE_JSON_KEYS else _redact(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    return obj


class DebugDumper:
    """在关键节点保存 DOM / 截图 / API 响应，供排障使用。"""

    def __init__(self, root: Path | None) -> None:
        self.root = root
        self.api: list[dict[str, Any]] = []
        self.trace: list[dict[str, Any]] = []
        if root:
            root.mkdir(parents=True, exist_ok=True)
            logger.info("[dump] 调试产物目录: %s", root)

    @property
    def enabled(self) -> bool:
        return self.root is not None

    async def on_response(self, response) -> None:
        """Page.on('response') 回调：只记录 API JSON，且脱敏。"""
        if not self.enabled:
            return
        url = response.url
        if "/api/" not in url.lower() and "/rest/" not in url.lower():
            return
        entry: dict[str, Any] = {
            "time": dt.datetime.now().isoformat(timespec="seconds"),
            "url": url,
            "method": response.request.method,
            "status": response.status,
        }
        try:
            ct = (response.headers.get("content-type") or "").lower()
            body = await response.body()
            if "json" in ct and body:
                entry["body"] = _redact(json.loads(body.decode("utf-8", "replace")))
            else:
                entry["body_omitted"] = f"content-type={ct or 'n/a'}, bytes={len(body)}"
        except Exception as exc:
            entry["body_error"] = f"{type(exc).__name__}: {exc}"
        self.api.append(entry)
        logger.debug("[dump] API %s %s %s", entry["method"], entry["status"], url)

    async def capture(self, page: Page, name: str) -> None:
        """保存当前页面 innerText + 完整 HTML + 截图，并记一条 trace。"""
        if not self.enabled:
            return
        assert self.root is not None
        meta: dict[str, Any] = {
            "name": name,
            "time": dt.datetime.now().isoformat(timespec="seconds"),
            "url": page.url,
        }
        try:
            meta["title"] = await page.title()
        except Exception:
            meta["title"] = ""
        try:
            text = await page.evaluate("() => document.body?.innerText || ''")
            (self.root / f"{name}.txt").write_text(text, encoding="utf-8")
        except Exception as exc:
            (self.root / f"{name}.txt").write_text(
                f"[capture text failed] {exc}", encoding="utf-8"
            )
        try:
            html = await page.content()
            (self.root / f"{name}.html").write_text(html, encoding="utf-8")
        except Exception as exc:
            (self.root / f"{name}.html").write_text(
                f"[capture html failed] {exc}", encoding="utf-8"
            )
        try:
            await page.screenshot(
                path=str(self.root / f"{name}.png"), full_page=True, timeout=15_000,
            )
        except Exception as exc:
            logger.debug("[dump] 截图 %s 失败: %s", name, exc)
        self.trace.append(meta)
        logger.info("[dump] 已保存 %s (url=%s)", name, page.url)

    def flush(self) -> None:
        if not self.enabled:
            return
        assert self.root is not None
        (self.root / "api_responses.json").write_text(
            json.dumps(self.api, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (self.root / "trace.json").write_text(
            json.dumps(self.trace, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        logger.info(
            "[dump] 已写出 api_responses.json (%d 条) / trace.json (%d 步)",
            len(self.api), len(self.trace),
        )


# ── 主流程 ────────────────────────────────────────────────────────────────────


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir", default=None,
        help="下载保存根目录（默认读 ECP_OUTPUT_DIR 或 downloads/ecp；会自动按日期分目录）",
    )
    parser.add_argument(
        "--headed", action="store_true",
        help="有头模式运行（默认无头；加此参数可观察浏览器登录/OTP 过程）",
    )
    parser.add_argument(
        "--log-level", default=None,
        help="日志级别 DEBUG/INFO/WARNING/ERROR（默认读 LOG_LEVEL）",
    )
    parser.add_argument(
        "--dump-dir", default=None,
        help="调试产物目录：保存各步骤 DOM(.txt/.html)、截图(.png) 与脱敏 API 响应",
    )
    return parser.parse_args(argv)


async def _run(args: argparse.Namespace) -> dict[str, Any]:
    out_dir = Path(args.output_dir) if args.output_dir else _output_dir()
    headless = not args.headed
    dumper = DebugDumper(Path(args.dump_dir) if args.dump_dir else None)

    playwright: Playwright | None = None
    browser: Browser | None = None
    context: BrowserContext | None = None
    try:
        playwright = await async_playwright().start()
        try:
            browser_channel = "chrome"
            browser = await playwright.chromium.launch(
                channel=browser_channel, headless=headless,
                args=["--disable-popup-blocking"],
            )
            logger.info("[浏览器] Chrome 启动成功")
        except Exception as exc:
            logger.warning("[浏览器] Chrome 启动失败（%s），改用 Edge", exc)
            browser_channel = "msedge"
            browser = await playwright.chromium.launch(
                channel=browser_channel, headless=headless,
                args=["--disable-popup-blocking"],
            )
            logger.info("[浏览器] Edge 启动成功")

        user_agent = _headed_user_agent(browser_channel, browser.version)
        logger.info("[浏览器] 使用 UA: %s", user_agent)
        context = await browser.new_context(
            viewport={"width": 1440, "height": 1010},
            accept_downloads=True,
            user_agent=user_agent,
        )
        page = await context.new_page()
        if dumper.enabled:
            page.on("response", dumper.on_response)

        try:
            await _sso_login(page, dumper)
            await _open_download_corner(page, dumper)

            results = []
            skipped: list[str] = []
            for subject in TARGET_SUBJECTS:
                if _should_skip_before_close(subject):
                    logger.info(
                        "[下载] 港股未收市（%s HKT 前 CTF 文件尚未生成），跳过该类型: %s",
                        _CTF_CLOSE_HKT.strftime("%H:%M"), subject,
                    )
                    skipped.append(subject)
                    continue
                results.append(await _download_one(page, subject, out_dir, dumper))
        except Exception:
            # 失败时也要留下现场 DOM（若页面仍可用）
            try:
                await dumper.capture(page, "99_failure")
            except Exception as exc:
                logger.debug("[dump] 失败现场 capture 异常: %s", exc)
            raise

        return {
            "ok": True,
            "results": results,
            "skipped": skipped,
            "output_dir": str(out_dir),
        }
    finally:
        dumper.flush()
        if context:
            await context.close()
        if browser:
            await browser.close()
        if playwright:
            await playwright.stop()


def _notify(success: bool, result: dict | None, error: BaseException | None) -> None:
    import requests

    url = _env("HKEX_WEBHOOK_URL")
    if not url:
        logger.warning("未配置 HKEX_WEBHOOK_URL，跳过播报")
        return
    lines = [f"【ECP 收市价文件下载】{'成功' if success else '失败'}"]
    if result:
        for subject in result.get("skipped") or []:
            lines.append(
                f"  - 跳过 {subject}: 港股未收市（{_CTF_CLOSE_HKT.strftime('%H:%M')} HKT 前尚未生成）"
            )
        for r in result["results"]:
            lines.append(
                f"  - {r['subject']} {r['date']} (发布 {r.get('publish_time', '?')} HKT): "
                f"{r['path']} ({r['bytes']} 字节)"
            )
            for remote in r.get("sftp") or []:
                lines.append(f"      -> SFTP {remote}")
    if error:
        lines.append(f"错误: {type(error).__name__}: {error}")
    log_path = log_file_path()
    if log_path:
        lines.append(f"日志: {log_path}")
    try:
        requests.post(
            url, json={"msgtype": "text", "text": {"content": "\n".join(lines)}},
            timeout=15,
        )
        logger.info("[播报] 已发送 webhook")
    except Exception as exc:
        logger.error("[播报] 发送失败: %s", exc)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    setup_logging(level=args.log_level, force=True)
    result: dict | None = None
    error: BaseException | None = None
    try:
        result = asyncio.run(_run(args))
    except Exception as exc:
        error = exc
        logger.exception("[ECP] 下载流程失败")

    _notify(error is None, result, error)
    if error:
        sys.exit(1)


if __name__ == "__main__":
    main()
