"""抓取 HKEX 每日印花税汇率 .xls 原件并上传 SMB。

页面 https://www.hkex.com.hk/chi/market/sec_tradinfo/stampfx/stampfx_c.asp
是最近两个月的日历，具体汇率在每个交易日的 .xls 附件里。
本脚本：解析日历 -> 下载当天（或指定日期）的 .xls 原件 -> 上传 SMB。
不做 PDF 转换，也不修改表格内容；任何一步失败都抛错并以退出码 1 结束。
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
from pathlib import Path
from urllib.parse import urljoin

import requests

from log_setup import get_logger, log_file_path, setup_logging
import smb_upload

logger = get_logger(__name__)

CALENDAR_URL = (
    "https://www.hkex.com.hk/chi/market/sec_tradinfo/stampfx/stampfx_c.asp"
)
# 形如 href=/chi/market/sec_tradinfo/stampfx/2026/Documents/20261210.xls
_XLS_HREF_RE = re.compile(
    r"href\s*=\s*[\"']?/chi/market/sec_tradinfo/stampfx/"
    r"(?P<year>\d{4})/Documents/(?P<date>\d{8})\.xls[\"']?",
    re.IGNORECASE,
)
_REQUEST_TIMEOUT = 30
_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _parse_yyyymmdd(value: str) -> str:
    """校验命令行日期，统一返回 YYYYMMDD 字符串。"""
    try:
        dt.datetime.strptime(value, "%Y%m%d")
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"日期须为 YYYYMMDD: {value}") from exc
    return value


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--date", type=_parse_yyyymmdd,
        help="指定交易日 YYYYMMDD；缺省取日历中 <= 今天的最新交易日",
    )
    parser.add_argument(
        "--output-dir", default="temp",
        help="本地 .xls 保存目录（默认 temp）",
    )
    parser.add_argument(
        "--no-upload", action="store_true",
        help="只下载到本地，不连接 SMB（用于验证）",
    )
    parser.add_argument(
        "--log-level", default=None,
        help="日志级别 DEBUG/INFO/WARNING/ERROR（默认读 LOG_LEVEL）",
    )
    return parser.parse_args(argv)


def fetch_calendar(url: str = CALENDAR_URL) -> dict[str, str]:
    """抓取日历页，返回 {YYYYMMDD: 每日 .xls 完整 URL}。"""
    logger.info("[HKEX] 抓取日历页: %s", url)
    response = requests.get(url, timeout=_REQUEST_TIMEOUT)
    response.raise_for_status()
    try:
        html = response.content.decode("big5")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"HKEX 日历页不是预期的 big5 编码: {exc}") from exc

    links: dict[str, str] = {}
    for match in _XLS_HREF_RE.finditer(html):
        date_str = match.group("date")
        if date_str[:4] != match.group("year"):
            raise RuntimeError(f"HKEX 日历页链接年份与日期不一致: {date_str}")
        try:
            dt.datetime.strptime(date_str, "%Y%m%d")
        except ValueError as exc:
            raise RuntimeError(f"HKEX 日历页含非法日期: {date_str}") from exc
        href = (
            f"/chi/market/sec_tradinfo/stampfx/{date_str[:4]}/"
            f"Documents/{date_str}.xls"
        )
        links[date_str] = urljoin(url, href)

    if not links:
        raise RuntimeError(f"HKEX 日历页未找到任何印花税 .xls 链接: {url}")
    logger.info(
        "[HKEX] 日历页共 %d 个交易日链接，最新 %s",
        len(links), max(links),
    )
    return links


def select_date(links: dict[str, str], requested: str | None) -> str:
    """确定要下载的交易日。指定日期必须存在于日历中。"""
    if requested:
        if requested not in links:
            raise RuntimeError(
                f"HKEX 日历页中没有 {requested} 的印花税数据；"
                f"可用范围 {min(links)} ~ {max(links)}"
            )
        return requested

    today = dt.date.today().strftime("%Y%m%d")
    candidates = sorted(d for d in links if d <= today)
    if not candidates:
        raise RuntimeError(f"HKEX 日历页没有不晚于今天({today})的交易日数据")
    return candidates[-1]


def download_xls(url: str) -> bytes:
    """下载每日印花税汇率 .xls 原件，校验为 OLE2 文件。"""
    logger.info("[HKEX] 下载印花税汇率原件: %s", url)
    response = requests.get(url, timeout=_REQUEST_TIMEOUT)
    response.raise_for_status()
    data = response.content
    if not data.startswith(_OLE2_MAGIC):
        raise RuntimeError(f"下载内容不是 .xls(OLE2) 文件: {url}")
    logger.info("[HKEX] 下载完成: %d 字节", len(data))
    return data


def save_xls(content: bytes, date_str: str, output_dir: str | Path) -> Path:
    """把下载的字节原样写成本地 .xls（文件名为 YYYYMMDD.xls）。"""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{date_str}.xls"
    path.write_bytes(content)
    if path.stat().st_size != len(content):
        raise RuntimeError(f"本地 .xls 写入不完整: {path}")
    logger.info("[HKEX] 已保存原始表格: %s (%d 字节)", path, path.stat().st_size)
    return path


def _require_env(key: str) -> str:
    value = os.getenv(key, "").strip()
    if not value:
        raise RuntimeError(f"SMB 配置缺失: {key}")
    return value


def smb_connection() -> dict[str, str]:
    """读取 SMB 连接配置（HKEX_BACKUP_SMB_*）；缺服务器/共享名/用户名直接抛错。

    password 允许为空串（免密共享），不强制。两个上传目标共用这一组连接信息。
    """
    return {
        "server": _require_env("HKEX_BACKUP_SMB_SERVER"),
        "share": _require_env("HKEX_BACKUP_SMB_SHARE"),
        "username": _require_env("HKEX_BACKUP_SMB_USERNAME"),
        "password": os.getenv("HKEX_BACKUP_SMB_PASSWORD", "").strip(),
    }


def target_paths(date_str: str, file_name: str) -> list[tuple[str, str]]:
    """构造两个上传目标的 (标签, 共享内相对路径)：

      1) FXRATE：<HKEX_BACKUP_FXRATE_DIR>/<文件名>
      2) ECP：  <HKEX_BACKUP_ECP_DIR>/<YYYY>/<YYYYMMDD>/<文件名>

    目录写反斜杠或正斜杠均可，统一转成正斜杠。
    """
    fxrate_dir = _require_env("HKEX_BACKUP_FXRATE_DIR").replace("\\", "/").strip("/")
    ecp_dir = _require_env("HKEX_BACKUP_ECP_DIR").replace("\\", "/").strip("/")
    yyyy = date_str[:4]
    return [
        ("FXRATE", "/".join(p for p in (fxrate_dir, file_name) if p)),
        ("ECP", "/".join(p for p in (ecp_dir, yyyy, date_str, file_name) if p)),
    ]


def run(args: argparse.Namespace) -> dict:
    """抓取并上传到两个 SMB 目标，返回供播报使用的结果摘要。"""
    conn = None if args.no_upload else smb_connection()

    links = fetch_calendar()
    date_str = select_date(links, args.date)
    xls_bytes = download_xls(links[date_str])
    local_path = save_xls(xls_bytes, date_str, args.output_dir)
    local_desc = f"{local_path} ({local_path.stat().st_size} 字节)"

    if args.no_upload:
        logger.info("[HKEX] --no-upload，跳过 SMB 上传: %s", local_path)
        return {"date": date_str, "local": local_desc, "uploads": [], "errors": []}

    # 两个目标互不阻断：一个失败也要继续尝试另一个，结果分别记录
    uploads: list[str] = []
    errors: list[str] = []
    for label, target in target_paths(date_str, local_path.name):
        try:
            result = smb_upload.upload_file_if_changed(local_path, target, **conn)
        except Exception as exc:
            logger.exception("[HKEX] %s 上传失败: %s", label, target)
            errors.append(f"{label}: {target} 失败 — {type(exc).__name__}: {exc}")
            continue
        if result is None:
            logger.info("[HKEX] %s 已有相同文件，跳过: %s", label, target)
            uploads.append(f"{label}: {target}（已有相同文件，跳过）")
        else:
            logger.info("[HKEX] %s 上传成功: %s", label, result)
            uploads.append(f"{label}: {result}")

    return {
        "date": date_str,
        "local": local_desc,
        "uploads": uploads,
        "errors": errors,
    }


_WEBHOOK_TIMEOUT = 15


def build_notify_text(
    success: bool, result: dict | None, error: BaseException | None
) -> str:
    """拼装企业微信机器人 text 消息：成功/失败目标分别列出，致命异常单列。"""
    lines = [f"【HKEX 印花税汇率】{'成功' if success else '失败'}"]
    if result:
        lines.append(f"交易日: {result['date']}")
        lines.append(f"本地文件: {result['local']}")
        if result["uploads"]:
            lines.append("上传成功:")
            lines.extend(f"  - {t}" for t in result["uploads"])
        if result["errors"]:
            lines.append("上传失败:")
            lines.extend(f"  - {e}" for e in result["errors"])
    if error is not None:
        lines.append(f"错误: {type(error).__name__}: {error}")
    log_path = log_file_path()
    if log_path:
        lines.append(f"日志: {log_path}")
    return "\n".join(lines)


def send_webhook(text: str) -> None:
    """发送企业微信群机器人 text 消息。

    URL 从 HKEX_WEBHOOK_URL 读取；未配置时跳过（仅记录 warning）。
    发送失败只记 error，不改变主流程结果——播报是旁路通知，不能因为
    通知失败把一次成功的抓取/上传判成失败；错误日志本身不静默。
    """
    url = os.getenv("HKEX_WEBHOOK_URL", "").strip().strip('"').strip("'")
    if not url:
        logger.warning("未配置 HKEX_WEBHOOK_URL，跳过播报")
        return
    try:
        response = requests.post(
            url,
            json={"msgtype": "text", "text": {"content": text}},
            timeout=_WEBHOOK_TIMEOUT,
        )
        response.raise_for_status()
        body = response.text.strip()
        if body:
            try:
                payload = response.json()
            except ValueError:
                pass  # 非 JSON 响应（如 Teams）不做 errcode 校验
            else:
                if payload.get("errcode") not in (None, 0):
                    raise RuntimeError(f"机器人返回错误: {body}")
        logger.info("[播报] 已发送 webhook: %s", url)
    except Exception as exc:
        logger.error(
            "[播报] 发送失败: %s (%s: %s)", url, type(exc).__name__, exc
        )


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    setup_logging(level=args.log_level, force=True)
    result: dict | None = None
    error: BaseException | None = None
    try:
        result = run(args)
    except Exception as exc:
        error = exc
        logger.exception("[HKEX] 下载/上传失败")

    # 致命异常或任一目标失败都算整体失败；但两个目标都已尝试过
    failed = error is not None or bool(result and result["errors"])
    if error is None and result and result["errors"]:
        logger.error("[HKEX] 部分上传失败: %s", "；".join(result["errors"]))

    # 无论成功失败都播报，且播报自身异常不影响主流程退出码
    send_webhook(build_notify_text(not failed, result, error))

    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
