from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .classify import source_site
from .db import LineageDB
from .rules import LABEL_META, is_forbidden_path, match_builtin_rule
from .scanner import (
    analyze_dir_insights,
    calc_dir_size_readonly,
    collect_env_path_refs,
    format_bytes,
    get_fixed_drives,
    normalize_token,
    probe_dir_fingerprint,
)


@dataclass
class AdviceResult:
    software_name: str
    default_cache_hint: str
    migration_strategy: str
    risk_level: str
    summary: str
    used_llm: bool
    source: str  # learned_rule | builtin_rule | llm | local_heuristic


def _best_target_drive() -> str:
    drives = get_fixed_drives()
    non_c = [d for d in drives if d["drive"] != "C:"]
    if non_c:
        best = max(non_c, key=lambda d: d["free"])
        return f"{best['drive']}（当前剩余 {format_bytes(best['free'])}）"
    if drives:
        best = max(drives, key=lambda d: d["free"])
        return f"{best['drive']}（当前剩余 {format_bytes(best['free'])}）"
    return "数据盘"


def advise_for_download(
    db: LineageDB,
    cfg: dict[str, Any],
    file_name: str,
    file_path: str,
    size_bytes: int,
    source_url: str = "",
) -> AdviceResult:
    """三层漏斗建议器：先查已沉淀规则(0 Token) -> 再查内置规则(0 Token) -> 最后按需唤醒 LLM。"""
    source_url = source_site(source_url)
    probe_text = f"{file_name} {source_url}"
    best_drive = _best_target_drive()

    # 1. 本地已沉淀规则（0 Token）
    learned = db.find_learned_rule(probe_text)
    if learned:
        summary = (
            f"[0 Token 命中沉淀规则] 识别为 {learned['software_name']}。\n"
            f"  预期缓存位置: {learned['default_cache_hint']}\n"
            f"  迁移建议: {learned['migration_strategy']}（推荐目标盘: {best_drive}）"
        )
        return AdviceResult(
            software_name=learned["software_name"],
            default_cache_hint=learned["default_cache_hint"],
            migration_strategy=learned["migration_strategy"],
            risk_level=learned["risk_level"],
            summary=summary,
            used_llm=False,
            source="learned_rule",
        )

    # 2. 内置常见软件知识库（0 Token）
    builtin = match_builtin_rule(probe_text)
    if builtin:
        summary = (
            f"[0 Token 命中本地知识库] 识别为 {builtin.software_name}。\n"
            f"  预期缓存位置: {builtin.default_cache_hint}\n"
            f"  迁移建议: {builtin.migration_strategy}（推荐目标盘: {best_drive}）"
        )
        return AdviceResult(
            software_name=builtin.software_name,
            default_cache_hint=builtin.default_cache_hint,
            migration_strategy=builtin.migration_strategy,
            risk_level=builtin.risk_level,
            summary=summary,
            used_llm=False,
            source="builtin_rule",
        )

    # 3. 按需唤醒大模型（仅当 config.json 开启且配置了 API Key）
    llm_cfg = cfg.get("llm", {})
    api_key = os.environ.get(llm_cfg.get("api_key_env", "OPENAI_API_KEY"), "").strip()
    api_key = str(llm_cfg.get("api_key", "")).strip() or api_key
    if llm_cfg.get("enabled") and llm_cfg.get("auto_download") is True and api_key:
        llm_res = _call_openai_compat(
            api_base=llm_cfg.get("api_base", "https://api.openai.com/v1"),
            api_key=api_key,
            model=llm_cfg.get("model", "gpt-4o-mini"),
            timeout=int(llm_cfg.get("timeout_seconds", 30)),
            file_name=file_name,
            size_human=format_bytes(size_bytes),
            source_url=source_url,
            best_drive=best_drive,
        )
        if llm_res:
            # 将 LLM 总结出的规则沉淀到本地数据库，下次同类软件 0 Token
            pattern = _derive_rule_pattern(file_name)
            if pattern:
                db.upsert_rule(
                    pattern=pattern,
                    software_name=llm_res.software_name,
                    default_cache_hint=llm_res.default_cache_hint,
                    migration_strategy=llm_res.migration_strategy,
                    risk_level=llm_res.risk_level,
                    source="llm_learned",
                )
            return llm_res

    # 4. 本地兜底启发式建议（0 Token）
    ext = os.path.splitext(file_name)[1].lower()
    if ext in {".exe", ".msi", ".msix"}:
        cache_hint = r"安装后通常会在 C:\Users\<你>\AppData\Local 或 Roaming 生成配置/缓存目录"
        strategy = f"建议自定义安装到 {best_drive}；安装完成后留意软件设置里的缓存/数据目录，并及时清理下载目录中的安装包。"
    elif ext in {".gguf", ".safetensors", ".ckpt"}:
        cache_hint = "AI 模型权重文件，体积大且适合集中存放"
        strategy = f"建议直接移动到 {best_drive} 的专用模型目录，并通过环境变量/软件路径引用，避免占满 C 盘。"
    else:
        cache_hint = "大型压缩包/镜像/数据文件"
        strategy = f"建议解压或归档到 {best_drive}，确认无误后删除下载目录里的原始副本，避免跨盘重复占用。"

    summary = (
        f"[0 Token 本地启发式建议] 检测到新文件 {file_name} ({format_bytes(size_bytes)})。\n"
        f"  风险与去向提示: {cache_hint}\n"
        f"  建议动作: {strategy}"
    )
    return AdviceResult(
        software_name=os.path.splitext(file_name)[0],
        default_cache_hint=cache_hint,
        migration_strategy=strategy,
        risk_level="migrate",
        summary=summary,
        used_llm=False,
        source="local_heuristic",
    )


def _derive_rule_pattern(file_name: str) -> str:
    stem = os.path.splitext(file_name)[0].lower()
    # 取主前缀作为沉淀匹配关键字（去掉版本号）
    cleaned = []
    for ch in stem:
        if ch.isalpha() or "\u4e00" <= ch <= "\u9fff":
            cleaned.append(ch)
        else:
            break
    token = "".join(cleaned)
    return token if len(token) >= 4 else ""


def _call_openai_compat(
    api_base: str,
    api_key: str,
    model: str,
    timeout: int,
    file_name: str,
    size_human: str,
    source_url: str,
    best_drive: str,
) -> AdviceResult | None:
    url = api_base.rstrip("/") + "/chat/completions"
    prompt = (
        "你是 Windows 全盘存储与文件生命周期管理顾问。用户刚刚下载了一个文件：\n"
        f"- 文件名: {file_name}\n"
        f"- 大小: {size_human}\n"
        f"- 下载来源 URL: {source_url or '未知'}\n"
        f"- 推荐的数据盘: {best_drive}\n\n"
        "请只返回一段严格的 JSON（不要 Markdown 代码块），字段如下：\n"
        '{"software_name": "识别出的软件或文件类型", '
        '"default_cache_hint": "该软件后续大概率会在 C 盘哪里产生缓存/数据", '
        '"migration_strategy": "给用户的具体安装与缓存迁移建议（一两句话）", '
        '"risk_level": "safe 或 migrate 或 caution"}'
    )
    payload = {
        "model": model,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": "你是精准、克制的 Windows 文件管理 Agent，只输出有效 JSON。"},
            {"role": "user", "content": prompt},
        ],
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        content = body["choices"][0]["message"]["content"].strip()
        if content.startswith("```"):
            content = content.strip("`").removeprefix("json").strip()
        parsed = json.loads(content)
        sw = str(parsed.get("software_name") or file_name)
        hint = str(parsed.get("default_cache_hint") or "未知")
        strat = str(parsed.get("migration_strategy") or "建议安装到数据盘。")
        risk = str(parsed.get("risk_level") or "migrate")
        summary = f"[已唤醒 LLM 并沉淀规则] 识别为 {sw}。\n  预期缓存位置: {hint}\n  迁移建议: {strat}"
        return AdviceResult(
            software_name=sw,
            default_cache_hint=hint,
            migration_strategy=strat,
            risk_level=risk,
            summary=summary,
            used_llm=True,
            source="llm",
        )
    except (urllib.error.URLError, TimeoutError, KeyError, json.JSONDecodeError):
        return None


def deep_inspect_path(db: LineageDB, cfg: dict[str, Any], path_id: int) -> dict[str, Any]:
    """单目录深度钻取与思考：读取内部 2 层树状结构 + 跨目录关联线索 + 可选按需唤醒 LLM 深度推理。"""
    item = db.get_path_by_id(path_id)
    if not item:
        return {"ok": False, "message": "未找到对应的路径记录"}

    target = Path(item["path"])
    if not target.exists():
        return {"ok": False, "message": f"路径已不存在: {target}"}

    tree_entries: list[dict[str, Any]] = []
    fp = probe_dir_fingerprint(target) if target.is_dir() else None
    env_refs = collect_env_path_refs()
    insights = (
        analyze_dir_insights(target, fp, env_refs)
        if (fp and target.is_dir())
        else {"version_count": 0, "active_versions": [], "redundant_versions": [], "sub_caches": []}
    )
    redundant_set = set(insights["redundant_versions"])
    active_ver_set = set(insights["active_versions"])
    sub_cache_set = set(insights["sub_caches"])
    parent_forbidden = is_forbidden_path(str(target))

    if target.is_dir():
        try:
            for entry in list(os.scandir(target))[:30]:
                ep = Path(entry.path)
                is_dir = entry.is_dir(follow_symlinks=False)
                if is_dir:
                    sz, _ = calc_dir_size_readonly(ep, max_files=15_000, max_seconds=0.8)
                    sub_names = []
                    try:
                        sub_names = [c.name for c in list(os.scandir(ep))[:8]]
                    except OSError:
                        pass
                else:
                    try:
                        sz = entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        sz = 0
                    sub_names = []

                if entry.name in active_ver_set:
                    sub_tag = "active_version"
                    sub_tag_zh = "当前在用/最新版本"
                elif entry.name in redundant_set:
                    sub_tag = "redundant_version"
                    sub_tag_zh = "版本候选，需核对依赖"
                elif entry.name in sub_cache_set:
                    sub_tag = "sub_cache"
                    sub_tag_zh = "可重建缓存子目录"
                else:
                    sub_tag = "normal"
                    sub_tag_zh = ""

                can_recycle_sub = (
                    not parent_forbidden
                    and not is_forbidden_path(str(ep))
                    and item["label"] == "active_app"
                    and sub_tag == "sub_cache"
                )
                tree_entries.append(
                    {
                        "name": entry.name,
                        "full_path": str(ep),
                        "is_dir": is_dir,
                        "size_bytes": sz,
                        "size_human": format_bytes(sz),
                        "children_preview": sub_names,
                        "sub_tag": sub_tag,
                        "sub_tag_zh": sub_tag_zh,
                        "can_recycle_sub": can_recycle_sub,
                    }
                )
            tree_entries.sort(key=lambda x: x["size_bytes"], reverse=True)
        except OSError:
            pass

    # 跨目录关联线索：查同实体路径 + 命中内部子目录关键词的其他路径
    related_paths: list[dict[str, Any]] = []
    seen_rel: set[str] = {str(target).lower()}
    search_tokens = {normalize_token(target.name)}
    if fp:
        search_tokens |= fp.all_name_tokens

    for tok in list(search_tokens)[:6]:
        if len(tok) < 3:
            continue
        for row in db.search_lineage(tok):
            rk = str(row["path"]).lower()
            if rk not in seen_rel:
                seen_rel.add(rk)
                related_paths.append(
                    {
                        "path": row["path"],
                        "label_zh": LABEL_META.get(row["label"], {}).get("zh", row["label"]),
                        "size_human": format_bytes(int(row.get("size_bytes") or 0)),
                        "what_is_it": row.get("what_is_it") or row.get("entity_name") or "",
                    }
                )

    # 本地 0-Token 深度推理摘要
    reasons: list[str] = []
    if insights["redundant_versions"]:
        reasons.append(
            f"📦 检测到 {insights['version_count']} 个并存版本！当前环境变量引用/最新版本为「{', '.join(insights['active_versions'])}」，"
            f"其余 {len(insights['redundant_versions'])} 个冗余版本（{', '.join(insights['redundant_versions'])}）如无旧项目依赖，可在下方直接逐个移入回收站释放空间。"
        )
    if insights["sub_caches"]:
        reasons.append(
            f"🧹 检测到内部可重建缓存子目录（{', '.join(insights['sub_caches'])}），无需删除整个软件目录，可直接在下方精准清理这些缓存子目录。"
        )
    if fp and fp.has_runtime_or_exec:
        markers = fp.runtime_markers[:4] + fp.exec_samples[:3]
        reasons.append(f"⚠️ 内部检测到运行环境/可执行文件（{', '.join(markers)}），切勿整目录删除！")
    if related_paths:
        reasons.append(
            f"🔗 跨目录线索链关联到 {len(related_paths)} 个相关路径（如 {related_paths[0]['path']}），说明并非孤立目录。"
        )
    if fp and fp.cache_markers and not fp.has_runtime_or_exec:
        reasons.append(
            f"🧹 内部主要为缓存/日志子目录（{', '.join(fp.cache_markers[:4])}），可优先考虑只清理或迁移这些缓存子目录。"
        )
    if not reasons:
        reasons.append(
            "ℹ️ 内部未发现明显系统运行环境，也未查到强关联软件；建议结合上方内部子目录列表人工确认，或开启 LLM 做深度语义判断。"
        )

    used_llm = False
    llm_analysis = ""
    llm_status = "disabled"
    llm_cfg = cfg.get("llm", {})
    key_env = llm_cfg.get("api_key_env", "OPENAI_API_KEY")
    api_key = str(llm_cfg.get("api_key", "")).strip() or os.environ.get(key_env, "").strip()
    if llm_cfg.get("enabled"):
        if (
            not api_key
            and "localhost" not in str(llm_cfg.get("api_base", ""))
            and "127.0.0.1" not in str(llm_cfg.get("api_base", ""))
        ):
            llm_status = f"未检测到 API Key（请在环境变量设置 {key_env}，或在 AI 设置中临时输入）"
        else:
            llm_analysis, err = _call_llm_deep_inspect(
                api_base=llm_cfg.get("api_base", "https://api.openai.com/v1"),
                api_key=api_key or "ollama",
                model=llm_cfg.get("model", "gpt-4o-mini"),
                timeout=int(llm_cfg.get("timeout_seconds", 30)),
                item=item,
                tree_entries=tree_entries[:12],
                related_paths=related_paths[:8],
            )
            if llm_analysis:
                used_llm = True
                llm_status = f"已调用模型 {llm_cfg.get('model', '')}"
            else:
                llm_status = f"模型调用失败：{err}"

    return {
        "ok": True,
        "path": str(target),
        "label_zh": LABEL_META.get(item["label"], {}).get("zh", item["label"]),
        "size_human": format_bytes(int(item.get("size_bytes") or 0)),
        "has_runtime_or_exec": bool(fp and fp.has_runtime_or_exec),
        "runtime_markers": fp.runtime_markers if fp else [],
        "exec_samples": fp.exec_samples if fp else [],
        "tree": tree_entries[:20],
        "related_paths": related_paths[:10],
        "local_reasoning": reasons,
        "llm_analysis": llm_analysis,
        "llm_status": llm_status,
        "used_llm": used_llm,
    }


def _call_llm_deep_inspect(
    api_base: str,
    api_key: str,
    model: str,
    timeout: int,
    item: dict[str, Any],
    tree_entries: list[dict[str, Any]],
    related_paths: list[dict[str, Any]],
) -> tuple[str, str]:
    url = api_base.rstrip("/") + "/chat/completions"
    tree_text = "\n".join(
        f"- {'[目录]' if e['is_dir'] else '[文件]'} {e['name']} ({e['size_human']}) 子项: {', '.join(e['children_preview'][:5])}"
        for e in tree_entries
    )
    rel_text = "\n".join(f"- {r['path']} ({r['label_zh']}, {r['size_human']})" for r in related_paths) or "无"
    prompt = (
        f"请分析这个 Windows 目录，用简洁中文回答：1) 它究竟是什么、有什么用；2) 删除会带来什么具体影响；3) 最佳处理建议（保留/只清某个子目录/迁移）。\n"
        f"目标路径: {item['path']}\n"
        f"内部一级结构:\n{tree_text or '无'}\n"
        f"全盘关联线索:\n{rel_text}"
    )
    payload = {
        "model": model,
        "temperature": 0.2,
        "messages": [
            {
                "role": "system",
                "content": "你是严谨的 Windows 文件生命周期专家，宁可保守保护也绝不误导用户删除运行环境。",
            },
            {"role": "user", "content": prompt},
        ],
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return str(body["choices"][0]["message"]["content"]).strip(), ""
    except urllib.error.HTTPError as e:
        return "", f"HTTP {e.code} {e.reason}"
    except Exception as e:
        return "", str(e)
