"""Full Agency-Agents Registry, @Mention Resolver & Dynamic Role Router.

Loads the 283+ curated role definitions compiled from msitarzewski/agency-agents
(research/agency_agents_catalog.json), resolves @agent-handle mentions from chat
and Cowork/AI Team prompts, maps roles to MultiAgentTeam / NEXUS slots, and
materializes on-demand SKILL.md bundles safely via PluginScanner.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

if __package__ == "research":
    from research import ingest
    from research.plugin_manager import PluginBundleManager, PluginScanner
else:
    import ingest
    from plugin_manager import PluginBundleManager, PluginScanner


_MENTION_RE = re.compile(r"(?<![A-Za-z0-9_.])@([A-Za-z0-9][A-Za-z0-9_-]{1,64})")

_CATALOG_CACHE: Optional[List[Dict[str, Any]]] = None
_INDEX_CACHE: Optional[Dict[str, Dict[str, Any]]] = None
_ALIAS_CACHE: Optional[Dict[str, Dict[str, Any]]] = None


def _find_catalog_path() -> Optional[Path]:
    here = Path(__file__).resolve().parent
    for candidate in (
        here / "agency_agents_catalog.json",
        here / "research" / "agency_agents_catalog.json",
        here.parent / "research" / "agency_agents_catalog.json",
    ):
        if candidate.is_file():
            return candidate
    return None


def _rebuild_caches(agents: List[Dict[str, Any]]) -> None:
    global _CATALOG_CACHE, _INDEX_CACHE, _ALIAS_CACHE
    _CATALOG_CACHE = agents
    by_id: Dict[str, Dict[str, Any]] = {}
    by_alias: Dict[str, Dict[str, Any]] = {}
    for ag in agents:
        aid = str(ag.get("id") or "").strip().lower()
        if not aid:
            continue
        by_id[aid] = ag
        by_id[aid.replace("_", "-")] = ag
        short_a = str(ag.get("short_alias") or "").strip().lower()
        if short_a:
            by_alias[short_a] = ag
            by_alias[short_a.replace("_", "-")] = ag
        # Also allow agency_<id> normalized lookups
        by_alias[f"agency-{aid}"] = ag
        by_alias[f"agency_{aid}"] = ag
    _INDEX_CACHE = by_id
    _ALIAS_CACHE = by_alias


def load_agency_catalog(force_reload: bool = False) -> List[Dict[str, Any]]:
    """Loads all compiled agency-agents role specs from agency_agents_catalog.json."""
    global _CATALOG_CACHE
    if _CATALOG_CACHE is not None and not force_reload:
        return _CATALOG_CACHE
    cat_path = _find_catalog_path()
    if cat_path is None:
        _rebuild_caches([])
        return []
    try:
        raw = json.loads(cat_path.read_text(encoding="utf-8", errors="replace"))
        agents = [a for a in (raw.get("agents") or []) if isinstance(a, dict) and a.get("id")]
        _rebuild_caches(agents)
        return agents
    except Exception:
        _rebuild_caches([])
        return []


def list_agency_divisions() -> List[Dict[str, Any]]:
    """Returns summary counts per division across the catalog."""
    counts: Dict[str, int] = {}
    for ag in load_agency_catalog():
        div = str(ag.get("division") or "specialized")
        counts[div] = counts.get(div, 0) + 1
    return [{"division": k, "count": counts[k]} for k in sorted(counts.keys())]


def get_agency_agent(handle: str) -> Optional[Dict[str, Any]]:
    """Resolves a single @handle, full id, or unique short alias to an agent record."""
    load_agency_catalog()
    key = (handle or "").strip().lstrip("@").lower().replace("_", "-")
    if not key:
        return None
    if _INDEX_CACHE and key in _INDEX_CACHE:
        return _INDEX_CACHE[key]
    if _ALIAS_CACHE and key in _ALIAS_CACHE:
        return _ALIAS_CACHE[key]
    # Unambiguous prefix fallback for long slugs (>= 5 chars)
    if len(key) >= 5 and _CATALOG_CACHE:
        prefix_matches = [
            ag for ag in _CATALOG_CACHE
            if str(ag.get("short_alias") or "").startswith(key) or str(ag.get("id") or "").startswith(key)
        ]
        if len(prefix_matches) == 1:
            return prefix_matches[0]
    return None


def search_agency_agents(query: str = "", division: str = "", limit: int = 50) -> List[Dict[str, Any]]:
    """Searches the 280+ agent catalog by handle, name, division, tags, or description."""
    agents = load_agency_catalog()
    q = (query or "").strip().lstrip("@").lower().replace("_", "-")
    div_filter = (division or "").strip().lower()

    scored: List[Tuple[int, str, Dict[str, Any]]] = []
    for ag in agents:
        ag_div = str(ag.get("division") or "").lower()
        if div_filter and div_filter != "all" and ag_div != div_filter:
            continue
        aid = str(ag.get("id") or "").lower()
        short_a = str(ag.get("short_alias") or "").lower()
        name = str(ag.get("name") or "").lower()
        desc = str(ag.get("description") or "").lower()
        tags = " ".join(str(t).lower() for t in (ag.get("tags") or []))

        if not q:
            # Prefer engineering/design/security/testing/product near the top when browsing empty query
            priority_divs = {
                "engineering": 1,
                "design": 2,
                "security": 3,
                "testing": 4,
                "product": 5,
                "project-management": 6,
                "specialized": 7,
            }
            scored.append((priority_divs.get(ag_div, 20), aid, ag))
            continue

        score = 0
        if short_a == q or aid == q:
            score = 100
        elif short_a.startswith(q) or aid.startswith(q):
            score = 80
        elif q in short_a or q in aid:
            score = 60
        elif q in name:
            score = 50
        elif q in tags or q in ag_div:
            score = 35
        elif q in desc:
            score = 20
        else:
            # Multi-word partial match
            q_parts = [p for p in re.split(r"[\s-]+", q) if len(p) >= 2]
            hay = f"{aid} {short_a} {name} {tags} {desc}"
            if q_parts and all(p in hay for p in q_parts):
                score = 28

        if score > 0:
            scored.append((-score, aid, ag))

    scored.sort(key=lambda item: (item[0], item[1]))
    cap = max(1, min(350, int(limit)))
    return [item[2] for item in scored[:cap]]


@dataclass
class AgentMentionResolution:
    """Resolved @agent mentions extracted from a prompt."""

    raw_prompt: str
    cleaned_prompt: str
    handles_found: List[str] = field(default_factory=list)
    matched_agents: List[Dict[str, Any]] = field(default_factory=list)
    unmatched_handles: List[str] = field(default_factory=list)
    persona_context: str = ""
    role_assignments: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)

    def compact_summary_list(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": a.get("id"),
                "short_alias": a.get("short_alias") or a.get("id"),
                "name": a.get("name"),
                "division": a.get("division"),
                "nexus_role": a.get("nexus_role", "specialist_developer"),
            }
            for a in self.matched_agents
        ]


def build_agent_persona_context(agents: Sequence[Dict[str, Any]], max_chars: int = 3600) -> str:
    """Formats one or more resolved Agency agents into a clean instruction block."""
    if not agents:
        return ""
    blocks: List[str] = []
    used = 0
    for idx, ag in enumerate(agents, 1):
        handle = ag.get("short_alias") or ag.get("id")
        sys_p = ingest.defang_envelope_markers(str(ag.get("system_prompt") or "")).strip()
        if ingest.scan_secret_content(sys_p) is not None:
            continue
        per_budget = max(550, min(1400, (max_chars - used) // max(1, len(agents) - idx + 1)))
        entry = (
            f"### Summoned Agent {idx}: @{handle} ({ag.get('name', handle)})\n"
            f"- Division: {ag.get('division', 'general')} | Orchestration Slot: {ag.get('nexus_role', 'specialist_developer')}\n"
            f"{sys_p[:per_budget]}\n"
        )
        blocks.append(entry)
        used += len(entry)
        if used >= max_chars:
            break

    if not blocks:
        return ""
    return (
        "<active_agency_agents>\n"
        "The user explicitly summoned the following specialist Agency role(s) via @mention. "
        "Adopt their exact methodology, workflows, standards, and deliverables directly in your reasoning and output:\n\n"
        + "\n".join(blocks)
        + "</active_agency_agents>"
    )


def resolve_agent_mentions(prompt: str, max_agents: int = 5) -> AgentMentionResolution:
    """Detects and resolves all @agent-handle mentions in a user prompt."""
    raw = (prompt or "").strip()
    if not raw or "@" not in raw:
        return AgentMentionResolution(raw_prompt=raw, cleaned_prompt=raw)

    handles = _MENTION_RE.findall(raw)
    if not handles:
        return AgentMentionResolution(raw_prompt=raw, cleaned_prompt=raw)

    matched: List[Dict[str, Any]] = []
    seen_ids = set()
    unmatched: List[str] = []
    matched_tokens: List[str] = []

    for h in handles:
        ag = get_agency_agent(h)
        if ag is not None:
            matched_tokens.append(h)
            aid = str(ag.get("id"))
            if aid not in seen_ids and len(matched) < max_agents:
                seen_ids.add(aid)
                matched.append(ag)
        else:
            unmatched.append(h)

    # Clean matched @handles from search/cleaned prompt when substantive instruction remains
    cleaned = raw
    for tok in matched_tokens:
        cleaned = re.sub(rf"(?<![A-Za-z0-9_.])@{re.escape(tok)}\b", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned and matched:
        names = ", ".join(str(a.get("name") or a.get("id")) for a in matched)
        cleaned = f"Introduce your capabilities, workflow, and how you can help as: {names}."

    role_map: Dict[str, List[Dict[str, Any]]] = {}
    for ag in matched:
        slot = str(ag.get("nexus_role") or "specialist_developer")
        role_map.setdefault(slot, []).append(ag)

    persona_ctx = build_agent_persona_context(matched)
    return AgentMentionResolution(
        raw_prompt=raw,
        cleaned_prompt=cleaned,
        handles_found=handles,
        matched_agents=matched,
        unmatched_handles=unmatched,
        persona_context=persona_ctx,
        role_assignments=role_map,
    )


def activate_agent_as_skill(
    agent_id: str,
    plugin_mgr: Optional[PluginBundleManager] = None,
    enabled: bool = True,
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """Saves any agency-agents catalog role into ~/.pai/plugins/ as an active SKILL.md bundle."""
    ag = get_agency_agent(agent_id)
    if ag is None:
        return False, f"Unknown agency agent '{agent_id}'.", None

    mgr = plugin_mgr or PluginBundleManager()
    aid = str(ag["id"])
    skill_id = f"agency_{aid.replace('-', '_')}"
    short_h = ag.get("short_alias") or aid
    skill_prompt = str(ag.get("system_prompt") or "")

    if ingest.scan_secret_content(skill_prompt) is not None:
        return False, "Blocked: agent content failed secret hygiene scan.", None

    manifest: Dict[str, Any] = {
        "id": skill_id,
        "name": f"Agency: {ag.get('name', aid)}",
        "category": ag.get("category", "Agency Role"),
        "icon": "layers",
        "description": str(ag.get("description") or "")[:240],
        "tags": list(ag.get("tags") or []) + [aid, short_h],
        "agency_id": aid,
        "mention_handle": f"@{short_h}",
        "nexus_role": ag.get("nexus_role", "specialist_developer"),
        "enabled": bool(enabled),
        "pinned": False,
        "updated_at": time.time(),
        "skill_prompt": skill_prompt,
    }
    scan = PluginScanner.scan(manifest, skill_text=skill_prompt)
    if scan.blocked:
        return False, "; ".join(scan.findings), None

    ok, scan2 = mgr.save_plugin(manifest, save_bundle_dir=True)
    if not ok:
        return False, "; ".join(scan2.findings), None
    return True, f"Activated @{short_h} as reusable skill.", manifest
