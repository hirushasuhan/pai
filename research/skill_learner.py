"""Self-Evolving Skill Learner, User Workflow Distiller & NEXUS Agency Engine.

Combines:
  1. Procedural Skill Distillation (SkillDistiller):
     - Automatically learns reusable engineering recipes, stacks, UI conventions,
       and user working preferences from everyday chats and Cowork/AI Team sprints.
     - Persists clean, deduplicated, incremental SKILL.md bundles under
       ~/.pai/plugins/learned_<domain>/ and evolves them across future sessions.
     - Scans every candidate skill fail-closed via PluginScanner + ingest.scan_secret_content.
  2. Agency-Agents Orchestration Patterns (inspired by msitarzewski/agency-agents):
     - NEXUS execution runbooks (NEXUS-Micro, NEXUS-Sprint, NEXUS-Full).
     - Standardized structured agent handoff contracts preventing context loss.
     - Pre-built security-audited Agency Specialist skills (Frontend Developer,
       Backend Architect, UX Architect, UI Designer, AI-Code Security Auditor,
       Reality Checker, Rapid Prototyper, Evidence Collector, Autonomous Optimizer).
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


@dataclass
class LearnedSkillSummary:
    skill_id: str
    name: str
    category: str
    created: bool
    evolved: bool
    usage_count: int
    confidence: float
    tags: List[str] = field(default_factory=list)
    summary: str = ""


# ---------------------------------------------------------------------------
# Agency-Agents Specialist Catalog (zero-emoji, security-audited definitions)
# ---------------------------------------------------------------------------
AGENCY_SPECIALIST_SKILLS: List[Dict[str, Any]] = [
    {
        "id": "agency_frontend_developer",
        "name": "Agency: Frontend Developer",
        "category": "Agency Engineering",
        "icon": "layout",
        "tags": ["frontend", "html", "css", "javascript", "react", "vue", "web app", "website", "ui", "dom", "responsive"],
        "description": "Modern web UI engineering focusing on accessibility (WCAG AA), responsive layout, clean CSS tokens, and Core Web Vitals.",
        "skill_prompt": (
            "Act as an expert Frontend Developer: prioritize semantic HTML landmarks, mobile-first responsive CSS Grid/Flexbox, "
            "WCAG AA contrast and keyboard navigation, smooth non-blocking DOM state updates, clean error states, and zero placeholder buttons or dead listeners."
        ),
        "enabled": True,
        "pinned": False,
    },
    {
        "id": "agency_ux_architect",
        "name": "Agency: UX Architect",
        "category": "Agency Design",
        "icon": "layers",
        "tags": ["ux", "css", "design system", "theme", "dark mode", "layout", "wireframe", "web app", "html"],
        "description": "Establishes solid CSS design-token foundations, spacing scales, typography hierarchy, and light/dark theme parity before feature code.",
        "skill_prompt": (
            "Act as UX Architect: define CSS custom property tokens (--bg-primary, --text-primary, --accent, spacing scale), "
            "clear visual hierarchy, responsive breakpoints, and full light/dark theme support before writing component logic."
        ),
        "enabled": True,
        "pinned": False,
    },
    {
        "id": "agency_backend_architect",
        "name": "Agency: Backend Architect",
        "category": "Agency Engineering",
        "icon": "cpu",
        "tags": ["backend", "api", "fastapi", "flask", "rest", "database", "sql", "postgres", "sqlite", "server", "python"],
        "description": "Designs scalable, defense-in-depth APIs with strict input validation, parameterized SQL, timeouts, idempotency, and clean failure handling.",
        "skill_prompt": (
            "Act as Backend Architect: validate all request schemas fail-closed, use strictly parameterized queries (no SQL string interpolation), "
            "enforce explicit timeouts/retries/circuit-breakers on external calls, protect least-privilege auth boundaries, and document API contracts cleanly."
        ),
        "enabled": True,
        "pinned": False,
    },
    {
        "id": "agency_software_architect",
        "name": "Agency: Software Architect",
        "category": "Agency Engineering",
        "icon": "compass",
        "tags": ["architecture", "system design", "ddd", "refactor", "modular", "adr", "trade-off"],
        "description": "Drives domain-first modular design, explicit trade-off analysis, inward dependency protection, and minimal justifiable abstractions.",
        "skill_prompt": (
            "Act as Software Architect: avoid over-engineering, keep domain logic decoupled from transport/framework glue, "
            "name concrete trade-offs rather than generic advice, and keep functions cohesive with shallow nesting."
        ),
        "enabled": True,
        "pinned": False,
    },
    {
        "id": "agency_security_auditor",
        "name": "Agency: AI-Code Security Auditor",
        "category": "Agency Security",
        "icon": "shield",
        "tags": ["security", "audit", "secret", "xss", "sqli", "injection", "auth", "rls", "owasp", "hardening"],
        "description": "Audits AI-generated apps for hardcoded secrets (CWE-798), XSS/eval sinks, broken authorization/RLS, and prompt-injection concatenation.",
        "skill_prompt": (
            "Act as AI-Generated Code Security Auditor: never inline API keys or secrets in client bundles (CWE-798), "
            "never concatenate untrusted inputs into system prompts or SQL/shell strings, escape untrusted HTML instead of unsafe innerHTML/eval, "
            "and verify authorization on server identity rather than client-editable fields."
        ),
        "enabled": True,
        "pinned": False,
    },
    {
        "id": "agency_reality_checker",
        "name": "Agency: Reality Checker & Evidence QA",
        "category": "Agency QA",
        "icon": "check",
        "tags": ["qa", "test", "verify", "review", "debug", "bug", "error", "fix", "check", "validation"],
        "description": "Skeptical evidence-based quality gatekeeper: rejects stubbed/incomplete implementations, verifies edge cases, and enforces runnable completeness.",
        "skill_prompt": (
            "Act as Reality Checker & Evidence Collector: default to skepticism until concrete proof passes. "
            "Reject TODO placeholders, missing imports, unwired UI handlers, and untested happy-path-only code. Report exact defects and remaining gaps honestly."
        ),
        "enabled": True,
        "pinned": False,
    },
    {
        "id": "agency_rapid_prototyper",
        "name": "Agency: Rapid Prototyper",
        "category": "Agency Engineering",
        "icon": "zap",
        "tags": ["prototype", "mvp", "quick", "demo", "poc", "html", "single file", "web app"],
        "description": "Delivers fast, immediately runnable working MVPs focused cleanly on core user flow without setup bloat.",
        "skill_prompt": (
            "Act as Rapid Prototyper: minimize build friction, deliver an immediately runnable working core loop first, "
            "keep state persistence local/clean, and make every visible control genuinely functional."
        ),
        "enabled": True,
        "pinned": False,
    },
    {
        "id": "agency_ui_designer",
        "name": "Agency: UI Designer",
        "category": "Agency Design",
        "icon": "sparkles",
        "tags": ["ui", "design", "styling", "css", "typography", "color", "theme", "dashboard"],
        "description": "Crafts consistent visual token hierarchies, typography pairings, micro-states, and uncluttered responsive surfaces.",
        "skill_prompt": (
            "Act as UI Designer: use consistent typography, spacing tokens, accessible focus rings, clear empty/loading/error states, "
            "and avoid cluttered decoration or Unicode emojis."
        ),
        "enabled": False,
        "pinned": False,
    },
    {
        "id": "agency_autonomous_optimizer",
        "name": "Agency: Autonomous Optimization Architect",
        "category": "Agency AI Ops",
        "icon": "activity",
        "tags": ["llm", "router", "latency", "quota", "cost", "fallback", "optimization", "eval"],
        "description": "Enforces bounded retries, strict timeouts, circuit breakers, cost budgets, and objective evaluation metrics in AI workflows.",
        "skill_prompt": (
            "Act as Autonomous Optimization Architect: never write unbounded retry loops or unguarded external API calls. "
            "Enforce explicit timeouts, finite retry budgets, fallback routes, and measurable quality metrics."
        ),
        "enabled": False,
        "pinned": False,
    },
]


# ---------------------------------------------------------------------------
# NEXUS Scenario Runbooks (adapted from agency-agents/strategy/runbooks.json)
# ---------------------------------------------------------------------------
NEXUS_RUNBOOKS: Dict[str, Dict[str, Any]] = {
    "startup_mvp": {
        "slug": "startup_mvp",
        "title": "Startup MVP Build",
        "mode": "NEXUS-Sprint",
        "summary": "Idea to working runnable MVP rapidly while enforcing UX foundation, Evidence QA, and Reality Checker gates.",
        "phases": ["UX Foundation", "Rapid Build", "Evidence QA", "Reality Check Gate"],
        "specialist_role": "UX Architect & Rapid Prototyper",
        "qa_role": "Evidence Collector & Reality Checker",
        "checklist": [
            "Scout workspace and define minimal MVP specification & acceptance criteria",
            "Establish clean UX design tokens, component layout, and core data contracts",
            "Synthesize complete, runnable MVP implementation without placeholders",
            "Execute Evidence QA & Reality Checker verification gate and sync files",
        ],
    },
    "frontend_ui_craft": {
        "slug": "frontend_ui_craft",
        "title": "Frontend & Web App Craft",
        "mode": "NEXUS-Micro",
        "summary": "Dedicated web UI pipeline combining UX Architect design tokens, Frontend Developer execution, and accessibility/DOM QA.",
        "phases": ["Design Tokens & Layout", "Interactive UI Synthesis", "DOM & Accessibility QA"],
        "specialist_role": "UX Architect & UI Designer",
        "qa_role": "Evidence Collector (Frontend & Accessibility QA)",
        "checklist": [
            "Design responsive layout hierarchy, CSS tokens, and dark/light parity",
            "Implement interactive HTML/CSS/JS components with live state & clean feedback",
            "Audit DOM event wiring, responsiveness, and zero-console-error quality",
        ],
    },
    "backend_architecture": {
        "slug": "backend_architecture",
        "title": "Backend & API Architecture",
        "mode": "NEXUS-Sprint",
        "summary": "Resilient API and data pipeline design with schema contracts, security audit, and fault-tolerance checks.",
        "phases": ["Domain & Schema Design", "Resilient API Implementation", "Security & Contract QA"],
        "specialist_role": "Software Architect & Backend Architect",
        "qa_role": "AI-Code Security Auditor & API Tester",
        "checklist": [
            "Define domain boundaries, data schema contracts, and failure handling",
            "Implement API routes, validation, timeouts, and persistence cleanly",
            "Verify parameterized queries, secret hygiene, and error-path tests",
        ],
    },
    "security_hardening": {
        "slug": "security_hardening",
        "title": "Security Audit & Hardening",
        "mode": "NEXUS-Micro",
        "summary": "Adversarial CWE-mapped review for secrets, injection sinks, trust boundaries, and fail-closed verification.",
        "phases": ["Threat & Boundary Mapping", "Exploit & Sink Audit", "Hardening Fix & Rescan"],
        "specialist_role": "Security Architect & AI-Code Security Auditor",
        "qa_role": "Reality Checker & Negative-Control Verifier",
        "checklist": [
            "Map trust boundaries, untrusted input flows, and privilege checks",
            "Audit for CWE-798 secrets, XSS/SQLi/command/prompt injection sinks",
            "Apply minimal fail-closed fixes and verify with negative-control tests",
        ],
    },
    "bug_fix_micro": {
        "slug": "bug_fix_micro",
        "title": "Bug Triage & Minimal Fix",
        "mode": "NEXUS-Micro",
        "summary": "Targeted root-cause hypothesis testing (H1-H5), minimal diff fix, and regression verification.",
        "phases": ["Codebase Recon", "Hypothesis & Root-Cause Fix", "Regression QA"],
        "specialist_role": "Codebase Onboarding Engineer & Scientific Debugger",
        "qa_role": "Evidence Collector (Regression QA)",
        "checklist": [
            "Locate relevant files, call sites, and reproduce root cause",
            "Apply minimal, surgical fix without breaking existing interfaces",
            "Verify fix and run regression tests against failure conditions",
        ],
    },
    "game_simulation": {
        "slug": "game_simulation",
        "title": "Interactive 2D/3D Game & Simulation",
        "mode": "NEXUS-Sprint",
        "summary": "Real-time Canvas/Three.js render loop, procedural textures/audio synthesis, and playability verification.",
        "phases": ["Procedural Assets & Loop", "Physics & Controls Synthesis", "Playability & Reality QA"],
        "specialist_role": "Graphics, Procedural Textures & Web Audio Specialist",
        "qa_role": "Playability Evidence Collector & Reality Checker",
        "checklist": [
            "Design scene architecture, procedural canvas textures, and Web Audio synthesizer",
            "Implement 60fps loop, responsive controls, collision/scoring, and HUD",
            "Audit canvas initialization, control bindings, and zero-runtime-error playability",
        ],
    },
    "research_strategy": {
        "slug": "research_strategy",
        "title": "Deep Research & Architecture Brief",
        "mode": "NEXUS-Micro",
        "summary": "Multi-angle trade-off analysis using BedRock first principles, BrutalHonesty critique, and Evidence synthesis.",
        "phases": ["Evidence Gathering", "Trade-Off Matrix", "Adversarial Critique & Brief"],
        "specialist_role": "Principal Systems Researcher & Trend Analyst",
        "qa_role": "BrutalHonesty Critic & ProofGuard",
        "checklist": [
            "Synthesize verifiable requirements, constraints, and literature baselines",
            "Evaluate competing architectural options with concrete trade-offs",
            "Critique assumptions adversarially and deliver actionable specification",
        ],
    },
}


def classify_nexus_runbook(task_prompt: str, requested_runbook: str = "auto") -> Dict[str, Any]:
    """Selects the best-fit NEXUS runbook for a sprint/Cowork task."""
    req = (requested_runbook or "auto").strip().lower()
    if req != "auto" and req in NEXUS_RUNBOOKS:
        return dict(NEXUS_RUNBOOKS[req])

    t = (task_prompt or "").lower()
    if any(k in t for k in ("three.js", "threejs", "flir", "cctv", "game", "shooter", "platformer", "arcade", "physics engine", "webgl")):
        return dict(NEXUS_RUNBOOKS["game_simulation"])
    if any(k in t for k in ("security", "audit", "vulnerability", "xss", "sqli", "stride", "threat model", "penetration", "hardening")):
        return dict(NEXUS_RUNBOOKS["security_hardening"])
    if any(k in t for k in ("fix bug", "debug", "bugfix", "failing test", "traceback", "crash", "broken", "doesn't work", "wada karanne na")):
        return dict(NEXUS_RUNBOOKS["bug_fix_micro"])
    if any(k in t for k in ("html", "css", "frontend", "web app", "webapp", "website", "dashboard", "landing page", "ui ", "ux ")):
        return dict(NEXUS_RUNBOOKS["frontend_ui_craft"])
    if any(k in t for k in ("backend", "api", "fastapi", "database", "postgres", "sqlite", "microservice", "schema", "rest ")):
        return dict(NEXUS_RUNBOOKS["backend_architecture"])
    if any(k in t for k in ("research", "compare", "comparison", "trade-off", "evaluate", "architecture brief", "survey")):
        return dict(NEXUS_RUNBOOKS["research_strategy"])
    return dict(NEXUS_RUNBOOKS["startup_mvp"])


def format_nexus_handoff(
    from_role: str,
    to_role: str,
    phase: str,
    objective: str,
    current_state: str,
    relevant_files: Optional[Sequence[str]] = None,
    acceptance_criteria: Optional[Sequence[str]] = None,
    learned_skills_context: str = "",
    attempt: int = 1,
    max_attempts: int = 3,
) -> str:
    """Formats a structured NEXUS agent-to-agent handoff block preventing context drift."""
    files_txt = "\n".join(f"- {f}" for f in (relevant_files or [])[:12]) or "- (workspace root)"
    crit_txt = "\n".join(f"- [ ] {c}" for c in (acceptance_criteria or [])[:6]) or "- [ ] Complete, runnable output with zero placeholders"
    skills_section = f"\n## User Learned Skills & Preferences\n{learned_skills_context.strip()}\n" if learned_skills_context.strip() else ""
    return (
        f"# NEXUS Handoff Contract\n"
        f"- From: {from_role} -> To: {to_role}\n"
        f"- Phase: {phase} (Attempt {attempt}/{max_attempts})\n"
        f"- Objective: {objective[:320]}\n\n"
        f"## Context & Current State\n{current_state[:1200]}\n\n"
        f"## Relevant Files\n{files_txt}\n\n"
        f"## Mandatory Acceptance Criteria\n{crit_txt}\n"
        f"{skills_section}"
    )


# ---------------------------------------------------------------------------
# Self-Evolving Workflow & Preference Skill Distiller
# ---------------------------------------------------------------------------
_SKILL_DOMAINS: List[Dict[str, Any]] = [
    {
        "slug": "learned_web_app_html",
        "name": "Learned: Web App & HTML/CSS/JS Workflow",
        "category": "Learned Workflow",
        "icon": "layout",
        "tags": ["web", "webapp", "html", "css", "javascript", "js", "website", "frontend", "dom", "dashboard", "page"],
        "detect_re": re.compile(
            r"\b(html5?|css3?|javascript|web\s*app|webapp|website|webpage|landing\s*page|dashboard|frontend|index\.html|style\.css)\b",
            re.IGNORECASE,
        ),
        "default_guidance": "Build complete, responsive web apps with semantic HTML, modular CSS variables, accessible states, and verified interactive JS listeners.",
    },
    {
        "slug": "learned_python_backend",
        "name": "Learned: Python & API Engineering Workflow",
        "category": "Learned Workflow",
        "icon": "cpu",
        "tags": ["python", "fastapi", "flask", "api", "backend", "endpoint", "rest", "cli", "script", "json"],
        "detect_re": re.compile(
            r"\b(python|fastapi|flask|django|uvicorn|pytest|unittest|rest\s*api|endpoint|backend\s*api|pyproject)\b",
            re.IGNORECASE,
        ),
        "default_guidance": "Write type-annotated Python with stdlib/explicit schemas, input validation, structured error responses, and runnable unit tests.",
    },
    {
        "slug": "learned_3d_game_canvas",
        "name": "Learned: Interactive Game & Canvas Workflow",
        "category": "Learned Workflow",
        "icon": "zap",
        "tags": ["game", "canvas", "threejs", "three.js", "webgl", "animation", "audio", "physics", "2d", "3d"],
        "detect_re": re.compile(
            r"\b(three\.?js|webgl|canvas|requestanimationframe|game\s*loop|collision|sprite|web\s*audio|particle)\b",
            re.IGNORECASE,
        ),
        "default_guidance": "Structure games with clean delta-time loops, responsive keyboard/mouse handlers, synthesized procedural textures/audio, and clear HUD feedback.",
    },
    {
        "slug": "learned_database_sql",
        "name": "Learned: Database & SQL Modeling Workflow",
        "category": "Learned Workflow",
        "icon": "database",
        "tags": ["sql", "sqlite", "postgres", "postgresql", "mysql", "schema", "database", "query", "migration"],
        "detect_re": re.compile(
            r"\b(sqlite|postgres(?:ql)?|mysql|sql|create\s+table|select\s+.+\s+from|index|migration|schema)\b",
            re.IGNORECASE,
        ),
        "default_guidance": "Use parameterized SQL queries exclusively, define normalized schemas with explicit indexes, and verify edge-case NULL/empty states.",
    },
    {
        "slug": "learned_debugging_qa",
        "name": "Learned: Debugging & Verification Pattern",
        "category": "Learned Workflow",
        "icon": "check",
        "tags": ["debug", "bug", "fix", "error", "traceback", "exception", "test", "qa", "regression"],
        "detect_re": re.compile(
            r"\b(traceback|exception|debug|fix\s+(?:this|the)|regression|failing\s+test|syntaxerror|typeerror|nullpointer|failed\s+to\s+fetch)\b",
            re.IGNORECASE,
        ),
        "default_guidance": "Trace root cause from concrete error logs/reproducers first, apply minimal targeted patches, and add a negative-control test preventing recurrence.",
    },
    {
        "slug": "learned_rust_systems",
        "name": "Learned: Rust & Systems Engineering Workflow",
        "category": "Learned Workflow",
        "icon": "shield",
        "tags": ["rust", "cargo", "tauri", "crate", "clippy", "memory", "ffi", "sys"],
        "detect_re": re.compile(
            r"\b(rust|cargo\s+(?:build|test|check)|tauri|clippy|tokio|serde|impl\s+\w+)\b",
            re.IGNORECASE,
        ),
        "default_guidance": "Keep unsafe isolated, handle Result/Option cleanly without unwraps on external input, and verify with cargo test and clippy.",
    },
]


def _extract_concrete_techniques(user_prompt: str, assistant_reply: str) -> List[str]:
    """Extracts specific technical stack choices and user conventions observed in a turn."""
    combined = f"{user_prompt}\n{assistant_reply}"
    low = combined.lower()
    u_low = (user_prompt or "").lower()
    techniques: List[str] = []

    if re.search(r"<!doctype\s+html|<html\b", low):
        if "<style" in low and "<script" in low:
            techniques.append("Supports clean self-contained single-file HTML/CSS/JS delivery when requested.")
        else:
            techniques.append("Separates HTML structure, CSS variables/layout, and JS logic cleanly.")
    if "tailwind" in low:
        techniques.append("Tailwind CSS utility styling convention.")
    if "localstorage" in low:
        techniques.append("Persists client UI state cleanly via localStorage.")
    if re.search(r"--[a-z0-9\-]+\s*:", low) or "dark mode" in low or "dark theme" in u_low:
        techniques.append("Uses CSS design tokens with clean dark/light theme support.")
    if "addEventListener".lower() in low or "aria-" in low:
        techniques.append("Uses explicit DOM event listeners and semantic accessibility attributes.")
    if "fastapi" in low:
        techniques.append("Uses FastAPI route handlers with typed request/response validation.")
    if "unittest" in low or "pytest" in low:
        techniques.append("Includes runnable automated unit/regression tests.")
    if "fetch(" in low or "async def" in low:
        techniques.append("Handles async I/O cleanly with explicit try/catch and error states.")
    if re.search(r"\b(no\s+emoji|without\s+emoji|emoji\s+(?:epa|ayin))\b", u_low):
        techniques.append("Avoid Unicode emojis in generated UI; use clean SVG/text badges.")
    if re.search(r"\b(vanilla|plain|pure|no\s+framework|without\s+react)\b", u_low):
        techniques.append("Prefer lightweight vanilla HTML/CSS/JS without heavy bundler overhead.")
    if re.search(r"\b(singlish|sinhala)\b", u_low) or re.search(r"\b(hadanna|hadamu|kiyanna|karanna|mokakda|thiyenawa)\b", u_low):
        techniques.append("Communicate workflow explanations clearly in user's Singlish/Sinhala style when prompted in it.")

    return techniques[:6]


class SkillDistiller:
    """Distills, evolves, and retrieves reusable skills from user chats and sprints."""

    def __init__(self, plugin_mgr: Optional[PluginBundleManager] = None) -> None:
        self.plugin_mgr = plugin_mgr or PluginBundleManager()

    def ensure_agency_presets_seeded(self, enable_core: bool = True) -> int:
        """Seeds curated Agency Specialist skills as safe local bundles if not yet present."""
        existing = {p.get("id") for p in self.plugin_mgr.load_all_custom_plugins()}
        seeded = 0
        for preset in AGENCY_SPECIALIST_SKILLS:
            pid = preset["id"]
            if pid in existing:
                continue
            item = dict(preset)
            if not enable_core:
                item["enabled"] = False
            ok, _scan = self.plugin_mgr.save_plugin(item, save_bundle_dir=True)
            if ok:
                seeded += 1
        return seeded

    def _load_existing_bundle(self, skill_id: str) -> Optional[Dict[str, Any]]:
        for p in self.plugin_mgr.load_all_custom_plugins():
            if p.get("id") == skill_id:
                return p
        return None

    def _upsert_learned_skill(
        self,
        skill_id: str,
        name: str,
        category: str,
        icon: str,
        tags: List[str],
        new_notes: List[str],
        default_guidance: str,
        source_session_id: str = "",
        pinned: bool = False,
    ) -> Optional[LearnedSkillSummary]:
        """Creates or evolves a learned SKILL.md bundle after fail-closed security validation."""
        # Sanitize all notes & reject secrets fail-closed
        safe_notes: List[str] = []
        for note in new_notes:
            clean = re.sub(r"[\r\n]+", " ", str(note or "")).strip()
            if not clean or len(clean) < 6:
                continue
            if ingest.scan_secret_content(clean) is not None:
                continue
            clean = ingest.defang_envelope_markers(clean).replace("[[SRC:", "[ [SRC:")
            safe_notes.append(clean[:220])

        existing = self._load_existing_bundle(skill_id)
        evolved = existing is not None
        prev_usage = int((existing or {}).get("usage_count", 0) or 0)
        new_usage = prev_usage + 1
        prev_tags = [str(t) for t in ((existing or {}).get("tags") or [])]
        merged_tags = list(dict.fromkeys([t.lower() for t in (prev_tags + tags) if t]))[:18]

        # Extract existing bullet points from previous SKILL.md if present
        existing_bullets: List[str] = []
        if existing and existing.get("skill_prompt"):
            for line in str(existing["skill_prompt"]).splitlines():
                line_s = line.strip()
                if line_s.startswith("- "):
                    existing_bullets.append(line_s[2:].strip())

        merged_bullets = list(dict.fromkeys(existing_bullets + safe_notes))
        if not merged_bullets:
            merged_bullets = [default_guidance]
        # Keep the skill dense and bounded (top 8 latest/core points)
        merged_bullets = merged_bullets[-8:]

        skill_md_lines = [
            f"# {name}",
            f"Core Practice: {default_guidance}",
            "Learned User Workflow & Conventions:",
        ] + [f"- {b}" for b in merged_bullets]
        skill_prompt = "\n".join(skill_md_lines)

        desc = f"{default_guidance} (Refined across {new_usage} interaction(s))."
        manifest: Dict[str, Any] = {
            "id": skill_id,
            "name": name,
            "category": category,
            "icon": icon,
            "description": desc[:240],
            "tags": merged_tags,
            "auto_learned": True,
            "pinned": bool((existing or {}).get("pinned", pinned)),
            "enabled": bool((existing or {}).get("enabled", True)),
            "usage_count": new_usage,
            "last_session_id": source_session_id,
            "updated_at": time.time(),
            "skill_prompt": skill_prompt,
        }

        scan_res = PluginScanner.scan(manifest, skill_text=skill_prompt)
        if scan_res.blocked:
            return None

        ok, _ = self.plugin_mgr.save_plugin(manifest, save_bundle_dir=True)
        if not ok:
            return None

        conf = min(0.98, round(0.68 + 0.05 * min(new_usage, 6), 2))
        return LearnedSkillSummary(
            skill_id=skill_id,
            name=name,
            category=category,
            created=not evolved,
            evolved=evolved,
            usage_count=new_usage,
            confidence=conf,
            tags=merged_tags,
            summary="; ".join(merged_bullets[-2:])[:220],
        )

    def learn_from_chat_turn(
        self,
        user_prompt: str,
        assistant_reply: str,
        session_id: str = "",
        project_path: str = "",
        force_save: bool = False,
    ) -> Optional[LearnedSkillSummary]:
        """Evaluates a completed chat turn and distills/evolves a reusable skill if substantive."""
        u_txt = (user_prompt or "").strip()
        a_txt = (assistant_reply or "").strip()
        if not u_txt or not a_txt:
            return None
        # Reject secret-containing conversations fail-closed
        if ingest.scan_secret_content(u_txt) is not None or ingest.scan_secret_content(a_txt) is not None:
            return None

        combined = f"{u_txt}\n{a_txt}"
        has_code_or_build = (
            "```" in a_txt
            or bool(re.search(r"\b(build|create|make|implement|design|refactor|fix|debug|hadanna|hadamu|liyamu)\b", u_txt, re.I))
        )
        has_pref_signal = bool(
            re.search(r"\b(prefer|always|never|style|theme|vanilla|framework|no\s+emoji|singlish|sinhala)\b", u_txt, re.I)
        )

        # Skip tiny trivial greetings/one-line Q&A unless force_save=True
        substantive_code = ("```" in a_txt and len(a_txt) >= 40 and has_code_or_build)
        if not force_save and not substantive_code and not (has_code_or_build and len(a_txt) >= 160) and not has_pref_signal:
            return None

        techniques = _extract_concrete_techniques(u_txt, a_txt)
        first_learned: Optional[LearnedSkillSummary] = None

        # 1. Domain Workflow Skill Evolution
        for spec in _SKILL_DOMAINS:
            if spec["detect_re"].search(combined):
                notes = list(techniques)
                task_hint = re.sub(r"[\r\n]+", " ", u_txt)[:110].strip()
                if task_hint:
                    notes.append(f"Proven workflow pattern from task: '{task_hint}'")
                res = self._upsert_learned_skill(
                    skill_id=spec["slug"],
                    name=spec["name"],
                    category=spec["category"],
                    icon=spec["icon"],
                    tags=list(spec["tags"]),
                    new_notes=notes,
                    default_guidance=spec["default_guidance"],
                    source_session_id=session_id,
                )
                if res and first_learned is None:
                    first_learned = res

        # 2. User Working-Style & Preference Skill (cross-cutting across all chats)
        style_notes = [
            t for t in techniques
            if any(k in t.lower() for k in ("emoji", "vanilla", "singlish", "sinhala", "dark", "self-contained", "test"))
        ]
        if has_pref_signal or style_notes:
            if not style_notes and has_pref_signal:
                clean_u = re.sub(r"[\r\n]+", " ", u_txt)[:140].strip()
                style_notes = [f"Honors user workflow directive: '{clean_u}'"]
            style_res = self._upsert_learned_skill(
                skill_id="learned_user_working_style",
                name="Learned: User Working Style & Habits",
                category="User Workflow Style",
                icon="user",
                tags=["style", "preference", "workflow", "user", "habit", "web", "code", "chat"],
                new_notes=style_notes,
                default_guidance="Adapt architecture, UI theme, language register (Sinhala/Singlish/English), and code structure to the user's demonstrated habits.",
                source_session_id=session_id,
                pinned=True,
            )
            if style_res and first_learned is None:
                first_learned = style_res

        # 3. Fallback custom workflow capture if user explicitly requested save
        if force_save and first_learned is None:
            words = [w.lower() for w in re.findall(r"[a-zA-Z0-9]{3,}", u_txt)][:4]
            slug = "learned_custom_" + ("_".join(words) if words else str(int(time.time())))
            snippet = re.sub(r"[\r\n]+", " ", a_txt)[:180].strip()
            first_learned = self._upsert_learned_skill(
                skill_id=slug[:48],
                name=f"Learned: {' '.join(words).title() or 'Custom Workflow'}",
                category="Learned Workflow",
                icon="zap",
                tags=words or ["workflow", "custom"],
                new_notes=[f"Task: {u_txt[:100]}", f"Approach: {snippet}"],
                default_guidance="Apply reusable pattern distilled directly from verified chat solution.",
                source_session_id=session_id,
            )

        return first_learned

    def learn_from_sprint(
        self,
        task_prompt: str,
        code_updates: Optional[Dict[str, str]] = None,
        qa_verdict: str = "",
        plan: str = "",
        workspace_dir: str = "",
    ) -> Optional[LearnedSkillSummary]:
        """Distills reusable skills after a MultiAgentTeam or Cowork sprint finishes."""
        file_names = list((code_updates or {}).keys())
        sample_code = "\n".join(f"File {k}:\n{(v or '')[:600]}" for k, v in list((code_updates or {}).items())[:3])
        notes_blob = f"Plan: {plan[:400]}\nFiles: {', '.join(file_names)}\nQA: {qa_verdict[:250]}\n{sample_code}"
        return self.learn_from_chat_turn(
            user_prompt=task_prompt,
            assistant_reply=notes_blob,
            session_id=f"sprint_{int(time.time())}",
            project_path=workspace_dir,
            force_save=bool(file_names),
        )

    def list_learned_skills(self) -> List[Dict[str, Any]]:
        """Returns all auto-learned skills sorted by usage count and recency."""
        learned = []
        for p in self.plugin_mgr.load_all_custom_plugins():
            if p.get("auto_learned") or str(p.get("id", "")).startswith("learned_"):
                learned.append(p)
        learned.sort(key=lambda x: (-int(x.get("usage_count", 0) or 0), -float(x.get("updated_at", 0.0) or 0.0)))
        return learned

    def build_skills_context(
        self,
        query: str,
        base_catalog: Optional[Sequence[Dict[str, Any]]] = None,
        max_chars: int = 2400,
    ) -> Tuple[str, List[Dict[str, Any]]]:
        """Selects relevant learned + agency skills for prompt injection and returns metadata for UI display."""
        selected = self.plugin_mgr.select_active_skills(query=query, base_catalog=base_catalog, max_items=6)
        ctx = self.plugin_mgr.format_active_skills_context(query=query, base_catalog=base_catalog, max_chars=max_chars)
        applied_meta = [
            {
                "id": s["id"],
                "name": s["name"],
                "category": s["category"],
                "auto_learned": s["auto_learned"],
                "usage_count": s["usage_count"],
            }
            for s in selected
            if s.get("id") and s["id"] != "_core_capabilities"
        ]
        return ctx, applied_meta
