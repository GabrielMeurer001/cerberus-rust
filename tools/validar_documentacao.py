"""Valida a estrutura local do vault e das skills. Requer PyYAML."""

from collections import deque
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

import yaml


ROOT = Path(__file__).resolve().parent.parent
PORTAL = ROOT / "docs/00-Inicio/Home.md"
NOTE_FIELDS = {"id", "title", "status", "owner", "updated"}
NOTE_STATUSES = {"vigente", "aprovado", "provisorio", "planejado"}
LEGACY = {"lessons-from-legacy.md", "research-plan.md"}
FRONTMATTER = re.compile(r"\A---\n(.*?)\n---\n", re.S)
FENCED_CODE = re.compile(r"^(\x60{3,}|~{3,})[^\n]*\n.*?^\1[ \t]*$", re.M | re.S)
MARKDOWN_LINK = re.compile(r"\[[^\]\n]+\]\(([^)\n]+)\)")
MERMAID_BLOCK = re.compile(r"^\x60{3}mermaid\s*\n", re.M)


def validate(root=ROOT):
    notes = set((root / "docs").rglob("*.md"))
    skills = set((root / ".agents/skills").glob("cerberus-*/SKILL.md"))
    entries = {root / "README.md", root / "AGENTS.md"}
    governance = {
        root / "CONTRIBUTING.md",
        root / "SECURITY.md",
        root / ".github/PULL_REQUEST_TEMPLATE.md",
    }
    required_notes = {
        root / path for path in (
            "docs/00-Inicio/Home.md",
            "docs/08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md",
            "docs/06-Qualidade/Criterios-de-Aceite.md",
            "docs/06-Qualidade/Relatorio-de-Validacao-Inicial.md",
        )
    }
    errors = []
    for path in sorted(required_notes - notes | {path for path in entries | governance if not path.is_file()}):
        errors.append(f"Arquivo obrigatório ausente: {path.relative_to(root)}")

    if not skills:
        errors.append("Nenhuma skill cerberus-* encontrada.")

    ids = set()
    graph = {}
    link_count = 0
    mermaid_count = 0
    frontmatter_count = 0
    for path in sorted(notes | skills | entries | governance):
        if not path.is_file():
            continue
        name = path.relative_to(root)
        source = path.read_text(encoding="utf-8-sig")
        graph[path] = set()
        if path in skills or (path in notes and path.name not in LEGACY):
            match = FRONTMATTER.match(source)
            data = None
            if match:
                try:
                    data = yaml.safe_load(match[1])
                except yaml.YAMLError as error:
                    errors.append(f"{name}: YAML inválido ({error})")
            if not isinstance(data, dict):
                errors.append(f"{name}: frontmatter obrigatório ausente ou inválido.")
            elif path in skills:
                description = data.get("description")
                if data.get("name") != path.parent.name or not isinstance(description, str) or not description.strip():
                    errors.append(f"{name}: nome ou descrição da skill inválida.")
                frontmatter_count += 1
            else:
                note_id = data.get("id")
                if not NOTE_FIELDS <= data.keys() or not isinstance(note_id, str) or not note_id:
                    errors.append(f"{name}: propriedades obrigatórias faltando.")
                elif note_id in ids or data["status"] not in NOTE_STATUSES:
                    errors.append(f"{name}: ID repetido ou status inesperado.")
                else:
                    ids.add(note_id)
                frontmatter_count += 1

        mermaid_count += len(MERMAID_BLOCK.findall(source))
        for raw_target in MARKDOWN_LINK.findall(FENCED_CODE.sub("", source)):
            target = urlsplit(raw_target)
            if target.scheme or target.netloc:
                continue
            link_count += 1
            resolved = (path.parent / unquote(target.path)).resolve()
            if not target.path or target.fragment or not resolved.is_relative_to(root) or not resolved.is_file():
                errors.append(f"{name}: link local inválido ({raw_target}).")
                continue
            graph[path].add(resolved)

    reached = set()
    queue = deque([root / "docs/00-Inicio/Home.md"])
    while queue:
        current = queue.popleft()
        if current not in reached:
            reached.add(current)
            queue.extend(graph.get(current, ()))

    portal = root / PORTAL.relative_to(ROOT)
    for entry in sorted(entries):
        if portal not in graph.get(entry, ()):
            errors.append(f"{entry.name}: falta acesso direto ao portal.")
    for orphan in sorted((notes | skills) - reached):
        errors.append(f"Arquivo sem caminho desde o portal: {orphan.relative_to(root)}")

    return errors, {
        "notas": len(notes),
        "skills": len(skills),
        "frontmatters": frontmatter_count,
        "links_locais": link_count,
        "notas_alcancaveis": len(notes & reached),
        "skills_alcancaveis": len(skills & reached),
        "blocos_mermaid": mermaid_count,
    }


if __name__ == "__main__":
    problems, counts = validate()
    for metric, count in counts.items():
        print(f"{metric}={count}")
    for problem in problems:
        print(problem)
    print(f"erros={len(problems)}")
    raise SystemExit(bool(problems))
