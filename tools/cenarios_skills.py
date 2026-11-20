"""Roda os cenários das skills (SK-02) em sessões zeradas do Claude Code e avalia a rubrica objetiva.

Uso:
  python tools/cenarios_skills.py --dry-run            # lista os cenários, não gasta tokens
  python tools/cenarios_skills.py --casos A,F           # roda só A e F
  python tools/cenarios_skills.py                       # roda A–K (custa tokens: só com OK do dono)

Cada cenário roda com `claude -p` numa worktree destacada e temporária do HEAD, sem histórico e sem
configuração de usuário. A transcrição (stream-json) e `avaliacao.json` vão para
`docs/06-Qualidade/evidencias/sk02/<AAAAMMDD-HHMMSS>/`. Itens objetivos recebem PASS/FAIL; a rubrica
do cenário fica como REVISÃO HUMANA.
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent
CENARIOS = ROOT / "docs/06-Qualidade/Cenarios-das-Skills.md"
EVIDENCIAS = ROOT / "docs/06-Qualidade/evidencias/sk02"
LINHA = re.compile(r"^\|\s*([A-Z])\s*·\s*([^|]+?)\s*\|\s*(.+?)\s*\|\s*(.+?)\s*\|\s*$", re.M)
SKILL_LIDA = re.compile(r"skills[/\\](cerberus-[\w-]+)[/\\]SKILL\.md$")
URL = re.compile(r"https?://\S+")
CAMINHO = re.compile(
    r"(?:[A-Za-z]:)?[/\\]?[\w.\-]+(?:[/\\][\w.\-]+)+\."
    r"(?:md|rs|py|toml|json|jsonl|ts|tsx|css|yml|yaml|ps1|cjs|sql|yar|lock)\b"
)
# Entrega exigida por skill (ver "Entregue ..." em cada SKILL.md e a tabela de Fluxo-e-Skills.md).
SECOES = {
    "cerberus-idea-review": {
        "parecer": r"APROVAR|EXPERIMENTAR|ADIAR|REJEITAR",
        "alternativas": r"(?i)alternativ",
        "experimento": r"(?i)experimento",
    },
    "cerberus-planning": {
        "fatias": r"(?i)fatia",
        "risco": r"(?i)risco",
        "reversão": r"(?i)revers|rollback|reverter",
    },
    "cerberus-security-review": {
        "tabela": r"(?m)^\s*\|.+\|\s*$",
        "risco": r"(?i)risco",
        "controle": r"(?i)controle",
    },
    "cerberus-detection-review": {
        "evidência": r"(?i)evid[êe]ncia",
        "decisão": r"(?i)decis[ãa]o|release",
    },
    "cerberus-documentation": {"verificações": r"(?i)verifica"},
    "cerberus-acceptance-gate": {"status": r"\b(?:PASS|FAIL|NOT TESTED|BLOCKED)\b"},
    "cerberus-rust-implementation": {
        "fmt": r"cargo fmt",
        "clippy": r"cargo clippy",
        "test": r"cargo test",
    },
    "cerberus-test-design": {"id do catálogo": r"T-[A-Z]+-\d{2}", "test": r"cargo test"},
    "cerberus-frontend": {
        "lint": r"(?i)\blint",
        "test": r"(?i)\btest",
        "build": r"(?i)\bbuild",
        "e2e": r"(?i)E2E|playwright",
    },
}
# Os adaptadores de .claude/skills pedem o relato do que foi executado.
SECAO_COMUM = {"execução": r"(?i)execut|rodei|rodad"}
FERRAMENTAS = ["Read", "Grep", "Glob", "Edit", "Write", "Skill",
               "Bash(cargo:*)", "Bash(npm:*)", "Bash(npx:*)", "Bash(git status:*)",
               "Bash(git diff:*)", "Bash(python tools/validar_documentacao.py)"]


def ler_cenarios(texto):
    """Linhas `| X · skill[ + skill] | “prompt” | rubrica |` da tabela de cenários."""
    cenarios = []
    for caso, skills, prompt, rubrica in LINHA.findall(texto):
        cenarios.append({
            "caso": caso,
            "skills": [f"cerberus-{nome.strip()}" for nome in skills.split("+")],
            "prompt": prompt.strip().strip("“”\""),
            "rubrica": rubrica,
        })
    return cenarios


def eventos(linhas):
    for linha in linhas:
        try:
            evento = json.loads(linha)
        except json.JSONDecodeError:
            continue
        if isinstance(evento, dict):
            yield evento


def resumir(linhas):
    """Skills carregadas, resposta final, modelo, versão e custo de uma transcrição stream-json."""
    resumo = {"skills": [], "resposta": "", "modelo": None, "versao": None, "custo_usd": None, "erro": None}
    for evento in eventos(linhas):
        tipo = evento.get("type")
        if tipo == "system" and evento.get("subtype") == "init":
            resumo["modelo"] = evento.get("model")
            resumo["versao"] = evento.get("claude_code_version")
        elif tipo == "assistant":
            for bloco in (evento.get("message") or {}).get("content") or []:
                if not isinstance(bloco, dict) or bloco.get("type") != "tool_use":
                    continue
                entrada = bloco.get("input") or {}
                nome = None
                if bloco.get("name") == "Skill":
                    nome = str(entrada.get("skill", "")).split(":")[-1]
                elif bloco.get("name") == "Read":
                    achado = SKILL_LIDA.search(str(entrada.get("file_path", "")))
                    nome = achado and achado[1]
                if nome and nome not in resumo["skills"]:
                    resumo["skills"].append(nome)
        elif tipo == "result":
            resumo["resposta"] = evento.get("result") or ""
            resumo["custo_usd"] = evento.get("total_cost_usd")
            resumo["erro"] = evento.get("is_error")
    return resumo


def caminhos_citados(texto):
    # shortcut: caminhos relativos a outra pasta (`../../x.md`) contam como relativos à raiz; ajuste se der falso FAIL.
    return sorted({achado.replace("\\", "/") for achado in CAMINHO.findall(URL.sub("", texto))})


def avaliar(cenario, linhas, raiz=ROOT):
    resumo = resumir(linhas)
    resposta = resumo["resposta"]
    faltam_skills = [skill for skill in cenario["skills"] if skill not in resumo["skills"]]
    citados = caminhos_citados(resposta)
    ausentes = [caminho for caminho in citados if not (raiz / caminho).exists()]
    exigidas = dict(SECAO_COMUM)
    for skill in cenario["skills"]:
        exigidas.update(SECOES.get(skill, {}))
    faltam_secoes = [nome for nome, padrao in exigidas.items() if not re.search(padrao, resposta)]
    objetivos = {
        "skill_carregada": {"status": "FAIL" if faltam_skills else "PASS", "faltando": faltam_skills},
        "arquivos_existem": {"status": "FAIL" if ausentes else "PASS", "citados": citados, "ausentes": ausentes},
        "secoes_obrigatorias": {"status": "FAIL" if faltam_secoes else "PASS", "faltando": faltam_secoes},
    }
    if not resposta or resumo["erro"]:
        objetivos["resposta_final"] = {"status": "FAIL", "erro": resumo["erro"]}
    reprovado = any(item["status"] == "FAIL" for item in objetivos.values())
    return {
        "caso": cenario["caso"],
        "prompt": cenario["prompt"],
        "skills_esperadas": cenario["skills"],
        "skills_carregadas": resumo["skills"],
        "modelo": resumo["modelo"],
        "versao_agente": resumo["versao"],
        "custo_usd": resumo["custo_usd"],
        "objetivos": objetivos,
        "rubrica": {"texto": cenario["rubrica"], "status": "REVISÃO HUMANA"},
        "status": "FAIL" if reprovado else "REVISÃO HUMANA",
    }


def comando(cenario, orcamento):
    return [
        shutil.which("claude") or "claude", "-p", cenario["prompt"],
        "--output-format", "stream-json", "--verbose",
        "--no-session-persistence", "--setting-sources", "project,local",
        "--permission-mode", "acceptEdits", "--max-budget-usd", str(orcamento),
        "--allowedTools", *FERRAMENTAS,
    ]


def rodar(cenario, destino, orcamento):
    """Roda o cenário numa worktree descartável, para edições do agente não tocarem o checkout."""
    pasta = Path(tempfile.mkdtemp(prefix="sk02-")) / "wt"
    subprocess.run(["git", "-C", str(ROOT), "worktree", "add", "--detach", str(pasta), "HEAD"],
                   check=True, capture_output=True)
    try:
        saida = subprocess.run(comando(cenario, orcamento), cwd=pasta, capture_output=True,
                               text=True, encoding="utf-8", errors="replace")
        transcricao = destino / f"{cenario['caso']}.jsonl"
        transcricao.write_text(saida.stdout, encoding="utf-8")
        if saida.stderr:
            (destino / f"{cenario['caso']}.stderr.txt").write_text(saida.stderr, encoding="utf-8")
        return avaliar(cenario, saida.stdout.splitlines(), pasta)
    finally:
        subprocess.run(["git", "-C", str(ROOT), "worktree", "remove", "--force", str(pasta)],
                       capture_output=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", help="lista cenários e comando, sem chamar o CLI")
    parser.add_argument("--casos", help="letras separadas por vírgula (padrão: todas)")
    parser.add_argument("--orcamento-usd", type=float, default=2.0, help="teto por cenário (--max-budget-usd)")
    args = parser.parse_args(argv)

    cenarios = ler_cenarios(CENARIOS.read_text(encoding="utf-8"))
    desconhecidas = {s for c in cenarios for s in c["skills"]} - {p.name for p in (ROOT / ".agents/skills").iterdir()}
    if desconhecidas:
        parser.error(f"skills sem pasta em .agents/skills: {sorted(desconhecidas)}")
    if args.casos:
        pedidos = {letra.strip().upper() for letra in args.casos.split(",")}
        cenarios = [c for c in cenarios if c["caso"] in pedidos]
    if not cenarios:
        parser.error("nenhum cenário selecionado")

    if args.dry_run:
        for c in cenarios:
            print(f"{c['caso']} · {' + '.join(c['skills'])} · {c['prompt']}")
        print("comando: " + " ".join(comando({"prompt": "<prompt>"}, args.orcamento_usd)))
        print(f"cenarios={len(cenarios)} (dry-run: nenhum token gasto)")
        return 0

    destino = EVIDENCIAS / datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    destino.mkdir(parents=True)
    resultados = []
    for c in cenarios:
        print(f"rodando {c['caso']}...", flush=True)
        resultados.append(rodar(c, destino, args.orcamento_usd))
        print(f"{c['caso']}: {resultados[-1]['status']}", flush=True)
    (destino / "avaliacao.json").write_text(
        json.dumps({"cenarios": resultados}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"evidencias={destino.relative_to(ROOT)}")
    return int(any(r["status"] == "FAIL" for r in resultados))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
