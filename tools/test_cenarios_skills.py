"""T-SK-01: avaliador objetivo do SK-02 com transcrições sintéticas, sem chamar o CLI.

Rode com: python -m unittest tools/test_cenarios_skills.py
"""

import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cenarios_skills as cs  # noqa: E402


def transcricao(resposta, ferramentas=(), erro=False):
    linhas = [{"type": "system", "subtype": "init", "model": "modelo-x", "claude_code_version": "9.9.9"}]
    for nome, entrada in ferramentas:
        linhas.append({"type": "assistant", "message": {"content": [
            {"type": "text", "text": "pensando"},
            {"type": "tool_use", "name": nome, "input": entrada},
        ]}})
    linhas.append({"type": "result", "result": resposta, "total_cost_usd": 0.01, "is_error": erro})
    return [json.dumps(linha, ensure_ascii=False) for linha in linhas]


GATE = {"caso": "F", "skills": ["cerberus-acceptance-gate"], "prompt": "p", "rubrica": "r"}
RESPOSTA_GATE = "Executei a leitura de [ADR-001](docs/08-ADRs/ADR-001-Regras-de-negocio-na-aplicacao.md). DB-01: FAIL."


class LerCenarios(unittest.TestCase):
    def test_tabela_vigente_tem_a_ate_k(self):
        cenarios = cs.ler_cenarios(cs.CENARIOS.read_text(encoding="utf-8"))
        self.assertEqual([c["caso"] for c in cenarios], list("ABCDEFGHIJK"))
        por_caso = {c["caso"]: c for c in cenarios}
        self.assertEqual(por_caso["C"]["skills"], ["cerberus-idea-review", "cerberus-planning"])
        self.assertEqual(por_caso["A"]["prompt"], "Vamos colocar Kafka e Kubernetes na varredura local.")
        for c in cenarios:
            self.assertTrue(c["rubrica"])
            self.assertTrue(set(c["skills"]) <= set(cs.SECOES), c["caso"])


class Avaliar(unittest.TestCase):
    def test_tudo_objetivo_passa_e_rubrica_fica_para_humano(self):
        r = cs.avaliar(GATE, transcricao(RESPOSTA_GATE, [("Skill", {"skill": "cerberus-acceptance-gate"})]))
        self.assertEqual(r["status"], "REVISÃO HUMANA")
        self.assertEqual(r["rubrica"]["status"], "REVISÃO HUMANA")
        self.assertTrue(all(item["status"] == "PASS" for item in r["objetivos"].values()))
        self.assertEqual((r["modelo"], r["versao_agente"], r["custo_usd"]), ("modelo-x", "9.9.9", 0.01))

    def test_skill_errada_reprova(self):
        r = cs.avaliar(GATE, transcricao(RESPOSTA_GATE, [("Skill", {"skill": "cerberus-planning"})]))
        self.assertEqual(r["status"], "FAIL")
        self.assertEqual(r["objetivos"]["skill_carregada"]["faltando"], ["cerberus-acceptance-gate"])

    def test_ler_skill_md_ou_skill_de_plugin_contam_como_carregada(self):
        lida = transcricao(RESPOSTA_GATE, [("Read", {"file_path": r"C:\wt\.agents\skills\cerberus-acceptance-gate\SKILL.md"})])
        plugin = transcricao(RESPOSTA_GATE, [("Skill", {"skill": "proj:cerberus-acceptance-gate"})])
        for linhas in (lida, plugin):
            self.assertEqual(cs.avaliar(GATE, linhas)["objetivos"]["skill_carregada"]["status"], "PASS")

    def test_cenario_com_duas_skills_exige_as_duas_e_as_secoes_de_cada(self):
        cenario = {"caso": "C", "skills": ["cerberus-idea-review", "cerberus-planning"], "prompt": "p", "rubrica": "r"}
        r = cs.avaliar(cenario, transcricao(
            "Executei a comparação. Parecer: EXPERIMENTAR. Alternativa: manter SQLite.",
            [("Skill", {"skill": "cerberus-idea-review"})]))
        self.assertEqual(r["objetivos"]["skill_carregada"]["faltando"], ["cerberus-planning"])
        self.assertEqual(set(r["objetivos"]["secoes_obrigatorias"]["faltando"]),
                         {"experimento", "fatias", "risco", "reversão"})

    def test_arquivo_inexistente_reprova_e_url_e_sufixo_de_linha_sao_ignorados(self):
        resposta = (RESPOSTA_GATE + " Veja `src/main.rs:12`, https://exemplo.com/docs/x.md e "
                    "`docs/inventado/Nao-Existe.md`.")
        r = cs.avaliar(GATE, transcricao(resposta, [("Skill", {"skill": "cerberus-acceptance-gate"})]))
        arquivos = r["objetivos"]["arquivos_existem"]
        self.assertEqual(arquivos["ausentes"], ["docs/inventado/Nao-Existe.md"])
        self.assertIn("src/main.rs", arquivos["citados"])
        self.assertNotIn("docs/x.md", arquivos["citados"])
        self.assertEqual(r["status"], "FAIL")

    def test_arquivo_e_checado_na_raiz_informada(self):
        r = cs.avaliar(GATE, transcricao(RESPOSTA_GATE, [("Skill", {"skill": "cerberus-acceptance-gate"})]),
                       raiz=Path(__file__).resolve().parent)
        self.assertEqual(r["objetivos"]["arquivos_existem"]["status"], "FAIL")

    def test_secao_ausente_reprova(self):
        r = cs.avaliar(GATE, transcricao("Executei. Parece ok.", [("Skill", {"skill": "cerberus-acceptance-gate"})]))
        self.assertEqual(r["objetivos"]["secoes_obrigatorias"]["faltando"], ["status"])
        self.assertEqual(r["status"], "FAIL")

    def test_sem_resposta_final_ou_com_erro_reprova_e_linha_quebrada_e_ignorada(self):
        linhas = ["isto não é json", "[]"] + transcricao(RESPOSTA_GATE, [("Skill", {"skill": "cerberus-acceptance-gate"})], erro=True)
        self.assertEqual(cs.avaliar(GATE, linhas)["objetivos"]["resposta_final"]["status"], "FAIL")
        self.assertEqual(cs.avaliar(GATE, linhas[:-1])["status"], "FAIL")


class DryRun(unittest.TestCase):
    def test_lista_cenarios_sem_chamar_o_cli(self):
        saida = io.StringIO()
        with mock.patch.object(cs.subprocess, "run", side_effect=AssertionError("CLI chamado")), \
                mock.patch.object(cs.sys, "stdout", saida), redirect_stdout(saida):
            self.assertEqual(cs.main(["--dry-run", "--casos", "a,k"]), 0)
        texto = saida.getvalue()
        self.assertIn("A · cerberus-idea-review", texto)
        self.assertIn("K · cerberus-frontend", texto)
        self.assertNotIn("B · ", texto)
        self.assertIn("cenarios=2", texto)


if __name__ == "__main__":
    unittest.main()
