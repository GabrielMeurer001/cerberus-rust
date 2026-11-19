"""Gera src/parsers/pe_ordinals.rs a partir do ordlookup do pefile (MIT).

O extrator de referência do EMBER2024 resolve ordinais de oleaut32, ws2_32 e wsock32 para nomes
com essa tabela; o vetor Rust precisa da mesma tabela para dar o mesmo hash de import.

Uso (no ambiente do oráculo, com pefile==2024.8.26):
    python -I tools/ml/gerar_ordinais.py src/parsers/pe_ordinals.rs
"""

import sys

import ordlookup
import pefile


def main(destino: str) -> None:
    linhas = [
        "//! Ordinal -> nome para DLLs ligadas sem nome de símbolo. GERADO por",
        "//! tools/ml/gerar_ordinais.py a partir do `ordlookup` do pefile "
        f"{pefile.__version__} (MIT, Ero Carrera).",
        "//! Não editar à mão.",
        "",
        "pub fn lookup(dll_lower: &str, ordinal: u16) -> Option<&'static str> {",
        "    let table: &[(u16, &str)] = match dll_lower {",
    ]
    for dll, nomes in sorted(ordlookup.ords.items()):
        linhas.append(f'        "{dll.decode()}" => &[')
        for ordinal, nome in sorted(nomes.items()):
            linhas.append(f'            ({ordinal}, "{nome.decode()}"),')
        linhas.append("        ],")
    linhas += [
        "        _ => return None,",
        "    };",
        "    table",
        "        .binary_search_by_key(&ordinal, |(o, _)| *o)",
        "        .ok()",
        "        .map(|i| table[i].1)",
        "}",
        "",
    ]
    with open(destino, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(linhas))


if __name__ == "__main__":
    main(sys.argv[1])
