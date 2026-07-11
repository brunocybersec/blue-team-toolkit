#!/usr/bin/env python3
"""
file_integrity_monitor.py
--------------------------
File Integrity Monitor (FIM) simples para uso em Blue Team.

Cria uma linha de base (baseline) com hashes SHA-256 de todos os arquivos
de um diretório e, em execuções posteriores, compara o estado atual com
a baseline para detectar arquivos criados, removidos ou modificados.

Uso:
    Criar baseline:
        python file_integrity_monitor.py baseline --path /caminho/monitorado --out baseline.json

    Verificar integridade:
        python file_integrity_monitor.py check --path /caminho/monitorado --baseline baseline.json

Autor: Portfólio Blue Team
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone


def calcular_hash_arquivo(caminho_arquivo: str, bloco: int = 65536) -> str:
    """Calcula o hash SHA-256 de um arquivo lendo em blocos (evita estourar memória)."""
    sha256 = hashlib.sha256()
    try:
        with open(caminho_arquivo, "rb") as f:
            for chunk in iter(lambda: f.read(bloco), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (PermissionError, FileNotFoundError, OSError) as e:
        print(f"[AVISO] Não foi possível ler {caminho_arquivo}: {e}", file=sys.stderr)
        return None


def varrer_diretorio(caminho_base: str) -> dict:
    """Percorre recursivamente o diretório e retorna um dicionário {arquivo: hash}."""
    inventario = {}
    for raiz, _dirs, arquivos in os.walk(caminho_base):
        for nome_arquivo in arquivos:
            caminho_completo = os.path.join(raiz, nome_arquivo)
            caminho_relativo = os.path.relpath(caminho_completo, caminho_base)
            hash_arquivo = calcular_hash_arquivo(caminho_completo)
            if hash_arquivo:
                inventario[caminho_relativo] = hash_arquivo
    return inventario


def criar_baseline(caminho_base: str, caminho_saida: str) -> None:
    print(f"[+] Gerando baseline de integridade para: {caminho_base}")
    inventario = varrer_diretorio(caminho_base)

    dados = {
        "gerado_em": datetime.now(timezone.utc).isoformat(),
        "diretorio_monitorado": os.path.abspath(caminho_base),
        "total_arquivos": len(inventario),
        "arquivos": inventario,
    }

    with open(caminho_saida, "w", encoding="utf-8") as f:
        json.dump(dados, f, indent=2, ensure_ascii=False)

    print(f"[+] Baseline salva em '{caminho_saida}' ({len(inventario)} arquivos monitorados)")


def verificar_integridade(caminho_base: str, caminho_baseline: str) -> None:
    if not os.path.exists(caminho_baseline):
        print(f"[ERRO] Arquivo de baseline não encontrado: {caminho_baseline}", file=sys.stderr)
        sys.exit(1)

    with open(caminho_baseline, "r", encoding="utf-8") as f:
        baseline = json.load(f)

    inventario_baseline = baseline.get("arquivos", {})
    inventario_atual = varrer_diretorio(caminho_base)

    arquivos_baseline = set(inventario_baseline.keys())
    arquivos_atuais = set(inventario_atual.keys())

    adicionados = arquivos_atuais - arquivos_baseline
    removidos = arquivos_baseline - arquivos_atuais
    em_comum = arquivos_baseline & arquivos_atuais
    modificados = [a for a in em_comum if inventario_baseline[a] != inventario_atual[a]]

    print("\n===== RELATÓRIO DE INTEGRIDADE =====")
    print(f"Diretório verificado : {os.path.abspath(caminho_base)}")
    print(f"Baseline de referência: {caminho_baseline}")
    print(f"Data da verificação   : {datetime.now(timezone.utc).isoformat()}\n")

    print(f"[+] Arquivos adicionados ({len(adicionados)}):")
    for a in sorted(adicionados):
        print(f"    + {a}")

    print(f"\n[-] Arquivos removidos ({len(removidos)}):")
    for a in sorted(removidos):
        print(f"    - {a}")

    print(f"\n[!] Arquivos modificados ({len(modificados)}):")
    for a in sorted(modificados):
        print(f"    * {a}")
        print(f"        hash esperado : {inventario_baseline[a]}")
        print(f"        hash atual    : {inventario_atual[a]}")

    total_alteracoes = len(adicionados) + len(removidos) + len(modificados)
    print("\n=====================================")
    if total_alteracoes == 0:
        print("[OK] Nenhuma alteração detectada. Integridade preservada.")
    else:
        print(f"[ALERTA] {total_alteracoes} alteração(ões) detectada(s). Investigar imediatamente.")
        sys.exit(2)


def main():
    parser = argparse.ArgumentParser(
        description="File Integrity Monitor (FIM) - monitoramento de integridade de arquivos."
    )
    subparsers = parser.add_subparsers(dest="comando", required=True)

    p_baseline = subparsers.add_parser("baseline", help="Cria uma baseline de hashes")
    p_baseline.add_argument("--path", required=True, help="Diretório a ser monitorado")
    p_baseline.add_argument("--out", default="baseline.json", help="Arquivo de saída da baseline")

    p_check = subparsers.add_parser("check", help="Verifica integridade contra uma baseline")
    p_check.add_argument("--path", required=True, help="Diretório a ser verificado")
    p_check.add_argument("--baseline", required=True, help="Arquivo de baseline (.json)")

    args = parser.parse_args()

    if args.comando == "baseline":
        criar_baseline(args.path, args.out)
    elif args.comando == "check":
        verificar_integridade(args.path, args.baseline)


if __name__ == "__main__":
    main()
