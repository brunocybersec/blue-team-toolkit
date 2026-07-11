#!/usr/bin/env python3
"""
ioc_hash_scanner.py
--------------------
Varredor de Indicadores de Comprometimento (IOC) baseado em hash.

Compara os hashes SHA-256 dos arquivos de um diretório com uma lista de
hashes maliciosos conhecidos (IOCs), útil para triagem rápida em resposta
a incidentes ou threat hunting local.

O arquivo de IOCs deve ser um CSV no formato:
    sha256,descricao
    e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,exemplo_malware_x

Uso:
    python ioc_hash_scanner.py --path /caminho/a/varrer --iocs iocs.csv

Autor: Portfólio Blue Team
"""

import argparse
import csv
import hashlib
import os
import sys


def calcular_hash_arquivo(caminho_arquivo: str, bloco: int = 65536) -> str:
    sha256 = hashlib.sha256()
    try:
        with open(caminho_arquivo, "rb") as f:
            for chunk in iter(lambda: f.read(bloco), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (PermissionError, FileNotFoundError, OSError) as e:
        print(f"[AVISO] Não foi possível ler {caminho_arquivo}: {e}", file=sys.stderr)
        return None


def carregar_iocs(caminho_csv: str) -> dict:
    iocs = {}
    if not os.path.exists(caminho_csv):
        print(f"[ERRO] Arquivo de IOCs não encontrado: {caminho_csv}", file=sys.stderr)
        sys.exit(1)

    with open(caminho_csv, "r", encoding="utf-8") as f:
        leitor = csv.reader(f)
        cabecalho = next(leitor, None)  # pula o cabeçalho, se houver
        for linha in leitor:
            if not linha or linha[0].startswith("#"):
                continue
            hash_valor = linha[0].strip().lower()
            descricao = linha[1].strip() if len(linha) > 1 else "sem descrição"
            iocs[hash_valor] = descricao

    return iocs


def varrer_e_comparar(caminho_base: str, iocs: dict):
    total_arquivos = 0
    correspondencias = []

    for raiz, _dirs, arquivos in os.walk(caminho_base):
        for nome_arquivo in arquivos:
            caminho_completo = os.path.join(raiz, nome_arquivo)
            total_arquivos += 1
            hash_arquivo = calcular_hash_arquivo(caminho_completo)
            if hash_arquivo and hash_arquivo in iocs:
                correspondencias.append((caminho_completo, hash_arquivo, iocs[hash_arquivo]))

    return total_arquivos, correspondencias


def main():
    parser = argparse.ArgumentParser(
        description="Varredor de IOCs (hashes maliciosos conhecidos) em diretórios locais."
    )
    parser.add_argument("--path", required=True, help="Diretório a ser varrido")
    parser.add_argument("--iocs", required=True, help="Arquivo CSV com hashes de IOC conhecidos")
    args = parser.parse_args()

    print(f"[+] Carregando IOCs de: {args.iocs}")
    iocs = carregar_iocs(args.iocs)
    print(f"[+] {len(iocs)} IOC(s) carregado(s)")

    print(f"[+] Varrendo diretório: {args.path}")
    total_arquivos, correspondencias = varrer_e_comparar(args.path, iocs)

    print("\n===== RELATÓRIO DE VARREDURA DE IOC =====")
    print(f"Arquivos analisados: {total_arquivos}")

    if not correspondencias:
        print("[OK] Nenhuma correspondência com IOCs conhecidos.")
    else:
        print(f"[ALERTA] {len(correspondencias)} arquivo(s) correspondem a IOCs conhecidos:\n")
        for caminho, hash_valor, descricao in correspondencias:
            print(f"  Arquivo : {caminho}")
            print(f"  Hash    : {hash_valor}")
            print(f"  IOC     : {descricao}\n")
        sys.exit(2)


if __name__ == "__main__":
    main()
