#!/usr/bin/env python3
"""
password_policy_checker.py
----------------------------
Auditor de política de senhas. Verifica uma ou mais senhas contra
regras de segurança (tamanho, complexidade, presença em lista de
senhas fracas/comuns) — útil para auditorias internas de conformidade
(ex: NIST 800-63B, ISO 27001) sem armazenar ou transmitir as senhas
analisadas.

Uso:
    Verificar uma senha diretamente:
        python password_policy_checker.py --password "MinhaSenha123!"

    Verificar uma lista de senhas de um arquivo (uma por linha):
        python password_policy_checker.py --file senhas.txt

Autor: Portfólio Blue Token
"""

import argparse
import re
import sys

# Pequena amostra de senhas comumente encontradas em vazamentos.
# Em um cenário real, recomenda-se usar uma lista maior (ex: rockyou.txt
# ou a lista "Have I Been Pwned" via API de k-anonimato).
SENHAS_FRACAS_COMUNS = {
    "123456", "123456789", "12345678", "password", "qwerty",
    "abc123", "111111", "123123", "senha123", "admin", "letmein",
    "welcome", "iloveyou", "000000", "senha", "brasil", "12345",
}

REGRAS = {
    "tamanho_minimo": 12,
    "requer_maiuscula": True,
    "requer_minuscula": True,
    "requer_numero": True,
    "requer_especial": True,
}


def avaliar_senha(senha: str) -> dict:
    problemas = []

    if len(senha) < REGRAS["tamanho_minimo"]:
        problemas.append(f"Tamanho insuficiente (mínimo {REGRAS['tamanho_minimo']} caracteres)")

    if REGRAS["requer_maiuscula"] and not re.search(r"[A-Z]", senha):
        problemas.append("Ausência de letra maiúscula")

    if REGRAS["requer_minuscula"] and not re.search(r"[a-z]", senha):
        problemas.append("Ausência de letra minúscula")

    if REGRAS["requer_numero"] and not re.search(r"[0-9]", senha):
        problemas.append("Ausência de número")

    if REGRAS["requer_especial"] and not re.search(r"[^A-Za-z0-9]", senha):
        problemas.append("Ausência de caractere especial")

    if senha.lower() in SENHAS_FRACAS_COMUNS:
        problemas.append("Senha presente em lista de senhas comuns/vazadas")

    if re.search(r"(.)\1{2,}", senha):
        problemas.append("Contém sequência repetida de caracteres (ex: 'aaa')")

    pontuacao = max(0, 100 - (len(problemas) * 18))
    classificacao = (
        "FORTE" if pontuacao >= 82 else
        "MODERADA" if pontuacao >= 50 else
        "FRACA"
    )

    return {
        "conforme": len(problemas) == 0,
        "problemas": problemas,
        "pontuacao": pontuacao,
        "classificacao": classificacao,
    }


def formatar_resultado(senha_mascarada: str, resultado: dict) -> str:
    linhas = [
        f"Senha analisada : {senha_mascarada}",
        f"Classificação   : {resultado['classificacao']} ({resultado['pontuacao']}/100)",
        f"Conforme política: {'SIM' if resultado['conforme'] else 'NÃO'}",
    ]
    if resultado["problemas"]:
        linhas.append("Problemas encontrados:")
        for p in resultado["problemas"]:
            linhas.append(f"    - {p}")
    return "\n".join(linhas)


def mascarar_senha(senha: str) -> str:
    if len(senha) <= 2:
        return "*" * len(senha)
    return senha[0] + "*" * (len(senha) - 2) + senha[-1]


def main():
    parser = argparse.ArgumentParser(
        description="Auditor de política de senhas (verificação local, sem armazenamento)."
    )
    grupo = parser.add_mutually_exclusive_group(required=True)
    grupo.add_argument("--password", help="Senha única a ser avaliada")
    grupo.add_argument("--file", help="Arquivo com uma senha por linha")
    args = parser.parse_args()

    print("===== AUDITORIA DE POLÍTICA DE SENHAS =====\n")

    if args.password:
        resultado = avaliar_senha(args.password)
        print(formatar_resultado(mascarar_senha(args.password), resultado))
    else:
        try:
            with open(args.file, "r", encoding="utf-8") as f:
                senhas = [linha.strip() for linha in f if linha.strip()]
        except FileNotFoundError:
            print(f"[ERRO] Arquivo não encontrado: {args.file}", file=sys.stderr)
            sys.exit(1)

        nao_conformes = 0
        for senha in senhas:
            resultado = avaliar_senha(senha)
            if not resultado["conforme"]:
                nao_conformes += 1
            print(formatar_resultado(mascarar_senha(senha), resultado))
            print("-" * 45)

        print(f"\nTotal de senhas analisadas : {len(senhas)}")
        print(f"Total não conformes        : {nao_conformes}")


if __name__ == "__main__":
    main()
