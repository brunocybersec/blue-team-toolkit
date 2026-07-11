#!/usr/bin/env python3
"""
ssh_bruteforce_detector.py
---------------------------
Analisador de logs de autenticação SSH para detecção de possíveis
ataques de força bruta (brute force / credential stuffing).

Compatível com logs no formato padrão do OpenSSH (ex: /var/log/auth.log
em distros Debian/Ubuntu, ou saída de `journalctl -u ssh`).

Uso:
    python ssh_bruteforce_detector.py --log /var/log/auth.log --threshold 5

Uso com log de exemplo (incluso em sample_logs/auth_sample.log):
    python ssh_bruteforce_detector.py --log ../sample_logs/auth_sample.log --threshold 5

Autor: Portfólio Blue Team
"""

import argparse
import re
import sys
from collections import defaultdict

REGEX_FALHA = re.compile(
    r"Failed password for (?:invalid user )?(?P<usuario>\S+) from (?P<ip>[\d\.]+) port \d+"
)
REGEX_SUCESSO = re.compile(
    r"Accepted password for (?P<usuario>\S+) from (?P<ip>[\d\.]+) port \d+"
)


def analisar_log(caminho_log: str, limite: int):
    tentativas_falhas = defaultdict(list)   # ip -> [usuarios tentados]
    logins_sucesso = defaultdict(list)      # ip -> [usuarios com sucesso]

    try:
        with open(caminho_log, "r", encoding="utf-8", errors="ignore") as f:
            for linha in f:
                m_falha = REGEX_FALHA.search(linha)
                if m_falha:
                    ip = m_falha.group("ip")
                    usuario = m_falha.group("usuario")
                    tentativas_falhas[ip].append(usuario)
                    continue

                m_sucesso = REGEX_SUCESSO.search(linha)
                if m_sucesso:
                    ip = m_sucesso.group("ip")
                    usuario = m_sucesso.group("usuario")
                    logins_sucesso[ip].append(usuario)
    except FileNotFoundError:
        print(f"[ERRO] Arquivo de log não encontrado: {caminho_log}", file=sys.stderr)
        sys.exit(1)

    return tentativas_falhas, logins_sucesso


def gerar_relatorio(tentativas_falhas: dict, logins_sucesso: dict, limite: int):
    print("===== RELATÓRIO DE DETECÇÃO DE FORÇA BRUTA SSH =====\n")

    ips_suspeitos = {ip: usuarios for ip, usuarios in tentativas_falhas.items() if len(usuarios) >= limite}

    if not ips_suspeitos:
        print(f"[OK] Nenhum IP ultrapassou o limite de {limite} tentativas falhas.")
    else:
        print(f"[ALERTA] {len(ips_suspeitos)} IP(s) com tentativas suspeitas (limite: {limite}):\n")
        for ip, usuarios in sorted(ips_suspeitos.items(), key=lambda x: -len(x[1])):
            usuarios_unicos = sorted(set(usuarios))
            print(f"  IP: {ip}")
            print(f"    Total de tentativas falhas : {len(usuarios)}")
            print(f"    Usuários testados          : {', '.join(usuarios_unicos[:10])}"
                  + (" ..." if len(usuarios_unicos) > 10 else ""))

            # Alerta crítico: IP com muitas falhas que depois conseguiu logar
            if ip in logins_sucesso:
                print(f"    [CRÍTICO] Este IP teve LOGIN COM SUCESSO após múltiplas falhas! "
                      f"Usuário(s): {', '.join(set(logins_sucesso[ip]))}")
            print()

    print("=====================================================")
    print(f"Total de IPs distintos com falhas : {len(tentativas_falhas)}")
    print(f"Total de IPs com login bem-sucedido: {len(logins_sucesso)}")


def main():
    parser = argparse.ArgumentParser(
        description="Detector de tentativas de força bruta em logs de autenticação SSH."
    )
    parser.add_argument("--log", required=True, help="Caminho do arquivo de log (ex: auth.log)")
    parser.add_argument("--threshold", type=int, default=5,
                         help="Número mínimo de falhas para considerar um IP suspeito (padrão: 5)")
    args = parser.parse_args()

    tentativas_falhas, logins_sucesso = analisar_log(args.log, args.threshold)
    gerar_relatorio(tentativas_falhas, logins_sucesso, args.threshold)


if __name__ == "__main__":
    main()
