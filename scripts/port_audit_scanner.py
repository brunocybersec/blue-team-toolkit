#!/usr/bin/env python3
"""
port_audit_scanner.py
-----------------------
Auditor de portas abertas para verificação defensiva de superfície de
exposição de rede (hardening / auditoria de ativos próprios).

AVISO IMPORTANTE:
Este script deve ser utilizado APENAS em hosts e redes sob sua
responsabilidade ou com autorização explícita. Escanear sistemas de
terceiros sem autorização pode configurar crime previsto na
Lei 12.737/2012 (Lei Carolina Dieckmann) e em outras legislações
correlatas. A finalidade aqui é auditoria interna (Blue Team), não
reconhecimento ofensivo de terceiros.

Uso:
    python port_audit_scanner.py --host 127.0.0.1 --ports 1-1024
    python port_audit_scanner.py --host 192.168.0.10 --ports 22,80,443,3389

Autor: Portfólio Blue Team
"""

import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

PORTAS_CONHECIDAS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 27017: "MongoDB",
}


def parsear_portas(especificacao: str):
    """Converte '22,80,443' ou '1-1024' (ou combinações) em uma lista de portas."""
    portas = set()
    for parte in especificacao.split(","):
        parte = parte.strip()
        if "-" in parte:
            inicio, fim = parte.split("-")
            portas.update(range(int(inicio), int(fim) + 1))
        else:
            portas.add(int(parte))
    return sorted(portas)


def verificar_porta(host: str, porta: int, timeout: float):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        resultado = sock.connect_ex((host, porta))
        if resultado == 0:
            servico = PORTAS_CONHECIDAS.get(porta, "desconhecido")
            return (porta, servico)
    except socket.error:
        pass
    finally:
        sock.close()
    return None


def escanear(host: str, portas: list, timeout: float, max_threads: int):
    portas_abertas = []
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futuros = {executor.submit(verificar_porta, host, p, timeout): p for p in portas}
        for futuro in as_completed(futuros):
            resultado = futuro.result()
            if resultado:
                portas_abertas.append(resultado)
    return sorted(portas_abertas, key=lambda x: x[0])


def main():
    parser = argparse.ArgumentParser(
        description="Auditor de portas abertas para verificação defensiva (uso apenas em ativos autorizados)."
    )
    parser.add_argument("--host", required=True, help="IP ou hostname do ativo a ser auditado")
    parser.add_argument("--ports", default="1-1024", help="Portas: '22,80,443' ou '1-1024' (padrão: 1-1024)")
    parser.add_argument("--timeout", type=float, default=0.5, help="Timeout de conexão em segundos (padrão: 0.5)")
    parser.add_argument("--threads", type=int, default=100, help="Threads simultâneas (padrão: 100)")
    args = parser.parse_args()

    print("=" * 55)
    print(" AUDITORIA DE PORTAS - USO RESTRITO A ATIVOS PRÓPRIOS")
    print("=" * 55)
    print(f"Host alvo : {args.host}")
    print(f"Portas    : {args.ports}")
    print(f"Início    : {datetime.now().isoformat()}\n")

    try:
        portas = parsear_portas(args.ports)
    except ValueError:
        print("[ERRO] Formato de portas inválido. Use ex: '22,80,443' ou '1-1024'.", file=sys.stderr)
        sys.exit(1)

    portas_abertas = escanear(args.host, portas, args.timeout, args.threads)

    print(f"[+] Varredura concluída. {len(portas)} porta(s) verificada(s).\n")
    if not portas_abertas:
        print("[OK] Nenhuma porta aberta encontrada no intervalo verificado.")
    else:
        print(f"[ALERTA] {len(portas_abertas)} porta(s) aberta(s) encontrada(s):\n")
        for porta, servico in portas_abertas:
            print(f"    {porta:>5}/tcp  aberta  -  {servico}")


if __name__ == "__main__":
    main()
