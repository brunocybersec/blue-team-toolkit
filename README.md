## Aviso legal

Todos os scripts deste repositório foram criados **exclusivamente para fins educacionais e de auditoria em ambientes próprios ou explicitamente autorizados**. O uso de ferramentas de varredura de rede (`port_audit_scanner.py`) ou qualquer outro script contra sistemas de terceiros sem autorização expressa pode configurar crime, conforme a Lei nº 12.737/2012 (Lei Carolina Dieckmann) e demais legislações aplicáveis. O autor não se responsabiliza pelo uso indevido destas ferramentas.

## Licença

Este projeto está licenciado sob os termos da [Licença MIT](LICENSE).

---

Desenvolvido como parte do meu portfólio em segurança da informação, com foco em Blue Team, automação e Python.


# Blue Team Toolkit (Python)

Coleção de scripts em Python voltados para atividades de **Blue Team**: monitoramento, detecção e auditoria defensiva. Projeto de portfólio criado para consolidar conhecimentos práticos de segurança ofensiva/defensiva aplicados a automação com Python

O objetivo não é ser um framework robusto de produção, e sim demonstrar, de forma clara e comentada, fundamentos que sustentam ferramentas de detecção reais: hashing, parsing de logs, sockets, políticas de segurança e boas práticas de código.

## Sumário

- [Scripts disponíveis](#scripts-disponíveis)
- [Requisitos](#requisitos)
- [Instalação](#instalação)
- [Como usar cada script](#como-usar-cada-script)
- [Estrutura do repositório](#estrutura-do-repositório)
- [Roadmap](#roadmap)
- [Aviso legal](#aviso-legal)
- [Licença](#licença)

## Scripts disponíveis

| Script | Categoria | Descrição |
|---|---|---|
| `file_integrity_monitor.py` | Detecção / FIM | Cria baseline de hashes SHA-256 de um diretório e detecta arquivos criados, removidos ou modificados. |
| `ssh_bruteforce_detector.py` | Detecção / Log Analysis | Analisa logs de autenticação SSH (padrão OpenSSH) e identifica IPs com tentativas de força bruta, incluindo alerta crítico se um IP suspeito obteve login com sucesso. |
| `ioc_hash_scanner.py` | Threat Hunting | Varre um diretório e compara os hashes SHA-256 dos arquivos com uma lista de IOCs (indicadores de comprometimento) conhecidos, a partir de um CSV. |
| `port_audit_scanner.py` | Auditoria de Rede | Verifica portas TCP abertas em um host, para auditoria de superfície de exposição (hardening de ativos próprios). |
| `password_policy_checker.py` | Auditoria de Conformidade | Avalia senhas contra política de complexidade e lista de senhas fracas/comuns, sem armazenar ou transmitir os valores analisados. |

## Requisitos

- Python 3.8 ou superior
- Nenhuma dependência externa (uso exclusivo da biblioteca padrão)

## Instalação

```bash
git clone https://github.com/brunocybersec/blue-team-toolkit.git
cd blue-team-toolkit
```

Não é necessário criar ambiente virtual nem instalar pacotes, mas caso deseje isolar o ambiente:

```bash
python3 -m venv venv
source venv/bin/activate   # Linux/Mac
venv\Scripts\activate      # Windows
pip install -r requirements.txt
```

## Como usar cada script

### 1. File Integrity Monitor

```bash
# Criar a baseline
python scripts/file_integrity_monitor.py baseline --path /caminho/monitorado --out baseline.json

# Verificar integridade posteriormente
python scripts/file_integrity_monitor.py check --path /caminho/monitorado --baseline baseline.json
```

### 2. SSH Brute Force Detector

```bash
python scripts/ssh_bruteforce_detector.py --log sample_logs/auth_sample.log --threshold 5
```

### 3. IOC Hash Scanner

```bash
python scripts/ioc_hash_scanner.py --path /caminho/a/varrer --iocs sample_logs/iocs_sample.csv
```

### 4. Port Audit Scanner

```bash
# Apenas em hosts/redes autorizados
python scripts/port_audit_scanner.py --host 127.0.0.1 --ports 1-1024
```

### 5. Password Policy Checker

```bash
python scripts/password_policy_checker.py --password "MinhaSenha123!"
python scripts/password_policy_checker.py --file lista_de_senhas.txt
```

## Estrutura do repositório

```
blue-team-toolkit/
├── README.md
├── LICENSE
├── requirements.txt
├── scripts/
│   ├── file_integrity_monitor.py
│   ├── ssh_bruteforce_detector.py
│   ├── ioc_hash_scanner.py
│   ├── port_audit_scanner.py
│   └── password_policy_checker.py
└── sample_logs/
    ├── auth_sample.log
    └── iocs_sample.csv
```
