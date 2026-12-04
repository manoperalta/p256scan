#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""p256scan — auditoria passiva de P-256 e prontidão PQC na borda TLS.

Roda direto no servidor que atende a aplicação, sem instalar nada: usa o
binário `openssl` do sistema e a biblioteca padrão do Python.

Contexto: em 03/12/2026 o Chrome anunciou que deixa de confiar em chaves de
CA ECDSA P-256 (secp256r1) a partir de 15/03/2027. O que derruba o site nessa
data é a chave da Autoridade Certificadora que assina a cadeia, e não a chave
do certificado do servidor. Este script separa os dois casos.

Uso:
    python3 p256scan.py exemplo.com
    python3 p256scan.py exemplo.com --json
    python3 p256scan.py exemplo.com outrolado.com --fail-on warning

Códigos de saída: 0 = sem achados, 1 = aviso, 2 = crítico, 3 = erro de rede.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

__version__ = "1.0.0"

P256_ALIASES = {"prime256v1", "secp256r1", "P-256", "p256"}
HYBRID_GROUP = "X25519MLKEM768"
UA = f"p256scan/{__version__} (+auditoria passiva)"

SEV_CRITICAL, SEV_WARNING, SEV_OK, SEV_INFO = "critical", "warning", "ok", "info"
RANK = {SEV_CRITICAL: 3, SEV_WARNING: 2, SEV_INFO: 1, SEV_OK: 0}

DEADLINE_CA = "2027-03-15"


# --------------------------------------------------------------------------
# execução de comandos externos
# --------------------------------------------------------------------------
def run(cmd, timeout=20, stdin=b""):
    """Executa um comando e devolve (returncode, stdout, stderr) em texto."""
    try:
        proc = subprocess.run(
            cmd, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout,
        )
        return (
            proc.returncode,
            proc.stdout.decode("utf-8", "replace"),
            proc.stderr.decode("utf-8", "replace"),
        )
    except FileNotFoundError:
        return 127, "", f"comando não encontrado: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout de {timeout}s em {cmd[0]}"


def openssl_version():
    """Só a versão: `openssl version` repete o número duas vezes no 3.x."""
    rc, out, _ = run(["openssl", "version"], timeout=10)
    if rc != 0:
        return "desconhecida"
    m = re.search(r"OpenSSL\s+(\d+\.\d+\.\d+\w*)", out)
    return f"OpenSSL {m.group(1)}" if m else out.strip()


# --------------------------------------------------------------------------
# cadeia de certificados
# --------------------------------------------------------------------------
CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL
)


def fetch_chain(host, port=443, timeout=20):
    """Baixa a cadeia servida pelo host. Não valida a cadeia de propósito."""
    base = ["openssl", "s_client", "-connect", f"{host}:{port}",
            "-servername", host, "-showcerts", "-verify_quiet"]
    chain, err = [], ""
    # Primeiro com a política padrão do cliente; se falhar, cai para o modo
    # legado, para ainda conseguir auditar hosts que só falam TLS 1.0/1.1.
    for extra in ([], ["-tls1", "-cipher", "DEFAULT@SECLEVEL=0"]):
        rc, out, errout = run(base + extra, timeout=timeout)
        chain = CERT_RE.findall(out)
        if chain:
            return {"ok": True, "chain": chain, "error": ""}
        err = (errout.strip() or out.strip())
    return {"ok": False, "chain": [], "error": err[:300]}



def parse_x509_text(text):
    """Extrai os campos que interessam do `openssl x509 -noout -text`."""
    info = {"subject": "", "issuer": "", "curve": "", "key_type": "",
            "key_bits": None, "sig_alg": "", "not_after": None}

    m = re.search(r"Subject:\s*(.+)", text)
    if m:
        info["subject"] = m.group(1).strip()
    m = re.search(r"Issuer:\s*(.+)", text)
    if m:
        info["issuer"] = m.group(1).strip()

    # OpenSSL 3.x: "Public Key Algorithm: id-ecPublicKey" + "ASN1 OID: prime256v1"
    # OpenSSL 1.1: "Public Key Algorithm: id-ecPublicKey" + "ASN1 OID: prime256v1"
    m = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    if m:
        info["key_type"] = m.group(1).strip()

    m = re.search(r"ASN1 OID:\s*(\S+)", text)
    if m:
        info["curve"] = m.group(1).strip()
    else:
        m = re.search(r"NIST CURVE:\s*(\S+)", text)
        if m:
            info["curve"] = m.group(1).strip()

    m = re.search(r"Public-Key:\s*\((\d+) bit\)", text)
    if m:
        info["key_bits"] = int(m.group(1))

    m = re.search(r"Signature Algorithm:\s*(\S+)", text)
    if m:
        info["sig_alg"] = m.group(1).strip()

    m = re.search(r"Not After\s*:\s*(.+)", text)
    if m:
        info["not_after"] = m.group(1).strip()

    if info["key_type"] in ("rsaEncryption", "id-ecPublicKey") and not info["curve"]:
        info["curve"] = info["key_type"] if info["key_type"] == "rsaEncryption" else ""

    return info


def describe_certs(chain, timeout=20):
    """Roda `openssl x509 -text` em cada PEM da cadeia (índice 0 = leaf)."""
    described = []
    for idx, pem in enumerate(chain):
        p = subprocess.run(
            ["openssl", "x509", "-noout", "-text"],
            input=pem.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout,
        )
        text = p.stdout.decode("utf-8", "replace")
        if not text.strip():
            described.append({"index": idx, "error": "openssl x509 falhou"})
            continue
        info = parse_x509_text(text)
        info["index"] = idx
        info["role"] = "leaf" if idx == 0 else "ca"
        info["is_p256"] = info.get("curve", "").strip() in P256_ALIASES
        described.append(info)
    return described


def days_until(not_after):
    """Converte 'Not After' do openssl em dias restantes (None se não parsear)."""
    if not not_after:
        return None
    cleaned = " ".join(not_after.split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            dt = datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
            return int((dt - datetime.now(timezone.utc)).total_seconds() // 86400)
        except ValueError:
            continue
    return None


# --------------------------------------------------------------------------
# sondagens de protocolo
# --------------------------------------------------------------------------
VERSION_FLAGS = {
    "TLSv1.0": ["-tls1", "-cipher", "DEFAULT@SECLEVEL=0"],
    "TLSv1.1": ["-tls1_1", "-cipher", "DEFAULT@SECLEVEL=0"],
    "TLSv1.2": ["-tls1_2"],
    "TLSv1.3": ["-tls1_3"],
}


def probe_version(host, port, label, timeout=20):
    """True se o servidor completa handshake naquela versão de TLS.

    O `-brief` do openssl escreve em stderr, por isso as duas saídas são lidas.
    """
    rc, out, err = run(
        ["openssl", "s_client", "-connect", f"{host}:{port}",
         "-servername", host] + VERSION_FLAGS[label] + ["-brief"],
        timeout=timeout,
    )
    blob = out + err
    return rc == 0 and "CONNECTION ESTABLISHED" in blob


def probe_group(host, port, group, timeout=20):
    """Só conta como aceito se o grupo híbrido foi realmente negociado em TLS 1.3.

    Em TLS 1.2 o `-groups` é ignorado e o handshake conclui mesmo assim, o que
    geraria falso positivo.
    """
    rc, out, err = run(
        ["openssl", "s_client", "-connect", f"{host}:{port}",
         "-servername", host, "-groups", group, "-brief"],
        timeout=timeout,
    )
    blob = out + err
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", blob)
    negotiated = m.group(1) if m else ""
    accepted = (
        rc == 0
        and "CONNECTION ESTABLISHED" in blob
        and "Protocol version: TLSv1.3" in blob
        and negotiated == group
    )
    return accepted, negotiated



def fetch_headers(host, timeout=12):
    """Lê cabeçalhos HTTP sem validar o certificado (queremos ver o que sai)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    result = {"status": None, "headers": {}, "error": "", "http_redirect": ""}
    try:
        req = urllib.request.Request(
            f"https://{host}/", method="HEAD", headers={"User-Agent": UA}
        )
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            result["status"] = resp.status
            result["headers"] = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        result["status"] = exc.code
        result["headers"] = {k.lower(): v for k, v in exc.headers.items()}
    except Exception as exc:  # rede, DNS, timeout
        result["error"] = f"{type(exc).__name__}: {exc}"[:200]
        return result

    try:
        plain = urllib.request.Request(
            f"http://{host}/", method="HEAD", headers={"User-Agent": UA}
        )
        opener = urllib.request.build_opener(NoRedirect)
        with opener.open(plain, timeout=timeout) as resp:
            result["http_redirect"] = resp.headers.get("Location", "") or ""
    except urllib.error.HTTPError as exc:
        result["http_redirect"] = exc.headers.get("Location", "") or ""
    except Exception:
        pass
    return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# --------------------------------------------------------------------------
# avaliação (função pura, testável sem rede)
# --------------------------------------------------------------------------
def evaluate(data):
    """Recebe os dados coletados e devolve a lista de achados."""
    findings = []

    def add(code, severity, title, detail):
        findings.append({"code": code, "severity": severity,
                         "title": title, "detail": detail})

    certs = data.get("certs") or []
    chain = data.get("chain") or []

    # 1. Cadeia (o prazo fatal de 15/03/2027)
    ca_p256 = [c for c in certs if c.get("role") == "ca" and c.get("is_p256")]
    if ca_p256:
        names = ", ".join(c.get("issuer") or c.get("subject") or "?" for c in ca_p256)
        add("ca_p256", SEV_CRITICAL,
            "CA com chave ECDSA P-256 na cadeia",
            f"Certificado(s) de CA em prime256v1/secp256r1: {names}. "
            f"A partir de {DEADLINE_CA} o Chrome deixa de confiar nessa chave e "
            f"o site passa a exibir aviso de página inteira. Ação: trocar de CA "
            f"(não adianta reemitir com a mesma AC).")
    else:
        add("ca_p256", SEV_OK, "Nenhuma CA P-256 na cadeia",
            "O prazo de 15/03/2027 não atinge este host pela via da cadeia.")

    # 2. Certificado do servidor (leaf)
    leaf = certs[0] if certs else {}
    curve = (leaf.get("curve") or "").strip()
    if curve in P256_ALIASES:
        add("leaf_curve", SEV_WARNING,
            "Certificado do servidor em P-256",
            "Não há prazo do Chrome para a chave do leaf, mas é o default do "
            "Certbot desde a 2.0 e o Google recomenda sair de P-256. Reemitir "
            "com --elliptic-curve secp384r1 ou --key-type rsa --rsa-key-size 3072.")
    elif leaf.get("key_bits") and leaf.get("key_bits") < 3072:
        add("leaf_curve", SEV_WARNING,
            "Chave RSA abaixo de 3072 bits",
            f"Leaf RSA de {leaf['key_bits']} bits. Recomendado 3072 ou mais.")
    elif curve or leaf.get("key_bits"):
        add("leaf_curve", SEV_OK, "Certificado do servidor dentro do recomendado",
            f"Curva/tipo: {curve or leaf.get('key_type')} "
            f"{leaf.get('key_bits') or ''}".strip())

    # 3. Algoritmo de assinatura depreciado (em qualquer elo da cadeia)
    weak = [c for c in certs
            if "sha1" in (c.get("sig_alg") or "").lower()
            or "md5" in (c.get("sig_alg") or "").lower()]
    if weak:
        where = ", ".join(
            f"[{c['index']}] {c.get('role')} {c.get('sig_alg')}" for c in weak)
        add("sig_alg", SEV_CRITICAL, "Assinatura SHA-1/MD5 na cadeia",
            f"Navegadores atuais recusam a cadeia inteira: {where}.")

    # 4. Cadeia incompleta (proxy que serve só o leaf)
    if chain and len(chain) < 2:
        add("chain_incomplete", SEV_WARNING, "Cadeia incompleta",
            "O servidor enviou apenas o certificado do servidor. Alguns "
            "clientes falham ao validar. Conferir `ssl_certificate` no nginx: "
            "deve apontar para o fullchain.pem.")

    # 5. Validade
    days = data.get("days_left")
    if days is not None:
        if days < 0:
            add("expiry", SEV_CRITICAL, "Certificado expirado",
                f"Expirou há {abs(days)} dia(s).")
        elif days < 15:
            add("expiry", SEV_CRITICAL, "Certificado perto de expirar",
                f"Faltam {days} dia(s). Renovação não está automatizada?")
        elif days < 30:
            add("expiry", SEV_WARNING, "Certificado expira em menos de 30 dias",
                f"Faltam {days} dia(s). Conferir o timer do Certbot.")

    # 6. Versões de protocolo
    tls = data.get("tls") or {}
    legacy = [v for v in ("TLSv1.0", "TLSv1.1") if tls.get(v)]
    if legacy:
        add("legacy_tls", SEV_CRITICAL, "Protocolo obsoleto aceito",
            f"Aceita {', '.join(legacy)}. Desabilitar: ssl_protocols TLSv1.2 TLSv1.3.")
    if tls.get("TLSv1.3") is False:
        add("tls13_missing", SEV_WARNING, "TLS 1.3 não negociado",
            "Sem TLS 1.3 o cliente não pode usar grupo híbrido pós-quântico.")

    # 7. Grupo pós-quântico
    kex = data.get("kex") or {}
    if kex.get("accepted"):
        add("hybrid_kex", SEV_OK, "Grupo híbrido pós-quântico aceito",
            f"Negociado: {kex.get('negotiated') or HYBRID_GROUP}.")
    else:
        add("hybrid_kex", SEV_INFO, "Grupo híbrido pós-quântico não negociado",
            f"{HYBRID_GROUP} indisponível. Não há prazo público para isso, mas é "
            f"a defesa contra 'colher agora, descriptografar depois'. Requer "
            f"OpenSSL 3.5+ no terminador e ssl_ecdh_curve incluindo o grupo.")

    # 8. HSTS
    http = data.get("http") or {}
    if http.get("error") and not http.get("headers"):
        add("http", SEV_INFO, "Checagem HTTP não executada",
            http.get("error", ""))
    else:
        hsts = (http.get("headers") or {}).get("strict-transport-security", "")
        m = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
        if not hsts:
            add("hsts", SEV_WARNING, "Sem HSTS",
                "Sem Strict-Transport-Security, o primeiro acesso pode ir por "
                "HTTP. Adicionar max-age=63072000; includeSubDomains.")
        elif m and int(m.group(1)) < 15552000:
            add("hsts", SEV_WARNING, "HSTS com max-age curto",
                f"max-age={m.group(1)}; recomendado >= 15552000 (180 dias).")
        else:
            add("hsts", SEV_OK, "HSTS configurado", hsts)

        redir = http.get("http_redirect") or ""
        if redir.startswith("https://"):
            add("http_redirect", SEV_OK, "HTTP redireciona para HTTPS", redir)
        elif http.get("headers"):
            add("http_redirect", SEV_WARNING, "HTTP não redireciona para HTTPS",
                "Sem redirect, o usuário pode trafegar em texto claro.")

    findings.sort(key=lambda f: -RANK[f["severity"]])
    return findings


def worst_severity(findings):
    if not findings:
        return SEV_OK
    return max(findings, key=lambda f: RANK[f["severity"]])["severity"]


# --------------------------------------------------------------------------
# coleta
# --------------------------------------------------------------------------
def scan(host, port=443, timeout=20, http=True):
    data = {"host": host, "port": port, "openssl": openssl_version(),
            "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}

    try:
        socket.create_connection((host, port), timeout=min(timeout, 10)).close()
    except OSError as exc:
        return {**data, "error": f"não foi possível conectar: {exc}",
                "findings": [], "certs": [], "chain": []}

    chain = fetch_chain(host, port, timeout)
    data["chain"] = chain["chain"]
    if not chain["ok"]:
        return {**data, "error": chain["error"], "findings": [], "certs": []}

    certs = describe_certs(chain["chain"], timeout)
    data["certs"] = certs
    data["days_left"] = days_until(certs[0].get("not_after")) if certs else None

    tls = {}
    for label in ("TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"):
        tls[label] = probe_version(host, port, label, timeout)
    data["tls"] = tls

    accepted, negotiated = probe_group(host, port, HYBRID_GROUP, timeout)
    data["kex"] = {"group": HYBRID_GROUP, "accepted": accepted,
                   "negotiated": negotiated}

    data["http"] = fetch_headers(host, timeout) if http else {"skipped": True}
    data["findings"] = evaluate(data)
    data["severity"] = worst_severity(data["findings"])
    return data


# --------------------------------------------------------------------------
# saída
# --------------------------------------------------------------------------
COLORS = {SEV_CRITICAL: "\033[1;31m", SEV_WARNING: "\033[1;33m",
          SEV_OK: "\033[1;32m", SEV_INFO: "\033[1;36m"}
LABELS = {SEV_CRITICAL: "CRITICO", SEV_WARNING: "AVISO",
          SEV_OK: "OK", SEV_INFO: "INFO"}


def render(data, color=True, verbose=True):
    out = []
    c = COLORS if color else dict.fromkeys(COLORS, "")
    reset = "\033[0m" if color else ""
    head = f"{data['host']}:{data.get('port', 443)}"
    certs = data.get("certs") or []
    chain_len = len(data.get("chain") or [])
    leaf = certs[0] if certs else {}
    leaf_label = leaf.get("curve") or leaf.get("key_type") or "?"
    out.append(f"{head}  cadeia={chain_len}  leaf={leaf_label}"
               f"  openssl={data.get('openssl', '?')}")
    if data.get("error"):
        out.append(f"  {c[SEV_CRITICAL]}ERRO{reset}: {data['error']}")
        return "\n".join(out)
    if verbose:
        for cert in certs:
            label = cert.get("curve") or cert.get("key_type") or "?"
            out.append(f"  [{cert['index']}] {label:<14} {cert.get('subject') or '?'}")
        tls = data.get("tls") or {}
        on = [v for v in ("TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3") if tls.get(v)]
        hibrido = "sim" if (data.get("kex") or {}).get("accepted") else "nao"
        out.append(f"  protocolos aceitos: {', '.join(on) or 'nenhum'}"
                   f" | grupo hibrido: {hibrido}"
                   f" | dias restantes: {data.get('days_left')}")
    for f in data.get("findings", []):
        out.append(f"{c[f['severity']]}[{LABELS[f['severity']]}]{reset} {f['title']}")
        if verbose:
            for line in _wrap(f["detail"], 96):
                out.append(f"        {line}")
    sev = data.get("severity") or worst_severity(data.get("findings", []))
    verdict = {SEV_CRITICAL: "REPROVADO", SEV_WARNING: "APROVADO COM AVISOS",
               SEV_OK: "APROVADO", SEV_INFO: "APROVADO"}[sev]
    out.append(f"resumo: {verdict} ({sev})")
    return "\n".join(out)


def _wrap(text, width):
    words, line, lines = text.split(), "", []
    for w in words:
        if len(line) + len(w) + 1 > width:
            lines.append(line)
            line = w
        else:
            line = f"{line} {w}".strip()
    if line:
        lines.append(line)
    return lines


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="p256scan",
        description="Auditoria passiva de P-256/PQC na borda TLS. "
                    "Não faz exploração, não envia carga, não altera nada.",
    )
    ap.add_argument("hosts", nargs="+", help="host ou hosts a auditar")
    ap.add_argument("--port", type=int, default=443,
                    help="porta TLS (default: 443)")
    ap.add_argument("--timeout", type=int, default=20,
                    help="timeout por operação em segundos (default: 20)")
    ap.add_argument("--json", action="store_true", help="saída em JSON")
    ap.add_argument("--quiet", action="store_true",
                    help="só cabeçalho, títulos e resumo, sem detalhe")
    ap.add_argument("--no-http", action="store_true",
                    help="pula checagens HTTP (HSTS e redirect)")
    ap.add_argument("--no-color", action="store_true",
                    help="sem cor, para log e CI")
    ap.add_argument("--fail-on", choices=["critical", "warning", "never"],
                    default="critical",
                    help="severidade que reprova o comando (default: critical)")
    ap.add_argument("--version", action="version", version=f"p256scan {__version__}")
    args = ap.parse_args(argv)

    if shutil.which("openssl") is None:
        print("erro: openssl não encontrado no PATH", file=sys.stderr)
        return 3

    results, worst = [], RANK[SEV_OK]
    for host in args.hosts:
        data = scan(host, args.port, args.timeout, http=not args.no_http)
        results.append(data)
        worst = max(worst, RANK[data.get("severity") or SEV_OK])
        if data.get("error"):
            worst = max(worst, RANK[SEV_CRITICAL])

    if args.json:
        print(json.dumps(results if len(results) > 1 else results[0],
                         ensure_ascii=False, indent=2))
    else:
        color = sys.stdout.isatty() and not args.no_color
        print("\n\n".join(render(d, color=color, verbose=not args.quiet)
                          for d in results))

    if args.fail_on == "never":
        return 0
    limit = RANK[SEV_CRITICAL] if args.fail_on == "critical" else RANK[SEV_WARNING]
    return 2 if worst >= RANK[SEV_CRITICAL] else (1 if worst >= limit else 0)


if __name__ == "__main__":
    sys.exit(main())
