#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Testes do p256scan.

Os testes de parsing usam fixtures reais, capturadas com `openssl x509 -text`:
  - ca_p256.txt  -> CA gerada localmente com chave ECDSA P-256
  - ca_p384.txt  -> CA real do Let's Encrypt (YE2), secp384r1
  - leaf_*.txt   -> certificados de servidor reais

Nada aqui depende de rede, então o CI roda em qualquer runner.
Para o teste de integração (sobe um `openssl s_server` local):
    P256SCAN_INTEGRATION=1 python3 -m unittest discover -s tests
"""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import p256scan  # noqa: E402

FIX = Path(__file__).parent / "fixtures"


def fixture(name):
    return (FIX / name).read_text()


def cert(index, role, curve="", key_type="", key_bits=None, sig_alg="",
         subject="", issuer="", not_after=None):
    return {
        "index": index, "role": role, "curve": curve, "key_type": key_type,
        "key_bits": key_bits, "sig_alg": sig_alg, "subject": subject,
        "issuer": issuer, "not_after": not_after,
        "is_p256": curve in p256scan.P256_ALIASES,
    }


class ParseCertTest(unittest.TestCase):
    def test_ca_p256_e_reconhecida_como_p256(self):
        info = p256scan.parse_x509_text(fixture("ca_p256.txt"))
        self.assertEqual(info["curve"], "prime256v1")
        self.assertIn("CA Interna P-256", info["subject"])
        self.assertIsNotNone(info["not_after"])

    def test_ca_p384_do_lets_encrypt_nao_e_p256(self):
        info = p256scan.parse_x509_text(fixture("ca_p384.txt"))
        self.assertEqual(info["curve"], "secp384r1")
        self.assertNotIn(info["curve"], p256scan.P256_ALIASES)
        self.assertIn("YE2", info["subject"])

    def test_leaf_lets_encrypt(self):
        info = p256scan.parse_x509_text(fixture("leaf_letsencrypt.txt"))
        self.assertEqual(info["curve"], "prime256v1")
        self.assertIn("ecdsa-with-SHA", info["sig_alg"])

    def test_curva_nist_em_openssl_antigo(self):
        texto = fixture("leaf_p256.txt").replace(
            "ASN1 OID: prime256v1", "NIST CURVE: P-256")
        self.assertEqual(p256scan.parse_x509_text(texto)["curve"], "P-256")

    def test_texto_vazio_nao_quebra(self):
        self.assertEqual(p256scan.parse_x509_text("")["curve"], "")


class DiasRestantesTest(unittest.TestCase):
    def test_certificado_vencido_da_numero_negativo(self):
        self.assertLess(p256scan.days_until("Jan  1 00:00:00 2000 GMT"), 0)

    def test_certificado_longe_no_futuro(self):
        self.assertGreater(p256scan.days_until("Jan  1 00:00:00 2099 GMT"), 1000)

    def test_data_invalida_devolve_none(self):
        self.assertIsNone(p256scan.days_until("não é data"))


class AvaliacaoTest(unittest.TestCase):
    """`evaluate` é pura: entra dicionário, sai lista de achados."""

    def codes(self, findings):
        return {f["code"]: f["severity"] for f in findings}

    def test_ca_p256_vira_critico(self):
        data = {
            "chain": ["a", "b"],
            "certs": [
                cert(0, "leaf", curve="prime256v1", subject="CN=site"),
                cert(1, "ca", curve="prime256v1", subject="CA Interna P-256"),
            ],
            "days_left": 200,
            "tls": {"TLSv1.2": True, "TLSv1.3": True},
            "kex": {"accepted": True, "negotiated": "X25519MLKEM768"},
            "http": {"headers": {"strict-transport-security": "max-age=63072000"},
                     "http_redirect": "https://site/"},
        }
        achados = self.codes(p256scan.evaluate(data))
        self.assertEqual(achados["ca_p256"], p256scan.SEV_CRITICAL)
        self.assertEqual(p256scan.worst_severity(p256scan.evaluate(data)),
                         p256scan.SEV_CRITICAL)

    def test_ca_p384_passa(self):
        data = {
            "chain": ["a", "b"],
            "certs": [
                cert(0, "leaf", curve="secp384r1", subject="CN=site"),
                cert(1, "ca", curve="secp384r1", subject="CN=YE2"),
            ],
            "days_left": 60,
            "tls": {"TLSv1.2": True, "TLSv1.3": True},
            "kex": {"accepted": True, "negotiated": "X25519MLKEM768"},
            "http": {"headers": {"strict-transport-security": "max-age=63072000"},
                     "http_redirect": "https://site/"},
        }
        achados = p256scan.evaluate(data)
        mapa = self.codes(achados)
        self.assertEqual(mapa["ca_p256"], p256scan.SEV_OK)
        self.assertEqual(mapa["leaf_curve"], p256scan.SEV_OK)
        self.assertEqual(p256scan.worst_severity(achados), p256scan.SEV_OK)

    def test_tls10_e_tls11_reprovam(self):
        data = {"chain": ["a"], "certs": [cert(0, "leaf", curve="secp384r1")],
                "tls": {"TLSv1.0": True, "TLSv1.1": True, "TLSv1.2": True},
                "kex": {}, "http": {}}
        self.assertEqual(self.codes(p256scan.evaluate(data))["legacy_tls"],
                         p256scan.SEV_CRITICAL)

    def test_sha1_na_ca_intermediaria_reprova(self):
        data = {"chain": ["a", "b"], "certs": [
                    cert(0, "leaf", curve="secp384r1", sig_alg="sha256WithRSAEncryption"),
                    cert(1, "ca", curve="secp384r1", sig_alg="sha1WithRSAEncryption")],
                "tls": {"TLSv1.2": True, "TLSv1.3": True}, "kex": {}, "http": {}}
        self.assertEqual(self.codes(p256scan.evaluate(data))["sig_alg"],
                         p256scan.SEV_CRITICAL)

    def test_cadeia_incompleta_avisa(self):
        data = {"chain": ["a"], "certs": [cert(0, "leaf", curve="secp384r1")],
                "tls": {"TLSv1.2": True, "TLSv1.3": True}, "kex": {}, "http": {}}
        self.assertEqual(self.codes(p256scan.evaluate(data))["chain_incomplete"],
                         p256scan.SEV_WARNING)

    def test_certificado_vencido_reprova(self):
        data = {"chain": ["a", "b"], "certs": [
                    cert(0, "leaf", curve="secp384r1"),
                    cert(1, "ca", curve="secp384r1")],
                "days_left": -3, "tls": {"TLSv1.2": True, "TLSv1.3": True},
                "kex": {}, "http": {}}
        self.assertEqual(self.codes(p256scan.evaluate(data))["expiry"],
                         p256scan.SEV_CRITICAL)

    def test_hsts_curto_avisa(self):
        data = {"chain": ["a", "b"], "certs": [
                    cert(0, "leaf", curve="secp384r1"),
                    cert(1, "ca", curve="secp384r1")],
                "tls": {"TLSv1.2": True, "TLSv1.3": True}, "kex": {},
                "http": {"headers": {"strict-transport-security": "max-age=300"}}}
        self.assertEqual(self.codes(p256scan.evaluate(data))["hsts"],
                         p256scan.SEV_WARNING)

    def test_sem_tls13_avisa(self):
        data = {"chain": ["a", "b"], "certs": [
                    cert(0, "leaf", curve="secp384r1"),
                    cert(1, "ca", curve="secp384r1")],
                "tls": {"TLSv1.2": True, "TLSv1.3": False}, "kex": {}, "http": {}}
        mapa = self.codes(p256scan.evaluate(data))
        self.assertEqual(mapa["tls13_missing"], p256scan.SEV_WARNING)
        self.assertEqual(mapa["hybrid_kex"], p256scan.SEV_INFO)


class SaidaTest(unittest.TestCase):
    def dados(self, certs, severity):
        return {"host": "exemplo.com", "port": 443, "openssl": "OpenSSL 3.5.7",
                "chain": ["a", "b"], "certs": certs, "days_left": 100,
                "tls": {"TLSv1.2": True, "TLSv1.3": True},
                "kex": {"accepted": True, "negotiated": "X25519MLKEM768"},
                "http": {"headers": {}, "http_redirect": ""},
                "findings": [{"code": "x", "severity": severity,
                              "title": "teste", "detail": "linha qualquer"}],
                "severity": severity}

    def test_render_sem_cor_nao_tem_escape(self):
        texto = p256scan.render(
            self.dados([cert(0, "leaf", curve="secp384r1", subject="CN=exemplo.com")],
                       p256scan.SEV_WARNING), color=False)
        self.assertNotIn("\033[", texto)
        self.assertIn("exemplo.com", texto)

    def test_render_quebra_linhas_longas(self):
        longa = "palavra " * 60
        texto = p256scan.render(
            {"host": "h", "port": 443, "chain": [], "certs": [], "days_left": None,
             "findings": [{"code": "x", "severity": p256scan.SEV_INFO,
                           "title": "t", "detail": longa}],
             "severity": p256scan.SEV_INFO,
             "http": {"headers": {}, "x": 1}})
        self.assertLess(max(len(ln) for ln in texto.splitlines()), 120)

    def test_json_serializavel(self):
        dados = self.dados([cert(0, "leaf", curve="secp384r1")], p256scan.SEV_OK)
        self.assertIn("exemplo.com", json.dumps(dados))


class CodigoDeSaidaTest(unittest.TestCase):
    """`main` é testada trocando `scan` por dados prontos, sem rede."""

    def run_main(self, dados, *args):
        original = p256scan.scan
        p256scan.scan = lambda host, port, timeout, http: dict(dados, host=host)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = p256scan.main(["exemplo.com", "--no-color"] + list(args))
            return rc, buf.getvalue()
        finally:
            p256scan.scan = original

    def test_critico_sai_com_2(self):
        dados = {"chain": ["a", "b"], "certs": [
                    cert(0, "leaf", curve="prime256v1"),
                    cert(1, "ca", curve="prime256v1", subject="CA P-256")],
                 "days_left": 90, "tls": {"TLSv1.2": True, "TLSv1.3": True},
                 "kex": {"accepted": True}, "http": {}}
        dados["findings"] = p256scan.evaluate(dados)
        dados["severity"] = p256scan.worst_severity(dados["findings"])
        rc, out = self.run_main(dados)
        self.assertEqual(rc, 2)
        self.assertIn("REPROVADO", out)

    def test_aviso_sai_com_1_em_fail_on_warning(self):
        dados = {"chain": ["a", "b"], "certs": [
                    cert(0, "leaf", curve="prime256v1"),
                    cert(1, "ca", curve="secp384r1")],
                 "days_left": 90, "tls": {"TLSv1.2": True, "TLSv1.3": True},
                 "kex": {"accepted": True},
                 "http": {"headers": {"strict-transport-security": "max-age=63072000"},
                          "http_redirect": "https://exemplo.com/"}}
        dados["findings"] = p256scan.evaluate(dados)
        dados["severity"] = p256scan.worst_severity(dados["findings"])
        rc_aviso, _ = self.run_main(dados, "--fail-on", "warning")
        rc_padrao, _ = self.run_main(dados)
        self.assertEqual(rc_aviso, 1)
        self.assertEqual(rc_padrao, 0)

    def test_fail_on_never_sempre_zero(self):
        dados = {"chain": [], "certs": [], "days_left": None, "tls": {}, "kex": {},
                 "http": {}, "error": "falhou",
                 "findings": [{"code": "x", "severity": p256scan.SEV_CRITICAL,
                               "title": "t", "detail": "d"}],
                 "severity": p256scan.SEV_CRITICAL}
        rc, out = self.run_main(dados, "--fail-on", "never")
        self.assertEqual(rc, 0)
        self.assertIn("ERRO", out)


@unittest.skipUnless(os.environ.get("P256SCAN_INTEGRATION"),
                     "defina P256SCAN_INTEGRATION=1 para testar contra s_server")
class IntegracaoTest(unittest.TestCase):
    def test_ca_p256_local_reprova(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl ausente")
        tmp = tempfile.mkdtemp()
        p = Path(tmp)
        cmds = [
            "openssl ecparam -name prime256v1 -genkey -noout -out ca.key",
            ("openssl req -x509 -new -key ca.key -sha256 -days 3650 -out ca.pem "
             '-subj "/CN=CA Interna P-256" '
             '-addext "basicConstraints=critical,CA:TRUE"'),
            "openssl ecparam -name prime256v1 -genkey -noout -out leaf.key",
            'openssl req -new -key leaf.key -out leaf.csr -subj "/CN=localhost"',
            ("openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key "
             "-CAcreateserial -days 365 -sha256 -out leaf.pem"),
        ]
        for c in cmds:
            subprocess.run(c, shell=True, cwd=tmp, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        srv = subprocess.Popen(
            ["openssl", "s_server", "-accept", "8461", "-cert", str(p / "leaf.pem"),
             "-key", str(p / "leaf.key"), "-cert_chain", str(p / "ca.pem"), "-quiet"],
            cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            import time
            time.sleep(2)
            dados = p256scan.scan("127.0.0.1", 8461, timeout=10, http=False)
            achados = {f["code"]: f["severity"] for f in dados["findings"]}
            self.assertEqual(achados["ca_p256"], p256scan.SEV_CRITICAL)
            self.assertEqual(dados["severity"], p256scan.SEV_CRITICAL)
        finally:
            srv.terminate()


if __name__ == "__main__":
    unittest.main(verbosity=2)
