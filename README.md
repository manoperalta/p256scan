# p256scan

[![testes](https://github.com/manoperalta/p256scan/actions/workflows/tests.yml/badge.svg)](https://github.com/manoperalta/p256scan/actions/workflows/tests.yml)

Um script Python que verifica se o servidor web de um domínio está exposto ao
prazo de 15 de março de 2027, quando o Chrome deixa de confiar em certificados
assinados por chaves ECDSA P-256 (secp256r1).

Roda direto no servidor, sem instalar nada: só biblioteca padrão do Python e o
`openssl` que já vem na máquina.

```bash
python3 p256scan.py seu-dominio.com.br
```

## O que realmente vence em 2027

Quase todo mundo que leu sobre o assunto entendeu errado, então vale separar as
três chaves que existem numa conexão HTTPS.

| Chave | Onde fica | Tem prazo? |
|---|---|---|
| CA raiz / intermediária | no certificado que assina a sua cadeia | **sim, 2027-03-15** |
| Certificado do seu servidor (leaf) | no seu servidor | não |
| Troca de chaves (ECDHE, híbrido) | negociada por conexão | não |

O que derruba um site em 15/03/2027 é a chave da **autoridade certificadora** que
assinou a cadeia. Se a sua CA usa P-256, a cadeia inteira passa a ser rejeitada
e o navegador mostra aviso de página inteira — não importa a curva do seu
certificado. Trocar só o certificado do servidor não resolve nada: a assinatura
continua vindo da mesma chave.

O certificado do seu servidor em P-256 não tem prazo fatal, mas é o default do
Certbot desde a versão 2.0 e é justamente o que o Google recomenda abandonar.

## O que o script checa

Tudo passivo: só abre uma conexão TLS, lê o que o servidor já entrega e lê um
cabeçalho HTTP. Nada de requisição em massa, nada de teste de intrusão.

- **Cadeia**: quantos certificados o servidor envia e qual a curva de cada um.
  CA em P-256 é crítico; leaf em P-256 é aviso.
- **Obsoleto**: SHA-1 ou MD5 em qualquer elo, certificado expirado, cadeia
  incompleta, TLS 1.0 ou 1.1 aceito.
- **Prontidão pós-quântica**: se o servidor negocia o grupo híbrido
  `X25519MLKEM768`. Também detecta o caso de TLS 1.3 ausente, que impede o grupo
  híbrido de existir.
- **Higiene**: HSTS com `max-age` decente e se o HTTP redireciona para HTTPS.

## Saída

Saída real, sem edição, contra um site que usa Let's Encrypt:

```
$ python3 p256scan.py safestack.com.br --no-color
safestack.com.br:443  cadeia=4  leaf=prime256v1  openssl=OpenSSL 3.5.7
  [0] prime256v1     CN=safestack.com.br
  [1] secp384r1      C=US, O=Let's Encrypt, CN=YE2
  [2] secp384r1      C=US, O=ISRG, CN=Root YE
  [3] secp384r1      C=US, O=Internet Security Research Group, CN=ISRG Root X2
  protocolos aceitos: TLSv1.2, TLSv1.3 | grupo hibrido: sim | dias restantes: 43
[AVISO] Certificado do servidor em P-256
        Não há prazo do Chrome para a chave do leaf, mas é o default do Certbot desde a 2.0 e o Google
        recomenda sair de P-256. Reemitir com --elliptic-curve secp384r1 ou --key-type rsa
        --rsa-key-size 3072.
[AVISO] Sem HSTS
        Sem Strict-Transport-Security, o primeiro acesso pode ir por HTTP. Adicionar max-age=63072000;
        includeSubDomains.
[OK] Nenhuma CA P-256 na cadeia
        O prazo de 15/03/2027 não atinge este host pela via da cadeia.
[OK] Grupo híbrido pós-quântico aceito
        Negociado: X25519MLKEM768.
[OK] HTTP redireciona para HTTPS
        https://safestack.com.br/
```

Aqui o site está fora do risco da cadeia (CA em P-384) mas ainda com folha P-256 —
aviso, não reprovação. O código de saída é 0, porque o `--fail-on` padrão só
reprova em achado crítico.

O caso que reprova é a CA em P-256. Saída real contra um `openssl s_server`
local com uma CA gerada em `prime256v1`:

```
$ python3 p256scan.py 127.0.0.1 --port 8461 --no-color --no-http
127.0.0.1:8461  cadeia=2  leaf=prime256v1  openssl=OpenSSL 3.5.7
  [0] prime256v1     CN=localhost
  [1] prime256v1     C=BR, O=Teste Interno, CN=CA Interna P-256
  protocolos aceitos: TLSv1.2, TLSv1.3 | grupo hibrido: sim | dias restantes: 364
[CRITICO] CA com chave ECDSA P-256 na cadeia
        Certificado(s) de CA em prime256v1/secp256r1: C=BR, O=Teste Interno, CN=CA Interna P-256. A
        partir de 2027-03-15 o Chrome deixa de confiar nessa chave e o site passa a exibir aviso de
        página inteira. Ação: trocar de CA (não adianta reemitir com a mesma AC).
[AVISO] Certificado do servidor em P-256
        ...
resumo: REPROVADO (critical)
$ echo $?
2
```

Esse cenário vira teste automatizado (`P256SCAN_INTEGRATION=1`): o próprio teste
gera a CA P-256, sobe o servidor e exige que o scan reprove.

## Rodando no servidor (Ubuntu)

```bash
sudo apt-get update && sudo apt-get install -y git openssl python3
git clone https://github.com/manoperalta/p256scan.git
cd p256scan
python3 p256scan.py seu-dominio.com.br
```

Sem `pip install`: só o `openssl` do sistema e a biblioteca padrão do Python.
Para usar como checagem automática, `--fail-on warning` devolve código 1 quando
houver qualquer aviso e `--fail-on critical` (padrão) só quando o prazo de
15/03/2027 estiver armado na cadeia:

```bash
0 6 * * 1 cd /opt/p256scan && python3 p256scan.py seu-dominio.com.br \
  --quiet --no-color --fail-on warning >> /var/log/p256scan.log 2>&1
```

O grupo híbrido pós-quântico só aparece como negociado com OpenSSL 3.5 ou mais
novo. Em OpenSSL 3.0 (o que vem no Ubuntu 24.04) o próprio cliente não fala
ML-KEM, e o item sai como não negociado.

## Uso

```
python3 p256scan.py DOMÍNIO [DOMÍNIO...] [opções]

  --port N            porta (padrão 443)
  --json              saída em JSON, para dashboard ou log
  --fail-on NÍVEL     critical (padrão), warning ou never
  --no-http           não checa cabeçalhos HTTP e redirect
  --no-color          sem cor, para log ou CI
  --timeout N         timeout por operação, em segundos (padrão 20)
  --quiet             só cabeçalho, títulos dos achados e resumo
```

### Códigos de saída

| Código | Significado |
|---|---|
| 0 | nenhum achado acima do limite do `--fail-on` |
| 1 | achado de nível aviso |
| 2 | achado crítico |
| 3 | erro de rede (DNS, timeout, conexão recusada) |

Serve para cron e CI sem parsear texto:

```bash
python3 p256scan.py seu-dominio.com.br --fail-on warning --no-color || \
  echo "postura TLS piorou" | mail -s "alerta TLS" ops@exemplo.com
```

## Requisitos

- Python 3.10 ou mais novo (testado de 3.10 a 3.13, sem dependências externas).
- `openssl` no PATH. Funciona com o 1.1.1 em diante; a detecção do grupo híbrido
  só devolve resultado positivo a partir do 3.5, porque versões anteriores não
  conhecem o `X25519MLKEM768`.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

23 testes: parsing de certificados reais (fixtures capturadas com `openssl x509
-text`), cálculo de validade, cada regra de avaliação e os códigos de saída.

O teste de integração sobe um `openssl s_server` local com uma CA P-256 gerada na
hora e confere que o scan reprova a cadeia — é a prova de que a regra crítica
funciona de ponta a ponta, sem mock:

```bash
P256SCAN_INTEGRATION=1 python3 -m unittest discover -s tests -v
```

## O que o script não faz

- Não faz scan de portas nem de rede. Um host por vez, na 443 que você mandar.
- Não testa autenticação, formulários, injeção de nada. Não é scanner de
  vulnerabilidade.
- Não valida a cadeia contra uma lista de CAs confiáveis: ele lê a cadeia que o
  servidor envia. Um servidor que envia cadeia errada aparece como cadeia errada,
  mas quem confirma confiança final é o navegador.
- Não substitui o [SSL Labs](https://www.ssllabs.com/ssltest/). O objetivo aqui é
  outro: responder uma pergunta específica de calendário, no servidor, em um
  comando, com código de saída para automação.

## Contexto

O prazo vem do Chrome, que anunciou a remoção da confiança em certificados de CA
com chave ECDSA P-256 a partir de 15/03/2027. A NSA publicou o mesmo sentido de
migração para algoritmos pós-quânticos no CNSA 2.0. O Let's Encrypt já emite a
partir de CAs P-384 (Root YE, YE1/YE2) e RSA 4096, então quem usa Let's Encrypt
está fora do risco da cadeia — mas provavelmente ainda com leaf P-256.

Referências que valem a leitura: [NIST SP 800-52r2](https://csrc.nist.gov/pubs/sp/800/52/r2/final),
[RFC 9325](https://www.rfc-editor.org/rfc/rfc9325.html),
[OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/).

## Licença

MIT. Veja [LICENSE](LICENSE).
