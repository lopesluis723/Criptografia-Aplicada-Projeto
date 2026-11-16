# SIREN — Secure Incident Reporting Exchange Network

Plataforma de partilha de relatórios de incidentes de segurança entre uma federação de
operadores de rede (ISPs, redes de campus, redes empresariais ligadas a um IXP) que protege
os operadores que reportam: **confidencialidade** face à infraestrutura e a membros revogados,
**anonimato** de quem reporta e de quem corrobora, **autenticidade**, **integridade**,
**selos temporais confiáveis**, **responsabilização** em caso de disputa e **não-ligabilidade**
por relatório.

Trabalho prático de Criptografia Aplicada (Universidade do Minho, 2026/27).
O relatório está em [`relatorio/relatorio.pdf`](relatorio/relatorio.pdf) e o guião de preparação
para a discussão em [`docs/guiao_discussao.md`](docs/guiao_discussao.md).

---

## 1. Arquitetura

```
                       (anónimo: sem certificado cliente)
  ┌─────────┐ onion ┌──────┐ onion ┌──────┐  envelope cifrado  ┌──────────┐  H(entrada) ┌─────┐
  │ Membro  │──────▶│ Mix1 │──────▶│ Mix2 │───────────────────▶│  Broker  │────────────▶│ TSA │
  │(cliente)│  TLS  └──────┘  TLS  └──────┘        TLS         │ (log     │◀────────────│     │
  └────┬────┘                         │                        │  append- │ token ligado└─────┘
       │  mTLS: descarrega TUDO       │ disputas (cifradas     │  only)   │
       │◀─────────────────────────────┼────────────────────────┤          │
       │                              ▼  para o Árbitro)       └────▲─────┘
       │  mTLS: tokens cegos     ┌─────────┐   resolução cifrada    │
       └────────────────────────▶│Coorde-  │   para os membros      │
          inscrição (código)     │ nador   │──── roster assinado ───┤
                                 └─────────┘   ┌─────────┐          │
                                               │ Árbitro │──────────┘
                                               └─────────┘
```

| Componente | Função | O que vê (honesto-mas-curioso) |
|---|---|---|
| **Coordenador (FC)** | inscrição (código de convite + prova de posse), revogação, *roster* assinado por época, tokens de admissão cegos (RFC 9474) | quem são os membros e as suas chaves públicas; nunca conteúdos; não liga tokens a submissões |
| **Broker** | registo *append-only* com carimbo TSA em cada entrada; *store-and-forward* | criptogramas de tamanho fixo, nº da época, token cego; a origem é sempre o Mix2 |
| **TSA** | tokens temporais encadeados (Haber–Stornetta) + *beacons* periódicos | apenas hashes |
| **Mix1 / Mix2** | canal anónimo de submissão (camadas onion, *pool* com atrasos aleatórios, baralhamento, pacotes de tamanho fixo, cache anti-replay, tráfego de cobertura) | Mix1: endereço de rede do remetente, conteúdo opaco; Mix2: destino, não o remetente |
| **Árbitro** | disputas: abre a identidade do autor de um relatório disputado e publica prova verificável | só relatórios disputados (precisa da chave de conteúdo dada por um membro) |
| **Membro** | publica, corrobora, disputa; verifica sozinho cada entrada do registo | tudo o que é dirigido à federação na época em que é membro ativo |

### Mecanismos por requisito

| Requisito | Mecanismo |
|---|---|
| Confidencialidade | cifra híbrida multi-destinatário (X25519 + HKDF-SHA256 + AES-256-GCM) para os membros ativos da época, com **compromisso de chave**; TLS 1.3 em todos os canais |
| Anonimato | **assinatura em anel ligável por âmbito** (SLRS, tipo LSAG) sobre todo o *roster*; submissão pela rede de mistura; tokens cegos |
| Autenticidade | anel = *roster* assinado da época; prova de posse da chave na inscrição; tokens de admissão por época |
| Integridade | AEAD + assinatura sobre (tipo, época, anel, *beacon*, compromisso de chave, conteúdo) + registo encadeado e carimbado |
| Carimbo temporal | TSA com cadeia de hashes; *beacon* TSA dentro de cada mensagem (limite inferior) + token do broker (limite superior); deduplicação por `report_id`, etiqueta, token e envelope |
| Responsabilização | **escrow ElGamal verificável** da chave do autor, provado *dentro* da assinatura em anel; abertura com prova DLEQ; registo de inscrição assinado pelo próprio membro |
| Não-ligabilidade | relatórios totalmente não-ligáveis; corroborações/disputas ligáveis **apenas dentro do mesmo relatório** (etiqueta `x·H(âmbito)`); revogação sem quebrar o anonimato passado |
| Metadados de rede | cascata de 2 mixes, tamanhos uniformes, *batching*, cobertura; *download* uniforme (todos descarregam tudo) |

---

## 2. Instalação

Requisitos: Python ≥ 3.10 e as bibliotecas `cryptography` e `PyNaCl` (libsodium).

```bash
python3 -m venv ~/.venvs/siren
```
```bash
~/.venvs/siren/bin/pip install -r requirements.txt
```

(É aconselhável criar o ambiente virtual **fora** desta pasta, porque está numa pasta
sincronizada na cloud.) Nos exemplos seguintes, `python` é o Python desse ambiente
(`source ~/.venvs/siren/bin/activate`).

---

## 3. Como verificar que tudo funciona e que a informação vai para onde deve

Há quatro formas complementares, da mais automática à mais visual.

### 3.1 Auditoria de segurança completa (recomendado)

```bash
python -m siren audit
```

Cria uma federação **nova** numa pasta temporária (portas aleatórias), arranca os 6 serviços
como processos separados, inscreve 6 operadores e executa um cenário completo: relatórios,
corroborações, um membro offline, um relatório falso, uma disputa, uma revogação e mais de
20 ataques (falsificação por externos, *framing*, anel reduzido, alteração de conteúdo,
*partitioning* com chaves não comprometidas, *replay* de envelopes, pacotes onion, tokens e
mensagens antigas, adulteração/reordenação do registo, membro revogado a ler/publicar…).
Depois verifica **40 condições, agrupadas pelos 9 grupos de requisitos**, cada uma com
evidência concreta (códigos HTTP devolvidos pelos serviços, motivo de rejeição calculado por
cada membro, resultado do *leak scan*, captura de rede). Termina com:

```
ALL REQUIREMENTS SATISFIED: 40/40 checks passed in ~30 s
```

e gera `audit_report.html` (relatório legível) e `audit_results.json`. O código de saída é
diferente de 0 se alguma verificação falhar.

Entre as verificações de "a informação passa por onde deve":

* **CONF-3 – escuta passiva na rede:** um proxy TCP captura os bytes reais entre um membro e o
  broker e entre um membro e o Mix1; o teste confirma que só há registos TLS 1.3 e que nenhum
  conteúdo, JSON ou certificado de membro aparece em claro.
* **CONF-4 – servidores curiosos:** lê **tudo** o que cada servidor guardou ou registou (estado,
  logs, registo do broker, cadeia TSA, ficheiros dos mixes, saída dos processos) e procura os
  `report_id`, prefixos e comentários em claro. Inclui controlos positivos para provar que o
  scanner deteta o que lá está legitimamente.
* **ANON-4 / ANON-5:** nenhuma entrada anónima do broker contém identificadores, chaves ou
  impressões digitais de certificados de membros; os valores cegos vistos pelo Coordenador não
  têm nada em comum com os tokens gastos no broker.
* **NET-1 / NET-2 / NET-3:** todas as submissões chegam ao broker vindas do Mix2; relatórios,
  corroborações, disputas e pacotes de cobertura têm exatamente o mesmo tamanho; os mixes agrupam
  e baralham os pacotes.

### 3.2 Consola de monitorização (visual e interativa)

```bash
python -m siren console --fresh
```

Abre `http://127.0.0.1:8440` com cinco separadores:

* **Fluxos:** topologia com cada mensagem animada à medida que é observada; tabela com o que
  *cada componente viu* (origem do seu ponto de vista, canal, tamanho, identidade conhecida,
  conteúdo visível). Ao clicar numa observação, mostra o **caminho completo** dessa mensagem
  (membro → Mix1 → Mix2 → broker → TSA), correlacionado por *digest*.
* **Membros:** perspetiva de cada membro (o seu *feed* decifrado, contagem de corroborações,
  disputas e resoluções, e tudo o que rejeitou e porquê); publicar, corroborar, disputar, pôr
  offline, enviar tráfego de cobertura, revogar; botões de **ataque** (auto-corroboração,
  corroboração dupla); e um **cenário guiado** de 9 passos.
* **Quem vê o quê:** para um relatório, uma tabela com o que cada parte *realmente tem*
  (construída a partir dos dados guardados por cada servidor, incluindo o JSON exato que o
  broker armazenou e o token da TSA).
* **Registo do broker:** o registo tal como o broker o guarda.
* **Auditoria:** corre a auditoria completa (numa federação temporária separada) e o **leak scan
  da federação ativa**.

> A consola tem uma "visão de deus" (sabe que membro de demonstração enviou o quê) que nenhuma
> parte real tem. Serve apenas para testes e demonstração e só escuta em 127.0.0.1.

Para parar a consola, use Ctrl+C: os 6 serviços param com ela. Se a consola for terminada à força
(janela fechada, `kill`), os serviços detetam que o processo pai desapareceu e terminam sozinhos
em cerca de 1 s. Ao arrancar, qualquer serviço SIREN que tenha ficado de uma execução anterior é
parado automaticamente. Se uma das portas 8440–8446 estiver ocupada por *outro* programa, a
consola mostra qual é. Para parar à mão os serviços lançados com `up`:

```bash
python -m siren down
```

### 3.3 Testes automáticos

```bash
python -m pytest -q tests
```

* `tests/test_crypto.py` – primitivas (grupo, anel ligável com escrow, Schnorr, DLEQ, cifra
  multi-destinatário, ECIES, RSA cego, cadeia TSA), casos positivos e negativos;
* `tests/test_protocol.py` – esquema JSON do enunciado, tamanhos de *padding*, e o pipeline de
  verificação dos membros em memória (corroboração dupla, auto-corroboração, *framing*, *beacon*
  antigo/forjado, adulteração e lacunas no registo, verificação de resoluções);
* `tests/test_system.py` – executa a auditoria completa contra os serviços reais.

### 3.4 Desempenho

```bash
python -m siren.bench --sizes 5,10,25,50,100,200
```

---

## 4. Utilização pela linha de comandos

```bash
python -m siren setup                 # PKI, chaves dos serviços e trust bundle em ./data
```
```bash
python -m siren up                    # arranca os 6 serviços em segundo plano
```
```bash
python -m siren admin invite isp-a --name "ISP A" --asn 64500     # devolve o código de convite
```
```bash
SIREN_PASSPHRASE=segredo python -m siren member isp-a enroll --name "ISP A" --asn 64500 --code <código>
```
```bash
SIREN_PASSPHRASE=segredo python -m siren member isp-a report --type ddos --prefix 203.0.113.0/24 --asn-src 64510 --port 53 --proto udp --severity high --mitigation rate_limiting
```
```bash
SIREN_PASSPHRASE=segredo python -m siren member isp-a reports
```
```bash
python -m siren down
```

Outros comandos: `member <id> corroborate <report_id>`, `member <id> dispute <report_id> --reason …`,
`member <id> rejected`, `member <id> report --file relatorio.json`, `admin revoke <id>`, `status`.

---

## 5. Estrutura do código

```
siren/
  crypto/      ec.py          subgrupo de ordem prima de edwards25519 (libsodium)
               ringsig.py     SLRS: assinatura em anel ligável por âmbito + escrow verificável
               zkp.py         Schnorr (prova de posse) e Chaum-Pedersen (DLEQ)
               hybrid.py      cifra multi-destinatário com compromisso de chave; ECIES
               blindrsa.py    RSA cego RFC 9474 (RSABSSA-SHA384-PSS-Randomized)
               timestamp.py   tokens temporais encadeados e beacons
               pki.py         CA X.509, certificados TLS, contextos TLS 1.3
               keystore.py    cofre de chaves (scrypt + AES-GCM)
  protocol/    messages.py    esquema JSON do relatório, âmbitos, padding, envelopes
               roster.py      rosters por época assinados e encadeados
               records.py     registos de inscrição (assinados pelo membro e pelo FC)
               verify.py      pipeline de verificação de cada membro
  services/    coordinator.py broker.py tsa.py arbiter.py mix.py
  client/      member.py (cliente), admin.py
  net/         http.py (HTTPS JSON), onion.py (camadas dos mixes), trace.py (observações)
  audit/       checks.py (cenário + 40 verificações), attacks.py, leakscan.py, wiretap.py
  console/     server.py + static/ (consola web)
tests/         testes unitários, de protocolo e de sistema
relatorio/     relatório (fonte HTML + PDF)
docs/          guião de preparação para a discussão
```

Todas as chaves privadas ficam apenas no diretório da parte que as possui (`data/<serviço>/`,
`data/members/<id>/`); as dos membros estão cifradas com scrypt + AES-GCM.

## 6. Limitações conhecidas

* Protótipo académico: os serviços correm todos em `127.0.0.1`, o *setup* gera todas as chaves
  num único sítio e a CA raiz não está offline.
* A rede de mistura é uma cascata simples de 2 nós; numa implantação real deveria ser operada
  por entidades independentes, ter mais tráfego de cobertura, ou ser substituída/complementada
  por Tor ou Nym.
* As assinaturas em anel crescem linearmente com o número de membros (≈ 94 bytes e ≈ 7 ms por
  membro); adequado a federações de dezenas a poucas centenas de operadores.
