# Contexto do projeto (para colegas e para o Claude de cada um)

Este ficheiro tem **tudo o que é preciso saber para continuar o trabalho**: o enunciado, o que o professor disse, as decisões do grupo, o desenho criptográfico, o estado do código e o que falta.
Para continuar com o Claude, basta enviar-lhe este ficheiro, o zip do repositório e o PDF do enunciado.

Última atualização: 22 dez 2026. Toda a lógica está feita e cada entidade já corre num programa separado (XML-RPC), com comandos no terminal. 113 testes a passar. O `ataques.py` mostra 22 ataques travados. Faltam os prints e o relatório.

---

## 1. O enunciado (resumo)

Projeto de grupo de **Criptografia Aplicada** (Mestrado em Redes de Computadores, UMinho, 2026/27).

Uma plataforma para operadores de rede (ISPs, universidades, empresas) partilharem **relatórios de incidentes** (DDoS, scanning, botnets, prefix hijacking) **de forma anónima**.

- **Entrega:** 8 jan 2027 (código e relatório de até 10 páginas, no Blackboard). O grupo quer entregar a 7 jan.
- **Discussão:** 12 jan 2027, com 20 minutos. **Todos têm de estar presentes, senão é NA.**
- **Requisitos:** confidencialidade, anonimato, autenticidade, integridade, timestamping de confiança, accountability e unlinkability.
  - Na accountability, numa disputa o Arbiter revela o autor e este não pode negar.
  - Na unlinkability, o nível é à escolha, mas tem de ser justificado.
- **Para cada requisito**, o relatório tem de justificar o mecanismo **e** compará-lo com pelo menos uma alternativa.
- **Formato JSON do relatório (fixo):**
  - `report_id` (UUID v4)
  - `incident_type`
  - `indicators` (`source_prefixes`, `source_asns`, `destination_ports`, `protocols`)
  - `observation_period` (`start`/`end` em UTC)
  - `severity`
  - `recommended_mitigation`
- **Ameaças:** os servidores são *honest-but-curious* e os membros podem ser maliciosos.
- **Corroborações anónimas:** cada membro só corrobora uma vez por relatório e não pode corroborar o próprio.
- **Um membro revogado** não pode publicar, corroborar nem ler relatórios novos.
- **Os membros offline** têm de conseguir ir buscar o que perderam.
- **O relatório tem de discutir o problema do IP** (os metadados de rede).

## 2. O que o professor disse nas aulas

- **Kafka: afinal não é obrigatório.** O professor deixou o enunciado ambíguo de propósito: podem ser programas Python separados (ou outra solução), desde que **toda a segurança seja construída por nós por cima** de um Broker que não é de confiança.
- **O Coordinator não pode conseguir ler os relatórios** (daí a chave por relatório, ver a secção 5).
- A **TSA pode ser feita por nós**.
- **Tor só se for real.** Se não, basta discutir o problema do IP no relatório.
- O código partilhado por várias partes (por exemplo, as assinaturas) deve ir para um **package nosso** que as partes importam. É a pasta `src/`.
- **Decisão:** no fim, separar cada entidade num **programa Python** que comunica pela rede com o `xmlrpc` (biblioteca padrão), sem Kafka nem Docker. A criptografia não muda. O Kafka fica como alternativa no relatório.

## 3. Decisões do grupo

- **Linguagem:** Python, quase só com a biblioteca `cryptography` (a das aulas).
- **Interface:** linha de comandos, porque a estética não é avaliada.
- **Código simples**, para todos o conseguirem explicar na discussão. Usar matéria das aulas.
- **Estratégia de desenvolvimento:**
  1. Fazer toda a lógica com classes no mesmo programa, que é mais fácil de testar.
  2. **No fim**, separar as partes em programas Python que falam pela rede (`xmlrpc`).
- **O trabalho divide-se por datas, não por pessoas.** Ver o `PLANO.md`.
- **Sobre a versão alternativa "SIREN":** um colega fez uma versão completamente diferente com IA, com cerca de 7000 linhas, assinaturas em anel, ElGamal, DLEQ, uma rede de mistura e PyNaCl. O grupo continuou **este** desenho, por ser defensável, usar matéria das aulas e só a `cryptography`. As ideias do SIREN servem como **alternativas** no relatório: as assinaturas em anel no anonimato e a rede de mistura no problema do IP.

## 4. Entidades

| Classe | Ficheiro | Papel |
|---|---|---|
| `Member` | `src/member.py` | os operadores. Publicam, leem, corroboram e abrem disputas |
| `Coordinator` | `src/coordinator.py` | regista e revoga membros, gere as épocas, publica a **lista assinada** dos membros ativos (faz de CA) e assina pseudónimos às cegas. **Não tem chaves dos relatórios** |
| `Broker` | `src/broker.py` | guarda e entrega envelopes. Não lê nada. Vai passar a ser um programa servidor à parte |
| `TSA` | `src/tsa.py` | carimbo de hora: assina (hash, hora, n.º de série) com Ed25519. Só vê hashes |
| `Arbiter` | `src/arbiter.py` | numa disputa, revela o autor de **um** relatório |

## 5. Desenho criptográfico

1. **Uma chave por relatório, com uma cópia para cada membro (confidencialidade e revogação).** ✅
   - O professor não quer que o Coordinator consiga ler. Por isso **já não há chave do grupo**.
   - Quem publica cria uma **chave de sessão AES-256** só para aquele relatório (cifra híbrida, slide 07) e cifra o relatório **uma vez** com AES-GCM.
   - Depois faz uma **cópia dessa chave para cada membro ativo**, cifrada com RSA-OAEP com a chave pública dele (campo `keys` do envelope). O autor também se inclui, para não se destacar.
   - A lista dos membros ativos vem do Coordinator (`get_roster`), **assinada** com a chave de CA dele (slide 09, contra o *man-in-the-middle*) e com uma **versão** que sobe a cada mudança (contra listas antigas reenviadas).
   - O Coordinator não está na lista, por isso **não consegue ler**. Um revogado sai da lista e não recebe cópia dos relatórios novos. Quem entra só lê os relatórios publicados depois.
   - Custo: ~256 bytes por membro em cada envelope (20 membros ≈ 5 KB, 100 ≈ 25 KB). Para milhares de membros seria pesado: fica como limitação.
   - Alternativas rejeitadas: a chave do grupo dada pelo Coordinator (o KDC do slide 10, mas ele lê tudo), a chave dividida entre o Coordinator e o Arbiter (se se juntarem, leem tudo), a chave da época criada por um membro (precisa de alguém online e pode excluir membros durante a época toda), e o acordo de chaves de grupo, como o MLS (leve e seguro, mas muito complexo).
2. **Fim de época marcado na TSA (o revogado não publica com o pseudónimo antigo).**
   - No `new_epoch`, o Coordinator pede um carimbo à TSA e guarda o n.º de série.
   - Um envelope da época `e` com um n.º de série **maior** do que o início da época `e+1` é rejeitado.
3. **Pseudónimo por época (anonimato e autenticidade).** ✅
   - Cada membro gera um par Ed25519 e o Coordinator assina-o com **assinatura cega RSA**, um por membro por época.
   - O Coordinator sabe QUEM pede, mas não vê O QUE assina.
   - O Coordinator usa um **par RSA diferente em cada época**.
   - A mensagem assinada às cegas é `"<época>|" + pseudónimo` (`pseudonym_message`), para o certificado só valer naquela época.
4. **`identity_escrow` (accountability).** ✅
   - Cada relatório leva o nome do autor e uma assinatura com a sua chave Ed25519 de **identidade** (sobre o hash do relatório).
   - Tudo isto vai cifrado com a chave pública do Arbiter (cifra híbrida AES + RSA).
   - Fica **dentro** do ciphertext. Só o Arbiter o abre, e só quando um membro lhe dá a chave daquele relatório numa disputa. O autor não pode negar.
5. **TSA.**
   - Carimba o hash do envelope **sem** o campo `timestamp`.
   - O n.º de série dá a ordem.
   - Na anti-replay, o membro rejeita `report_id` repetidos, e o Broker rejeita envelopes exatamente iguais.
6. **Corroborações.** ✅
   - `corroborate` publica um envelope `"corroboration"` (pela mesma `_send` dos relatórios: chave nova, cópias, pseudónimo, TSA). O conteúdo é `{"report_id", "corroboration_id"}`, **sem** escrow, por isso quem corrobora nunca é revelado (o Arbiter nem aceita disputar uma corroboração).
   - Duplicado: o mesmo pseudónimo no mesmo relatório. Autocorroboração: o pseudónimo igual ao do autor.
   - **Só contam corroborações da mesma época do relatório.** Numa época nova o membro tem outro pseudónimo e podia corroborar outra vez (ou o próprio relatório) sem se notar. Limitação: depois de uma mudança de época, os relatórios antigos já não podem ser corroborados.
   - `confidence(report_id)` = n.º de pseudónimos diferentes que corroboraram. Cada membro conta sozinho, a partir do que verificou: não há um servidor a contar.
7. **Disputa.** ✅
   - O membro dá ao Arbiter o n.º (`seq`) do envelope e a **chave daquele relatório** (guardada em `seen_reports`). Assim o Arbiter só consegue ler o relatório disputado.
   - O Arbiter vai buscar o envelope ao Broker (não confia no queixoso), decifra, abre o escrow e verifica a assinatura com a chave de identidade, que pede ao Coordinator.
   - Resultado `{"report_id", "member_id", "valid"}`. Escrow com lixo, ou com o nome de outro membro, dá `member_id = None` e `valid = False`. Uma chave errada dá erro (a culpa é de quem abriu a disputa, não se acusa ninguém).
8. **Unlinkability escolhida: por época** (o mesmo pseudónimo durante toda a época).

### O envelope (o dict que vai para o Broker)

Estado atual (fase 4, com a chave por relatório):
```python
{
    "type": "report",           # cabeçalho, em claro (é o AAD do AES-GCM)
    "epoch": 0,                 # cabeçalho, em claro (a época do pseudónimo)
    "keys": {"ISP-A": b"...", "ISP-B": b"..."},  # a chave do relatório, cifrada com o RSA de cada membro
    "nonce": b"...",            # 12 bytes do AES-GCM
    "ciphertext": b"...",       # AES-GCM(chave_do_relatório, plaintext, aad = cabeçalho)
    "pseudonym_pk": b"...",     # 32 bytes: a chave pública Ed25519 do pseudónimo
    "pseudonym_cert": 1234...,  # inteiro: a assinatura cega RSA do Coordinator
    "signature": b"...",        # Ed25519 do pseudónimo sobre tudo menos signature e timestamp
    "timestamp": {"hash", "time", "serial", "signature"},  # token da TSA
}
```
Funções em `src/envelope.py`: `envelope_hash` (o que a TSA carimba), `signed_bytes` (o que o pseudónimo assina), `pseudonym_message` (o que o Coordinator assina às cegas), `report_hash` (o que o autor assina no escrow) e `roster_bytes` (o que o Coordinator assina na lista dos membros).

Plaintext:
- **relatório:** `{"report": <JSON>, "identity_escrow": <cifrado para o Arbiter, em hex>}`
- **corroboração:** `{"report_id", "corroboration_id"}` (sem escrow)

O `envelope_hash` (em `src/envelope.py`) transforma o envelope em JSON com as chaves ordenadas, sem o `timestamp`, com os bytes em hex, e faz o SHA-256.

### O que o `Member.fetch` verifica, por esta ordem (em `_check_envelope`)
1. O carimbo da TSA é válido e é deste envelope.
2. A época do envelope ainda estava aberta quando foi carimbado.
3. O pseudónimo tem um certificado cego válido do Coordinator **para a época do envelope**.
4. A assinatura do pseudónimo sobre o envelope é válida.
5. Há uma cópia da chave para este membro em `keys`. Se não houver (foi revogado antes, ou entrou depois), o envelope é rejeitado. Se houver, abre-a com a sua chave privada RSA.
6. O envelope decifra com a chave do relatório (AES-GCM, com o cabeçalho como AAD).
7. O `report_id` ainda não foi visto (anti-replay).
8. O relatório tem o formato válido.

Nas **corroborações**, depois da verificação 6:
7. O relatório corroborado existe (já foi lido).
8. É da mesma época do relatório.
9. Não é do autor (autocorroboração).
10. Este pseudónimo ainda não corroborou este relatório (duplicado).

Um envelope mal formado (campos em falta, tipos errados, lixo cifrado) é rejeitado como "envelope mal formado" e **não para o `fetch`**. Senão qualquer um bloqueava a leitura a todos.

Cada envelope rejeitado fica em `member.rejected` como `(seq, motivo)`. É útil para os testes de ataque e para os prints.

### Como um membro sabe que a época mudou
- **Antes de publicar**, chama `member.sync_epoch(coordinator)`. Atualiza **sempre** a lista dos membros (que muda quando alguém entra, sem mudar de época) e, se a época for nova, pede o pseudónimo dela.
- **Ao ler**, não precisa de nada do Coordinator: a chave de cada relatório vem dentro do envelope. Por isso os membros que estiveram offline leem tudo o que perderam (desde que estivessem na lista quando foi publicado).
- É um modelo **pull**: é o membro que pergunta. A alternativa **push** era o Coordinator publicar um aviso de "época nova" no Broker. Esta comparação pode ir para o relatório.

### Riscos e limitações (para o relatório)
- **O IP:** o Broker vê o endereço de quem publica. A solução é o Tor, ou só a discussão no relatório.
- **O escrow pode levar lixo:** só se descobre numa disputa, e aí o relatório é declarado inválido.
- **A veracidade:** a criptografia não garante que o conteúdo é verdadeiro. As corroborações e as disputas tratam disso.
- **Os duplicados:** um membro pode publicar o mesmo conteúdo com outro `report_id`. Não é um replay. Fica visível (o mesmo pseudónimo na mesma época) e pode ser disputado.
- **O Coordinator controla a lista dos membros.** Um Coordinator desonesto (que não segue o protocolo) podia meter lá um membro falso e receber cópias. Mas o nome apareceria no campo `keys` de todos os envelopes, e todos o veriam.
- **Os nomes dos membros aparecem no campo `keys`**, e o Broker vê a lista dos membros. Não revela o autor (todos os envelopes têm a mesma lista). Alternativa: usar o hash da chave pública em vez do nome.
- **Um autor malicioso pode deixar um membro de fora** (não lhe fazer cópia). Só afeta aquele relatório, e não consegue mostrar conteúdos diferentes a membros diferentes.
- **O envelope cresce com o número de membros** (~256 bytes por membro).
- **Um conluio entre o Coordinator e o Arbiter** fica fora do âmbito.
- **Um revogado pode divulgar o que já leu**, e é inevitável. Também pode publicar um envelope que tenha carimbado **antes** de ser revogado.

## 6. Estado do código

| Ficheiro | Estado |
|---|---|
| `src/crypto_utils.py`: AES-GCM, RSA-OAEP, cifra híbrida, Ed25519, SHA-256, assinatura cega RSA | ✅ |
| `src/report.py`: validação do JSON do relatório | ✅ |
| `src/envelope.py`: `envelope_bytes`, `envelope_hash`, `signed_bytes`, `pseudonym_message`, `report_hash` e `roster_bytes` | ✅ |
| `src/broker.py`: `publish`, `fetch(since)`, `get` e rejeição de envelopes repetidos (lista em memória) | ✅ |
| `src/tsa.py`: `timestamp`, `verify_token` | ✅ |
| `src/coordinator.py`: `register_member`, `is_active`, `revoke_member`, `get_sign_pk`, `new_epoch` (com o marco na TSA), `epoch_end_serial`, `get_roster` (a lista assinada) e `sign_pseudonym` | ✅ |
| `src/member.py`: `join`, `update_roster`, `sync_epoch`, `get_pseudonym`, `publish_report` (chave por relatório, cópias por membro, assinado pelo pseudónimo e com escrow), `_send` (comum a publicar e corroborar), `fetch` (as verificações) e `open_dispute` | ✅ |
| `src/member.py`: `corroborate`, `confidence` e as verificações das corroborações no `fetch` | ✅ |
| `src/arbiter.py`: `resolve_dispute` | ✅ |
| `main.py`: a demo do fluxo completo (publicar, ler, corroborar, disputa, revogação) | ✅ |
| Programas separados (`xmlrpc`): `servidor_broker.py`, `servidor_tsa.py`, `servidor_coordinator.py`, `servidor_arbiter.py`, `membro.py` (a CLI) e `src/rede.py` | ✅ |
| Interface CLI (os comandos do `membro.py` e do Coordinator) | ✅ |
| `ataques.py`: 22 ataques mostrados em português, todos travados | ✅ |
| Relatório | ⬜ |

**Testes:** 113 a passar, em `test_crypto_utils`, `test_report`, `test_envelope`, `test_broker`, `test_tsa`, `test_coordinator`, `test_member` e `test_arbiter`.

Correr os testes **na pasta principal**:
```bash
python3 -m unittest discover -s tests -t . -v
```

**Testes de ataque já feitos** (tirar print para o relatório):
- um envelope alterado no Broker
- um envelope alterado e recarimbado
- o `type` do cabeçalho alterado
- um replay com carimbo novo
- um revogado a ler relatórios novos
- um revogado a publicar com a chave antiga
- um pseudónimo inventado (sem certificado do Coordinator)
- um certificado de outra época
- trocar o pseudónimo do envelope pelo de outro membro
- um membro que reassina um envelope com o `type` mudado (apanhado pelo AAD)
- um escrow com lixo (a disputa declara o relatório inválido)
- um membro que põe o nome de outro no escrow (o Arbiter não acusa ninguém)
- um envelope mal formado (rejeitado sem parar o `fetch`)
- uma lista dos membros alterada (*man-in-the-middle*) ou antiga (replay)
- trocar uma cópia da chave no envelope
- o Coordinator a tentar ler (não tem chave)
- uma corroboração duplicada, uma autocorroboração, a corroboração de um relatório que não existe, e corroborar outra vez noutra época

## 7. O que falta (pela ordem)

1. ~~Fase 4: pseudónimos e accountability~~ ✅ (feita a 17 nov)
2. ~~Confidencialidade sem o Coordinator ler (chave por relatório)~~ ✅ (26 nov)
3. ~~Fase 5: corroborações~~ ✅ (26 nov)
4. ~~Programas separados e CLI~~ ✅ (22 dez). Cada entidade é um programa (`servidor_*.py`, `membro.py`). O `src/rede.py` tem "representantes" (`CoordinatorRemoto`, `BrokerRemoto`, `TSARemota`, `ArbiterRemoto`) com os mesmos métodos das classes, por isso o `Member` e o `Arbiter` não mudaram. Os dados vão como texto JSON (bytes em hex). Os carimbos verificam-se com a chave pública da TSA, do lado do membro (`verify_token_with_pk`). Os servidores escrevem o que veem (o Broker mostra o IP de quem publica: bom para a secção do IP).
5. ~~`ataques.py`~~ ✅ (22 dez). **Prints** do `ataques.py` e da demo em vários terminais. ⬅️ a seguir
6. **O relatório**: um subcapítulo por requisito (mecanismo, justificação e alternativa), a unlinkability, o IP, os testes e as limitações.

## 8. Como o Luís prefere trabalhar com o Claude

- **Passo a passo, um de cada vez.** O código é explicado linha a linha antes de avançar.
- Código simples, com comentários em português e só matéria das aulas.
- Avisar quando vale a pena tirar prints para o relatório.
- Texto do relatório em português, curto e direto.
