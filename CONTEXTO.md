# Contexto do projeto (para colegas e para o Claude de cada um)

Este ficheiro tem **tudo o que é preciso saber para continuar o trabalho**: o enunciado, o que o professor disse, as decisões do grupo, o desenho criptográfico, o estado do código e o que falta.
Para continuar com o Claude, basta enviar-lhe este ficheiro, o zip do repositório e o PDF do enunciado.

Última atualização: 23 nov 2026, com as fases 2, 3 e 4 concluídas e 93 testes a passar. A fase 5 (corroborações) ainda não está feita.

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

- O **Broker deve ser o Kafka**, usado em modo *vanilla* (sem a segurança dele), com **toda a segurança construída por nós por cima**.
- A **TSA pode ser feita por nós**.
- **Tor só se for real.** Se não, basta discutir o problema do IP no relatório.
- O código partilhado por várias partes (por exemplo, as assinaturas) deve ir para um **package nosso** que as partes importam. É a pasta `src/`.
- Daqui conclui-se que **não pode ser só uma simulação num programa**: os componentes têm de ser programas reais e o Broker é o Kafka. A criptografia mantém-se igual.

Ainda está por confirmar com o professor se o Coordinator, a TSA e o Arbiter também têm de ser processos separados (ver `docs/perguntas-professor.md`).

## 3. Decisões do grupo

- **Linguagem:** Python, quase só com a biblioteca `cryptography` (a das aulas).
- **Interface:** linha de comandos, porque a estética não é avaliada.
- **Código simples**, para todos o conseguirem explicar na discussão. Usar matéria das aulas.
- **Estratégia de desenvolvimento:**
  1. Fazer toda a lógica com classes no mesmo programa, que é mais fácil de testar.
  2. **No fim**, pôr o Kafka a correr (Docker) e separar as partes em programas.
- **O trabalho divide-se por datas, não por pessoas.** Ver o `PLANO.md`.
- **Sobre a versão alternativa "SIREN":** um colega fez uma versão completamente diferente com IA, com cerca de 7000 linhas, assinaturas em anel, ElGamal, DLEQ, uma rede de mistura e PyNaCl. O Luís propôs continuar **este** desenho, por ser defensável, usar matéria das aulas, usar Kafka e só a `cryptography`. Isto ainda tem de ser confirmado com o grupo. As ideias do SIREN servem como **alternativas** no relatório: as assinaturas em anel no anonimato e a rede de mistura no problema do IP.

## 4. Entidades

| Classe | Ficheiro | Papel |
|---|---|---|
| `Member` | `src/member.py` | os operadores. Publicam, leem, corroboram e abrem disputas |
| `Coordinator` | `src/coordinator.py` | regista e revoga membros, gere as épocas, dá a chave do grupo e assina pseudónimos às cegas |
| `Broker` | `src/broker.py` | guarda e entrega envelopes. Não lê nada. Vai passar a ser o Kafka |
| `TSA` | `src/tsa.py` | carimbo de hora: assina (hash, hora, n.º de série) com Ed25519. Só vê hashes |
| `Arbiter` | `src/arbiter.py` | numa disputa, revela o autor de **um** relatório |

## 5. Desenho criptográfico

1. **Chave do grupo por época (confidencialidade e revogação).**
   - AES-256-GCM. O Coordinator envia a chave a cada membro cifrada com RSA-OAEP (com a chave pública do membro).
   - Ao revogar alguém, muda de época e gera uma chave nova que o revogado não recebe.
   - Cada membro só recebe as épocas entre a sua entrada (`joined_epoch`) e a atual.
2. **Fim de época marcado na TSA (o revogado não publica com a chave antiga).**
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
   - Fica **dentro** do ciphertext. Só o Arbiter o abre, e só quando um membro lhe dá a chave da época numa disputa. O autor não pode negar.
5. **TSA.**
   - Carimba o hash do envelope **sem** o campo `timestamp`.
   - O n.º de série dá a ordem.
   - Na anti-replay, o membro rejeita `report_id` repetidos, e o Broker rejeita envelopes exatamente iguais.
6. **Corroborações.** ⬜ *(fase 5)*
   - Vão assinadas com o pseudónimo e **sem** escrow, por isso nunca são reveláveis.
   - Duplicado: o mesmo pseudónimo no mesmo relatório.
   - Autocorroboração: o pseudónimo igual ao do autor.
7. **Disputa.** ✅
   - O membro dá ao Arbiter o n.º (`seq`) do envelope e a chave da época.
   - O Arbiter vai buscar o envelope ao Broker (não confia no queixoso), decifra, abre o escrow e verifica a assinatura com a chave de identidade, que pede ao Coordinator.
   - Resultado `{"report_id", "member_id", "valid"}`. Escrow com lixo, ou com o nome de outro membro, dá `member_id = None` e `valid = False`. Uma chave da época errada dá erro (a culpa é de quem abriu a disputa, não se acusa ninguém).
8. **Unlinkability escolhida: por época** (o mesmo pseudónimo durante toda a época).

### O envelope (o dict que vai para o Broker)

Estado atual (fase 4):
```python
{
    "type": "report",           # cabeçalho, em claro (é o AAD do AES-GCM)
    "epoch": 0,                 # cabeçalho, em claro (para escolher a chave)
    "nonce": b"...",            # 12 bytes do AES-GCM
    "ciphertext": b"...",       # AES-GCM(chave_da_época, plaintext, aad = cabeçalho)
    "pseudonym_pk": b"...",     # 32 bytes: a chave pública Ed25519 do pseudónimo
    "pseudonym_cert": 1234...,  # inteiro: a assinatura cega RSA do Coordinator
    "signature": b"...",        # Ed25519 do pseudónimo sobre tudo menos signature e timestamp
    "timestamp": {"hash", "time", "serial", "signature"},  # token da TSA
}
```
Funções em `src/envelope.py`: `envelope_hash` (o que a TSA carimba), `signed_bytes` (o que o pseudónimo assina), `pseudonym_message` (o que o Coordinator assina às cegas) e `report_hash` (o que o autor assina no escrow).

Plaintext:
- **relatório:** `{"report": <JSON>, "identity_escrow": <cifrado para o Arbiter, em hex>}`
- **corroboração** (fase 5): `{"report_id", "corroboration_id"}`

O `envelope_hash` (em `src/envelope.py`) transforma o envelope em JSON com as chaves ordenadas, sem o `timestamp`, com os bytes em hex, e faz o SHA-256.

### O que o `Member.fetch` verifica, por esta ordem (em `_check_envelope`)
1. O carimbo da TSA é válido e é deste envelope.
2. A época do envelope ainda estava aberta quando foi carimbado.
3. O pseudónimo tem um certificado cego válido do Coordinator **para a época do envelope**.
4. A assinatura do pseudónimo sobre o envelope é válida.
5. O membro tem a chave da época. Se não a tiver, pede-a, e se for recusada (revogado) o envelope é rejeitado.
6. O envelope decifra com AES-GCM e o cabeçalho como AAD.
7. O `report_id` ainda não foi visto (anti-replay).
8. O relatório tem o formato válido.

Fase 5: as regras das corroborações.

Um envelope mal formado (campos em falta, tipos errados, lixo cifrado) é rejeitado como "envelope mal formado" e **não para o `fetch`**. Senão qualquer um bloqueava a leitura a todos.

Cada envelope rejeitado fica em `member.rejected` como `(seq, motivo)`. É útil para os testes de ataque e para os prints.

### Como um membro sabe que a época mudou
- **Antes de publicar**, chama `member.sync_epoch(coordinator)`. Pergunta qual é a época atual e, se for nova, pede a chave e o pseudónimo.
- **Ao ler**, se aparecer um envelope de uma época de que não tem a chave, o `fetch` pede-a sozinho. É isto que cobre os membros que estiveram offline.
- É um modelo **pull**: é o membro que pergunta. A alternativa **push** era o Coordinator publicar um aviso de "época nova" no Kafka. Esta comparação pode ir para o relatório.

### Riscos e limitações (para o relatório)
- **O IP:** o Broker ou o Kafka veem o endereço de quem publica. A solução é o Tor, ou só a discussão no relatório.
- **O escrow pode levar lixo:** só se descobre numa disputa, e aí o relatório é declarado inválido.
- **A veracidade:** a criptografia não garante que o conteúdo é verdadeiro. As corroborações e as disputas tratam disso.
- **Os duplicados:** um membro pode publicar o mesmo conteúdo com outro `report_id`. Não é um replay. Fica visível (o mesmo pseudónimo na mesma época) e pode ser disputado.
- **O Coordinator tem a chave do grupo.** Assumimos que é *honest-but-curious*.
- **Um conluio entre o Coordinator e o Arbiter** fica fora do âmbito.
- **Um revogado pode divulgar o que já leu**, e é inevitável. Também pode publicar um envelope que tenha carimbado **antes** de ser revogado.

## 6. Estado do código

| Ficheiro | Estado |
|---|---|
| `src/crypto_utils.py`: AES-GCM, RSA-OAEP, cifra híbrida, Ed25519, SHA-256, assinatura cega RSA | ✅ |
| `src/report.py`: validação do JSON do relatório | ✅ |
| `src/envelope.py`: `envelope_bytes` e `envelope_hash` | ✅ |
| `src/broker.py`: `publish`, `fetch(since)`, `get` e rejeição de envelopes repetidos (lista em memória) | ✅ |
| `src/tsa.py`: `timestamp`, `verify_token` | ✅ |
| `src/coordinator.py`: `register_member`, `is_active`, `revoke_member`, `get_sign_pk`, `new_epoch` (com o marco na TSA), `epoch_end_serial` e `get_epoch_key` | ✅ |
| `src/coordinator.py`: `sign_pseudonym` | ✅ |
| `src/member.py`: `join`, `update_epoch_key`, `sync_epoch`, `publish_report` (cifrado, assinado pelo pseudónimo e com escrow) e `fetch` (as verificações 1 a 8) | ✅ |
| `src/member.py`: `get_pseudonym`, `identity_escrow`, envelope assinado pelo pseudónimo, verificação do certificado e da assinatura no `fetch`, `open_dispute` | ✅ |
| `src/member.py`: `corroborate` e `confidence` | ⬜ fase 5 |
| `src/arbiter.py`: `resolve_dispute` | ✅ |
| `main.py`: a demo do fluxo completo | 🟡 só funciona até ao fim da fase 5 |
| Kafka e programas separados | ⬜ |
| Interface CLI | ⬜ |
| Relatório | ⬜ |

**Testes:** 93 a passar, em `test_crypto_utils`, `test_report`, `test_envelope`, `test_broker`, `test_tsa`, `test_coordinator`, `test_member` e `test_arbiter`.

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

## 7. O que falta (pela ordem)

1. ~~Fase 4: pseudónimos e accountability~~ ✅ (feita a 17 nov)
2. **Fase 5: corroborações** ⬅️ a seguir (`corroborate`, `confidence`, e rejeitar duplicados e autocorroborações no `_check_envelope`). O `main.py` passa a correr do início ao fim.
3. **Kafka e separação**
   - O Kafka no Docker e um `KafkaBroker` com os mesmos `publish`, `fetch` e `get`. Os envelopes passam a bytes.
   - Atenção: o Kafka não rejeita envelopes repetidos.
   - O Coordinator, a TSA e o Arbiter como servidores (por exemplo com `xmlrpc`), se o professor o exigir.
4. **Interface CLI e testes de ataque**, com prints.
5. **O relatório**: um subcapítulo por requisito (mecanismo, justificação e alternativa), a unlinkability, o IP, os testes e as limitações.

## 8. Como o Luís prefere trabalhar com o Claude

- **Passo a passo, um de cada vez.** O código é explicado linha a linha antes de avançar.
- Código simples, com comentários em português e só matéria das aulas.
- Avisar quando vale a pena tirar prints para o relatório.
- Texto do relatório em português, curto e direto.
