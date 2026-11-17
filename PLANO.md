# Calendário do Projeto de Criptografia Aplicada

> Contexto completo e estado atual: [`CONTEXTO.md`](CONTEXTO.md).

Em cada bloco: o que fazer e o que tem de estar pronto no fim. Os ficheiros indicados estão em `src/`.

---

## 2 nov – 8 nov · Preparação — FEITO

**Fazer:**

- Ler o enunciado e o `docs/desenho.md`.
- Levar as perguntas de `docs/perguntas-professor.md` ao professor (respondidas nas aulas).
- Criar o repositório no GitHub com esta estrutura e todos conseguirem correr os testes.
- Ler `crypto_utils.py` e a documentação da `cryptography` (AES-GCM, RSA, Ed25519).

✅ **Pronto até 8 nov:** repositório partilhado, todos percebem o desenho, dúvidas esclarecidas.

---

## 9 nov – 15 nov · Broker e TSA — FEITO (acabado a 16 nov)

**Fazer:**

- `broker.py`: `publish`, `fetch`, `get`.
- `tsa.py`: `timestamp`, `verify_token`.
- `envelope.py`: `envelope_hash` (o hash que a TSA carimba).
- `member.py`: `publish_report` e `fetch` em claro.
- No `main.py`, publicar um relatório **ainda em claro** com timestamp e lê-lo do outro lado.

✅ **Pronto até 15 nov:** um membro publica, os outros leem (incluindo quem "estava offline", com `fetch(since)`).

---

## 16 nov – 22 nov · Coordinator e confidencialidade — FEITO (acabado a 16 nov)

**Fazer:**

- `coordinator.py`: `register_member`, `is_active`, `new_epoch`, `get_epoch_key`, `revoke_member`.
- `member.py`: `join`, `update_epoch_key`, `sync_epoch`.
- Marcar o início de cada época na TSA, para um revogado não publicar com a chave antiga.
- Relatórios passam a ir **cifrados com AES-GCM** com a chave da época.

✅ **Pronto até 22 nov:** só membros ativos leem; o Broker não lê; um revogado deixa de ler relatórios novos.

---

## 23 nov – 6 dez · Pseudónimos e accountability — FEITO (acabado a 17 nov)

**Fazer:**

- `coordinator.py`: `sign_pseudonym` (assinatura cega, um por membro por época).
- `member.py`: `get_pseudonym`; `publish_report` completo (assinatura do pseudónimo + `identity_escrow`).
- `member.py`: verificar certificado e assinatura no `fetch`.
- `arbiter.py`: `resolve_dispute`; `member.py`: `open_dispute`.

✅ **Pronto até 6 dez:** relatórios anónimos e assinados; numa disputa o Arbiter revela o autor e este não pode negar.

---

## 7 dez – 13 dez · Corroborações e anti-replay

**Fazer:**

- `member.py`: `corroborate` e `confidence`.
- Rejeitar corroborações duplicadas e corroborações do próprio autor.
- Rejeitar replays (`report_id` repetido, envelopes repetidos).
- `main.py` a correr do início ao fim.

✅ **Pronto até 13 dez:** todos os requisitos implementados.

---

## 14 dez – 23 dez · Kafka, programas separados, interface e testes de ataque

**Novo (o professor disse nas aulas):**

- Pôr o **Kafka** a correr (Docker) e criar um `KafkaBroker` com os mesmos métodos do `Broker` (`publish`, `fetch`, `get`), convertendo os envelopes em bytes. O Kafka não rejeita envelopes repetidos (quem o apanha é o membro, pelo `report_id`).
- Se o professor confirmar: o Coordinator, a TSA e o Arbiter como programas separados (por exemplo com `xmlrpc`). A criptografia não muda.
- Tirar prints do Kafka e dos vários terminais para o relatório.


**Fazer:**

- Interface simples em linha de comandos.
- Testes de ataque (tirar prints de cada um para o relatório):
  - não-membro tenta publicar;
  - alterar um envelope no Broker;
  - corroborar duas vezes / corroborar o próprio relatório;
  - reenviar um relatório antigo;
  - revogado tenta publicar ou ler;
  - Broker tenta ler o conteúdo.

✅ **Pronto até 23 dez:** sistema completo e testado. **Código fechado antes do Natal.**

---

## 24 dez – 27 dez · Pausa de Natal

Folga, ou só pequenas correções.

---

## 28 dez – 4 jan · Relatório

**Fazer:**

- Escrever o relatório (máx. 10 páginas), partindo do `docs/desenho.md`:
  1. Introdução e arquitetura
  2. Um subcapítulo por requisito: mecanismo + justificação + alternativa
  3. Nível de unlinkability e riscos
  4. Endereço IP (metadados de rede): o Tor ou só a discussão (o professor: "Tor só se for real")
  5. Testes e limitações
  6. Conclusão
- Comentar o código e completar o README.

✅ **Pronto até 4 jan:** primeira versão completa do relatório.

---

## 5 jan – 7 jan · Revisão e entrega

**Fazer:**

- Rever o relatório (caber em 10 páginas).
- Confirmar que o código corre do zero seguindo o README.
- **Submeter no Blackboard até 7 jan**, um dia antes do prazo.

📌 **Prazo oficial: sexta, 8 jan.**

---

## 8 jan – 11 jan · Preparar a discussão

**Fazer:**

- Todos percebem todas as partes (cada um explica aos outros o que fez).
- Preparar a demo com o `main.py`.
- Treinar respostas a "porque escolheram isto e não aquilo?".

📌 **Terça, 12 jan:** discussão de 20 minutos. **Todos presentes, senão é NA.**
