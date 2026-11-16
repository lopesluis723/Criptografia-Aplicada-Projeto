# Desenho do sistema

Só usamos a biblioteca `cryptography` e matéria das aulas. As funções estão em `src/crypto_utils.py`.

O **Broker vai ser o Kafka** em modo *vanilla* (indicação do professor): o Kafka guarda e entrega os envelopes e toda a segurança vem da nossa criptografia. Estado e contexto completo em [`../CONTEXTO.md`](../CONTEXTO.md).

## Entidades

![Arquitetura](img/arquitetura.png)

| Classe | Faz o quê | Chaves |
|---|---|---|
| `Coordinator` | Regista e revoga membros, muda de época, distribui a chave de grupo, assina pseudónimos às cegas | RSA (assinatura cega), **um par por época** |
| `Member` | Publica, corrobora, lê, abre disputas | RSA (receber chaves), Ed25519 de longo prazo (identidade), Ed25519 por época (pseudónimo) |
| `Broker` | Guarda todos os envelopes e entrega-os a quem pedir | nenhuma |
| `TSA` | Assina (hash, hora, n.º de série) | Ed25519 |
| `Arbiter` | Em disputa, revela o autor de um relatório | RSA (decifrar o campo de identidade) |

## Ideias principais

**1. Chave de grupo por época (confidencialidade + revogação)**
O Coordinator tem uma chave AES-256 por época. Envia-a a cada membro cifrada com a chave RSA desse membro. Os relatórios vão cifrados com AES-GCM com essa chave. Quando alguém é revogado, muda de época: chave nova, que o revogado não recebe.
O cabeçalho (`type`, `epoch`) vai em claro, porque é preciso para escolher a chave, mas entra como **AAD** no AES-GCM: se for alterado, a decifragem falha.
Um membro só recebe as chaves das épocas entre a sua entrada e a atual. Antes de publicar chama `sync_epoch` (pergunta a época atual); ao ler, pede sozinho a chave de uma época que não tenha (membros offline).

**1b. Fim de época marcado na TSA (revogado não publica com a chave antiga)**
O revogado continua a ter a chave antiga e podia publicar envelopes "da época antiga". Por isso, ao mudar de época, o Coordinator pede um carimbo à TSA e guarda o n.º de série. Um envelope da época `e` com n.º de série **maior** do que o início da época `e+1` foi carimbado depois de a época acabar e é rejeitado.

**2. Pseudónimo por época (anonimato + autenticidade)**
Em cada época, cada membro gera um par Ed25519 (o pseudónimo) e o Coordinator assina-o com **assinatura cega RSA**. Assim:
- quem recebe sabe que o pseudónimo é de um membro válido (assinatura do Coordinator);
- o Coordinator não sabe que pseudónimo é de quem (não viu o que assinou);
- cada membro só recebe um pseudónimo por época (o Coordinator não sabe O QUE assina, mas sabe QUEM pede e só aceita um pedido por membro por época);
- o Coordinator usa um par RSA **diferente em cada época**: como não vê o conteúdo cegado, não consegue confirmar a época escrita lá dentro, por isso é a chave que "carimba" a época. Um certificado de uma época não serve para outra.

**3. Identidade cifrada para o Arbiter (accountability)**
Cada relatório leva um campo `identity_escrow` = identidade do autor + assinatura com a sua chave de **longo prazo**, tudo cifrado com a chave pública do Arbiter (cifra híbrida). Numa disputa, só o Arbiter decifra. Como o autor assinou com a sua chave, não pode negar.

**4. TSA (timestamping + ordem)**
Cada envelope leva um token da TSA: assinatura sobre (hash, hora, n.º de série). O n.º de série crescente mostra quem publicou primeiro.

**5. Corroborações**
São assinadas com o pseudónimo e não levam `identity_escrow` (corroboradores nunca são revelados).
- Mesmo pseudónimo a corroborar o mesmo relatório duas vezes → rejeitado.
- Pseudónimo da corroboração igual ao do relatório → é o próprio autor → rejeitado.

## Formato do envelope (o que vai para o Broker)
```python
{
    "type": "report",                    # ou "corroboration"   } cabeçalho: em claro,
    "epoch": 3,                          #                      } é o AAD do AES-GCM
    "nonce": ...,                        # AES-GCM (12 bytes)
    "ciphertext": ...,                   # AES-GCM(K_época, conteúdo, aad = cabeçalho)
    "pseudonym_pk": ...,                 # (fase 4) 32 bytes Ed25519
    "pseudonym_cert": ...,               # (fase 4) assinatura cega do Coordinator
    "signature": ...,                    # (fase 4) assinatura do pseudónimo sobre tudo o que está acima
    "timestamp": {"hash", "time", "serial", "signature"},   # token da TSA
}
```
O `timestamp` é calculado sobre o hash do envelope **sem** o próprio `timestamp` (`src/envelope.py`).

Conteúdo do `ciphertext`:
- **relatório:** `{"report": <JSON do enunciado>, "identity_escrow": <cifrado para o Arbiter>}` (o escrow entra na fase 4)
- **corroboração:** `{"report_id": ..., "corroboration_id": ...}`

## Requisito → mecanismo → alternativa
(É isto que o relatório tem de justificar.)

| Requisito | Mecanismo | Alternativa | Porque não |
|---|---|---|---|
| Confidencialidade | AES-GCM com chave de grupo por época, enviada com RSA-OAEP | Cifrar cada relatório para cada membro com a chave pública dele | Uma cópia por membro: muito mais lento e pesado |
| Anonimato | Pseudónimo por época com assinatura cega | Assinatura normal do membro | Identifica o membro |
| Autenticidade | Certificado cego do Coordinator + assinatura do pseudónimo | MAC com chave partilhada por todos | Qualquer membro (ou revogado que guardou a chave) podia forjar |
| Integridade | AES-GCM + assinatura Ed25519 | Hash simples | Um atacante altera e recalcula o hash (aula 05) |
| Timestamping | TSA com n.º de série crescente | Hora escrita pelo próprio membro | O membro podia mentir |
| Accountability | Identidade + assinatura de longo prazo cifradas para o Arbiter | Coordinator guarda a ligação pseudónimo → membro | O Coordinator (curioso) passava a saber tudo |
| Revogação | Nova época e nova chave + fim de época marcado na TSA | Lista de revogados verificada por todos | O revogado continuaria a ler com a chave antiga, e com pseudónimos não se sabe quem é o autor |
| Integridade do cabeçalho | Cabeçalho como AAD do AES-GCM | Cifrar também o cabeçalho / assiná-lo à parte | Cifrado: não se sabia que chave usar; assinatura à parte: mais trabalho para o mesmo |
| Mudança de época | *Pull*: o membro pergunta ao Coordinator (`sync_epoch`) | *Push*: o Coordinator publica um aviso no Kafka | Mais simples; quem esteve offline apanha a época nova ao ler |
| Unlinkability | **Por época** (mesmo pseudónimo durante a época) | Pseudónimo novo por mensagem | Não daria para detetar corroborações duplicadas |

## Unlinkability escolhida: por época
- Dentro da mesma época, dá para ver que dois relatórios/corroborações são do mesmo pseudónimo (mas não de quem).
- Entre épocas diferentes, não dá para ligar.
- Risco residual: se o Arbiter revelar o autor de um relatório, os outros membros podem ligar a identidade aos outros relatórios desse pseudónimo **na mesma época**. Para reduzir isto, as épocas devem ser curtas (ex.: uma por dia).

## Riscos e limitações (para discutir no relatório)
- **Endereço IP:** o Broker (Kafka) vê o IP de quem publica. Solução a discutir: ligar via Tor (o professor: "Tor só se for real"; senão basta discutir). Alternativa: rede de mistura (mixnet).
- **Escrow falso:** um membro malicioso pode pôr lixo no `identity_escrow`. Só se descobre numa disputa (aí o relatório é tratado como inválido).
- **Membro revogado** pode divulgar relatórios antigos que já leu (inevitável), e pode publicar um envelope que tenha carimbado ANTES de ser revogado.
- **Duplicados:** um membro pode publicar o mesmo conteúdo com outro `report_id` (não é replay). Fica visível (mesmo pseudónimo na época) e pode ser disputado.
- A criptografia não garante que o conteúdo é **verdadeiro**: as corroborações e as disputas tratam disso.
- Servidores honest-but-curious: se o Coordinator e o Arbiter se juntassem, saberiam mais (fora do âmbito).
