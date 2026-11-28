# Desenho do sistema

Só usamos a biblioteca `cryptography` e matéria das aulas. As funções estão em `src/crypto_utils.py`.

O **Broker** não é de confiança: guarda e entrega os envelopes, e toda a segurança vem da nossa criptografia. No fim cada entidade vai ser um programa Python separado (`xmlrpc`); o Kafka fica como alternativa. Estado e contexto completo em [`../CONTEXTO.md`](../CONTEXTO.md).

## Entidades

![Arquitetura](img/arquitetura.png)

| Classe | Faz o quê | Chaves |
|---|---|---|
| `Coordinator` | Regista e revoga membros, muda de época, publica a lista assinada dos membros (CA), assina pseudónimos às cegas. **Não tem chaves dos relatórios** | RSA (assinatura cega), **um par por época**; Ed25519 (assinar a lista) |
| `Member` | Publica, corrobora, lê, abre disputas | RSA (receber as cópias da chave de cada relatório), Ed25519 de longo prazo (identidade), Ed25519 por época (pseudónimo) |
| `Broker` | Guarda todos os envelopes e entrega-os a quem pedir | nenhuma |
| `TSA` | Assina (hash, hora, n.º de série) | Ed25519 |
| `Arbiter` | Em disputa, revela o autor de um relatório | RSA (decifrar o campo de identidade) |

## Ideias principais

**1. Uma chave por relatório, com uma cópia para cada membro (confidencialidade + revogação)**
Quem publica cria uma **chave de sessão** AES-256 só para aquele relatório e cifra-o uma vez com AES-GCM (a cifra híbrida das aulas). Depois cifra essa chave com RSA-OAEP para **cada membro ativo** (campo `keys`). Cada membro abre a sua cópia com a sua chave privada.
A lista dos membros ativos vem do Coordinator (`get_roster`), **assinada** por ele (faz de CA, contra o *man-in-the-middle*) e com uma **versão** que só sobe (contra listas antigas reenviadas).
O Coordinator não está na lista: **não consegue ler**. Um revogado sai da lista: não recebe cópias dos relatórios novos. Quem entra só lê os relatórios seguintes.
O cabeçalho (`type`, `epoch`) vai em claro mas entra como **AAD** no AES-GCM: se for alterado, a decifragem falha. As cópias da chave ficam cobertas pela assinatura do pseudónimo.
Antes de publicar, o membro chama `sync_epoch`: atualiza a lista e, se a época for nova, pede o pseudónimo dela.

**1b. Fim de época marcado na TSA (revogado não publica com o pseudónimo antigo)**
O revogado continua a ter o pseudónimo da época antiga e podia publicar envelopes "da época antiga". Por isso, ao mudar de época, o Coordinator pede um carimbo à TSA e guarda o n.º de série. Um envelope da época `e` com n.º de série **maior** do que o início da época `e+1` foi carimbado depois de a época acabar e é rejeitado.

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
- **relatório:** `{"report": <JSON do enunciado>, "identity_escrow": <cifrado para o Arbiter>}`
- **corroboração:** `{"report_id": ..., "corroboration_id": ...}`

## Requisito → mecanismo → alternativa
(É isto que o relatório tem de justificar.)

| Requisito | Mecanismo | Alternativa | Porque não |
|---|---|---|---|
| Confidencialidade | Chave de sessão AES-GCM por relatório, com uma cópia (RSA-OAEP) por membro ativo | (a) Chave do grupo dada pelo Coordinator (KDC); (b) chave dividida entre o Coordinator e o Arbiter; (c) acordo de chaves de grupo (MLS) | (a) o Coordinator lia tudo; (b) se se juntarem, leem tudo; (c) muito complexo. A nossa cresce ~256 bytes por membro |
| Autenticidade das chaves públicas | Lista dos membros assinada pelo Coordinator (CA), com versão | Certificados X.509 por membro + CRL | Mais completo, mas mais pesado de implementar |
| Anonimato | Pseudónimo por época com assinatura cega | Assinatura normal do membro | Identifica o membro |
| Autenticidade | Certificado cego do Coordinator + assinatura do pseudónimo | MAC com chave partilhada por todos | Qualquer membro (ou revogado que guardou a chave) podia forjar |
| Integridade | AES-GCM + assinatura Ed25519 | Hash simples | Um atacante altera e recalcula o hash (aula 05) |
| Timestamping | TSA com n.º de série crescente | Hora escrita pelo próprio membro | O membro podia mentir |
| Accountability | Identidade + assinatura de longo prazo cifradas para o Arbiter | Coordinator guarda a ligação pseudónimo → membro | O Coordinator (curioso) passava a saber tudo |
| Revogação | Sai da lista (sem cópias novas) + nova época (sem pseudónimo novo) + fim de época marcado na TSA | Lista de revogados verificada por todos | Com pseudónimos não se sabe quem é o autor de um envelope |
| Integridade do cabeçalho | Cabeçalho como AAD do AES-GCM | Cifrar também o cabeçalho / assiná-lo à parte | Cifrado: não se sabia a época; assinatura à parte: mais trabalho para o mesmo |
| Mudança de época | *Pull*: o membro pergunta ao Coordinator (`sync_epoch`) | *Push*: o Coordinator publica um aviso no Broker | Mais simples; quem esteve offline apanha a época nova ao ler |
| Corroborações únicas | Um pseudónimo por membro por época + só contam na época do relatório | Pseudónimo novo por mensagem | Não daria para detetar duplicados; limitação: relatórios de épocas passadas já não se corroboram |
| Unlinkability | **Por época** (mesmo pseudónimo durante a época) | Pseudónimo novo por mensagem | Não daria para detetar corroborações duplicadas |

## Unlinkability escolhida: por época
- Dentro da mesma época, dá para ver que dois relatórios/corroborações são do mesmo pseudónimo (mas não de quem).
- Entre épocas diferentes, não dá para ligar.
- Risco residual: se o Arbiter revelar o autor de um relatório, os outros membros podem ligar a identidade aos outros relatórios desse pseudónimo **na mesma época**. Para reduzir isto, as épocas devem ser curtas (ex.: uma por dia).

## Riscos e limitações (para discutir no relatório)
- **Endereço IP:** o Broker vê o IP de quem publica. Solução a discutir: ligar via Tor (o professor: "Tor só se for real"; senão basta discutir). Alternativa: rede de mistura (mixnet).
- **Escrow falso:** um membro malicioso pode pôr lixo no `identity_escrow`. Só se descobre numa disputa (aí o relatório é tratado como inválido).
- **Membro revogado** pode divulgar relatórios antigos que já leu (inevitável), e pode publicar um envelope que tenha carimbado ANTES de ser revogado.
- **Duplicados:** um membro pode publicar o mesmo conteúdo com outro `report_id` (não é replay). Fica visível (mesmo pseudónimo na época) e pode ser disputado.
- A criptografia não garante que o conteúdo é **verdadeiro**: as corroborações e as disputas tratam disso.
- **O Coordinator controla a lista:** um Coordinator desonesto podia meter um membro falso, mas o nome dele apareceria no campo `keys` de todos os envelopes.
- **Envelope cresce com os membros** (~256 bytes por membro): ótimo para dezenas, pesado para milhares (aí seria preciso um acordo de chaves de grupo como o MLS).
- **Um autor malicioso pode não fazer cópia para um membro:** só afeta esse relatório.
- Servidores honest-but-curious: se o Coordinator e o Arbiter se juntassem, saberiam mais (fora do âmbito).
