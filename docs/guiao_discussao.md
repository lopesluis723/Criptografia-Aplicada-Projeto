# Guião para a discussão (12 de janeiro de 2027, 20 minutos)

Todos os elementos do grupo têm de participar. Este guião resume o que convém saber explicar
sem consultar o código.

---

## 1. Apresentação em 2 minutos

> O SIREN deixa operadores de uma federação publicar relatórios de incidentes e corroborá-los
> anonimamente. A infraestrutura (coordenador, broker, TSA, mixes) é honesta-mas-curiosa e nunca
> vê conteúdos nem autores. Cada mensagem é cifrada para os membros ativos da época e assinada
> com uma **assinatura em anel ligável por âmbito** sobre todos os membros. Essa assinatura tem
> três propriedades: esconde quem assinou; produz uma etiqueta igual quando o mesmo membro assina
> duas vezes para o mesmo relatório (o que impede corroborar duas vezes ou corroborar o próprio
> relatório); e, nos relatórios, inclui um **depósito ElGamal provado** da chave do autor, que só
> o Árbitro decifra. Esse depósito está *dentro* do criptograma, por isso o Árbitro só pode abrir
> um relatório quando um membro o disputa e lhe entrega a chave de conteúdo. A abertura é
> publicada com uma prova DLEQ que todos verificam. A ordem e a frescura vêm de uma TSA com cadeia
> de hashes; o anonimato de rede, de uma cascata de dois mixes com pacotes de tamanho fixo; a
> admissão no broker, de *tokens* RSA cegos (RFC 9474). Uma auditoria automática verifica os 9
> grupos de requisitos com 40 testes e mais de 20 ataques.

## 2. Demonstração sugerida (6–8 minutos)

1. `python -m siren console --fresh`: a consola arranca os 6 serviços e inscreve 6 operadores.
2. Separador **Membros** → *Executar cenário guiado* (≈ 30 s). Mostrar, em **Fluxos**, os pontos a
   atravessar Mix1 → Mix2 → Broker → TSA.
3. Clicar numa linha "Broker guarda submission" → **Caminho completo**: o Mix1 só vê o endereço de
   rede, o Mix2 não sabe a origem e o broker só sabe que a mensagem vem do Mix2.
4. **Membros** → escolher *campus-braga* → **Rejeitado por este membro**: a dupla corroboração e a
   auto-corroboração foram rejeitadas, com o motivo. O relatório falso aparece como *ABERTO pelo
   Árbitro → isp-mallory (prova verificada)*.
5. **Quem vê o quê**: o JSON que o broker guardou (só base64) e o token TSA (só um hash).
6. *isp-mallory* aparece como **revogado**: já não descarrega nem consegue ler o relatório novo.
7. **Auditoria** → *Executar auditoria* (≈ 30 s, 40/40) e *Leak scan da federação ativa*.

---

## 3. Perguntas prováveis e respostas

### Arquitetura e confiança

**Porque não usar uma chave de grupo distribuída pelo Coordenador?**
Porque o Coordenador ficaria com a chave e poderia ler tudo, o que viola a confidencialidade
face à infraestrutura. Cada mensagem tem uma chave K própria, embrulhada para cada membro ativo
com X25519. Nenhum servidor tem K. O custo é 48 bytes por membro.

**E se o Coordenador mostrar *rosters* diferentes a membros diferentes?**
O *roster* é assinado, encadeado e publicado no registo do broker com carimbo TSA. Todos veem
exatamente o mesmo, e a chave de *tokens* faz parte dele, por isso não há chaves de *tokens*
diferentes por membro (ataque de *tagging*).

**Quem consegue ligar um membro a um relatório?**
Só o Árbitro, e só para relatórios disputados: precisa da chave K, que só um membro disputante
lhe entrega. As corroborações e as disputas não têm *escrow*, por isso ninguém as abre. O
Coordenador conhece membros e chaves, mas não liga mensagens a membros.

**E se o Árbitro for curioso?**
Sem K não vê sequer o *escrow*, porque este está dentro do criptograma. Se receber K de um membro
em conluio, pode abrir esse relatório. Mitigações: Árbitro com limiar k-de-m, limiar de disputas
maior que 1, e resoluções publicadas a todos com prova.

### A assinatura em anel (SLRS)

**O que prova a assinatura?**
O "ou" sobre todos os membros i de: "conheço x tal que P_i = x·B, T = x·H, e o *escrow*
(E1, E2) cifra P_i com aleatoriedade r". É construída com Fiat–Shamir, num anel de desafios
c_{i+1} = H(ctx, compromissos do ramo i).

**Porque é que H = hash_to_curve(âmbito) tem de ter logaritmo discreto desconhecido?**
Se H = h·B com h conhecido, qualquer pessoa calculava h·P_i para todos os membros e encontrava
o que é igual a T. Isso destruía o anonimato. Por isso usamos Elligator 2 (libsodium) e não
"hash para escalar".

**Como se impede a dupla corroboração sem perder o anonimato?**
A etiqueta T = x·H("corroborate|report_id") é determinística: o mesmo membro e o mesmo relatório
dão a mesma T. Membros diferentes, ou relatórios diferentes, dão etiquetas que não se conseguem
ligar (DDH). Descobre-se "é o mesmo membro anónimo" e nada mais.

**E a auto-corroboração?**
O relatório leva a etiqueta do mesmo âmbito que as corroborações. Se o autor corroborar, a sua T
é igual à T do relatório e a corroboração é rejeitada.

**Porque é que um membro não consegue incriminar outro?**
O *escrow* é provado dentro do anel. No ramo onde o signatário conhece o segredo, a prova obriga
a que E decifre para essa mesma chave. Pôr a chave de outro membro faz a verificação falhar
(teste AUTH-5).

**Porque não usar assinaturas de grupo (BBS04, VLR)?**
Têm tamanho O(1), mas: precisam de emparelhamentos; o *opener* pode abrir *qualquer* assinatura
quando quiser; e a revogação VLR liga as assinaturas passadas do revogado. As nossas são O(n),
mas, para federações de dezenas a centenas de membros, isso é aceitável (n = 100 → 9,7 KB e
0,67 s).

### Responsabilização

**O que é a prova DLEQ e para que serve?**
É uma prova de Chaum–Pedersen de que log_B(Y) = log_{E1}(E2 − P): o Árbitro prova que decifrou
bem o *escrow* sem revelar y. Com ela, qualquer membro verifica a abertura e o Árbitro não pode
acusar outro membro (teste ACCT-2).

**Porque é que o autor não pode negar?**
Por três razões: (1) a solidez da SLRS implica que quem assinou conhece o x da chave depositada;
(2) o DLEQ mostra que o depósito abre para P; (3) na inscrição, o próprio membro assinou com x o
registo "P é a minha chave". A única saída seria alegar que a chave estava comprometida, o que
exigiria uma revogação com carimbo anterior ao relatório.

**Porque é que o Árbitro precisa da chave de conteúdo K?**
Porque a assinatura e o *escrow* estão dentro do criptograma. Graças ao compromisso de chave
(kc), K prova também que aquele é *o* texto que todos leram.

### Confidencialidade, integridade e tempo

**Para que serve o compromisso de chave kc?**
O AES-GCM não compromete a chave. Sem kc, um remetente podia dar chaves diferentes a membros
diferentes e fazê-los ler relatórios diferentes a partir do mesmo criptograma (*invisible
salamanders* / *partitioning*). Com kc, quem recebe a chave errada rejeita a mensagem (teste
CONF-2).

**Porquê assinar dentro da cifra e não fora?**
Para o broker não ver etiquetas nem o *escrow*, e para o Árbitro não conseguir abrir sem K. Como
o broker não consegue verificar a assinatura, a admissão faz-se com *tokens* cegos.

**Como se sabe quem reportou primeiro?**
Pela ordem dos tokens TSA, que estão encadeados por hash (Haber–Stornetta). O broker não consegue
reordenar entradas sem ser detetado, e a TSA não consegue antedatar sem partir a cadeia.

**O que é o *beacon*?**
É um token da TSA emitido a cada 5 s, que o membro inclui dentro da mensagem assinada. Prova que
a mensagem foi criada *depois* dele; o carimbo do broker prova que existia *antes*. Se o intervalo
passar de 120 s, a mensagem é rejeitada (pré-calculada ou *replay*).

**Que defesas há contra *replay*?**
Há quatro camadas: a cache de pacotes nos mixes; no broker, *tokens* de uso único e envelopes
duplicados; nos membros, `report_id` único e etiquetas por relatório; e a época e o *beacon*.

**Porque é que um relatório com o período de observação no futuro é rejeitado?**
Não se pode ter observado algo depois do carimbo temporal. Isto também impede antecipar
relatórios.

### Revogação

**O que acontece quando se revoga um membro?**
Abre-se uma época nova. A chave sai do anel e da lista de destinatários, a chave RSA de *tokens*
muda (os *tokens* por gastar deixam de valer) e o certificado mTLS deixa de ser aceite pelo
broker e pelo Coordenador.

**E as mensagens antigas do revogado?**
Continuam anónimas. A revogação nunca precisa de reconhecer as assinaturas do revogado, porque o
anel é a lista explícita de membros ativos. Por isso não há perda de *backward unlinkability*.

**Um membro offline perde mensagens?**
Não. O broker guarda o registo e o membro descarrega desde o último número de sequência. Como
era membro ativo, era destinatário.

### Rede

**O que vê cada mix? E se conspirarem?**
O Mix1 vê o endereço de quem envia e um blob para o Mix2. O Mix2 vê o destino, mas não a origem.
Se o Mix1 e o Mix2 conspirarem, ligam um IP a um envelope cifrado, mas continuam sem ver o
conteúdo, e ninguém fora dos membros vê a etiqueta.

**Porque é que os pacotes têm todos o mesmo tamanho?**
Para que relatórios, corroborações, disputas e pacotes *dummy* não se distingam pelo tamanho.

**Porque é que todos descarregam tudo?**
Para que o padrão de acesso não revele nada (é uma forma trivial de PIR). Além disso, o
enunciado exige que tudo chegue a todos.

### Não-ligabilidade

**Que nível escolheram?**
"Por relatório". Os relatórios são totalmente não-ligáveis. As corroborações e as disputas só se
ligam dentro do mesmo relatório, que é o mínimo para impedir duplicados.

**Que riscos ficam?**
Um conjunto de anonimato pequeno; o conteúdo pode revelar o ponto de observação; o conluio de
n−1 membros; o Árbitro em conluio com um membro; chaves fantoche do Coordenador (mitigadas por
o *roster* ser público e assinado); a reinscrição de um operador com outra chave; e a correlação
temporal quando há pouco tráfego.

---

## 4. Onde está cada coisa no código

| Tema | Ficheiro |
|---|---|
| Grupo edwards25519, hash-to-curve | `siren/crypto/ec.py` |
| SLRS (anel + etiqueta + escrow) | `siren/crypto/ringsig.py` (`sign`, `verify`, `open_escrow`) |
| Schnorr (prova de posse), DLEQ | `siren/crypto/zkp.py` |
| Cifra multi-destinatário + kc | `siren/crypto/hybrid.py` |
| RSA cego RFC 9474 | `siren/crypto/blindrsa.py` |
| Tokens TSA encadeados | `siren/crypto/timestamp.py`, `siren/services/tsa.py` |
| Esquema JSON, âmbitos, padding | `siren/protocol/messages.py` |
| Verificação feita por cada membro | `siren/protocol/verify.py` (`FeedProcessor`) |
| Inscrição, revogação, tokens | `siren/services/coordinator.py` |
| Admissão e registo | `siren/services/broker.py` |
| Disputas e abertura | `siren/services/arbiter.py` |
| Mixes e camadas onion | `siren/services/mix.py`, `siren/net/onion.py` |
| Cliente do membro | `siren/client/member.py` |
| Auditoria e ataques | `siren/audit/checks.py`, `siren/audit/attacks.py` |

## 5. Comandos

```bash
python -m siren audit
```
```bash
python -m pytest -q tests
```
```bash
python -m siren console --fresh
```
```bash
python -m siren.bench --sizes 5,10,25,50,100
```
