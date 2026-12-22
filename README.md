# Plataforma de partilha anónima de incidentes

Projeto de grupo de **Criptografia Aplicada** (Mestrado em Redes de Computadores, UMinho, 2026/27).

Operadores de rede partilham relatórios de incidentes (DDoS, scanning, botnets, hijacking) de forma cifrada e anónima. Em caso de disputa, o Arbiter consegue revelar o autor.

- **Contexto completo e estado atual:** [`CONTEXTO.md`](CONTEXTO.md). Comecem por aqui.
- Desenho: [`docs/desenho.md`](docs/desenho.md)
- Calendário: [`PLANO.md`](PLANO.md)
- Perguntas ao professor: [`docs/perguntas-professor.md`](docs/perguntas-professor.md)
- Entrega: 8 jan 2027 · Discussão: 12 jan 2027

## Como correr (cada entidade num terminal)
Na pasta principal, por esta ordem:
```bash
python3 servidor_broker.py          # terminal 1
python3 servidor_tsa.py             # terminal 2
python3 servidor_coordinator.py     # terminal 3 (aceita: membros | revogar <nome> | epoca)
python3 servidor_arbiter.py         # terminal 4
python3 membro.py ISP-A             # terminal 5
python3 membro.py ISP-B             # terminal 6
python3 membro.py Campus-C          # terminal 7
```
Comandos de um membro: `publicar [ficheiro]`, `ler`, `relatorios`, `corroborar <id>`,
`disputa <id> [motivo]`, `rejeitados`, `sair` (no `<id>` basta o início do report_id).

Os programas falam pela rede com XML-RPC (biblioteca padrão do Python). O transporte
não é seguro e não precisa de ser: toda a segurança está nos envelopes.

## Estrutura
```
servidor_*.py         um programa por servidor (Broker, TSA, Coordinator, Arbiter)
membro.py             o programa de um membro (os comandos)
ataques.py            os ataques que o sistema trava, explicados em português
main.py               a mesma história, tudo num só programa (sem rede)
src/                  o nosso package (importado por todos os programas)
  rede.py             comunicação pela rede (XML-RPC)
  crypto_utils.py     funções criptográficas (cryptography)            ✅ feito
  report.py           validação do JSON do relatório                    ✅ feito
  envelope.py         hash do envelope (o que a TSA carimba)            ✅ feito
  broker.py           guarda e distribui envelopes (vai ser um servidor)  ✅ feito
  tsa.py              timestamps                                        ✅ feito
  coordinator.py      registo, revogação, épocas, lista assinada        ✅ feito
                      pseudónimos (assinatura cega)                     ✅ feito
  member.py           entrar, publicar e ler cifrado, pseudónimo,       ✅ feito
                      escrow, disputas
                      corroborar                                        ✅ feito
  arbiter.py          resolve disputas                                  ✅ feito
tests/                testes unitários e de ataque (113 a passar)
examples/             relatório de exemplo do enunciado
docs/                 desenho e perguntas ao professor
```

## Ataques (para mostrar)
```bash
python3 ataques.py     # 22 ataques, cada um com o motivo por que foi travado
```

## Testes
```bash
pip install -r requirements.txt
python3 -m unittest discover -s tests -t . -v   # testes (na pasta principal)
```
