# Plataforma de partilha anónima de incidentes

Projeto de grupo de **Criptografia Aplicada** (Mestrado em Redes de Computadores, UMinho, 2026/27).

Operadores de rede partilham relatórios de incidentes (DDoS, scanning, botnets, hijacking) de forma cifrada e anónima. Em caso de disputa, o Arbiter consegue revelar o autor.

- **Contexto completo e estado atual:** [`CONTEXTO.md`](CONTEXTO.md). Comecem por aqui.
- Desenho: [`docs/desenho.md`](docs/desenho.md)
- Calendário: [`PLANO.md`](PLANO.md)
- Perguntas ao professor: [`docs/perguntas-professor.md`](docs/perguntas-professor.md)
- Entrega: 8 jan 2027 · Discussão: 12 jan 2027

## Estrutura
```
main.py               demonstração do fluxo completo (funciona no fim da fase 5)
src/                  o nosso package (importado por todas as partes)
  crypto_utils.py     funções criptográficas (cryptography)            ✅ feito
  report.py           validação do JSON do relatório                    ✅ feito
  envelope.py         hash do envelope (o que a TSA carimba)            ✅ feito
  broker.py           guarda e distribui envelopes (vai ser o Kafka)    ✅ feito
  tsa.py              timestamps                                        ✅ feito
  coordinator.py      registo, revogação, épocas                        ✅ feito
                      pseudónimos (assinatura cega)                     ✅ feito
  member.py           entrar, publicar e ler cifrado, pseudónimo,       ✅ feito
                      escrow, disputas
                      corroborar                                        ⬜ fase 5
  arbiter.py          resolve disputas                                  ✅ feito
tests/                testes unitários e de ataque (93 a passar)
examples/             relatório de exemplo do enunciado
docs/                 desenho e perguntas ao professor
```
Os métodos por fazer têm `raise NotImplementedError` e um comentário a explicar os passos.

## Como correr
```bash
pip install -r requirements.txt
python3 -m unittest discover -s tests -t . -v   # testes (na pasta principal)
python3 main.py                                  # demo (funciona no fim da fase 5)
```
