# Plataforma de partilha anónima de incidentes

Projeto de grupo de **Criptografia Aplicada** (Mestrado em Redes de Computadores, UMinho, 2026/27).

Operadores de rede partilham relatórios de incidentes (DDoS, scanning, botnets, hijacking) de forma cifrada e anónima. Em caso de disputa, o Arbiter consegue revelar o autor.

- Desenho: [`docs/desenho.md`](docs/desenho.md)
- Calendário: [`PLANO.md`](PLANO.md)
- Entrega: 8 jan 2027 · Discussão: 12 jan 2027

## Estrutura
```
main.py               demonstração do fluxo completo
src/
  crypto_utils.py     funções criptográficas (cryptography)   ✅ feito
  report.py           validação do JSON do relatório           ✅ feito
  coordinator.py      registo, revogação, épocas, pseudónimos  ⬜ por fazer
  member.py           publicar, corroborar, ler, disputas      ⬜ por fazer
  broker.py           guarda e distribui envelopes             ⬜ por fazer
  tsa.py              timestamps                               ⬜ por fazer
  arbiter.py          resolve disputas                         ⬜ por fazer
tests/                testes unitários
examples/             relatório de exemplo do enunciado
docs/                 desenho e perguntas ao professor
```
Os métodos por fazer têm `raise NotImplementedError` e um comentário `TODO` a explicar os passos.

## Como correr
```bash
pip install -r requirements.txt
python3 -m unittest discover -s tests -t . -v   # testes
python3 main.py                                  # demo (funciona quando as classes estiverem feitas)
```
