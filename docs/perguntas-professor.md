# Perguntas para o professor

## Respondidas nas aulas

1. **Pode ser tudo no mesmo programa, ou quer servidores separados a comunicar pela rede?**
   → Não pode ser só uma simulação. O **Broker tem de ser o Kafka**, em modo *vanilla* (sem a segurança dele), com toda a segurança feita por nós por cima.
2. **Podemos fazer nós a TSA?**
   → Sim.
3. **E o problema do IP?**
   → **Tor só se for real.** Se não, basta discuti-lo no relatório.
4. **Onde fica o código partilhado (por exemplo, as assinaturas)?**
   → Num **package nosso** que as partes importam. É a pasta `src/`.

5. **O Coordinator pode conseguir ler os relatórios (por ter a chave do grupo)?**
   → **Não.** Passámos a usar uma chave por relatório, com uma cópia para cada membro ativo (cifra híbrida).

6. **Tem de ser mesmo o Kafka?**
   → **Não.** O enunciado é ambíguo de propósito. Podem ser programas Python separados. Vamos usar `xmlrpc`.

## Por perguntar

1. Pode ser com `xmlrpc` (biblioteca padrão do Python) sem TLS, já que toda a segurança está na nossa criptografia?

## Já decidido pelo grupo
- Biblioteca de criptografia: a `cryptography` (a das aulas).
- Interface: linha de comandos (a estética não é avaliada).
- O código tem de ser simples, para todos o conseguirem explicar na discussão.
