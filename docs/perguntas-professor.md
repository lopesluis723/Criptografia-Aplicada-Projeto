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

## Por perguntar

1. Além do Broker (Kafka), o **Coordinator, a TSA e o Arbiter também têm de ser programas separados**, ou podem ser classes chamadas diretamente pelos membros?
2. Se forem separados, pode ser com `xmlrpc` (biblioteca padrão do Python) sem TLS, já que toda a segurança está na nossa criptografia?
3. Podemos usar a biblioteca `kafka-python` (ou a `confluent-kafka`) para falar com o Kafka, além da `cryptography`?

## Já decidido pelo grupo
- Biblioteca de criptografia: a `cryptography` (a das aulas).
- Interface: linha de comandos (a estética não é avaliada).
- O código tem de ser simples, para todos o conseguirem explicar na discussão.
