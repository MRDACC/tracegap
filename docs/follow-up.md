# Follow-up: estado atual e próximos passos

Última atualização: 2026-12-04 (versão 0.2.0). Resume o que está feito e o que ainda falta. O detalhe das mudanças está no [CHANGELOG](../CHANGELOG.md) e os resultados em *Validated Lab Results* no README.

---

## 1. Feito

### Prioridade alta
- [x] Commit do trabalho da primeira revisão (`73a13f5`), com o CI verde no GitHub.
- [x] Gate de regressão no CI para as políticas hardened e lsm, testes dos scripts e orçamento de desempenho.
- [x] Versão 0.2.0 e `CHANGELOG.md`.
- [x] Arranque do lab limpa o log antigo (`scripts/lab.sh`, usado pelos alvos `make lab-up-*`).

### Validação noutros ambientes
- [x] Kernel sem LTO (Ubuntu 24.04, 6.8, numa VM): mesmas matrizes; os kprobes que ficam mudos no 7.3 disparam aqui.
- [x] Índices dos tracepoints: `scripts/check_tracepoints.py` verifica e corrige (`make check-tracepoints`).
- [x] BPF-LSM: funciona. No Tetragon 1.8, um `lsmhooks` **sem seletor** carrega mas não publica eventos. A conclusão anterior de que ficavam mudos estava errada. Há agora um perfil `policies/lsm/`.
- [x] Tetragon 1.6.0 e 1.7.0: validados no 6.8 (exigem tipos inteiros explícitos nos tracepoints). No 7.3 não arrancam.
- [x] PID namespaces: testado num contentor; os resultados saíam errados, por isso `run --events` passa a recusar (`--allow-pid-namespace` para forçar).

### Correlação e sondas
- [x] O par `process` indica se o sensor reflete o novo user namespace.
- [x] `connect` clássico identificado pelo descritor fixo (700), não por "qualquer connect".
- [x] `exec` PARTIAL também quando o binário reportado não é o canário em disco.
- [x] A espera termina mais cedo (evento sentinela), mesmo com o log ruidoso.
- [x] Menos ruído na política naive (seletores nos tracepoints).
- [x] Pares novos: `openat2`, `send` (io_uring), `splice`, `fdtheft`, `mmap`, `uffd` (11 no total).
- [x] Sensores Falco e auditd, com regras naive/hardened validadas ao vivo na VM.

### Ferramentas e segurança
- [x] API gRPC e *health server* do Tetragon deixam de estar expostos na rede do host.
- [x] Testes do anonimizador, `make bench` e `demo.svg` com as matrizes reais.
- [x] `cargo audit` (corrido num contentor): 48 dependências, sem vulnerabilidades.
- [x] Correlação offline numa só passagem (300 MB: ~0,20 s; o commit anterior fazia ~0,25 s no mesmo log, com menos pares).

---

## 2. Por fazer

### Precisa de ti
- [ ] **Commit e push** das mudanças da 0.2.0 e confirmar o CI verde no GitHub. O workflow tem passos novos que ainda não correram lá.
- [ ] Decidir se publicas uma *tag*/release `v0.2.0`.
- [ ] Decidir se reportas ao Tetragon (a) os hooks LSM sem seletor que não publicam eventos e (b) os inteiros a `0` com `type: "int"` em tracepoints no 1.6/1.7. Vale a pena reproduzir com uma política mínima antes.

### Sem ambiente disponível
- [ ] **arm64**: o código compila (`cargo check`), mas políticas e regras não foram validadas ao vivo.
- [ ] Outras distribuições (por exemplo Debian 12, 6.1).
- [ ] auditd e Falco no kernel 7.3 (só foram validados na VM 6.8).

### Ideias
- [ ] Pares `IORING_OP_RECV` e `vmsplice`.
- [ ] Anonimizador para capturas auditd e Falco (hoje só Tetragon).
- [ ] Avaliar as regras **por omissão** do Falco e conjuntos de regras auditd conhecidos.
- [ ] Mapear PIDs entre namespaces em vez de recusar.
- [ ] Políticas Tetragon sem os filtros de laboratório (nome do binário, ficheiros `.canary`), para uso real.

---

## 3. Como retomar o trabalho

```bash
make check                 # formatação, clippy, testes Rust e dos scripts
sudo systemctl start docker   # num terminal teu (o Docker está desativado por omissão)
cargo build --release
make lab-up-hardened       # ou lab-up-naive / lab-up-lsm
./target/release/tracegap run --events tmp/tetragon/tetragon.log --save-capture tmp/run.capture.jsonl
make check-tracepoints     # com o lab ligado
make lab-down
make bench
```

Para auditd e Falco, vê a secção *Live: auditd and Falco* do README. Usa uma máquina de testes: as regras auditd substituem as que estiverem carregadas.
