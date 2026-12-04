# Follow-up: estado atual e próximos passos

Última atualização: 2026-12-04. Este documento resume o que foi feito na revisão de dezembro de 2026 e lista o que falta fazer, por prioridade. Marca as caixas à medida que fores avançando.

---

## 1. Ponto de situação (o que já está feito)

### Qualidade e correção
- [x] 9 bugs corrigidos na primeira revisão:
  - a app podia bloquear para sempre (`net`, `ptrace`);
  - blind spots falsos quando a sonda não corre;
  - PID do alvo ignorado no `memory`;
  - eventos contados no par errado;
  - linhas parciais no modo live;
  - códigos de cor em ficheiros;
  - caminhos do SARIF;
  - caminho do log no README.
- [x] Parser do Tetragon ~8× mais rápido e com ~4× menos memória (log de 300 MB: 1,24 s → 0,15 s), com saída idêntica, verificada por um teste diferencial com 20 000 eventos aleatórios.
- [x] Suite de testes: de 5 para **47 testes**:
  - CLI ponta a ponta;
  - sondas reais;
  - capturas reais do Tetragon;
  - rotação de logs.

### Funcionalidades novas
- [x] `--fail-on blind-spot,partial,invalid-control`: gate de CI que sai com o código `3`.
- [x] Espera adaptativa no modo live (`--settle-ms` / `--max-wait-ms`).
- [x] `--sarif-policy <ficheiro>`.
- [x] `run --save-capture <ficheiro>`: grava uma captura reproduzível; o `correlate` reproduz o relatório live.
- [x] Leitura do log que resiste à rotação do Tetragon.
- [x] `scripts/anonymize_capture.py`, para anonimizar capturas antes de as partilhar.

### Validação real (Tetragon v1.8.0, Linux 7.3 CachyOS, Clang ThinLTO)
- [x] Política naive: `exec` PARTIAL e os outros 4 pares em BLIND_SPOT.
- [x] Política hardened: os 5 pares em DETECTED.
- [x] Políticas corrigidas com base em eventos reais. Os detalhes estão no README, secção *Validated lab results*.
- [x] Fixtures `testdata/*_policy_tetragon.jsonl` substituídas por capturas reais anonimizadas.

---

## 2. Prioridade alta: fazer a seguir

- [ ] **Fazer commit do trabalho.** Nada foi commitado. Há renames já em *staged* (`testdata/` → `testdata/synthetic/`) e ficheiros novos por adicionar. Sugestão de divisão em commits:
  1. `fix(probes)`: timeouts em `net`, TRACEME negado em `memory`, `EINTR`, flags de ficheiros temporários.
  2. `perf(sensors)`: parser em streaming, paralelo e tolerante, com teste diferencial.
  3. `fix(correlator)`: falha de sonda, argumentos de PID, filtros de evidência, `connect` por tracepoint.
  4. `feat(cli)`: `--fail-on`, espera adaptativa, `--sarif-policy`, `--save-capture`, rotação do log.
  5. `fix(policies)`: políticas validadas no Tetragon v1.8, compose v1.8 com permissões 0644.
  6. `test`: capturas reais, anonimizador, testes de CLI e de sondas.
  7. `docs`: README, arquitetura, threat model e este ficheiro.
- [ ] **Confirmar que o CI passa no GitHub.** Os testes `tests/probes_live.rs` e `tests/cli_tests.rs` correm as sondas reais no runner `ubuntu-latest`. Foram escritos para tolerar ambientes sem io_uring ou userns, mas é preciso ver o primeiro run verde.
- [ ] **Acrescentar um gate de regressão no CI** para a política hardened:
  ```yaml
  - name: Hardened policy must have no gaps
    run: cargo run -- correlate --input testdata/hardened_policy_tetragon.jsonl --fail-on blind-spot,partial,invalid-control
  ```
- [ ] **Corrigir a inconsistência de versões.** O `Cargo.toml` diz `0.1.0`, mas o README fala em "Supported (`v0.2+`)". Com estas mudanças faz sentido lançar a **0.2.0** com um `CHANGELOG.md`.
- [ ] **Limpar o log antigo no arranque do lab.** Depois de recriar o contentor, um `tetragon.log` já existente mantém a permissão `600` e o TraceGap não o consegue ler sem `sudo`. Hoje resolve-se à mão com `docker exec tracegap-tetragon chmod 644 /var/run/cilium/tetragon/tetragon.log`. Uma opção é pôr nos alvos `lab-up-*` do `Makefile` um passo que arquive ou apague `tmp/tetragon/*.log` antes de arrancar.

---

## 3. Validação noutros ambientes

As políticas foram validadas **só** num kernel 7.3 x86_64 compilado com Clang ThinLTO.

- [ ] **Kernel sem LTO**, por exemplo Ubuntu 24.04 (6.8) ou Debian 12 (6.1):
  - confirmar que os tracepoints `syscalls:sys_enter_openat` (índice 6) e `sys_enter_connect` (índice 5) têm a mesma ordem de campos;
  - verificar se `__x64_sys_openat` e `security_file_open` voltam a disparar. Se sim, documentar que o problema é específico de LTO.
- [ ] **arm64**: as políticas usam nomes `__x64_sys_*`, que não existem em arm64 (`__arm64_sys_*`). Criar variantes por arquitetura ou usar só tracepoints.
- [ ] **Índices de tracepoints**: o índice conta os campos `common_*`, e kernels com mais campos comuns (por exemplo `common_preempt_lazy_count`) deslocam os índices. Ideia: um script que gera as políticas a partir de `/sys/kernel/tracing/events/.../format`.
- [ ] **BPF-LSM**: perceber porque os `lsmhooks` (`file_open`, `ptrace_traceme`) carregam mas ficam com `NPOST=0`. Testar com `bpftrace` (`lsm:file_open`), consultar as issues do Tetragon e, se for bug, reportá-lo upstream. Se funcionar, os hooks LSM são mais robustos do que os kprobes.
- [ ] **Outras versões do Tetragon** (1.6 e 1.7): confirmar o formato `/dev/fd/N` do `execveat` e a presença de `linux_binprm_arg.path`.
- [ ] **PID namespaces**: o modo live assume que o TraceGap e o Tetragon veem os mesmos PIDs. Testar com o TraceGap dentro de um contentor e documentar ou suportar o mapeamento de PIDs (Tetragon com `--enable-process-ns` dá os PIDs por namespace).

---

## 4. Melhorias de correlação e de sondas

- [ ] **O par `process` não mede namespaces.** Hoje mede só a *criação* do processo (fork vs clone3). A sonda moderna usa `CLONE_NEWUSER`, mas nada verifica se o sensor regista o namespace novo. Ideia: comparar os campos `ns` do evento de exec do filho (com `--enable-process-ns`) com os do pai.
- [ ] **A regra do `connect` clássico é frágil.** Qualquer `sys_enter_connect` do orquestrador conta como evidência clássica. Se o TraceGap passar a fazer outras ligações (telemetria, DNS), isto parte. Ideia: guardar o fd do socket clássico em `ProbeExecution` e comparar com o `int_arg` do tracepoint.
- [ ] **O PARTIAL do `exec` é heurístico.** Depende de marcadores de caminho (`memfd:`, `(deleted)`, `/dev/fd/`). Seria mais robusto comparar o binário reportado com o caminho real que a sonda usou.
- [ ] **Terminar a espera mais cedo**: em vez de esperar sempre pelo período de silêncio, parar assim que todas as pernas tiverem evidência (ou ao fim de `--max-wait-ms`). Com a política naive, o log nunca fica em silêncio e a espera chega sempre ao máximo de 10 s.
- [ ] **Reduzir o ruído da política naive**: o tracepoint `sys_enter_openat` apanha o sistema inteiro e roda o log a cada ~7 s. Testar seletores do Tetragon em tracepoints (por exemplo `matchArgs` com prefixo `/tmp/tg-` ou `matchBinaries`), sem desvirtuar o objetivo "naive".
- [ ] **Pares novos** (técnicas modernas candidatas):
  - [ ] `openat2` (`RESOLVE_*`) vs `openat`
  - [ ] io_uring `SEND`/`RECV` vs `send`/`recv`
  - [ ] `pidfd_open` + `pidfd_getfd` (roubo de descritores) vs `ptrace`
  - [ ] `splice`/`vmsplice` vs `read`/`write`
  - [ ] `mmap(PROT_EXEC)` de um memfd sem `execve` (carregamento reflexivo)
  - [ ] `userfaultfd`
- [ ] **Outros sensores**: a trait `TelemetrySensor` já existe; falta implementar Falco (JSON) e auditd. Os testes diferenciais e o formato de captura podem ser reutilizados.

---

## 5. Ferramentas, segurança e manutenção

- [ ] **API gRPC do Tetragon no lab**: com `network_mode: host`, a API fica em `localhost:54321` sem TLS. Avaliar desligá-la no `deploy/docker-compose.yml`, se o Tetragon permitir uma `--server-address` vazia, ou documentar o uso só em máquinas de utilizador único.
- [ ] **Testes para `scripts/anonymize_capture.py`**: hoje só foi validado manualmente. Garantir com testes que nunca escapa nada, incluindo os `exec_id` em base64.
- [ ] **Benchmarks reproduzíveis**: adicionar um gerador de log grande e um alvo `make bench`, ou `criterion`, para detetar regressões de desempenho. Referência atual: log de 300 MB em ~0,15 s e 84 MB de RAM (antes 1,24 s e 347 MB).
- [ ] **`cargo audit` local**: corre no CI, mas não está instalado nesta máquina.
- [ ] **Atualizar o `docs/assets/demo.svg`** com a matriz real (naive vs hardened validados).

---

## 6. Como retomar o trabalho (checklist rápida)

```bash
# 1. Verificar que está tudo verde
make check

# 2. Ligar o Docker (está desativado por omissão nesta máquina; pede sudo,
#    corre num terminal teu e não dentro do Claude Code)
sudo systemctl start docker

# 3. Lab live (sem sudo para o TraceGap)
cargo build --release
make lab-up-naive        # ou: make lab-up-hardened
docker exec tracegap-tetragon chmod 644 /var/run/cilium/tetragon/tetragon.log   # se o log já existia
./target/release/tracegap run --events tmp/tetragon/tetragon.log --save-capture tmp/run.capture.jsonl

# 4. Reproduzir uma captura offline
./target/release/tracegap correlate --input tmp/run.capture.jsonl

# 5. Desligar no fim (a política naive monitoriza todos os openat do sistema)
make lab-down
```

Para transformar uma captura nova em fixture, usa `scripts/anonymize_capture.py` com `--forbid` para o hostname e a home. Instruções completas no README.
