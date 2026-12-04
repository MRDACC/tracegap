# Próxima sessão: ponto de partida

Escrito em 2026-12-04, no fim da sessão que levou o TraceGap à versão 0.2.0. Complementa o [follow-up](./follow-up.md) (lista completa do que foi feito) e o [CHANGELOG](../CHANGELOG.md).

---

## 1. Estado em que ficou

- **Nada da 0.2.0 está commitado.** O último commit é `73a13f5`; há 58 ficheiros alterados ou novos no working tree.
- `make check` passa: 67 testes Rust, 8 testes dos scripts, `fmt` e `clippy` limpos.
- Validação ao vivo concluída (detalhe em *Validated Lab Results* no README):
  - Tetragon 1.8 no kernel 7.3 desta máquina: naive 1 PARTIAL + 10 BLIND_SPOT; hardened e lsm 11 DETECTED.
  - Tetragon 1.6, 1.7 e 1.8, auditd e Falco numa VM Ubuntu 24.04 (kernel 6.8).
- Lab desligado, VM apagada. O Docker ficou ligado, com as imagens do Tetragon 1.6/1.7/1.8, `falcosecurity/falco` (só na VM) e `rust:1-bookworm`.

---

## 2. Revisão de código

Feita: 1 problema importante e 5 menores, todos por corrigir. Detalhe na secção 7.

---

## 3. Ordem sugerida para a próxima sessão

1. Corrigir o que a revisão de código encontrou (secção 7), começando pela corrida na rotação do log.
2. Commit da 0.2.0 (pode ser um só commit ou dividido por área: sondas, sensores, correlator, live, políticas, testes, docs).
3. Push e ver o CI no GitHub. Os passos novos ainda nunca correram lá:
   - `python3 -m unittest` dos scripts;
   - gate das capturas hardened e lsm (`--fail-on`);
   - orçamento de desempenho (`scripts/bench.py --mb 100 --max-seconds 2 --max-rss-mb 300`).
4. Se o CI passar: *tag* `v0.2.0`.
5. Depois, as falhas pequenas da secção 4.
6. Rever também a secção "Por fazer" do [follow-up.md](./follow-up.md), que tem itens que não estão aqui:
   - validar noutras distribuições (por exemplo Debian 12, kernel 6.1);
   - testar auditd e Falco no kernel 7.3 desta máquina;
   - as ideias: pares `IORING_OP_RECV` e `vmsplice`, anonimizador para capturas Falco e auditd, avaliar as regras por omissão do Falco, mapear PIDs entre namespaces, políticas Tetragon sem filtros de laboratório.

---

## 4. Falhas pequenas conhecidas (por corrigir)

- [ ] **SARIF aponta sempre para a política naive do Tetragon** (`DEFAULT_POLICY_URI`), mesmo com `--sensor falco` ou `auditd`. O valor por omissão de `--sarif-policy` devia depender do sensor (`policies/falco/naive.yaml`, `policies/auditd/naive.rules`).
- [ ] **Formato de captura continua na versão 1** apesar dos campos novos (`syscall_arg`, `new_user_ns`). Funciona porque são opcionais, mas um TraceGap 0.1 lê uma captura 0.2 e ignora-os sem avisar. Ponderar subir para versão 2 e aceitar a 1 na leitura.
- [ ] **Anonimizador só trata capturas do Tetragon.** As fixtures `testdata/vm/` (Falco, auditd) foram limpas à mão; só contêm o utilizador `lab` e caminhos da VM.
- [ ] **A animação `docs/assets/demo.svg` só mostra o Tetragon.**
- [ ] **O CI não corre nenhum sensor real.** `tests/probes_live.rs` corre as sondas verdadeiras mas com eventos sintéticos. A validação com sensor é manual (lab e VM).
- [ ] **Possíveis problemas no runner do GitHub (Ubuntu 24.04):** AppArmor restringe user namespaces e o `userfaultfd` pode estar limitado. Os testes aceitam pernas que falham, mas não foi confirmado lá.

---

## 5. Limites que não se resolvem com código

São propriedades dos sensores, do kernel ou do ambiente. O TraceGap reporta-os, não os pode corrigir.

### Sensores
- **Falco não vê operações io_uring.** Só regista `io_uring_enter`, sem o que foi submetido. Os pares `io`, `net` e `send` são sempre BLIND_SPOT com Falco, e isso é um resultado verdadeiro.
- **Falco reporta `execveat` como `execve`.** O par `exec` fica PARTIAL (o binário aparece como `memfd:`), não há como distinguir a syscall.
- **auditd 3.1 não sabe nomear `IORING_OP_SEND`** numa regra io_uring; o par `send` fica BLIND_SPOT no perfil hardened.
- **auditd regista `IORING_OP_OPENAT` sem o caminho** (`name=(null)`); por isso `io` fica PARTIAL.
- **auditd `PROCTITLE`** pode mostrar a linha de comandos do processo anterior ao `execve`; o TraceGap ignora-o e retira-o das capturas.
- **Regras auditd começam com `-D`**, que apaga todas as regras carregadas. Só em máquinas de teste.

### Kernel
- **Inlining:** com Clang ThinLTO (kernel 7.3 desta máquina), kprobes em `__x64_sys_openat`, `__x64_sys_connect`, `security_file_open`, `tcp_sendmsg`, `security_file_permission` e outros carregam mas nunca disparam. Depende de como cada kernel foi compilado; cada kernel novo tem de ser validado.
- **Índices dos tracepoints** contam os campos `common_*` e podem mudar entre kernels; `make check-tracepoints` verifica-os com o lab ligado.
- **BPF-LSM só existe se o kernel arrancar com `bpf` em `lsm=`.** Sem isso, o perfil `lsm` não carrega (`scripts/lab.sh` avisa).
- **io_uring no auditd precisa de kernel 5.16+.**
- **Nomes `__x64_sys_*` são de x86_64.** Os ficheiros usam `call: "sys_*"` com `syscall: true` (o Tetragon põe o prefixo certo), mas arm64 nunca foi validado ao vivo.

### Tetragon
- **Versões antigas não arrancam em kernels recentes:** 1.3, 1.6 e 1.7 falham a ler o BTF do kernel 7.3. Só a 1.8 funciona aqui.
- **`lsmhooks` sem seletor carregam mas não publicam eventos** (1.8). Todas as entradas LSM do perfil levam um seletor.
- **Tracepoints com `type: "int"` dão sempre `0` na 1.6/1.7.** As políticas usam `uint64`/`uint32`.
- **Uma política não pode misturar `kprobes`, `tracepoints` e `lsmhooks`**; cada perfil está dividido em vários ficheiros.

### Ambiente
- **PID namespaces:** a correlação ao vivo precisa que o sensor e o TraceGap vejam os mesmos PIDs. Num contentor sem `--pid=host` o resultado sai errado; `run --events` recusa (`--allow-pid-namespace` força).
- **Sysctls, seccomp e LSMs** podem impedir `userfaultfd`, `io_uring`, `pidfd_getfd` ou user namespaces. A perna aparece como INVALID_CONTROL com o erro; não é um ponto cego.
- **Privilégios:** os sensores precisam de root; o TraceGap não. O log tem de ser legível pelo utilizador (o lab exporta com `0644`; no auditd usar `log_group`).
- **As políticas são de laboratório.** Filtram pelo binário `tracegap`, ficheiros `.canary` e descritores fixos. Provam que os hooks funcionam, mas não detetam nada fora do TraceGap.

---

## 6. Decisões que são tuas

- Commit num só ou dividido, e quando fazer push.
- Publicar a release `v0.2.0`.
- Reportar ao projeto Tetragon os dois comportamentos acima (LSM sem seletor; `int` a `0` na 1.6/1.7). Nada foi enviado.
- Apagar as imagens Docker que ficaram (Tetragon 1.6/1.7, `rust:1-bookworm`).

---

## 7. Resultado da revisão de código

Feita em 2026-12-04 sobre as alterações por commitar (`/code-review high`). `cargo test` passa e as capturas hardened dão 11/11 DETECTED. Nenhuma destas correções foi aplicada ainda.

### Importante
- [ ] **`src/live.rs:144` — corrida na rotação do log pode perder um ficheiro inteiro.** Em `LogFollower::poll`, a identidade do ficheiro atual é lida *antes* de procurar os ficheiros rodados e de abrir o novo. Se o sensor rodar outra vez nesse intervalo, o ficheiro que era o atual é excluído da procura e nunca é aberto: as suas linhas perdem-se e a matriz mostra falsos BLIND_SPOT ou INVALID_CONTROL. Só acontece com rotações muito seguidas (política naive num sistema ocupado).
  **Correção:** não excluir `current` em `rotated_siblings`; usar a identidade do novo tail depois de aberto (ou repetir até a identidade estabilizar). Acrescentar um teste com duas rotações seguidas dentro de um `poll`.

### Menores
- [ ] **`src/live.rs:262` — com auditd, o sentinela pode passar despercebido.** Um evento audit ocupa várias linhas; se a leitura cair entre `SYSCALL` e `EXECVE` do sentinela, nenhum dos pedaços tem o canário. A execução espera então os 10 s completos. **Correção:** guardar o último grupo (stamp) incompleto até à leitura seguinte, ou até ao registo `EOE`.
- [ ] **`scripts/check_tracepoints.py:49` — pode estragar kprobes.** Depois de uma secção `tracepoints:`, uma linha `- index: N # campo` numa secção `kprobes:`/`lsmhooks:` ainda é verificada contra o último tracepoint, e `--fix` reescreve-a. Hoje não afeta nenhuma política do repositório (os comentários `# campo` só existem nos tracepoints). **Correção:** limpar o estado ao ver `kprobes:`, `lsmhooks:` ou `- call:`.
- [ ] **`.github/workflows/ci.yml` — orçamento de desempenho pode falhar por azar.** 2 s para 100 MB em runners partilhados. **Correção:** alargar o limite no CI ou pôr o passo com `continue-on-error` e manter o limite estrito no `make bench`.
- [ ] **`src/main.rs:37` — ajuda desatualizada.** `tracegap run --help` ainda diz "live Tetragon JSONL log". **Correção:** descrever um log de sensor escolhido com `--sensor`.
- [ ] **`scripts/anonymize_capture.py:103` — crash com linha JSON que não é objeto** (por exemplo `42`): dá `TypeError` em vez da mensagem de erro. **Correção:** verificar `isinstance(event, dict)` primeiro.

---

## 8. Como retomar

```bash
cd ~/Documentos/GitHub/tracegap
git status                    # confirmar que o trabalho da 0.2.0 continua por commitar
make check
sudo systemctl start docker   # num terminal teu; o Docker está desativado por omissão
make lab-up-hardened && cargo build --release
./target/release/tracegap run --events tmp/tetragon/tetragon.log
make lab-down
```
