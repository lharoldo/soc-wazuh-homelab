# soc-wazuh-homelab — um SOC caseiro com Wazuh

SOC (centro de operações de segurança) de um homelab real: hipervisor Proxmox com containers LXC,
roteadores OpenWrt, NAS Synology e um PBX Asterisk, todos vigiados por **Wazuh 4.14**. O foco não é
instalar o Wazuh (isso é um comando); é o que vem depois: **tirar o ruído até o painel só ficar vermelho
quando houver algo para fazer**, avisar no celular só o que é sério e transformar vulnerabilidades
em uma fila de trabalho que zera.

## O problema
- Instalação padrão do Wazuh num homelab com containers = **centenas de alertas amarelos e vermelhos**, quase
  todos rotina (LXC, Proxmox, backup, atualização de pacote). Com tudo vermelho, nada é vermelho.
- Roteadores, NAS e PBX não rodam agente; os logs deles chegam por syslog num formato que o Wazuh não decodifica.
- O scanner de vulnerabilidades marca "qualquer versão" enquanto a distro não publica o patch: a contagem
  não diz **o que dá para corrigir hoje**.

## Resultado
| Antes | Depois |
|---|---|
| ~1.200 alertas em "pedem atenção", quase todos de rotina | **0**, com cada padrão de rotina provado e rebaixado por regra |
| ~2.300 alertas sem tratamento numa revisão geral | **0**: todos explicados e reconhecidos, nenhuma intrusão |
| 228 vulnerabilidades críticas nos dois hosts principais | **0** (pacotes sem uso removidos + backports do Debian 13 compilados) |
| Logs de roteador/NAS/PBX ignorados | decoders e regras próprios: login, força bruta, queda de link, DHCP |
| Notificação de tudo | Telegram só para nível ≥ 12, com anti-repetição de 30 min |

## Arquitetura

```mermaid
flowchart LR
    subgraph Hosts com agente
      pve[Proxmox VE<br/>auditd + FIM]
      cts[Containers LXC<br/>FIM + SCA + vuln]
    end
    subgraph Sem agente - syslog
      rt[Roteadores OpenWrt]
      nas[NAS Synology]
    end
    pbx[Asterisk<br/>journald -> agente]

    pve -->|1514/tcp| mgr
    cts -->|1514/tcp| mgr
    pbx -->|1514/tcp| mgr
    rt -->|syslog| relay[relay rsyslog]
    nas -->|syslog| relay
    relay -->|514/udp| mgr

    subgraph Wazuh all-in-one - container LXC
      mgr[Manager<br/>decoders + regras próprias] --> idx[(Indexer)]
      idx --> dash[Dashboard<br/>SOC da Casa + Gestão do SOC]
    end

    mgr -->|nível >= 12| tg[Telegram]
    dt[Debian Security Tracker] --> vs[soc-vuln-situacao]
    idx --> vs
    vs -->|índice homelab-vuln-situacao| idx
```

## Estrutura

| Pasta | Conteúdo |
|---|---|
| `decoders/` | OpenWrt (hostapd, dnsmasq-dhcp, netifd, dawn, scripts próprios) e Synology (login/bloqueio) |
| `rules/` | regras locais por fonte (IDs 100200–100359): OpenWrt, Synology, Asterisk, auditd e **rotina** (anti-ruído) |
| `integracao/` | `custom-telegram.py` + modelo de `ossec.conf` e de `telegram.env` |
| `dashboards/` | geradores Python dos painéis **🛡️ SOC da Casa** e **📊 Gestão do SOC** (saved objects importados pela API) |
| `ferramentas/` | `soc-reconhecer` (marca alerta explicado) e `soc-vuln-situacao` (classifica CVE pelo registro do Debian) |
| `agente/` | instalador do agente com versão travada (`apt-mark hold`) |
| `hosts/` | regras do auditd e endurecimento do SSH para o hipervisor (base CIS) |
| `remediacao/` | `build-backport.sh`: recompila no Debian 12 a correção já publicada no Debian 13 |

### Faixas de nível
| Nível | Significado | Onde aparece |
|---|---|---|
| 0–6 | rotina, contexto | pesquisável; fora do semáforo |
| 7–11 | pede atenção | amarelo no painel |
| ≥ 12 | sério | vermelho no painel **e** Telegram (P2; ≥ 13 = P1) |

## Como usar

### 1. Servidor
Wazuh all-in-one num container LXC sem privilégio com `nesting=1` (4 vCPU, 6 GB RAM, 60 GB de disco foram suficientes):
```bash
# no host Proxmox o indexer exige:
sysctl -w vm.max_map_count=262144
# dentro do container:
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && bash wazuh-install.sh -a
```

### 2. Regras, decoders e Telegram (no manager)
```bash
cp decoders/*.xml /var/ossec/etc/decoders/
cp rules/*.xml    /var/ossec/etc/rules/
cp integracao/custom-telegram.py /var/ossec/integrations/custom-telegram
chown root:wazuh /var/ossec/integrations/custom-telegram && chmod 750 /var/ossec/integrations/custom-telegram
cp integracao/telegram.env.example /var/ossec/etc/telegram.env   # preencher token e chat
# colar os blocos de integracao/ossec-integration.example.xml no /var/ossec/etc/ossec.conf
/var/ossec/bin/wazuh-logtest          # testar uma linha de log antes de reiniciar
systemctl restart wazuh-manager
```
Ajuste em `rules/openwrt_rules.xml` a lista de IPs que podem entrar por SSH nos roteadores (regra 100304).

### 3. Agentes
```bash
WAZUH_MANAGER=192.168.1.100 ./agente/instala-agente.sh nome-da-maquina
```
No hipervisor, aplique também `hosts/audit-50-cis.rules` (em `/etc/audit/rules.d/`) e, depois de instalar as
chaves de quem entra como root, `hosts/sshd-10-cis.conf` (em `/etc/ssh/sshd_config.d/`).

### 4. Painéis e ferramentas
```bash
cp .env.example .env && $EDITOR .env
set -a; . ./.env; set +a
./dashboards/soc-casa-dashboard.py           # importa o "SOC da Casa"
./dashboards/soc-gestao-dashboard.py         # importa a "Gestão do SOC"
./ferramentas/soc-vuln-situacao --seco       # mostra a situação das CVEs sem gravar
./ferramentas/soc-vuln-situacao              # grava o índice homelab-vuln-situacao (agende no cron)
./ferramentas/soc-reconhecer 'rule.id:100304 AND data.srcip:192.168.1.50' 'notebook do admin pela VPN'
./ferramentas/soc-reconhecer --listar
```

## Os dois painéis
- **🛡️ SOC da Casa** — "está tudo bem agora?": semáforo (sérios, atenção, logins falhos, vulnerabilidades a
  corrigir, eventos de rede), alertas por hora por gravidade, situação dos agentes, últimos alertas ≥ 7,
  tabela dos roteadores. Testes de alarme (`teste-soc`) e alertas reconhecidos não contam.
- **📊 Gestão do SOC** — "o que eu faço, em qual máquina": vulnerabilidades por máquina e por pacote com a
  situação no Debian, nota CIS por máquina, regras mais barulhentas, auditoria do que foi reconhecido,
  volume por dia e inventário (SO, kernel, versão do agente).

### Situação de cada CVE (`soc-vuln-situacao`)
| Situação | Quer dizer | Ação |
|---|---|---|
| `corrigir` | a distro já publicou a correção e ela não está instalada | atualizar |
| `fora_do_debian` | pacote de terceiros (pip, npm…) ou CVE fora do registro | olhar caso a caso |
| `aguardando_debian` | ninguém corrigiu ainda | nenhuma; some sozinho |
| `corrigido_aqui` | backport local ≥ correção do Debian 13, ou feed do Wazuh atrasado | nenhuma |

## Lições aprendidas
- **Ruído se trata com prova, não com silêncio.** Cada regra de rotina casa um padrão exato (arquivo, interface,
  uid); um evento parecido mas diferente continua no nível original. Testar no `wazuh-logtest` antes.
- **Container LXC engana o rootcheck.** `/dev/.lxc` do lxcfs aparece como "arquivo suspeito em /dev" em todo CT.
- **O Proxmox reescreve `/etc/pve` o tempo todo** (pmxcfs, lock do vzdump, rotação diária da authkey): sem regra, o FIM afoga o painel.
- **Reconhecer ≠ apagar.** O alerta explicado ganha o campo `reconhecido` com o motivo; sai da contagem, mas fica
  auditável no painel de gestão. As telas nativas do Wazuh não conhecem o campo, por isso os painéis próprios.
- **Índice do Wazuh é *strict*.** Não aceita campo extra de "aceito"; a classificação das CVEs mora num índice próprio, recriado a cada execução.
- **A maior parte das CVEs críticas estava em pacote que ninguém usava** (desktop, LibreOffice completo, ffmpeg
  puxado por dependência). Remover foi mais seguro que corrigir; depois, `Pin-Priority -1` evita que voltem.
- **Agente nunca à frente do manager.** `apt-mark hold` no agente; atualizar os dois juntos.
- **Retenção é parte do projeto.** Política ISM de 30 dias para alertas; o volume real ficou em dezenas de MB por dia.

## Licença
[MIT](LICENSE) © 2026 Luis Haroldo de Mattos
