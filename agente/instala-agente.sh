#!/bin/bash
# instala-agente.sh — instala o agente Wazuh 4.14 (Debian/Ubuntu) apontando para o seu manager.
# Uso (root):  WAZUH_MANAGER=192.168.1.100 ./instala-agente.sh [nome-do-agente]
# O agente fica em "hold" no apt: não pode passar à frente da versão do manager.
set -euo pipefail
MGR=${WAZUH_MANAGER:?defina WAZUH_MANAGER com o IP/nome do manager}
NOME=${1:-$(hostname)}
SERIE=${WAZUH_SERIE:-4.14}

command -v gpg >/dev/null || apt-get install -y -qq gnupg >/dev/null
[ -f /usr/share/keyrings/wazuh.gpg ] || curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH \
  | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import >/dev/null 2>&1
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update -qq

V=$(apt-cache madison wazuh-agent | awk '{print $3}' | grep "^${SERIE//./\\.}\." | head -1)
[ -n "$V" ] || { echo "nenhuma versão $SERIE.x do wazuh-agent no repositório" >&2; exit 1; }
WAZUH_MANAGER=$MGR WAZUH_AGENT_NAME=$NOME DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "wazuh-agent=$V" >/dev/null
apt-mark hold wazuh-agent >/dev/null
systemctl daemon-reload
systemctl enable --now wazuh-agent
sleep 5
grep -m1 -E "Connected to the server|ERROR" /var/ossec/logs/ossec.log | tail -1 || true
echo "agente $NOME $V instalado (manager $MGR)"
