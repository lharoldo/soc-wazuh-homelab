#!/usr/bin/env python3
"""custom-telegram.py — integração do Wazuh: alerta de nível alto -> mensagem no Telegram.

Instalar no manager:
  cp custom-telegram.py /var/ossec/integrations/custom-telegram
  chown root:wazuh /var/ossec/integrations/custom-telegram && chmod 750 /var/ossec/integrations/custom-telegram
  bloco <integration> do ossec-integration.example.xml no /var/ossec/etc/ossec.conf

Credenciais em /var/ossec/etc/telegram.env (fora do git; modelo em telegram.env.example):
  TG_TOKEN=   token do bot
  TG_CHAT=    id do chat/grupo
  PAINEL_URL= (opcional) link do painel incluído na mensagem

Anti-ruído: mesma regra + mesmo agente só 1x a cada 30 min (estado em /var/ossec/tmp/telegram-visto.json).
Prioridade: P1 (nível >= 13) e P2 (nível 12), para casar com a matriz de prioridade dos outros avisos.
"""
import json
import ssl
import sys
import time
import urllib.parse
import urllib.request

ENV_ARQ = "/var/ossec/etc/telegram.env"
ESTADO_ARQ = "/var/ossec/tmp/telegram-visto.json"
JANELA_S = 30 * 60

# o Python embutido do Wazuh não traz certificados: usa os do sistema
CTX = ssl.create_default_context(cafile="/etc/ssl/certs/ca-certificates.crt")


def ler_env(caminho):
    env = {}
    for linha in open(caminho):
        linha = linha.strip()
        if linha and not linha.startswith("#") and "=" in linha:
            k, v = linha.split("=", 1)
            env[k.strip()] = v.strip().strip("\"'")
    return env


alerta = json.load(open(sys.argv[1]))   # o Wazuh passa o caminho do alerta em JSON
env = ler_env(ENV_ARQ)
regra, agente = alerta.get("rule", {}), alerta.get("agent", {})
nivel = int(regra.get("level", 0))
chave = f'{regra.get("id")}|{agente.get("name")}'

try:
    estado = json.load(open(ESTADO_ARQ))
except Exception:
    estado = {}
agora = time.time()
if agora - estado.get(chave, 0) < JANELA_S:
    sys.exit(0)

icone, classe = ("🔴", "P1") if nivel >= 13 else ("⚠️", "P2")
host_log = alerta.get("predecoder", {}).get("hostname")
origem = agente.get("name", "?") + (f" ({host_log})" if host_log else "")
texto = (f'{classe} {icone} SOC Wazuh: {regra.get("description", "?")}\n'
         f'Nível {nivel} · regra {regra.get("id")} · {origem}\n'
         f'{alerta.get("full_log", "")[:300]}')
if env.get("PAINEL_URL"):
    texto += f'\nPainel: {env["PAINEL_URL"]}'

dados = urllib.parse.urlencode({"chat_id": env["TG_CHAT"], "text": texto}).encode()
urllib.request.urlopen(f'https://api.telegram.org/bot{env["TG_TOKEN"]}/sendMessage', dados, timeout=15, context=CTX)

# só marca como enviado depois de enviar; descarta entradas com mais de 24 h
estado = {k: v for k, v in estado.items() if agora - v < 86400}
estado[chave] = agora
json.dump(estado, open(ESTADO_ARQ, "w"))
