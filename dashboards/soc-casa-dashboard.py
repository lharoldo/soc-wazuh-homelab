#!/usr/bin/env python3
"""soc-casa-dashboard.py — painel "SOC da Casa" no Wazuh Dashboard.
Responde "está tudo bem agora?" em 5 segundos: semáforo, linha do tempo, máquinas, roteadores, últimos alertas.

Gera os saved objects (visualizações + busca + dashboard) e importa com overwrite.
Uso:  set -a; . ../.env; set +a; ./soc-casa-dashboard.py   (importa; lê WAZUH_URL, WAZUH_USER, WAZUH_PASS)
      ./soc-casa-dashboard.py --ndjson > soc-casa.ndjson   (só gera, sem falar com o servidor)
Rodar de novo é seguro: os IDs são fixos (soc-casa-*), sobrescreve.
"""
import json, os, sys, ssl, urllib.request, uuid

URL = os.environ.get("WAZUH_URL", "https://localhost").rstrip("/")
USUARIO = os.environ.get("WAZUH_USER", "admin")
ALERTS, MON, VULN = "wazuh-alerts-*", "wazuh-monitoring-*", "wazuh-states-vulnerabilities-*"

# filtros reutilizados (KQL)
# testes de alarme: tudo que tiver "teste-soc" no nome (ex.: touch /etc/sudoers.d/.teste-soc-pode-ignorar, logger -t teste-soc)
# reconhecido = alerta resolvido/explicado, marcado com ferramentas/soc-reconhecer (campo "reconhecido" = motivo) → sai da contagem
SEM_TESTE = "not reconhecido:* and not data.audit.file.name:*teste-soc* and not rule.description:*teste-soc* and not predecoder.program_name:teste-soc"
SEM_RUIDO = f"not rule.groups:sca and not rule.groups:rootcheck and {SEM_TESTE}"   # SCA/rootcheck = checklist CIS, não é evento
Q_SERIO = f"rule.level >= 12 and {SEM_TESTE}"
Q_ATENCAO = f"rule.level >= 7 and rule.level < 12 and {SEM_RUIDO}"
Q_LOGIN_FALHOU = f"(rule.groups:authentication_failed or rule.groups:authentication_failures) and {SEM_TESTE}"
Q_REDE = "rule.groups:openwrt"

objs = []

# Índice próprio gerado por ferramentas/soc-vuln-situacao (classificação pelo registro oficial do Debian).
# Sem campo de tempo de propósito: é estado atual, não depende do relógio do painel.
SIT = "homelab-vuln-situacao"
objs.append({"id": SIT, "type": "index-pattern", "attributes": {"title": SIT}, "references": []})
SIT_LEGENDA = ("corrigir = já tem correção no Debian (o update das 03:00 aplica) · fora_do_debian = o Debian não conhece, olhar · "
               "aguardando_debian = ninguém corrigiu ainda (some sozinho) · corrigido_aqui = backport compilado localmente")

def search_source(index, query="", filters=None):
    return {"query": {"query": query, "language": "kuery"}, "filter": filters or [],
            "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}

def vis(vid, title, visstate, index=ALERTS, query="", ui=None, desc=""):
    visstate["title"] = title
    objs.append({"id": vid, "type": "visualization",
                 "attributes": {"title": title, "description": desc, "version": 1,
                                "visState": json.dumps(visstate), "uiStateJSON": json.dumps(ui or {}),
                                "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search_source(index, query))}},
                 "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": index}]})

def metric(vid, title, query, faixas, index=ALERTS, agg=None):
    """Número grande colorido. faixas = [(de, até, cor)]"""
    vis(vid, title, {"type": "metric", "aggs": [agg or {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": title}}],
        "params": {"addTooltip": True, "addLegend": False, "type": "metric", "metric": {
            "percentageMode": False, "useRanges": False, "colorSchema": "Green to Red", "metricColorMode": "Background",
            "colorsRange": [{"from": a, "to": b} for a, b, _ in faixas], "labels": {"show": True}, "invertColors": False,
            "style": {"bgFill": "#000", "bgColor": True, "labelColor": False, "subText": "", "fontSize": 48}}}},
        index=index, query=query,
        ui={"vis": {"colors": {f"{a} - {b}": c for a, b, c in faixas}, "defaultColors": {f"{a} - {b}": c for a, b, c in faixas}}})

VERDE, AMARELO, VERMELHO = "#54B399", "#D6BF57", "#E7664C"
GRANDE = 1_000_000

# ---- 1. Cabeçalho (como ler) ----
vis("soc-casa-topo", "SOC da Casa — como ler", {"type": "markdown", "aggs": [], "params": {"fontSize": 12, "openLinksInNewTab": False, "markdown":
    "## 🛡️ SOC da Casa\n"
    "**Verde** = calmo · **Amarelo** = dar uma olhada · **Vermelho** = agir. "
    "Nível **≥12** já chega no Telegram sozinho. Testes de alarme (`teste-soc`) e alertas já **reconhecidos** (resolvidos/explicados, `soc-reconhecer`) não contam. Período padrão: **últimas 24 h** (mude no relógio lá em cima).\n\n"
    "**Máquinas vigiadas (agente):** hipervisor Proxmox e os containers/VMs Linux. "
    "**Por syslog:** roteadores OpenWrt e NAS Synology. Sem agente: appliances (ex.: Home Assistant OS) e máquinas que ficam desligadas.\n\n"
    "Fila de trabalho (o que corrigir e onde): [📊 Gestão do SOC](#/view/soc-gestao) · Investigar a fundo: menu ☰ → **Threat Hunting** (eventos) · **Vulnerability Detection** · **Configuration Assessment** (CIS)."}})

# ---- 2. Números grandes (semáforo) ----
metric("soc-casa-serios", "🔴 Sérios (nível ≥12)", Q_SERIO, [(0, 1, VERDE), (1, GRANDE, VERMELHO)])
metric("soc-casa-atencao", "🟡 Pedem atenção (7–11)", Q_ATENCAO, [(0, 1, VERDE), (1, 100, AMARELO), (100, GRANDE, VERMELHO)])
metric("soc-casa-loginfalho", "🔑 Logins que falharam", Q_LOGIN_FALHOU, [(0, 1, VERDE), (1, 5, AMARELO), (5, GRANDE, VERMELHO)])
metric("soc-casa-rede", "📡 Eventos dos roteadores", Q_REDE, [(0, GRANDE, "#6092C0")])
metric("soc-casa-vulncrit", "🧯 Vulnerabilidades a corrigir", "situacao:corrigir or situacao:fora_do_debian",
       [(0, 1, VERDE), (1, 50, AMARELO), (50, GRANDE, VERMELHO)], index=SIT)

# ---- 3. Linha do tempo por gravidade ----
vis("soc-casa-tempo", "Alertas por hora, por gravidade", {"type": "histogram", "aggs": [
    {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Alertas"}},
    {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment", "params": {"field": "timestamp", "interval": "auto", "min_doc_count": 1, "extended_bounds": {}, "customLabel": " "}},
    {"id": "3", "enabled": True, "type": "filters", "schema": "group", "params": {"filters": [
        {"input": {"query": f"rule.level < 7 and {SEM_RUIDO}", "language": "kuery"}, "label": "Rotina (<7)"},
        {"input": {"query": Q_ATENCAO, "language": "kuery"}, "label": "Atenção (7–11)"},
        {"input": {"query": Q_SERIO, "language": "kuery"}, "label": "Sério (≥12)"}]}}],
    "params": {"type": "histogram", "addTooltip": True, "addLegend": True, "legendPosition": "bottom", "times": [], "addTimeMarker": False,
               "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"label": "Alertas", "id": "1"}, "valueAxis": "ValueAxis-1"}],
               "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True, "labels": {"show": True, "truncate": 100}, "title": {}}],
               "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": True, "scale": {"type": "linear", "mode": "normal"}, "labels": {"show": True}, "title": {"text": "Alertas"}}],
               "grid": {"categoryLines": False}}},
    ui={"vis": {"colors": {"Rotina (<7)": "#6092C0", "Atenção (7–11)": AMARELO, "Sério (≥12)": VERMELHO}}})

# ---- 4. Agentes: status mais recente ----
vis("soc-casa-agentes", "Máquinas com agente — situação agora", {"type": "table", "aggs": [
    {"id": "1", "enabled": True, "type": "top_hits", "schema": "metric", "params": {"field": "status", "aggregate": "concat", "size": 1, "sortField": "timestamp", "sortOrder": "desc", "customLabel": "Situação"}},
    {"id": "2", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "name", "size": 20, "order": "asc", "orderBy": "_key", "customLabel": "Máquina"}},
    {"id": "3", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "ip", "size": 1, "order": "asc", "orderBy": "_key", "customLabel": "IP"}}],
    "params": {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False, "showTotal": False, "percentageCol": ""}},
    index=MON)

# ---- 5. Quem gerou alerta (fora a rotina CIS) ----
vis("soc-casa-quem", "Quem gerou alertas (sem checklist CIS)", {"type": "horizontal_bar", "aggs": [
    {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Alertas"}},
    {"id": "2", "enabled": True, "type": "terms", "schema": "segment", "params": {"field": "agent.name", "size": 10, "order": "desc", "orderBy": "1", "customLabel": "Máquina"}}],
    "params": {"type": "histogram", "addTooltip": True, "addLegend": False, "legendPosition": "right",
               "seriesParams": [{"show": True, "type": "histogram", "mode": "normal", "data": {"label": "Alertas", "id": "1"}, "valueAxis": "ValueAxis-1"}],
               "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "left", "show": True, "labels": {"show": True, "truncate": 200}, "title": {}}],
               "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "bottom", "show": True, "scale": {"type": "linear", "mode": "normal"}, "labels": {"show": True}, "title": {}}],
               "grid": {"categoryLines": False}}},
    query=SEM_RUIDO, desc="o agente do próprio manager inclui os eventos que chegam por syslog (roteadores, NAS)")

# ---- 6. Tipo de evento ----
vis("soc-casa-tipos", "Que tipo de coisa aconteceu (fora logins normais)", {"type": "pie", "aggs": [
    {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
    {"id": "2", "enabled": True, "type": "terms", "schema": "segment", "params": {"field": "rule.groups", "size": 8, "order": "desc", "orderBy": "1",
        "exclude": "syslog|ossec|pam|homelab|local|openwrt|roteador|audit|sshd|dpkg|authentication_success", "customLabel": "Tipo"}}],
    "params": {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True, "labels": {"show": False}}},
    query=SEM_RUIDO)

# ---- 7. Rede: o que os roteadores contaram ----
vis("soc-casa-rede-tabela", "Roteadores — o que aconteceu", {"type": "table", "aggs": [
    {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Vezes"}},
    {"id": "2", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "predecoder.hostname", "size": 5, "order": "asc", "orderBy": "_key", "customLabel": "Roteador"}},
    {"id": "3", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "rule.description", "size": 15, "order": "desc", "orderBy": "1", "customLabel": "Evento"}}],
    "params": {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False, "showTotal": False, "percentageCol": ""}},
    query=Q_REDE, desc="hostname de cada roteador, como chega no syslog")

# ---- 8. Vulnerabilidades por máquina ----
vis("soc-casa-vuln", "Vulnerabilidades críticas e altas: situação por máquina", {"type": "table", "aggs": [
    {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "CVEs"}},
    {"id": "2", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "maquina", "size": 20, "order": "asc", "orderBy": "_key", "customLabel": "Máquina"}},
    {"id": "3", "enabled": True, "type": "terms", "schema": "bucket", "params": {"field": "situacao", "size": 4, "order": "asc", "orderBy": "_key", "customLabel": "Situação"}}],
    "params": {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False, "showTotal": False, "totalFunc": "sum", "percentageCol": ""}},
    index=SIT, desc=SIT_LEGENDA)

# ---- 9. Últimos alertas que merecem olhar (busca salva) ----
objs.append({"id": "soc-casa-ultimos", "type": "search", "attributes": {
    "title": "Últimos alertas que merecem olhar (≥7, sem CIS)", "description": "", "version": 1,
    "columns": ["agent.name", "rule.level", "rule.description"], "sort": [["timestamp", "desc"]],
    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search_source(ALERTS, f"rule.level >= 7 and {SEM_RUIDO}"))}},
    "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": ALERTS}]})

# ---- Layout (grade de 48 colunas) ----
layout = [  # (id, tipo, x, y, w, h)
    ("soc-casa-topo", "visualization", 0, 0, 48, 7),
    ("soc-casa-serios", "visualization", 0, 7, 10, 8),
    ("soc-casa-atencao", "visualization", 10, 7, 10, 8),
    ("soc-casa-loginfalho", "visualization", 20, 7, 10, 8),
    ("soc-casa-vulncrit", "visualization", 30, 7, 9, 8),
    ("soc-casa-rede", "visualization", 39, 7, 9, 8),
    ("soc-casa-tempo", "visualization", 0, 15, 30, 13),
    ("soc-casa-agentes", "visualization", 30, 15, 18, 13),
    ("soc-casa-ultimos", "search", 0, 28, 48, 14),
    ("soc-casa-rede-tabela", "visualization", 0, 42, 24, 14),
    ("soc-casa-quem", "visualization", 24, 42, 12, 14),
    ("soc-casa-tipos", "visualization", 36, 42, 12, 14),
    ("soc-casa-vuln", "visualization", 0, 56, 24, 10),
]
panels, refs = [], []
for i, (oid, typ, x, y, w, h) in enumerate(layout):
    pid = str(i + 1)
    panels.append({"version": "2.19.6", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid}, "panelIndex": pid,
                   "embeddableConfig": {}, "panelRefName": f"panel_{i}"})
    refs.append({"name": f"panel_{i}", "type": typ, "id": oid})
objs.append({"id": "soc-casa", "type": "dashboard", "attributes": {
    "title": "🛡️ SOC da Casa", "description": "Painel simples do homelab: semáforo, linha do tempo, máquinas, roteadores, últimos alertas. Fonte: dashboards/soc-casa-dashboard.py",
    "hits": 0, "version": 1, "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
    "refreshInterval": {"pause": False, "value": 60000},
    "panelsJSON": json.dumps(panels), "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
    "references": refs})

ndjson = "\n".join(json.dumps(o, ensure_ascii=False) for o in objs) + "\n"
if "--ndjson" in sys.argv:
    sys.stdout.write(ndjson); sys.exit(0)

senha = os.environ["WAZUH_PASS"]
b = uuid.uuid4().hex
body = (f"--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"soc-casa.ndjson\"\r\nContent-Type: application/ndjson\r\n\r\n"
        + ndjson + f"\r\n--{b}--\r\n").encode()
import base64
req = urllib.request.Request(URL + "/api/saved_objects/_import?overwrite=true", data=body, method="POST", headers={
    "osd-xsrf": "true", "Content-Type": f"multipart/form-data; boundary={b}",
    "Authorization": "Basic " + base64.b64encode(f"{USUARIO}:{senha}".encode()).decode()})
ctx = ssl.create_default_context()
if os.environ.get("WAZUH_INSECURE", "1") == "1":   # certificado autoassinado da instalação all-in-one
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
r = json.load(urllib.request.urlopen(req, context=ctx, timeout=60))
print(json.dumps({k: r.get(k) for k in ("success", "successCount", "errors")}, ensure_ascii=False, indent=1))
print(f"{URL}/app/dashboards#/view/soc-casa")
