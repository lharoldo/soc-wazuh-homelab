#!/usr/bin/env python3
"""soc-gestao-dashboard.py — painel "📊 Gestão do SOC" no Wazuh Dashboard.

O "SOC da Casa" responde "está tudo bem agora?". Este responde "o que eu preciso fazer, em qual máquina":
fila de vulnerabilidades por máquina e por pacote, nota CIS de cada máquina, regras que mais fazem barulho,
o que foi reconhecido (e por quê), volume por máquina e inventário (SO/kernel/versão do agente).
Clicar num valor (ex.: nome da máquina) filtra o painel inteiro.

Uso:  set -a; . ../.env; set +a; ./soc-gestao-dashboard.py   (lê WAZUH_URL, WAZUH_USER, WAZUH_PASS)
      ./soc-gestao-dashboard.py --ndjson > soc-gestao.ndjson  (só gera)
Rodar de novo é seguro: IDs fixos (soc-gestao-*), sobrescreve.
"""
import base64, json, os, ssl, sys, urllib.request, uuid

URL = os.environ.get("WAZUH_URL", "https://localhost").rstrip("/")
USUARIO = os.environ.get("WAZUH_USER", "admin")
ALERTS, VULN, SYS = "wazuh-alerts-*", "wazuh-states-vulnerabilities-*", "wazuh-states-inventory-system-*"
# Pacotes que você mesmo recompilou com a correção (ex.: remediacao/build-backport.sh). O feed do Wazuh marca
# "qualquer versão" enquanto a distro não publica o patch; aqui a exceção fica amarrada à VERSÃO EXATA:
# se o pacote mudar de versão, volta a aparecer. Formato: "pacote=versão,pacote=versão" em CORRIGIDO_LOCAL.
_corr = [p.split("=", 1) for p in os.environ.get("CORRIGIDO_LOCAL", "").split(",") if "=" in p]
CORRIGIDO_LOCAL = " and ".join(f'not (package.name:{n} and package.version:"{v}")' for n, v in _corr)
SEM_CIS = "not rule.groups:sca and not rule.groups:rootcheck"
VERDE, AMARELO, LARANJA, VERMELHO, AZUL = "#54B399", "#D6BF57", "#DA8B45", "#E7664C", "#6092C0"

objs = []

# Índice próprio gerado por ferramentas/soc-vuln-situacao (classificação pelo registro oficial do Debian).
# Sem campo de tempo de propósito: é estado atual, não depende do relógio do painel.
SIT = "homelab-vuln-situacao"
objs.append({"id": SIT, "type": "index-pattern", "attributes": {"title": SIT}, "references": []})
SIT_LEGENDA = ("corrigir = já tem correção no Debian (o update das 03:00 aplica) · fora_do_debian = o Debian não conhece, olhar · "
               "aguardando_debian = ninguém corrigiu ainda (some sozinho) · corrigido_aqui = backport compilado localmente")

def ref(index):
    return [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": index}]

def vis(vid, title, visstate, index=ALERTS, query="", ui=None, desc=""):
    visstate["title"] = title
    ss = {"query": {"query": query, "language": "kuery"}, "filter": [], "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
    objs.append({"id": vid, "type": "visualization", "references": ref(index), "attributes": {
        "title": title, "description": desc, "version": 1, "visState": json.dumps(visstate), "uiStateJSON": json.dumps(ui or {}),
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(ss)}}})

def terms(aid, field, size, schema="bucket", label="", order="desc", orderBy="1", **extra):
    p = {"field": field, "size": size, "order": order, "orderBy": orderBy, "customLabel": label}
    p.update(extra)
    return {"id": aid, "enabled": True, "type": "terms", "schema": schema, "params": p}

def count(label):
    return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": label}}

def table(vid, title, aggs, index=ALERTS, query="", desc="", per_page=10):
    vis(vid, title, {"type": "table", "aggs": aggs, "params": {"perPage": per_page, "showPartialRows": False,
        "showMetricsAtAllLevels": False, "showTotal": False, "percentageCol": ""}}, index=index, query=query, desc=desc)

def hbar(vid, title, aggs, colors, index=ALERTS, query="", desc=""):
    vis(vid, title, {"type": "horizontal_bar", "aggs": aggs, "params": {
        "type": "histogram", "addTooltip": True, "addLegend": True, "legendPosition": "bottom",
        "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"label": "Qtd", "id": "1"}, "valueAxis": "ValueAxis-1"}],
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "left", "show": True, "labels": {"show": True, "truncate": 200, "filter": False}, "title": {}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "bottom", "show": True, "scale": {"type": "linear", "mode": "normal"}, "labels": {"show": True}, "title": {}}],
        "grid": {"categoryLines": False}}}, index=index, query=query, ui={"vis": {"colors": colors}}, desc=desc)

def filtros(aid, schema, itens):
    return {"id": aid, "enabled": True, "type": "filters", "schema": schema,
            "params": {"filters": [{"input": {"query": q, "language": "kuery"}, "label": l} for l, q in itens]}}

GRAV = [("Crítica", "vulnerability.severity:Critical"), ("Alta", "vulnerability.severity:High"),
        ("Média", "vulnerability.severity:Medium"), ("Baixa", "vulnerability.severity:Low")]
NIVEIS = [("Rotina (<7)", "rule.level < 7"), ("Atenção (7–11)", "rule.level >= 7 and rule.level < 12"), ("Sério (≥12)", "rule.level >= 12")]

# ---- 0. Como usar ----
vis("soc-gestao-topo", "Gestão do SOC — como usar", {"type": "markdown", "aggs": [], "params": {"fontSize": 12, "openLinksInNewTab": False, "markdown":
    "## 📊 Gestão do SOC\n"
    "Aqui é a **fila de trabalho**: o que corrigir e onde. O painel do dia a dia é o "
    "[🛡️ SOC da Casa](#/view/soc-casa).\n\n"
    "**Clique** no nome de uma máquina (ou pacote, regra…) para filtrar o painel inteiro; o filtro aparece lá em cima e sai no ✕. "
    "Período padrão: **7 dias**. Vulnerabilidades e inventário mostram o **estado atual** (não dependem do período).\n\n"
    "Ordem sugerida: 1) vulnerabilidades críticas/altas → 2) nota CIS mais baixa → 3) regras barulhentas (ajustar ou reconhecer com `soc-reconhecer`)."}})

# ---- 1. Vulnerabilidades: por máquina × gravidade ----
hbar("soc-gestao-vuln-maquina", "Vulnerabilidades por máquina (estado atual)",
     [count("Qtd"), terms("2", "agent.name", 20, schema="segment", label="Máquina"), filtros("3", "group", GRAV)],
     {"Crítica": VERMELHO, "Alta": LARANJA, "Média": AMARELO, "Baixa": AZUL}, index=VULN, query=CORRIGIDO_LOCAL,
     desc="Estado atual do scanner. Versões recompiladas com a correção (CORRIGIDO_LOCAL) não contam.")

# ---- 2. Situação das críticas/altas por pacote (registro oficial do Debian) ----
table("soc-gestao-vuln-pacotes", "Críticas e altas por pacote: situação no Debian", [
    count("CVEs"),
    {"id": "4", "enabled": True, "type": "cardinality", "schema": "metric", "params": {"field": "maquina", "customLabel": "Máquinas"}},
    terms("3", "situacao", 4, label="Situação", order="asc", orderBy="_key"),
    terms("2", "fonte", 40, label="Pacote (fonte)"),
    terms("5", "motivo", 1, label="Por quê")], index=SIT, desc=SIT_LEGENDA, per_page=12)

# ---- 3. O que corrigir agora: máquina → pacote → CVE ----
table("soc-gestao-vuln-criticas", "A corrigir agora: máquina → pacote → CVE", [
    count("Qtd"), terms("2", "maquina", 20, label="Máquina", order="asc", orderBy="_key"),
    terms("3", "pacote", 20, label="Pacote"), terms("4", "versao", 3, label="Versão instalada"),
    terms("5", "cve", 50, label="CVE"), terms("6", "motivo", 1, label="Por quê")], index=SIT,
    query="situacao:corrigir or situacao:fora_do_debian", per_page=12,
    desc="Vazio = nada com correção pendente. 'aguardando_debian' não aparece aqui: está no quadro ao lado.")

# ---- 4. Nota CIS (SCA) por máquina ----
table("soc-gestao-cis", "Nota no checklist CIS por máquina (último scan)", [
    {"id": "1", "enabled": True, "type": "top_hits", "schema": "metric", "params": {"field": "data.sca.score", "aggregate": "concat", "size": 1, "sortField": "timestamp", "sortOrder": "desc", "customLabel": "Nota %"}},
    {"id": "4", "enabled": True, "type": "top_hits", "schema": "metric", "params": {"field": "data.sca.failed", "aggregate": "concat", "size": 1, "sortField": "timestamp", "sortOrder": "desc", "customLabel": "Itens reprovados"}},
    terms("2", "agent.name", 30, label="Máquina", order="asc", orderBy="_key"),
    terms("3", "data.sca.policy_id", 3, label="Checklist", order="asc", orderBy="_key")],
    query="data.sca.type:summary", desc="SCA roda 1x por dia em cada agente. Detalhe dos itens: menu ☰ → Configuration Assessment.")

# ---- 5. Alertas por máquina × gravidade (no período) ----
hbar("soc-gestao-alertas-maquina", "Alertas por máquina no período (sem checklist CIS)",
     [count("Qtd"), terms("2", "agent.name", 20, schema="segment", label="Máquina"), filtros("3", "group", NIVEIS)],
     {"Rotina (<7)": AZUL, "Atenção (7–11)": AMARELO, "Sério (≥12)": VERMELHO},
     query=f"{SEM_CIS} and not reconhecido:*", desc="o agente do próprio manager inclui o que chega por syslog (roteadores, NAS).")

# ---- 6. Regras que mais fazem barulho (ajuste fino) ----
table("soc-gestao-barulho", "Regras que mais disparam (candidatas a ajuste)", [
    count("Vezes"), terms("2", "rule.id", 15, label="Regra"), terms("3", "rule.description", 1, label="Descrição"),
    terms("4", "rule.level", 1, label="Nível")], query=f"{SEM_CIS} and not reconhecido:*",
    desc="Muito volume e nenhuma ação = baixar o nível (regra local) ou reconhecer.", per_page=12)

# ---- 7. Reconhecidos (auditoria do que saiu do painel) ----
table("soc-gestao-reconhecidos", "Reconhecidos: o que saiu do painel e por quê", [
    count("Alertas"), terms("2", "reconhecido", 30, label="Motivo")], query="reconhecido:*",
    desc="Marcados com ferramentas/soc-reconhecer. Conferir de vez em quando se nada sério foi escondido.")

# ---- 8. Volume por dia e por máquina ----
vis("soc-gestao-volume", "Volume de alertas por dia, por máquina", {"type": "histogram", "aggs": [
    count("Alertas"),
    {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment", "params": {"field": "timestamp", "interval": "d", "min_doc_count": 1, "extended_bounds": {}, "customLabel": " "}},
    terms("3", "agent.name", 8, schema="group", label="Máquina")],
    "params": {"type": "histogram", "addTooltip": True, "addLegend": True, "legendPosition": "right", "times": [], "addTimeMarker": False,
               "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"label": "Alertas", "id": "1"}, "valueAxis": "ValueAxis-1"}],
               "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True, "labels": {"show": True, "truncate": 100}, "title": {}}],
               "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": True, "scale": {"type": "linear", "mode": "normal"}, "labels": {"show": True}, "title": {}}],
               "grid": {"categoryLines": False}}}, query=SEM_CIS,
    desc="Retenção: 30 dias de alertas (ISM homelab-alertas-30d).")

# ---- 9. Inventário ----
table("soc-gestao-inventario", "Inventário: sistema de cada máquina", [
    count("Registros"), terms("2", "agent.name", 30, label="Máquina", order="asc", orderBy="_key"),
    terms("3", "host.os.name", 1, label="Sistema"), terms("4", "host.os.version", 1, label="Versão"),
    terms("5", "host.os.kernel.release", 1, label="Kernel"), terms("6", "agent.version", 1, label="Agente")],
    index=SYS, per_page=15)

layout = [  # (id, x, y, w, h)
    ("soc-gestao-topo", 0, 0, 48, 7),
    ("soc-gestao-vuln-maquina", 0, 7, 24, 16),
    ("soc-gestao-vuln-pacotes", 24, 7, 24, 16),
    ("soc-gestao-vuln-criticas", 0, 23, 30, 15),
    ("soc-gestao-cis", 30, 23, 18, 15),
    ("soc-gestao-alertas-maquina", 0, 38, 24, 15),
    ("soc-gestao-barulho", 24, 38, 24, 15),
    ("soc-gestao-volume", 0, 53, 30, 13),
    ("soc-gestao-reconhecidos", 30, 53, 18, 13),
    ("soc-gestao-inventario", 0, 66, 48, 14),
]
panels, refs = [], []
for i, (oid, x, y, w, h) in enumerate(layout):
    pid = str(i + 1)
    panels.append({"version": "2.19.6", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid}, "panelIndex": pid,
                   "embeddableConfig": {}, "panelRefName": f"panel_{i}"})
    refs.append({"name": f"panel_{i}", "type": "visualization", "id": oid})
objs.append({"id": "soc-gestao", "type": "dashboard", "references": refs, "attributes": {
    "title": "📊 Gestão do SOC", "description": "Fila de trabalho: vulnerabilidades por máquina/pacote, nota CIS, regras barulhentas, reconhecidos, volume, inventário. Fonte: dashboards/soc-gestao-dashboard.py",
    "hits": 0, "version": 1, "timeRestore": True, "timeFrom": "now-7d", "timeTo": "now",
    "refreshInterval": {"pause": True, "value": 0},
    "panelsJSON": json.dumps(panels), "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}})

ndjson = "\n".join(json.dumps(o, ensure_ascii=False) for o in objs) + "\n"
if "--ndjson" in sys.argv:
    sys.stdout.write(ndjson); sys.exit(0)
b = uuid.uuid4().hex
body = (f"--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"soc-gestao.ndjson\"\r\nContent-Type: application/ndjson\r\n\r\n"
        + ndjson + f"\r\n--{b}--\r\n").encode()
req = urllib.request.Request(URL + "/api/saved_objects/_import?overwrite=true", data=body, method="POST", headers={
    "osd-xsrf": "true", "Content-Type": f"multipart/form-data; boundary={b}",
    "Authorization": "Basic " + base64.b64encode(f"{USUARIO}:{os.environ['WAZUH_PASS']}".encode()).decode()})
ctx = ssl.create_default_context()
if os.environ.get("WAZUH_INSECURE", "1") == "1":   # certificado autoassinado da instalação all-in-one
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
r = json.load(urllib.request.urlopen(req, context=ctx, timeout=60))
print(json.dumps({k: r.get(k) for k in ("success", "successCount", "errors")}, ensure_ascii=False, indent=1))
print(f"{URL}/app/dashboards#/view/soc-gestao")
