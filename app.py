"""
DRE Viewer — servidor Flask com autenticação, auditoria e gestão de usuários.

Serve o DRE_Viewer.html com uma barra de autenticação injetada.
Hospedagem: Render (gunicorn app:app).
"""
import json
import os
import re
import time
from functools import wraps

import requests
from flask import Flask, jsonify, redirect, request, send_file, session

from security import (
    AuditLog,
    LoginGuard,
    UserStore,
    aplicar_cabecalhos_seguranca,
    configurar_sessao_segura,
    gerar_hash_senha,
    verificar_senha,
)

# ── Flask ────────────────────────────────────────────────────────────────────

app = Flask(__name__, static_folder=None)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or os.urandom(24)

from werkzeug.middleware.proxy_fix import ProxyFix
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_for=1)

_EM_NUVEM = bool(os.environ.get("RENDER"))
configurar_sessao_segura(
    app, producao=_EM_NUVEM,
    timeout_minutos=int(os.environ.get("SESSION_TIMEOUT_MINUTOS", "480")),
)
# SheetJS usa cdn.sheetjs.com — liberar no CSP
aplicar_cabecalhos_seguranca(
    app,
    csp_script_src_extra="https://cdn.sheetjs.com",
)

# ── Credenciais ──────────────────────────────────────────────────────────────

USUARIOS_NOMEADOS    = UserStore(os.environ.get("USERS_JSON", ""))
ADMIN_PASSWORD_HASH  = os.environ.get("ADMIN_PASSWORD_HASH", "")
VIEWER_PASSWORD_HASH = os.environ.get("VIEWER_PASSWORD_HASH", "")

LOGIN_ATIVO = bool(ADMIN_PASSWORD_HASH or VIEWER_PASSWORD_HASH or USUARIOS_NOMEADOS)

auditoria    = AuditLog()
guarda_login = LoginGuard(max_tentativas=5, bloqueio_segundos=900)


def _verificar_credenciais(senha: str):
    resultado = USUARIOS_NOMEADOS.autenticar(senha)
    if resultado:
        return resultado
    if ADMIN_PASSWORD_HASH and verificar_senha(senha, ADMIN_PASSWORD_HASH):
        return ("admin", "admin")
    if VIEWER_PASSWORD_HASH and verificar_senha(senha, VIEWER_PASSWORD_HASH):
        return ("visualizador", "visualizador")
    return None


# ── Decorators ───────────────────────────────────────────────────────────────

def requer_admin(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if LOGIN_ATIVO and session.get("papel") != "admin":
            auditoria.registrar(
                "acesso_negado",
                usuario=session.get("usuario", "-"),
                ip=request.remote_addr or "-",
                detalhe=request.path,
            )
            return jsonify({"erro": "Ação restrita ao administrador."}), 403
        return f(*args, **kwargs)
    return wrapper


@app.before_request
def checar_login():
    if not LOGIN_ATIVO:
        return
    rotas_publicas = ("/login", "/logout", "/healthz")
    if request.path in rotas_publicas:
        return
    if session.get("papel"):
        return
    if request.path.startswith("/api/"):
        return jsonify({"erro": "Não autenticado."}), 401
    return redirect("/login")


# ── DRE_Viewer.html com injeção de auth bar ──────────────────────────────────

_APP_DIR = os.path.dirname(os.path.abspath(__file__))
_VIEWER_PATH = os.path.join(_APP_DIR, "DRE_Viewer.html")

_AUTH_SNIPPET = """
<!-- ▸ Auth bar injetada pelo servidor ◂ -->
<style>
  #auth-bar{position:fixed;top:0;right:0;z-index:9999;display:flex;align-items:center;gap:10px;
            padding:5px 14px;background:rgba(255,255,255,.92);border-bottom-left-radius:8px;
            box-shadow:0 2px 8px rgba(0,0,0,.12);font-size:.8rem;font-family:Arial,sans-serif;backdrop-filter:blur(4px)}
  #auth-bar a{color:#374151;text-decoration:none;padding:3px 8px;border-radius:4px;transition:background .15s}
  #auth-bar a:hover{background:#f3f4f6}
  #auth-bar .badge{color:#6b7280}
  #banner-vis{display:none;position:fixed;bottom:0;left:0;right:0;z-index:9998;
              background:#fff8e1;border-top:1px solid #f0d98c;padding:6px 16px;
              font-size:.78rem;color:#8a6d00;text-align:center}
</style>
<div id="auth-bar">
  <span class="badge" id="papel-badge"></span>
  <a href="/auditoria" id="link-auditoria" style="display:none">🕵 Auditoria</a>
  <a href="/usuarios"  id="link-usuarios"  style="display:none">👥 Usuários</a>
  <a href="/logout">🚪 Sair</a>
</div>
<div id="banner-vis">👁 Modo Visualização — ações de configuração estão restritas ao administrador.</div>
<script>
(async function verificarPapel(){
  try{
    const r=await fetch('/api/whoami');
    const d=await r.json();
    if(!d.login_ativo)return;
    const badge=document.getElementById('papel-badge');
    const nome=d.usuario||d.papel;
    badge.textContent=(d.papel==='admin'?'🔒 ':'👁 ')+nome;
    if(d.papel==='admin'){
      document.getElementById('link-auditoria').style.display='';
      document.getElementById('link-usuarios').style.display='';
    } else {
      document.getElementById('banner-vis').style.display='block';
    }
  }catch(e){}
})();
</script>
"""

_viewer_html_cache = None

def _get_viewer_html():
    global _viewer_html_cache
    if _viewer_html_cache is None:
        with open(_VIEWER_PATH, encoding="utf-8") as f:
            raw = f.read()
        _viewer_html_cache = raw.replace("</body>", _AUTH_SNIPPET + "\n</body>", 1)
    return _viewer_html_cache


@app.route("/")
def index():
    return _get_viewer_html(), 200, {"Content-Type": "text/html; charset=utf-8"}


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok"})


# ── Login / logout ────────────────────────────────────────────────────────────

_LOGIN_HTML = """<!DOCTYPE html><html lang="pt-br"><head><meta charset="utf-8">
<title>DRE Viewer — Login</title>
<style>
  *{{box-sizing:border-box}}
  body{{font-family:Arial,sans-serif;background:#f0f4f8;display:flex;align-items:center;
       justify-content:center;min-height:100vh;margin:0}}
  .box{{background:#fff;padding:36px 40px;border-radius:12px;box-shadow:0 4px 20px rgba(0,0,0,.1);
        width:320px;text-align:center}}
  h1{{font-size:1.25rem;margin:0 0 6px;color:#1f2937}}
  .sub{{font-size:.82rem;color:#6b7280;margin-bottom:22px}}
  input{{width:100%;padding:10px 12px;border:1px solid #d1d5db;border-radius:7px;
         font-size:.95rem;margin-bottom:12px}}
  button{{width:100%;padding:10px;background:#1d4ed8;color:#fff;border:none;
          border-radius:7px;font-weight:600;cursor:pointer;font-size:.95rem}}
  button:hover{{background:#1e40af}}
  .erro{{color:#dc2626;font-size:.83rem;margin-bottom:10px;background:#fef2f2;
         padding:8px 10px;border-radius:6px}}
</style></head><body>
<form class="box" method="post">
  <h1>📊 DRE Viewer</h1>
  <div class="sub">Demonstração do Resultado do Exercício</div>
  {erro_html}
  <input type="password" name="senha" placeholder="Senha" autofocus>
  <button type="submit">Entrar</button>
</form>
</body></html>"""


@app.route("/login", methods=["GET", "POST"])
def login():
    erro = ""
    ip = request.remote_addr or "-"
    if request.method == "POST":
        restante = guarda_login.bloqueado(ip)
        if restante > 0:
            erro = f"Muitas tentativas. Aguarde {restante // 60 + 1} min."
        else:
            resultado = _verificar_credenciais(request.form.get("senha", ""))
            if resultado:
                papel, usuario = resultado
                guarda_login.limpar(ip)
                session.clear()
                session.permanent = True
                session["papel"] = papel
                session["usuario"] = usuario
                auditoria.registrar("login_sucesso", usuario=usuario, ip=ip)
                return redirect("/")
            guarda_login.registrar_falha(ip)
            auditoria.registrar("login_falha", ip=ip)
            erro = "Senha incorreta."
    erro_html = f'<div class="erro">{erro}</div>' if erro else ""
    return _LOGIN_HTML.format(erro_html=erro_html), 200, {"Content-Type": "text/html; charset=utf-8"}


@app.route("/logout")
def logout():
    auditoria.registrar("logout", usuario=session.get("usuario", "-"), ip=request.remote_addr or "-")
    session.clear()
    return redirect("/login")


# ── API ───────────────────────────────────────────────────────────────────────

@app.route("/api/whoami")
def whoami():
    return jsonify({
        "papel":       session.get("papel") if LOGIN_ATIVO else "admin",
        "usuario":     session.get("usuario") if LOGIN_ATIVO else "local",
        "login_ativo": LOGIN_ATIVO,
    })


@app.route("/api/auditoria")
@requer_admin
def get_auditoria():
    return jsonify({"eventos": auditoria.listar(200)})


# ── Páginas de Auditoria e Usuários ──────────────────────────────────────────

_PAGE_STYLE = """
<style>
*{box-sizing:border-box}
body{font-family:Arial,sans-serif;background:#f0f4f8;margin:0;padding:0}
.topbar{background:#1d4ed8;color:#fff;padding:10px 24px;display:flex;align-items:center;gap:16px}
.topbar a{color:#bfdbfe;text-decoration:none;font-size:.85rem}
.topbar a:hover{color:#fff}
.topbar h1{font-size:1rem;margin:0;font-weight:600;flex:1}
.container{max-width:1100px;margin:28px auto;padding:0 20px}
.card{background:#fff;border-radius:10px;box-shadow:0 2px 10px rgba(0,0,0,.07);margin-bottom:22px}
.card-header{padding:14px 20px;border-bottom:1px solid #e5e7eb;font-weight:600;
             font-size:.9rem;color:#374151;display:flex;justify-content:space-between;align-items:center}
.card-body{padding:18px 20px}
table{width:100%;border-collapse:collapse;font-size:.82rem}
th{text-align:left;padding:8px 10px;border-bottom:2px solid #e5e7eb;color:#6b7280;white-space:nowrap}
td{padding:7px 10px;border-bottom:1px solid #f3f4f6;vertical-align:top}
tr:hover td{background:#f9fafb}
input,select{padding:8px 10px;border:1px solid #d1d5db;border-radius:6px;font-size:.9rem;width:100%;margin-bottom:10px}
.btn{padding:8px 16px;background:#1d4ed8;color:#fff;border:none;border-radius:6px;
     cursor:pointer;font-size:.85rem;font-weight:600}
.btn:hover{background:#1e40af}
.btn-danger{background:#dc2626}.btn-danger:hover{background:#b91c1c}
.msg{font-size:.82rem;margin-top:8px;padding:7px 10px;border-radius:5px}
.msg-ok{background:#f0fdf4;color:#166534;border:1px solid #bbf7d0}
.msg-err{background:#fef2f2;color:#dc2626;border:1px solid #fecaca}
.empty{color:#9ca3af;font-size:.85rem;padding:10px 0}
label{font-size:.82rem;color:#374151;display:block;margin-bottom:3px;font-weight:500}
.field{margin-bottom:12px}
</style>
"""

_AUDIT_HTML = """<!DOCTYPE html><html lang="pt-br"><head><meta charset="utf-8">
<title>DRE Viewer — Auditoria</title>""" + _PAGE_STYLE + """</head><body>
<div class="topbar">
  <h1>📊 DRE Viewer &rsaquo; 🕵 Log de Auditoria</h1>
  <a href="/">← Voltar ao DRE</a>
  <a href="/logout">🚪 Sair</a>
</div>
<div class="container">
  <div class="card">
    <div class="card-header">
      <span>Eventos recentes (últimos 200)</span>
      <button class="btn" onclick="carregar()">🔄 Atualizar</button>
    </div>
    <div class="card-body">
      <div id="resultado"><p class="empty">Carregando…</p></div>
    </div>
  </div>
</div>
<script>
function escapeHtml(s){if(!s&&s!==0)return"";return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;")}
async function carregar(){
  const box=document.getElementById('resultado');
  try{
    const r=await fetch('/api/auditoria');
    const d=await r.json();
    if(d.erro){box.innerHTML='<p class="empty">⛔ '+escapeHtml(d.erro)+'</p>';return}
    const ev=d.eventos||[];
    if(!ev.length){box.innerHTML='<p class="empty">Nenhum evento ainda.</p>';return}
    box.innerHTML='<div style="overflow-x:auto"><table><thead><tr><th>Quando</th><th>Evento</th><th>Usuário</th><th>IP</th><th>Detalhe</th></tr></thead><tbody>'
      +ev.map(e=>`<tr><td>${escapeHtml(e.quando)}</td><td>${escapeHtml(e.evento)}</td><td>${escapeHtml(e.usuario)}</td><td>${escapeHtml(e.ip)}</td><td>${escapeHtml(e.detalhe||'—')}</td></tr>`).join('')
      +'</tbody></table></div>';
  }catch(e){box.innerHTML='<p class="empty">⛔ '+escapeHtml(e.message)+'</p>'}
}
carregar();
</script>
</body></html>"""

_USERS_HTML = """<!DOCTYPE html><html lang="pt-br"><head><meta charset="utf-8">
<title>DRE Viewer — Usuários</title>""" + _PAGE_STYLE + """</head><body>
<div class="topbar">
  <h1>📊 DRE Viewer &rsaquo; 👥 Gerenciar Usuários</h1>
  <a href="/">← Voltar ao DRE</a>
  <a href="/logout">🚪 Sair</a>
</div>
<div class="container">
  <div class="card">
    <div class="card-header">➕ Adicionar / Atualizar Usuário</div>
    <div class="card-body">
      <div class="field"><label>Email</label><input type="email" id="email" placeholder="pessoa@empresa.com"></div>
      <div class="field"><label>Papel</label>
        <select id="papel"><option value="visualizador">Visualizador</option><option value="admin">Admin</option></select>
      </div>
      <div class="field"><label>Senha (mín. 6 caracteres)</label><input type="password" id="senha" placeholder="••••••"></div>
      <button class="btn" onclick="adicionar()">Salvar usuário</button>
      <div id="msg"></div>
    </div>
  </div>
  <div class="card">
    <div class="card-header">
      <span>Usuários cadastrados</span>
      <button class="btn" onclick="listar()">🔄 Atualizar</button>
    </div>
    <div class="card-body"><div id="lista"><p class="empty">Carregando…</p></div></div>
  </div>
  <p style="font-size:.75rem;color:#9ca3af;margin-top:4px">
    ⚠️ Ao salvar, o serviço reinicia no Render (~30-60 s) para aplicar as alterações.
  </p>
</div>
<script>
function escapeHtml(s){if(!s&&s!==0)return"";return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;")}
function mostrarMsg(txt,ok){
  const el=document.getElementById('msg');
  el.className='msg '+(ok?'msg-ok':'msg-err');
  el.textContent=txt;
  el.style.display='block';
}
async function listar(){
  const box=document.getElementById('lista');
  try{
    const r=await fetch('/api/usuarios');
    const d=await r.json();
    if(d.erro){box.innerHTML='<p class="empty">⛔ '+escapeHtml(d.erro)+'</p>';return}
    const us=d.usuarios||[];
    if(!us.length){box.innerHTML='<p class="empty">Nenhum usuário nomeado cadastrado.</p>';return}
    box.innerHTML='<table><thead><tr><th>Email</th><th>Papel</th><th></th></tr></thead><tbody>'
      +us.map(u=>`<tr><td>${escapeHtml(u.usuario)}</td><td>${escapeHtml(u.papel)}</td><td><button class="btn btn-danger" onclick="remover('${escapeHtml(u.usuario)}')">🗑 Remover</button></td></tr>`).join('')
      +'</tbody></table>';
  }catch(e){box.innerHTML='<p class="empty">⛔ '+escapeHtml(e.message)+'</p>'}
}
async function adicionar(){
  const email=document.getElementById('email').value.trim();
  const senha=document.getElementById('senha').value;
  const papel=document.getElementById('papel').value;
  if(!email||!senha){mostrarMsg('Preencha email e senha.',false);return}
  mostrarMsg('Salvando…',true);
  try{
    const r=await fetch('/api/usuarios',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({usuario:email,senha,papel})});
    const d=await r.json();
    if(d.erro){mostrarMsg(d.erro,false);return}
    mostrarMsg(d.mensagem,true);
    document.getElementById('email').value='';
    document.getElementById('senha').value='';
    listar();
  }catch(e){mostrarMsg('Erro: '+e.message,false)}
}
async function remover(email){
  if(!confirm('Remover acesso de '+email+'?'))return;
  try{
    const r=await fetch('/api/usuarios/'+encodeURIComponent(email),{method:'DELETE'});
    const d=await r.json();
    mostrarMsg(d.erro||d.mensagem,!d.erro);
    listar();
  }catch(e){mostrarMsg('Erro: '+e.message,false)}
}
listar();
</script>
</body></html>"""


@app.route("/auditoria")
@requer_admin
def pagina_auditoria():
    return _AUDIT_HTML, 200, {"Content-Type": "text/html; charset=utf-8"}


@app.route("/usuarios")
@requer_admin
def pagina_usuarios():
    return _USERS_HTML, 200, {"Content-Type": "text/html; charset=utf-8"}


# ── Render API — gerenciamento de usuários ───────────────────────────────────

RENDER_API_KEY    = os.environ.get("RENDER_API_KEY", "")
RENDER_SERVICE_ID = os.environ.get("RENDER_SERVICE_ID", "")
RENDER_API_BASE   = "https://api.render.com/v1"

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _render_ok():
    return bool(RENDER_API_KEY and RENDER_SERVICE_ID)


def _render_headers():
    return {"Authorization": f"Bearer {RENDER_API_KEY}", "Content-Type": "application/json"}


def _listar_env():
    todas, cursor = [], None
    while True:
        url = f"{RENDER_API_BASE}/services/{RENDER_SERVICE_ID}/env-vars?limit=100"
        if cursor:
            url += f"&cursor={cursor}"
        r = requests.get(url, headers=_render_headers(), timeout=15)
        r.raise_for_status()
        pagina = r.json()
        todas.extend([item["envVar"] for item in pagina])
        if len(pagina) < 100:
            break
        cursor = pagina[-1]["cursor"]
    return todas


def _atualizar_env(lista):
    r = requests.put(
        f"{RENDER_API_BASE}/services/{RENDER_SERVICE_ID}/env-vars",
        headers=_render_headers(), json=lista, timeout=15,
    )
    r.raise_for_status()
    requests.post(
        f"{RENDER_API_BASE}/services/{RENDER_SERVICE_ID}/deploys",
        headers=_render_headers(), json={}, timeout=15,
    ).raise_for_status()


def _users_atual(env):
    for item in env:
        if item["key"] == "USERS_JSON":
            try:
                return json.loads(item["value"])
            except Exception:
                return []
    return []


@app.route("/api/usuarios", methods=["GET"])
@requer_admin
def listar_usuarios():
    if not _render_ok():
        return jsonify({"erro": "RENDER_API_KEY / RENDER_SERVICE_ID não configuradas."}), 400
    try:
        env = _listar_env()
        us = [{"usuario": u["usuario"], "papel": u["papel"]} for u in _users_atual(env)]
        return jsonify({"usuarios": us})
    except requests.exceptions.RequestException as e:
        return jsonify({"erro": f"Falha na API do Render: {e}"}), 502


@app.route("/api/usuarios", methods=["POST"])
@requer_admin
def adicionar_usuario():
    if not _render_ok():
        return jsonify({"erro": "RENDER_API_KEY / RENDER_SERVICE_ID não configuradas."}), 400
    dados = request.json or {}
    email = (dados.get("usuario") or "").strip().lower()
    senha = dados.get("senha") or ""
    papel = dados.get("papel") or ""
    if not _EMAIL_RE.match(email):
        return jsonify({"erro": "Informe um email válido."}), 400
    if papel not in ("admin", "visualizador"):
        return jsonify({"erro": "Papel deve ser 'admin' ou 'visualizador'."}), 400
    if len(senha) < 6:
        return jsonify({"erro": "Senha deve ter pelo menos 6 caracteres."}), 400
    try:
        env = _listar_env()
        us = [u for u in _users_atual(env) if u.get("usuario") != email]
        us.append({"usuario": email, "hash": gerar_hash_senha(senha), "papel": papel})
        nova = [e for e in env if e["key"] != "USERS_JSON"]
        nova.append({"key": "USERS_JSON", "value": json.dumps(us)})
        _atualizar_env(nova)
        auditoria.registrar("usuario_adicionado", usuario=session.get("usuario", "-"),
                             ip=request.remote_addr or "-", detalhe=f"{email} ({papel})")
        return jsonify({"ok": True, "mensagem": "Usuário salvo. Serviço reiniciando (~30-60 s)."})
    except requests.exceptions.RequestException as e:
        return jsonify({"erro": f"Falha na API do Render: {e}"}), 502


@app.route("/api/usuarios/<path:email>", methods=["DELETE"])
@requer_admin
def remover_usuario(email):
    if not _render_ok():
        return jsonify({"erro": "RENDER_API_KEY / RENDER_SERVICE_ID não configuradas."}), 400
    email = email.strip().lower()
    try:
        env = _listar_env()
        us = _users_atual(env)
        rest = [u for u in us if u.get("usuario") != email]
        if len(rest) == len(us):
            return jsonify({"erro": f"Usuário {email} não encontrado."}), 404
        nova = [e for e in env if e["key"] != "USERS_JSON"]
        nova.append({"key": "USERS_JSON", "value": json.dumps(rest)})
        _atualizar_env(nova)
        auditoria.registrar("usuario_removido", usuario=session.get("usuario", "-"),
                             ip=request.remote_addr or "-", detalhe=email)
        return jsonify({"ok": True, "mensagem": "Usuário removido. Serviço reiniciando (~30-60 s)."})
    except requests.exceptions.RequestException as e:
        return jsonify({"erro": f"Falha na API do Render: {e}"}), 502


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("[DRE Viewer] Iniciando servidor de desenvolvimento...")
    if not LOGIN_ATIVO:
        print("[DRE Viewer] Sem variáveis de senha configuradas — acesso aberto (modo local).")
    app.run(debug=True, host="0.0.0.0", port=5002)
