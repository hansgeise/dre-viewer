"""
Módulo de segurança reutilizável para apps Flask.

Cobre as 6 camadas padrão adotadas nos projetos: hash de senha (bcrypt),
rate-limit/bloqueio de tentativas de login, log de auditoria, cabeçalhos
HTTP de segurança (CSP/HSTS/etc.) e sessão de cookie endurecida.

Pensado para ser copiado/reaproveitado em outros projetos Flask —
não depende de nada específico do OMIE Monitor.

Uso típico (ver app.py para o exemplo completo):
    from security import (
        gerar_hash_senha, verificar_senha, UserStore, LoginGuard, AuditLog,
        aplicar_cabecalhos_seguranca, configurar_sessao_segura,
    )
"""
import json
import time
import threading
from collections import deque, defaultdict

import bcrypt
from flask import request


def gerar_hash_senha(senha: str) -> str:
    """Gera um hash bcrypt de uma senha em texto puro — o valor retornado
    é o que deve ser armazenado (nunca a senha original)."""
    return bcrypt.hashpw(senha.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verificar_senha(senha: str, hash_armazenado: str) -> bool:
    """Compara uma senha em texto puro com um hash bcrypt previamente gerado."""
    if not senha or not hash_armazenado:
        return False
    try:
        return bcrypt.checkpw(senha.encode("utf-8"), hash_armazenado.encode("utf-8"))
    except ValueError:
        return False  # hash malformado/vazio


class UserStore:
    """Contas nomeadas (usuário/hash/papel) sem banco de dados — definidas
    numa única variável de ambiente em formato JSON. Cada pessoa tem sua
    própria senha, então o log de auditoria mostra quem fez o quê.

    Formato esperado de `users_json`:
        [{"usuario": "maria", "hash": "$2b$12$...", "papel": "admin"},
         {"usuario": "joao",  "hash": "$2b$12$...", "papel": "visualizador"}]

    Gere cada hash com o helper de linha de comando do projeto (ex:
    adicionar_usuario.py) — nunca guarde a senha em texto puro aqui.
    """

    def __init__(self, users_json: str = ""):
        self._usuarios = []
        if users_json:
            try:
                bruto = json.loads(users_json)
                self._usuarios = [
                    u for u in bruto
                    if isinstance(u, dict) and u.get("usuario") and u.get("hash") and u.get("papel")
                ]
            except (json.JSONDecodeError, TypeError) as e:
                print(f"[SEGURANÇA] AVISO: USERS_JSON inválido, ignorando — {e}")

    def __bool__(self):
        return bool(self._usuarios)

    def autenticar(self, senha: str):
        """Retorna (papel, usuario) se a senha bater com alguma conta
        cadastrada, senão None."""
        for u in self._usuarios:
            if verificar_senha(senha, u["hash"]):
                return (u["papel"], u["usuario"])
        return None


class LoginGuard:
    """Rate-limit + bloqueio temporário de tentativas de login por IP.
    Guardado em memória — thread-safe, suficiente para apps de instância
    única (não substitui um WAF/firewall para tráfego em larga escala)."""

    def __init__(self, max_tentativas: int = 5, bloqueio_segundos: int = 900):
        self.max_tentativas = max_tentativas
        self.bloqueio_segundos = bloqueio_segundos
        self._tentativas = defaultdict(list)  # ip -> [timestamps de falhas]
        self._lock = threading.Lock()

    def bloqueado(self, ip: str) -> int:
        """Retorna segundos restantes de bloqueio (0 = liberado)."""
        with self._lock:
            agora = time.time()
            falhas = [t for t in self._tentativas[ip] if agora - t < self.bloqueio_segundos]
            self._tentativas[ip] = falhas
            if len(falhas) >= self.max_tentativas:
                return max(0, int(self.bloqueio_segundos - (agora - falhas[0])))
            return 0

    def registrar_falha(self, ip: str):
        with self._lock:
            self._tentativas[ip].append(time.time())

    def limpar(self, ip: str):
        with self._lock:
            self._tentativas.pop(ip, None)


class AuditLog:
    """Log de auditoria em memória (ring buffer) + stdout — provedores
    como o Render capturam stdout automaticamente na aba de Logs. Não
    substitui um SIEM real, mas dá visibilidade mínima de quem fez o quê."""

    def __init__(self, capacidade: int = 500):
        self._eventos = deque(maxlen=capacidade)
        self._lock = threading.Lock()

    def registrar(self, evento: str, usuario: str = "-", ip: str = "-", detalhe: str = ""):
        item = {
            "quando":  time.strftime("%Y-%m-%d %H:%M:%S"),
            "evento":  evento,
            "usuario": usuario,
            "ip":      ip,
            "detalhe": detalhe,
        }
        with self._lock:
            self._eventos.append(item)
        print(f"[AUDITORIA] {item['quando']} | {evento} | usuario={usuario} | ip={ip} | {detalhe}")

    def listar(self, limite: int = 200) -> list:
        with self._lock:
            return list(self._eventos)[-limite:][::-1]  # mais recentes primeiro


def configurar_sessao_segura(app, producao: bool, timeout_minutos: int = 480):
    """Cookie de sessão httpOnly + Secure (só quando `producao=True`, ou
    seja, servido por HTTPS) + SameSite, com expiração por inatividade
    (a sessão é renovada a cada request enquanto o usuário estiver ativo)."""
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = producao
    app.config["PERMANENT_SESSION_LIFETIME"] = timeout_minutos * 60
    app.config["SESSION_REFRESH_EACH_REQUEST"] = True


def aplicar_cabecalhos_seguranca(app, csp_script_src_extra: str = "", csp_connect_src_extra: str = ""):
    """Registra um after_request que adiciona os cabeçalhos HTTP de
    segurança padrão a toda resposta: HSTS, CSP, X-Frame-Options,
    X-Content-Type-Options e Referrer-Policy.

    Nota sobre o CSP: front-ends de arquivo único (HTML com <script>/
    <style> inline, sem etapa de build/nonce por requisição) precisam
    liberar 'unsafe-inline' em script-src/style-src — uma limitação
    conhecida desse tipo de arquitetura. Isso ainda restringe de onde a
    página pode carregar recursos (scripts, conexões, frames), mas não
    impede um <script> inline malicioso caso haja uma falha de XSS em
    outro ponto. Para CSP realmente estrito, seria necessário migrar o
    front-end para templates renderizados por requisição com nonce.
    """
    script_src = "'self' 'unsafe-inline'" + (f" {csp_script_src_extra}" if csp_script_src_extra else "")
    connect_src = "'self'" + (f" {csp_connect_src_extra}" if csp_connect_src_extra else "")

    @app.after_request
    def _adicionar_cabecalhos(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = (
            f"default-src 'self'; script-src {script_src}; "
            f"style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            f"connect-src {connect_src}; frame-ancestors 'none'; "
            f"object-src 'none'; base-uri 'self'"
        )
        if request.is_secure:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp
