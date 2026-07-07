"""
Gera as credenciais de uma conta nomeada para o OMIE Monitor (contas
individuais, com auditoria por pessoa — variável de ambiente USERS_JSON).

A senha nunca fica salva em texto puro — só o hash gerado aqui deve ir
para a variável de ambiente.

Uso:
    python adicionar_usuario.py
"""
import getpass
import json

from security import gerar_hash_senha

if __name__ == "__main__":
    usuario = input("Nome de usuário (ex: maria): ").strip()

    papel = ""
    while papel not in ("admin", "visualizador"):
        papel = input("Papel (admin/visualizador): ").strip().lower()

    senha = getpass.getpass("Digite a senha: ")
    confirmacao = getpass.getpass("Confirme a senha: ")

    if not usuario:
        print("Usuário não pode ser vazio.")
    elif not senha:
        print("Senha vazia não é permitida.")
    elif senha != confirmacao:
        print("As senhas não coincidem.")
    else:
        entrada = {"usuario": usuario, "hash": gerar_hash_senha(senha), "papel": papel}
        print("\nEntrada gerada para este usuário:\n")
        print(json.dumps(entrada, ensure_ascii=False, indent=2))
        print(
            "\nNa variável de ambiente USERS_JSON do Render, junte TODOS os "
            "usuários num único array. Exemplo com 2 pessoas:\n"
        )
        print(json.dumps([
            {"usuario": "exemplo_existente", "hash": "$2b$12$...", "papel": "admin"},
            entrada,
        ], ensure_ascii=False, indent=2))
