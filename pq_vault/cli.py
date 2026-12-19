"""Command line entry points: create a vault, inspect secrets, run the server."""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from .auth import register_client
from .vault import Vault

DEFAULT_CLIENT_SCOPES = ["admin", "secrets:read", "secrets:write", "secrets:list"]


def _password(prompt: str = "Vault password: ") -> str:
    from_env = os.environ.get("PQ_VAULT_PASSWORD")
    if from_env:
        return from_env
    return getpass.getpass(prompt)


def _cmd_init(args: argparse.Namespace) -> int:
    password = _password("New vault password: ")
    if not os.environ.get("PQ_VAULT_PASSWORD"):
        confirm = getpass.getpass("Repeat password: ")
        if confirm != password:
            print("passwords do not match", file=sys.stderr)
            return 2
    vault = Vault.create(args.db, password)
    secret = register_client(vault, args.client, scopes=args.scope)
    print(f"vault created: {args.db}")
    print(f"client id:     {args.client}")
    print(f"client secret: {secret}")
    print("store that secret now; it is not shown again")
    vault.close()
    return 0


def _cmd_put(args: argparse.Namespace) -> int:
    vault = Vault.open(args.db, _password())
    if args.file:
        with open(args.file, "rb") as handle:
            value = handle.read()
    else:
        value = getpass.getpass("Secret value: ")
    print(f"stored {args.name} version {vault.put(args.name, value, note=args.note)}")
    vault.close()
    return 0


def _cmd_get(args: argparse.Namespace) -> int:
    vault = Vault.open(args.db, _password())
    sys.stdout.write(vault.get(args.name).decode("utf-8", "replace"))
    sys.stdout.write("\n")
    vault.close()
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    vault = Vault.open(args.db, _password())
    for info in vault.list():
        print(f"{info.name}\tv{info.version}\t{info.note}")
    print(f"audit chain intact: {vault.verify_audit()}")
    vault.close()
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .api import create_app

    app = create_app(
        db_path=args.db,
        password=_password(),
        issuer=args.issuer,
        audience=args.audience,
    )
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pq-vault")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create a new vault and an admin client")
    init.add_argument("--db", default="vault.db")
    init.add_argument("--client", default="admin")
    init.add_argument("--scope", nargs="+", default=DEFAULT_CLIENT_SCOPES)
    init.set_defaults(func=_cmd_init)

    put = sub.add_parser("put", help="store or replace a secret")
    put.add_argument("--db", default="vault.db")
    put.add_argument("name")
    put.add_argument("--note", default="")
    put.add_argument("--file", help="read the value from a file instead of a prompt")
    put.set_defaults(func=_cmd_put)

    get = sub.add_parser("get", help="print a secret")
    get.add_argument("--db", default="vault.db")
    get.add_argument("name")
    get.set_defaults(func=_cmd_get)

    listing = sub.add_parser("list", help="list secret names")
    listing.add_argument("--db", default="vault.db")
    listing.set_defaults(func=_cmd_list)

    serve = sub.add_parser("serve", help="run the HTTP API")
    serve.add_argument("--db", default="vault.db")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--issuer", default="pq-vault")
    serve.add_argument("--audience", default="pq-vault-api")
    serve.set_defaults(func=_cmd_serve)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
