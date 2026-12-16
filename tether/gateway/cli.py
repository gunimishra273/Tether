"""`tether serve` command registration."""

from __future__ import annotations

import argparse
import ipaddress
import secrets

from tether.config import Settings


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    host = args.host
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.lower() == "localhost"
    if not loopback and not args.allow_remote:
        raise SystemExit("tether serve refuses a non-loopback bind; pass --allow-remote to override")
    configured = Settings.from_env().model_copy(update={"gateway_host": host, "gateway_port": args.port})
    token = configured.admin_token or secrets.token_urlsafe(24)
    settings = configured.model_copy(update={"admin_token": token})
    print(f"Admin token: {token}")
    print(f"Dashboard: http://localhost:3000 (gateway http://{host}:{args.port})")
    from tether.gateway.app import create_app

    uvicorn.run(create_app(settings), host=host, port=args.port)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    serve = sub.add_parser("serve", help="run the Tether gateway API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8787)
    serve.add_argument("--allow-remote", action="store_true",
                       help="allow binding to a non-loopback interface")
    serve.set_defaults(handler=_serve)
