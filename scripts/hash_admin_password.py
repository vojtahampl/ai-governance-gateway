#!/usr/bin/env python3
"""Generate the bcrypt hash .env.example asks for (ADMIN_UI_PASSWORD_HASH).

Usage (inside the gateway container or any env with bcrypt):
    docker compose run --rm gateway python scripts/hash_admin_password.py
Reads the password without echo; prints the hash with $ escaped as $$ so it
can be pasted into a docker-compose .env file directly.
"""
import getpass
import sys

HELP = __doc__ or "Generate ADMIN_UI_PASSWORD_HASH (bcrypt) for .env"


def main() -> int:
    if len(sys.argv) > 1:
        if sys.argv[1] in ("--help", "-h"):
            print(HELP)
            return 0
        print(f"unknown argument: {sys.argv[1]} (only --help is accepted)", file=sys.stderr)
        return 2
    try:
        import bcrypt
    except ImportError:
        print("bcrypt is not installed (it is a gateway dependency; run inside the container)", file=sys.stderr)
        return 1
    password = getpass.getpass("Admin UI password: ")
    if len(password) < 12:
        print("refusing: use at least 12 characters", file=sys.stderr)
        return 1
    confirm = getpass.getpass("Repeat password:   ")
    if password != confirm:
        print("passwords do not match", file=sys.stderr)
        return 1
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
    print("\nADMIN_UI_PASSWORD_HASH (paste into .env; $ already escaped as $$):")
    print(hashed.replace("$", "$$"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
