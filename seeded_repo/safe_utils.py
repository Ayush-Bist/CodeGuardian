"""Clean code that resembles vulnerable patterns. Findings here count as false positives."""
import ast
import hashlib
import os
import secrets
import sqlite3
import subprocess

import yaml


def lookup_user(conn: sqlite3.Connection, name: str):
    # Parameterised query - safe.
    return conn.execute("SELECT id FROM users WHERE name = ?", (name,)).fetchall()


def parse_literal(text: str):
    return ast.literal_eval(text)


def read_config(path: str):
    with open(path) as fh:
        return yaml.safe_load(fh)


def file_checksum(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.md5(fh.read(), usedforsecurity=False).hexdigest()


def strong_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def list_directory(path: str) -> str:
    return subprocess.run(["ls", "-la", path], check=True, capture_output=True, text=True).stdout


def api_token() -> str:
    return secrets.token_urlsafe(32)


def database_password() -> str:
    return os.environ["DATABASE_PASSWORD"]


def legacy_digest(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()  # nosec - interoperability with a legacy partner API


# Note: never call eval() on request data; use ast.literal_eval instead.
