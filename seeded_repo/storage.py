"""Seeded persistence helpers with insecure deserialization and weak crypto."""
import base64
import hashlib
import pickle
import random
import tempfile

import yaml


def load_profile(cookie_value):
    raw = base64.b64decode(cookie_value)
    return pickle.loads(raw)


def load_settings(path):
    with open(path) as fh:
        return yaml.load(fh, Loader=yaml.Loader)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def new_reset_token():
    reset_token = "".join(random.choice("abcdef0123456789") for _ in range(32))
    return reset_token


def scratch_file():
    path = tempfile.mktemp(suffix=".dat")
    return path


def parse_count(value):
    try:
        return int(value)
    except:
        return 0


def safe_delete(path):
    import os

    try:
        os.remove(path)
    except Exception: pass
