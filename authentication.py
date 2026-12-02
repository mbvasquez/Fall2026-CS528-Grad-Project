import hashlib
import hmac
from pathlib import Path
from users import User

def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    """PBKDF2 password hashing using a per-user random salt."""
    import secrets
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), 200_000
    ).hex()
    return digest, salt

def verify_password(password: str, user: User) -> bool:
    digest, _ = hash_password(password, user.salt)
    return hmac.compare_digest(digest, user.password_hash)

def load_users(path: str | Path) -> dict[str, User]:
    import json
    with open(path, "r", encoding="utf-8") as file:
        records = json.load(file)
    return {record["username"]: User.from_dict(record) for record in records}

def authenticate(username: str, password: str, users: dict[str, User]):
    user = users.get(username)
    if user is None or not user.active or not verify_password(password, user):
        return None
    return user
