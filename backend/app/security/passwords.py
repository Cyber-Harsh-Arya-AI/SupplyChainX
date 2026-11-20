from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=19_456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Run the same Argon2 work for unknown emails to reduce login timing differences.
_DUMMY_PASSWORD_HASH = password_hasher.hash("supplychainx-invalid-account-dummy")


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    hash_to_check = password_hash or _DUMMY_PASSWORD_HASH
    try:
        valid = password_hasher.verify(hash_to_check, password)
    except (InvalidHashError, VerificationError, VerifyMismatchError):
        return False
    return valid and password_hash is not None
