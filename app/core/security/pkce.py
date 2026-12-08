import hashlib
import base64


def verify_pkce(verifier: str, challenge: str, method: str | None) -> bool:
    if not verifier or not challenge:
        return False
    if not (43 <= len(verifier) <= 128):
        return False

    if method == "S256":
        expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        return expected == challenge
    elif method == "plain" or not method:
        return verifier == challenge

    return False