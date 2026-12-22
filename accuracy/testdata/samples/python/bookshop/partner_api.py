"""Tokens and webhooks between the book shop and its publishers."""
import datetime as dt
import hashlib
import hmac
import json

import jwt

ISSUER = "https://shop.example.com"
PARTNER_ALG = "RS256"


class PartnerError(Exception):
    pass


def issue_session(customer_id, secret):
    now = dt.datetime.now(dt.timezone.utc)
    claims = {
        "sub": str(customer_id),
        "iat": now,
        "exp": now + dt.timedelta(minutes=30),
        "iss": ISSUER,
    }
    return jwt.encode(claims, secret, algorithm="HS256")


def read_session(token, secret):
    return jwt.decode(token, secret, algorithms=["HS256"], issuer=ISSUER)


def read_partner_token(token, publisher):
    """Returns the claims of a publisher, for example {'scope': 'stock:write'}."""
    try:
        claims = jwt.decode(token, publisher.public_key, algorithms=[PARTNER_ALG])
    except jwt.InvalidAlgorithmError as exc:
        raise PartnerError("Only RS256 tokens are accepted") from exc
    if claims.get("sub") != publisher.code:
        raise PartnerError(f"Token does not belong to {publisher.code}")
    return claims


def webhook_is_valid(body, header, secret):
    given = header.strip().lower()
    return hmac.compare_digest(hmac.new(secret, body, hashlib.sha512).hexdigest(), given)


def handle_webhook(request, publisher, orders):
    if not webhook_is_valid(request.body, request.headers["X-Shop-Signature"], publisher.secret):
        return 401
    event = json.loads(request.body)
    if event["type"] == "book.out_of_print":
        orders.cancel_open(event["isbn"])
    elif event["type"] == "book.price_changed":
        orders.reprice(event["isbn"], event["price"])
    return 204
