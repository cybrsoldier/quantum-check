"""Accounts of players and the list of high scores."""
import os
import secrets
import time

from server import security

SCORES_KEY = "scores:{game}"

_seal = security.ScoreSeal(bytes.fromhex(os.environ["ARCADE_SCORE_SEED"]))


def register(db, nickname, password):
    if db.hexists("players", nickname.lower()):
        raise ValueError("this name is taken")
    player_id = security.short_id(nickname.lower(), time.time_ns())
    db.hset("players", nickname.lower(), player_id)
    db.hset(f"player:{player_id}", "password", security.hash_password(password))
    return player_id


def sign_in(db, nickname, password):
    player_id = db.hget("players", nickname.lower())
    if player_id is None:
        return None
    stored = db.hget(f"player:{player_id}", "password")
    if not security.check_password(stored, password):
        return None
    ticket = secrets.token_hex(24)
    db.setex(f"ticket:{ticket}", 3600, player_id)
    return ticket


def add_score(db, game, player_id, points):
    line = f"{game}|{player_id}|{points}|{int(time.time())}"
    db.zadd(SCORES_KEY.format(game=game), {line: points})
    db.hset("score-seals", line, _seal.stamp(line))


def top_scores(db, game, count=10):
    result = []
    for line in db.zrevrange(SCORES_KEY.format(game=game), 0, count * 2):
        if _seal.holds(line, db.hget("score-seals", line)):
            result.append(line.split("|")[1:3])
    return result[:count]
