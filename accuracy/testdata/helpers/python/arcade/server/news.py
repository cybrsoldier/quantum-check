"""The daily message with what happened in the game world."""
from collections import Counter
from datetime import date

GREETINGS = ("Good morning", "Hello again", "Welcome back")


def digest(events, size=5):
    """The most important events of a day, the loudest first."""
    ranked = sorted(events, key=lambda event: event["loudness"], reverse=True)
    return [event["text"] for event in ranked[:size]]


def hash_tile(x, y):
    """Spreads the tiles of the map over the shards."""
    return ((x * 73856093) ^ (y * 19349663)) & 0x7FFFFFFF


def busiest_shard(events, shards=16):
    counts = Counter(hash_tile(*event["tile"]) % shards for event in events)
    return counts.most_common(1)[0][0] if counts else None


def daily_message(player, events, today=None):
    today = today or date.today()
    greeting = GREETINGS[today.toordinal() % len(GREETINGS)]
    lines = [f"{greeting}, {player['nickname']}!"]
    lines += [f"- {text}" for text in digest(events, size=3)]
    shard = busiest_shard(events)
    if shard is not None:
        lines.append(f"Most of it happened in the lands of shard {shard}.")
    return "\n".join(lines)
