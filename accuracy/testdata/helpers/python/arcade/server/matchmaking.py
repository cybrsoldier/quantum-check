"""Finds a room for a player and talks to the servers that run the rooms."""
import os

import aiohttp

from server.security import short_id, tls_context

LOBBY_URL = "https://lobby.arcade.example.net"
ROOM_CA = "/etc/arcade/rooms-ca.pem"


def lobby_connector():
    return aiohttp.TCPConnector(ssl=tls_context())


def room_connector():
    """Our own room servers, they stand next to the lobby."""
    return aiohttp.TCPConnector(ssl=tls_context("1.3", ca_file=ROOM_CA), limit=50)


def console_connector():
    """The maker of each console tells us what its network accepts."""
    lowest = os.environ["CONSOLE_TLS_MINIMUM"]
    return aiohttp.TCPConnector(ssl=tls_context(minimum=lowest))


async def find_room(player_id, game, skill):
    async with aiohttp.ClientSession(connector=lobby_connector()) as session:
        query = {"game": game, "skill": str(skill)}
        async with session.get(f"{LOBBY_URL}/rooms", params=query) as answer:
            answer.raise_for_status()
            rooms = await answer.json()
    free = [room for room in rooms if room["players"] < room["seats"]]
    if not free:
        return await open_room(player_id, game)
    return min(free, key=lambda room: abs(room["skill"] - skill))


async def open_room(player_id, game):
    room_id = short_id(game, player_id)
    async with aiohttp.ClientSession(connector=room_connector()) as session:
        url = f"https://rooms.arcade.example.net/{game}/{room_id}"
        async with session.put(url, json={"owner": player_id}) as answer:
            answer.raise_for_status()
            return await answer.json()


async def console_friends(network, account):
    async with aiohttp.ClientSession(connector=console_connector()) as session:
        async with session.get(f"https://{network}.example.com/friends/{account}") as answer:
            return await answer.json()
