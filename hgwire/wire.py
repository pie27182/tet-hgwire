"""A connection of Tet4.exe's channels and games, from either side: shares for the cipher, then
encrypted frames."""

import asyncio
import secrets

from . import MAGIC, U32, ProtocolError, frame, unframe
from .cipher import SHARE, encrypt_all, streams

FRAME, BACKLOG = 1 << 16, 1 << 20           # bytes: the longest that comes, the most that waits


async def read(reader, decrypt=bytes):
    """A frame without its length."""
    size, = U32.unpack(decrypt(await reader.readexactly(4)))
    if not 4 <= size <= FRAME:
        raise ProtocolError(f"a frame of {size} bytes")
    return decrypt(await reader.readexactly(size))


class Wire:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.theirs = self.ours = None      # streams; None: nothing is encrypted

    async def welcome(self, begun=b"", late=0):
        """As the server: the client's share comes first, of which some has been read already. A
        frame before it was meant for an earlier connection; any answer to that would be taken
        for the share. Zeros are a browser's share: there HTTPS encrypts, and this does not."""
        share = begun + await self.reader.readexactly(8 - len(begun))
        if share[4:] == MAGIC:
            await self.reader.readexactly(min(U32.unpack(share[:4])[0], FRAME) - 4)
            share = await self.reader.readexactly(8)
        share += await self.reader.readexactly(SHARE - 8)
        if any(share):
            await asyncio.sleep(late)
            own = secrets.token_bytes(SHARE)
            self.writer.write(own)
            self.theirs, self.ours = streams(share, own)

    async def join(self):
        """As the client."""
        own = secrets.token_bytes(SHARE)
        self.writer.write(own)
        self.ours, self.theirs = streams(own, await self.reader.readexactly(SHARE))

    async def receive(self):
        """The messages of the next batch; None once the other side has gone."""
        try:
            return unframe(await read(self.reader, self.theirs.decrypt if self.theirs else bytes))
        except (asyncio.IncompleteReadError, ConnectionError):
            return None

    def send(self, *messages):
        broadcast([self], *messages)


def broadcast(wires, *messages):
    """A batch for many. This never waits: who has too much unread is cut off."""
    data = frame(*messages)
    wires = [wire for wire in wires if not wire.writer.is_closing()]
    secret = [wire for wire in wires if wire.ours]
    sealed = dict(zip(secret, encrypt_all([wire.ours for wire in secret], data))) if secret else {}
    for wire in wires:
        wire.writer.write(sealed.get(wire, data))
        if wire.writer.transport.get_write_buffer_size() > BACKLOG:
            wire.writer.transport.abort()
