"""The table against bytes that the real client sent, and against vectors.txt: every message with
random fields, as the codec before this one wrote it. The cipher against a recorded connection."""

import asyncio
import random
import struct
import unittest
from pathlib import Path

from hgwire import LAYOUTS, MESSAGES, ProtocolError, frame, pack, renamed, unframe
from hgwire.cipher import SHARE_KEY, encrypt_all, mt19937, streams, tea_decrypt, tea_encrypt
from hgwire.wire import Wire

AUTH = bytes.fromhex(
    "0365c03a00000000000000000000000474657374000000000000000000000000000000045445543400"
    "0000204141414141414141414141414141414141414141414141414141414141414141000000145469"
    "636b65744175746842794d656d6265724964")
CREATE_ROOM = bytes.fromhex(
    "0ca9895a0000000474657374000000000000000000000011c7e0bab9c7d120c7cfb7e7b5c7bcbcbfe4"
    "0000000000000000000000000000000147000000000000000454455434000000000000000131")
SELECT = bytes.fromhex("05740f6a0000000100000006434f4d4d4f4e")
VECTORS = [line.split() for line in
           Path(__file__).with_name("vectors.txt").read_text().splitlines()]


def batch(layer, body):
    return body if layer == "-" else b"XLBP" + frame(pack("LayerAlignment"))[8:] * int(layer) + body


class Messages(unittest.TestCase):
    def test_what_the_client_sends(self):
        for data, name, some in (
                (b"XLBP" + AUTH, "AuthToS", dict(ticket="A" * 32, method="TicketAuthByMemberId")),
                (b"XLBP" + CREATE_ROOM, "Channel_CreateRoomToS",
                 dict(member="test", title="행복한 하루되세요", options="", k200e="G")),
                (SELECT, "CDS_ReqSelect", dict(transaction=1, table="COMMON"))):
            message, = unframe(data)
            self.assertEqual(message.name, name)
            self.assertLessEqual(some.items(), vars(message.fields).items())
            if name != "Channel_CreateRoomToS":     # there it left out the last fields
                self.assertEqual(frame(pack(name, **vars(message.fields)))[4:], data)
        self.assertNotIn("AAAA", str(unframe(b"XLBP" + AUTH)[0]))

    def test_every_message(self):
        self.assertEqual(len(VECTORS), len(MESSAGES))
        for layer, body in VECTORS:
            data = batch(layer, bytes.fromhex(body))
            if body == "09d0057a":                  # the mark of an empty slot
                continue
            message, = unframe(data)
            self.assertEqual(frame(pack(message.name, **vars(message.fields)))[4:], data)
        for name, layout in LAYOUTS.items():
            self.assertEqual(layout.unpack(layout.empty, 0), (layout.zero, len(layout.empty)), name)

    def test_a_batch_has_a_message_for_each_layer(self):
        names = [(layout.layer, layout.name) for (layer, _), layout in MESSAGES.items()
                 if layer is not None and layer > 0]
        low, high = min(names)[1], max(names)[1]
        self.assertEqual([message.name for message in unframe(frame(pack(high), pack(low))[4:])],
                         [low, high])
        unknown = unframe(frame(pack(low))[4:] + b"????1234")[1]
        self.assertEqual((unknown.name, unknown.fields, unknown.body), ("", None, b"????1234"))

    def test_the_same_under_another_name(self):
        said = pack("Room_ReqBanishMemberToS", member="나")
        self.assertEqual(renamed(said, "Room_ExitRoomToS").body[4:], said.body[4:])

    def test_what_is_broken(self):
        dice = random.Random(1)
        for layer, body in VECTORS * 20:
            data = bytearray(batch(layer, bytes.fromhex(body)))
            data[dice.randrange(len(data))] = dice.randrange(256)
            try:
                unframe(bytes(data[:dice.randrange(4, len(data) + 1)]))
            except ProtocolError:
                pass
        with self.assertRaises(KeyError):
            pack("AuthToC", no_such_field=1)
        name = b"\xff\x80abc".decode("cp949", "surrogateescape")     # no text, and yet the same
        self.assertEqual(unframe(frame(pack("Room_ReqBanishMemberToS", member=name))[4:])[0]
                         .fields.member, name)


class Cipher(unittest.TestCase):
    def test_a_recorded_connection(self):
        """The server's share was 0, 1, ..., 23 as little-endian u16, encrypted."""
        ours = b"".join(struct.pack("<2I", *tea_encrypt(a, b, SHARE_KEY)) for a, b in
                        struct.iter_unpack("<2I", struct.pack("<24H", *range(24))))
        theirs = bytes.fromhex("d33bdf696bac88168ab62b1761a3cd381b62aabf1a11925193e07fbd57b8d564"
                               "f6f24c23084ed3aa5ccdf2c3c964fc4a")
        plain = streams(theirs, ours)[0].decrypt(bytes.fromhex(
            "c1db05fd9c919d2755c90dfb61d6361f84a88fcb41745e2eb07cf0a828abba3ab8017a3409722ad6"
            "76475f65e3dad9df2ef5b0c95e76dfeeace45a4f3b2030f320938a8dd1dc27eb9807fcef8e35a80c"
            "409124dd8805413ff096144ca5728ff5823341936d2dd78967cd29ba"))
        self.assertEqual(unframe(plain[4:])[0].name, "AuthToS")

    def test_its_parts(self):
        # The first number that mt19937ar.c gives for the key of its own example.
        self.assertEqual(mt19937([0x123, 0x234, 0x345, 0x456]).getrandbits(32), 1067595299)
        self.assertEqual(tea_decrypt(*tea_encrypt(1, 2, SHARE_KEY), SHARE_KEY), (1, 2))

    def test_many_at_once_in_uneven_pieces(self):
        shares = [(bytes([n]) * 48, bytes(range(n, n + 48))) for n in range(9)]
        ours, alone, theirs = ([streams(*pair)[1] for pair in shares] for _ in range(3))
        for n in range(9):                          # each is at another place of its block
            for side in ours, alone:
                encrypt_all([side[n]], bytes(n))
            theirs[n].decrypt(encrypt_all([streams(*shares[n])[1]], bytes(n))[0])
        for size in (5, 0, 100, 1, 64, 7, 300):
            data = bytes(n % 251 for n in range(size))
            sealed = encrypt_all(ours, data)
            self.assertEqual(sealed, [encrypt_all([each], data)[0] for each in alone])
            self.assertEqual([each.decrypt(text) for each, text in zip(theirs, sealed)], [data] * 9)


class Connection(unittest.IsolatedAsyncioTestCase):
    async def test_both_sides(self):
        heard = asyncio.Queue()

        async def serve(reader, writer):
            wire = Wire(reader, writer)
            await wire.welcome(await reader.readexactly(4))
            while messages := await wire.receive():
                heard.put_nowait(messages[0].fields.member)
                wire.send(pack("AuthToC", login_result=5))
            heard.put_nowait(None)
            writer.close()

        async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
            address = server.sockets[0].getsockname()
            for before in b"", frame(pack("LayerAlignment")), bytes(48):
                wire = Wire(*await asyncio.open_connection(*address))
                wire.writer.write(before)
                if any(before) or not before:
                    await wire.join()
                for name in "one", "둘":
                    wire.send(pack("Room_ReqBanishMemberToS", member=name))
                    self.assertEqual(await heard.get(), name)
                    self.assertEqual((await wire.receive())[0].fields.login_result, 5)
                wire.writer.close()
                self.assertIsNone(await heard.get())


if __name__ == "__main__":
    unittest.main()
