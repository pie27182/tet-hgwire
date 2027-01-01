"""What Tet4.exe 1.3.4 says to a server and hears from it, as bytes and back. Every message is in
messages.txt, which also says how the fields are written.

    frame(pack("Shop_GetPointInfoToC", kind="TP", amount=9250))     bytes to send
    unframe(data)[0].fields.kind                                    of what has come"""

import struct
from functools import cached_property
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple

U32 = struct.Struct(">I")
MAGIC = b"XLBP"                             # a batch: a message for each of up to four layers


class ProtocolError(Exception):
    """The other side sent something that it never should."""


class Message(NamedTuple):
    name: str                               # "" and no fields: it is not in the table
    fields: SimpleNamespace | None
    body: bytes                             # its ID and its fields

    def __str__(self):
        """For a log, which must not have the ticket of a login."""
        if not self.fields:
            return f"{self.name or 'unknown'} {self.body.hex()}"
        return " ".join([self.name, *(f"{name}={value!r}" for name, value in
                                      vars(self.fields).items() if value and name != "ticket")])


def pack(name, /, **fields):
    """A message with these fields; the others are zero or empty."""
    layout = LAYOUTS[name]
    return Message(name, SimpleNamespace(**fields), layout.id + layout.pack(fields))


def renamed(message, name):
    """The same fields in another message, as a server hands on what a client has said."""
    return Message(name, message.fields, LAYOUTS[name].id + message.body[4:])


def frame(*messages):
    """A length and as many bytes: a batch, or one plain message of the directory. An empty slot
    before a filled one has a mark (HgCom3.dll 0x601204A0, 0x601206E0)."""
    slots = {LAYOUTS[message.name].layer: message.body for message in messages}
    data = slots.get(None) or MAGIC + b"".join([slots.get(layer, EMPTY)
                                                for layer in range(max(slots) + 1)])
    return U32.pack(len(data)) + data


def unframe(data):
    """The messages in a frame, without its length. One that is not in the table takes the rest,
    as nobody can tell where it ends."""
    if data[:4] != MAGIC:
        return [_unpack(data, 0, None)]
    messages, at, layer = [], 4, 0
    while at < len(data):
        if data[at:at + 4] == EMPTY:
            at += 4
        else:
            messages.append(_unpack(data, at, layer))
            at += len(messages[-1].body)
        layer += 1
    return messages


def _unpack(data, at, layer):
    layout = MESSAGES.get((layer, data[at:at + 4]))
    if not layout:
        return Message("", None, data[at:])
    fields, end = layout.unpack(data, at + 4)
    return Message(layout.name, fields, data[at:end])


# ---- the types of fields. Each packs a value, unpacks one from a place in the data and tells
# where the next begins, and has what stands for a field that is left out.

class Number:
    zero = 0

    def __init__(self, code):
        self.format = struct.Struct(">" + code)
        self.pack = self.format.pack
        self.empty = bytes(self.format.size)

    def unpack(self, data, at):
        end = at + self.format.size
        if end > len(data):
            raise ProtocolError("a message ends inside a number")
        return self.format.unpack_from(data, at)[0], end


class Bytes:
    """A list of small numbers."""
    zero, empty = b"", bytes(4)

    def pack(self, values):
        return U32.pack(len(values)) + bytes(values)

    def unpack(self, data, at):
        size, at = TYPES["u32"].unpack(data, at)
        if size > len(data) - at:
            raise ProtocolError("a message ends inside a text or a list")
        return data[at:at + size], at + size


class Text(Bytes):
    """In the client's CP949; what is not text there comes back as it was."""
    zero = ""

    def pack(self, value):
        return super().pack(value.encode("cp949", "surrogateescape"))

    def unpack(self, data, at):
        value, at = super().unpack(data, at)
        return value.decode("cp949", "surrogateescape"), at


class List:
    zero, empty = (), bytes(4)

    def __init__(self, element):
        self.element = element

    def pack(self, values):
        return U32.pack(len(values)) + b"".join(map(self.element.pack, values))

    def unpack(self, data, at):
        size, at = TYPES["u32"].unpack(data, at)
        if size > len(data) - at:           # an element has one byte at least
            raise ProtocolError("a message ends inside a text or a list")
        values = []
        for _ in range(size):
            value, at = self.element.unpack(data, at)
            values.append(value)
        return tuple(values), at


class Board:
    """A field of 20 rows and 10 columns, a byte for each cell."""
    zero = empty = bytes(200)

    def pack(self, cells):
        return bytes(cells)

    def unpack(self, data, at):
        if at + 200 > len(data):
            raise ProtocolError("a message ends inside a board")
        return data[at:at + 200], at + 200


class Layout:
    """A message or a structure: its fields in the order of the wire."""

    def __init__(self, name, id="0", layer="-", relay=""):
        self.name = name
        self.id = U32.pack(int(id, 16))
        self.layer = None if layer == "-" else int(layer)
        self.relay = bool(relay)            # from one client to all in its room, as it is
        self.types = {}

    @cached_property
    def fields(self):
        return {name: _type(type) for name, type in self.types.items()}

    @cached_property
    def empty(self):
        return b"".join(type.empty for type in self.fields.values())

    @property
    def zero(self):
        return self.unpack(b"", 0)[0]

    def pack(self, values):
        values = values if isinstance(values, dict) else vars(values)
        if not values.keys() <= self.fields.keys():
            raise KeyError(f"{self.name} has no {values.keys() - self.fields.keys()}")
        return b"".join([type.pack(values[name]) if name in values else type.empty
                         for name, type in self.fields.items()])

    def unpack(self, data, at):
        values = SimpleNamespace()
        for name, type in self.fields.items():
            if at == len(data):             # the client leaves out the last ones of some
                value = type.zero
            else:
                value, at = type.unpack(data, at)
            setattr(values, name, value)
        return values, at


TYPES = {"u8": Number("B"), "u16": Number("H"), "u32": Number("I"), "u64": Number("Q"),
         "i32": Number("i"), "i64": Number("q"), "f32": Number("f"), "str": Text(),
         "[u8]": Bytes(), "board": Board()}


def _type(name):
    return TYPES.get(name) or (List(_type(name[1:-1])) if name[0] == "[" else LAYOUTS[name])


def _read(table):
    layouts, layout = {}, None
    for line in table.splitlines():
        words = line.partition("#")[0].split()
        if words and not line[0].isspace():
            layout = layouts[words[0]] = Layout(*words)
        else:
            for word in words:
                name, _, type = word.rpartition(":")
                layout.types[name or f"_{len(layout.types)}"] = type
    return layouts


LAYOUTS = _read(Path(__file__).with_name("messages.txt").read_text("utf-8"))
MESSAGES = {(layout.layer, layout.id): layout for layout in LAYOUTS.values() if any(layout.id)}
EMPTY = LAYOUTS["LayerAlignment"].id
