# tet-hgwire

전선: what `Tet4.exe` 1.3.4, the client of Hangame Tetris, says to a server and hears from it. Every message, the batches
and the cipher.

**Here:** how it is written as bytes, and in which order it is said: [PROTOCOL.md](PROTOCOL.md). **Not here:** what a
server answers ([gate]), and what a game is worth ([naegong]).

Python 3.10 or later, and nothing else.

```python
from hgwire import frame, pack, unframe

data = frame(pack("AuthToC", login_result=0))       # what is left out is zero or empty
message, = unframe(data[4:])
print(message.name, message.fields.login_result)
```

| | |
|---|---|
| `hgwire/messages.txt` | every message and its fields, in the order of the wire. The program reads this table, and so does the browser client |
| `hgwire/__init__.py` | messages and frames as bytes, and back |
| `hgwire/cipher.py` | the exchange of keys, TEA and MT19937 |
| `hgwire/wire.py` | a connection with asyncio, from either side: a server's or a client's |
| `test.py`, `vectors.txt` | `python3 -m unittest`: bytes that the real client sent, a recorded connection, and every message |
| [DEBUGGING.md](DEBUGGING.md) | how to see what the client does, running and in its code |

**To change a message** change `messages.txt`. A layout has to be the client's own, with the address of the function that
reads or sends it beside it: one wrong byte, and the client ends. The names of the fields are ours, and [gate], [bot] and
the browser client ([web]) use them: who renames one does so there, too. A browser says nothing about a name that is
missing, it takes zero.

Text is the client's own CP949. The cipher keeps no secrets from who listens: its key is made of what both
sides send in the open. A browser sends 48 zeros in place of its share, as HTTPS encrypts there.

A part of [tet-pcbang](https://github.com/pie27182/tet-pcbang), which has the map and [the rules for changes][rules].

[naegong]: https://github.com/pie27182/tet-naegong
[gate]: https://github.com/pie27182/tet-gate
[bot]: https://github.com/pie27182/tet-bot
[web]: https://github.com/pie27182/tet-web
[rules]: https://github.com/pie27182/tet-pcbang/blob/main/CONTRIBUTING.md
