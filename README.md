# tet-hgwire

What `Tet4.exe` 1.3.4, the client of Hangame Tetris, says to a server and hears from it: the cipher, the
batches and every message. Python 3.10 or later, and nothing else.

```python
from hgwire import frame, pack, unframe

data = frame(pack("AuthToC", login_result=0))       # what is left out is zero or empty
message, = unframe(data[4:])
print(message.name, message.fields.login_result)
```

| | |
|---|---|
| `hgwire/messages.txt` | every message and its fields, in the order of the wire. The program reads this table, and the browser can read the same one |
| `hgwire/__init__.py` | messages and frames as bytes, and back |
| `hgwire/cipher.py` | the exchange of keys, TEA and MT19937 |
| `hgwire/wire.py` | a connection with asyncio, from either side: a server's or a client's |
| `test.py`, `vectors.txt` | `python3 -m unittest`: bytes that the real client sent, a recorded connection, and every message |

Text is the client's own CP949. The cipher keeps no secrets from who listens: its key is made of what both
sides send in the open. A browser sends 48 zeros in place of its share, as HTTPS encrypts there.
