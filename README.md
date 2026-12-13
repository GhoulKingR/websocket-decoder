# Websocket Encoder/Decoder

Repurposed parts of the [Python websockets](https://github.com/python-websockets/websockets/) library to build a standalone websocket payload decoder tool.

## Usage
It doesn't need any dependency to work

```Python
>>> import fdecomp
>>> fdecomp.decode(b'\xc1\x86\xa0[\x97\x02\xaa\x93[I\xa7[')  # client sent
b'Ping'
>>> fdecomp.decode(b'\xc1\x0br\xcf/\xb1R\x08\xc8\xccK\x07\x00', mask=False)   # server sent
b'Got: Ping'
```

```Python
>>> import fdecomp
>>> fdecomp.encode(b'hello, world', mask=True)
b'\xc1\x8e\xd8\xcb\xa23\x12\x83o\xfa\x11\x1c\xf3\x1b\x17\xe4hz\xd9\xcb'
>>> fdecomp.decode(b'\xc1\x8e\xd8\xcb\xa23\x12\x83o\xfa\x11\x1c\xf3\x1b\x17\xe4hz\xd9\xcb', mask=True)
b'hello, world'
```
