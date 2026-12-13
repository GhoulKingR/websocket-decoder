# Websocket decoder

Repurposed parts of the [Python websockets](https://github.com/python-websockets/websockets/) library to build a standalone websocket payload decoder tool.

## Usage
```Python
>>> import fdecomp
>>> fdecomp.decrypt(b'\xc1\x86\xa0[\x97\x02\xaa\x93[I\xa7[', 12)  # client sent
b'Ping'
>>> fdecomp.decrypt(b'\xc1\x0br\xcf/\xb1R\x08\xc8\xccK\x07\x00', 12, False)   # server sent
b'Got: Ping'
```

> It doesn't need any dependency to work
