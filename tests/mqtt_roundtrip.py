#!/usr/bin/env python3
"""Publish a signed image through a real local broker with otatool.py, collect
the begin/chunk/finish messages on the other side and rebuild the image.

    pip install paho-mqtt amqtt cryptography
    make mqtt
"""
import asyncio, pathlib, struct, subprocess, sys, threading
import paho.mqtt.client as mqtt
from amqtt.broker import Broker

PORT, TOPIC = 18830, "test/ota"
src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])


async def main():
    broker = Broker({"listeners": {"default": {"type": "tcp", "bind": f"127.0.0.1:{PORT}"}},
                     "plugins": {"amqtt.plugins.authentication.AnonymousAuthPlugin": {"allow_anonymous": True}}})
    await broker.start()
    got, ready, done = bytearray(), threading.Event(), threading.Event()

    def on_message(_c, _u, m):
        kind = m.topic.rsplit("/", 1)[1]
        if kind == "begin":
            got[:] = m.payload
        elif kind == "chunk":
            off = struct.unpack("<I", m.payload[:4])[0]
            assert off == len(got) - 128, "chunk out of order"
            got.extend(m.payload[4:])
        else:
            done.set()

    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
    c.on_message = on_message
    c.on_subscribe = lambda *a: ready.set()
    c.on_connect = lambda cl, *a: cl.subscribe(TOPIC + "/#", qos=1)
    await asyncio.to_thread(c.connect, "127.0.0.1", PORT)
    c.loop_start()
    assert await asyncio.to_thread(ready.wait, 10), "no subscription"
    await asyncio.to_thread(subprocess.run, [sys.executable, "tools/otatool.py", "publish",
        "--image", str(src), "--host", "127.0.0.1", "--port", str(PORT), "--topic", TOPIC], check=True)
    assert await asyncio.to_thread(done.wait, 10), "no finish message"
    c.loop_stop(); c.disconnect()
    await broker.shutdown()
    dst.write_bytes(got)
    print("image after MQTT is identical:", bytes(got) == src.read_bytes())


asyncio.run(main())
