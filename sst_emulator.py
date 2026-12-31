#!/usr/bin/env python3
"""Midea SST cloud emulator — hybrid capture/replay mode.

Listens on TCP 443. For each device connection:
  - If a captured session exists for this device: REPLAY it
  - If no captured session exists: RELAY to real cloud and CAPTURE the cloud's
    frames, then replay them for all subsequent connections from that device.

This means:
  - First phone-home per device: passthrough (captures the session)
  - All subsequent phone-homes: local replay (no cloud needed)

Cloud frames are replayed in the order they were captured, each one at the same
point of the conversation. Devices reject a repeated frame (type-15) and then
drop off the network. When the captured session runs out the connection is closed, and
the device starts over with a new hello.

After all devices have been captured once, the emulator works fully offline.

Env vars:
  MIDEA_RELAY_PORT          - listen port (default 443)
  MIDEA_RELAY_UPSTREAM_HOSTS - upstream IPs for passthrough
  MIDEA_RELAY_UPSTREAM_PORT  - upstream port (default 443)
  MIDEA_FOCUS_IP            - highlight a specific dongle IP
  MIDEA_CAPTURE_DIR         - capture/session storage directory
  MIDEA_DEVICE_ID           - store captures under this name instead of the source
                              IP (one instance per device, for routers that hide
                              the device's IP behind NAT)
"""
import asyncio, os, time, json, logging

RELAY_HOST = os.environ.get("MIDEA_RELAY_HOST", "0.0.0.0")
RELAY_PORT = int(os.environ.get("MIDEA_RELAY_PORT", "443"))
UPSTREAM_HOSTS = os.environ.get("MIDEA_RELAY_UPSTREAM_HOSTS",
    "75.2.77.198,99.83.179.178").split(",")
UPSTREAM_PORT = int(os.environ.get("MIDEA_RELAY_UPSTREAM_PORT", "443"))
CAPTURE_DIR = os.environ.get("MIDEA_CAPTURE_DIR",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "captures"))
FOCUS_IP = os.environ.get("MIDEA_FOCUS_IP", "")
DEVICE_ID = os.environ.get("MIDEA_DEVICE_ID", "")
MAGIC = b"\x83\x70"
MAX_FRAMES = 2000  # cloud frames stored per device

LOG = logging.getLogger("sst_emu")


async def read_sst_frame(reader, timeout=15.0):
    try:
        header = await asyncio.wait_for(reader.readexactly(6), timeout)
    except Exception:
        return None
    if header[:2] != MAGIC:
        return header + b"__RAW__"
    length = int.from_bytes(header[2:4], "big")
    if length > 65535:
        return None
    try:
        body = await asyncio.wait_for(reader.readexactly(2 + length), timeout)
    except Exception:
        return header
    return header + body


def frame_type(data):
    if len(data) >= 6 and data[:2] == MAGIC:
        return data[5] & 0xF
    return -1


def get_session_path(dev):
    return os.path.join(CAPTURE_DIR, dev, "cloud_session.json")


def save_session(dev, session):
    """Store [device frames seen before it, cloud frame] pairs."""
    path = get_session_path(dev)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump([[up, frame.hex()] for up, frame in session], f)
    os.replace(path + ".tmp", path)


def load_session(dev):
    try:
        with open(get_session_path(dev)) as f:
            return [(up, bytes.fromhex(frame)) for up, frame in json.load(f)]
    except Exception:
        return None


def list_captured():
    if not os.path.isdir(CAPTURE_DIR):
        return []
    result = []
    for dev in sorted(os.listdir(CAPTURE_DIR)):
        session = load_session(dev)
        if session:
            result.append((dev, len(session)))
    return result


async def connect_upstream():
    last = None
    for host in UPSTREAM_HOSTS:
        host = host.strip()
        if not host:
            continue
        try:
            r, w = await asyncio.wait_for(
                asyncio.open_connection(host, UPSTREAM_PORT), timeout=10)
            LOG.info("upstream connected %s:%d", host, UPSTREAM_PORT)
            return r, w
        except Exception as e:
            last = e
            LOG.warning("upstream %s:%d failed: %s", host, UPSTREAM_PORT, e)
    raise RuntimeError(f"no upstream: {last}") from last


async def handle(client_reader, client_writer):
    peer = client_writer.get_extra_info("peername")
    ip = peer[0] if peer else "unknown"
    focus = " [FOCUS]" if ip == FOCUS_IP else ""
    LOG.info("=== DEVICE CONNECTED %s:%d%s ===", ip, peer[1] if peer else 0, focus)

    dev = DEVICE_ID or ip
    os.makedirs(os.path.join(CAPTURE_DIR, dev), exist_ok=True)
    logf = open(os.path.join(CAPTURE_DIR, dev, "session.log"), "a")

    def log(msg):
        line = f"{time.strftime('%H:%M:%S')} {msg}"
        LOG.info("%s %s", dev, msg)
        logf.write(line + "\n"); logf.flush()

    state = {"up": 0, "down": 0}
    session = load_session(dev)

    if session:
        # === REPLAY MODE ===
        log(f"REPLAY mode: {len(session)} cloud frames")
        reason = "captured session finished"
        while state["down"] < len(session):
            frame = await read_sst_frame(client_reader, timeout=120.0)
            ftype = frame_type(frame) if frame else -1
            if ftype == -1:
                reason = "EOF" if frame is None else "not an SST frame"
                break
            state["up"] += 1
            if ftype == 15:
                reason = "device rejected a frame (type=15)"
                break
            while state["down"] < len(session) and session[state["down"]][0] <= state["up"]:
                client_writer.write(session[state["down"]][1])
                state["down"] += 1
            try:
                await client_writer.drain()
            except Exception as e:
                reason = f"write error: {e!r}"
                break
        log(f"session ended: {reason}")

    else:
        # === CAPTURE MODE (passthrough) ===
        log("CAPTURE mode: relaying to cloud")
        try:
            up_reader, up_writer = await connect_upstream()
        except Exception as e:
            log(f"upstream failed: {e}")
            client_writer.close(); logf.close(); return

        captured = []
        accepted = False

        async def relay_down():
            while True:
                frame = await read_sst_frame(up_reader, timeout=60.0)
                if frame is None:
                    break
                if frame.endswith(b"__RAW__"):
                    frame = frame[:-7]
                    ftype = -1
                else:
                    ftype = frame_type(frame)
                log(f"[down] #{state['down']:04d} type={ftype} len={len(frame)}")
                state["down"] += 1
                # A session starts with the type-1 response, and is only worth
                # keeping once the device has confirmed it with a type-2 frame
                if (captured or ftype == 1) and len(captured) < MAX_FRAMES:
                    captured.append((state["up"], frame))
                    if accepted:
                        save_session(dev, captured)
                client_writer.write(frame)
                await client_writer.drain()

        async def relay_up():
            nonlocal accepted
            while True:
                frame = await read_sst_frame(client_reader, timeout=60.0)
                if frame is None:
                    break
                if frame.endswith(b"__RAW__"):
                    frame = frame[:-7]
                    ftype = -1
                else:
                    ftype = frame_type(frame)
                log(f"[up] #{state['up']:04d} type={ftype} len={len(frame)}")
                state["up"] += 1
                accepted = accepted or (ftype == 2 and bool(captured))
                up_writer.write(frame)
                await up_writer.drain()

        # Either side hanging up ends the session for both
        tasks = [asyncio.create_task(relay_up()), asyncio.create_task(relay_down())]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        up_writer.close()
        log(f"session ended: {len(captured) if accepted else 0} cloud frames captured")

    try: client_writer.close()
    except Exception: pass
    logf.close()
    LOG.info("=== DISCONNECTED %s (up=%d down=%d) ===", ip, state["up"], state["down"])


async def main():
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    os.makedirs(CAPTURE_DIR, exist_ok=True)
    captured = list_captured()
    LOG.info("=== SST EMULATOR (hybrid capture/replay) ===")
    LOG.info("listening %s:%d -> upstream %s:%d", RELAY_HOST, RELAY_PORT, UPSTREAM_HOSTS, UPSTREAM_PORT)
    LOG.info("captures: %s | focus: %s", CAPTURE_DIR, FOCUS_IP or "-")
    if captured:
        LOG.info("captured (%d): %s", len(captured), ", ".join(f"{dev}({n} frames)" for dev, n in captured))
    else:
        LOG.info("no devices captured yet")
    server = await asyncio.start_server(handle, host=RELAY_HOST, port=RELAY_PORT,
                                        reuse_address=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())