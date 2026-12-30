"""A mouse for the private session of drive.sh. Reads steps from a named pipe
and sends them through wlr-virtual-pointer. It stays alive between steps,
because a client only listens to a mouse some time after it appeared.

Steps, one per line: move X Y | press [right] | release [right] | wheel N
"""
import os, socket, struct, sys, time

pipe, width, height = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
runtime = os.environ["XDG_RUNTIME_DIR"]
assert os.path.basename(runtime).startswith("fastwarden-dev-"), "not a private session"
wire = socket.socket(socket.AF_UNIX)
wire.connect(os.path.join(runtime, os.environ["WAYLAND_DISPLAY"]))


def send(target, opcode, body=b""):
    wire.sendall(struct.pack("=IHH", target, opcode, 8 + len(body)) + body)


def text(value):
    raw = value.encode() + b"\0"
    return struct.pack("=I", len(raw)) + raw + b"\0" * (-len(raw) % 4)


send(1, 1, struct.pack("=I", 2))  # get_registry
send(1, 0, struct.pack("=I", 3))  # sync
found, seen = None, b""
while found is None:
    seen += wire.recv(65536)
    while len(seen) >= 8:
        target, opcode, size = struct.unpack("=IHH", seen[:8])
        if len(seen) < size:
            break
        body, seen = seen[8:size], seen[size:]
        if target == 2 and opcode == 0:
            name, length = struct.unpack("=II", body[:8])
            if body[8 : 7 + length] == b"zwlr_virtual_pointer_manager_v1":
                found = name
        elif target == 3:
            assert found, "no virtual pointer in this compositor"
MANAGER, POINTER = 4, 5
send(2, 0, struct.pack("=I", found) + text("zwlr_virtual_pointer_manager_v1") + struct.pack("=II", 1, MANAGER))
send(MANAGER, 0, struct.pack("=II", 0, POINTER))
BUTTONS = {"left": 0x110, "right": 0x111, "middle": 0x112}
while True:
    with open(pipe) as steps:
        for step in steps:
            what, *rest = step.split()
            now = int(time.monotonic() * 1000) & 0xFFFFFFFF
            if what == "move":
                x, y = int(float(rest[0])), int(float(rest[1]))
                send(POINTER, 1, struct.pack("=5I", now, x, y, width, height))
            elif what in ("press", "release"):
                button = BUTTONS[rest[0] if rest else "left"]
                send(POINTER, 2, struct.pack("=3I", now, button, what == "press"))
            elif what == "wheel":
                # As a touchpad: GPUI drops wheel amounts that come without clicks.
                send(POINTER, 5, struct.pack("=I", 1))
                send(POINTER, 3, struct.pack("=IIi", now, 0, int(float(rest[0]) * 256)))
            send(POINTER, 4)
            time.sleep(0.03)
