"""Draw Resources/AppIcon.icns (no image libraries): a dark rounded square
with a shield and a keyhole, rasterized with 4x4 supersampling, written as
PNGs and packed by iconutil.

  python3 -I tools/make_icon.py
"""
import math, os, struct, subprocess, sys, tempfile, zlib

def png(path, w, h, rgba):
    raw = b"".join(b"\0" + rgba[y * w * 4:(y + 1) * w * 4] for y in range(h))
    def chunk(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
                           + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))

def inside_squircle(x, y):           # x, y in -1..1; macOS-like superellipse, inset for the shadowless grid
    m = 0.80
    return (abs(x) / m) ** 5 + (abs(y) / m) ** 5 <= 1

def inside_shield(x, y):
    # flat top with rounded shoulders, sides curving to a point at the bottom
    top, bottom, half = -0.50, 0.58, 0.44
    if y < top or y > bottom: return False
    t = (y - top) / (bottom - top)
    w = half if t < 0.45 else half * math.cos((t - 0.45) / 0.55 * math.pi / 2) ** 0.8
    return abs(x) <= w

def inside_keyhole(x, y):
    cx, cy, r = 0.0, -0.06, 0.12
    if (x - cx) ** 2 + (y - cy) ** 2 <= r * r: return True
    return abs(x) <= 0.05 + (y - cy) * 0.09 and cy <= y <= 0.30

def render(n):
    ss = 4
    out = bytearray(n * n * 4)
    for py in range(n):
        for px in range(n):
            acc = [0.0, 0.0, 0.0, 0.0]
            for sy in range(ss):
                for sx in range(ss):
                    x = ((px + (sx + 0.5) / ss) / n) * 2 - 1
                    y = ((py + (sy + 0.5) / ss) / n) * 2 - 1
                    if not inside_squircle(x, y): continue
                    if inside_shield(x, y) and not inside_keyhole(x, y):
                        c = (245, 247, 250)
                    else:
                        g = (y + 1) / 2   # vertical gradient, slate blue
                        c = (int(38 + 10 * (1 - g)), int(70 + 14 * (1 - g)), int(140 + 30 * (1 - g)))
                    acc[0] += c[0]; acc[1] += c[1]; acc[2] += c[2]; acc[3] += 255
            k = ss * ss
            a = acc[3] / k
            i = (py * n + px) * 4
            if a:
                out[i:i + 4] = bytes((int(acc[0] / (acc[3] / 255)), int(acc[1] / (acc[3] / 255)), int(acc[2] / (acc[3] / 255)), int(a)))
    return bytes(out)

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with tempfile.TemporaryDirectory() as d:
    iconset = os.path.join(d, "AppIcon.iconset"); os.mkdir(iconset)
    cache = {}
    for base in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            n = base * scale
            if n not in cache: cache[n] = render(n)
            png(os.path.join(iconset, f"icon_{base}x{base}{'@2x' if scale == 2 else ''}.png"), n, n, cache[n])
    subprocess.run(["iconutil", "-c", "icns", iconset, "-o", os.path.join(root, "Resources", "AppIcon.icns")], check=True)
print("Resources/AppIcon.icns")
