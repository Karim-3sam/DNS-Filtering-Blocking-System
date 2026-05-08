#!/usr/bin/env python3
"""Generate simple shield icons for the extension."""
import struct, zlib, os

def create_png(size, color_hex):
    """Create a minimal PNG with a colored shield shape."""
    # Parse color
    r = int(color_hex[0:2], 16)
    g = int(color_hex[2:4], 16)
    b = int(color_hex[4:6], 16)

    pixels = []
    cx = size / 2
    cy = size / 2

    for y in range(size):
        row = []
        for x in range(size):
            nx = (x - cx) / (size * 0.4)
            ny = (y - cy) / (size * 0.45)

            # Shield shape: wider at top, pointed at bottom
            in_shield = False
            if -1 <= ny <= 0.7:
                half_w = 1.0 - max(0, ny * 0.5)
                if ny > 0.3:
                    # Pointed bottom
                    t = (ny - 0.3) / 0.4
                    half_w = (1 - t) * 0.7
                if abs(nx) < half_w:
                    in_shield = True

            if in_shield:
                row += [r, g, b, 255]
            else:
                row += [0, 0, 0, 0]  # transparent
        pixels.append(bytes(row))

    def png_chunk(chunk_type, data):
        c = chunk_type + data
        return struct.pack('>I', len(data)) + c + struct.pack('>I', zlib.crc32(c) & 0xFFFFFFFF)

    raw = b''
    for row in pixels:
        raw += b'\x00' + row  # filter type none

    compressed = zlib.compress(raw, 9)

    png = b'\x89PNG\r\n\x1a\n'
    png += png_chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0))
    png += png_chunk(b'IDAT', compressed)
    png += png_chunk(b'IEND', b'')
    return png

os.makedirs('icons', exist_ok=True)

for sz in [16, 48, 128]:
    data = create_png(sz, '00d4ff')  # Cyan color matching the extension theme
    with open(f'icons/icon{sz}.png', 'wb') as f:
        f.write(data)
    print(f'Created icons/icon{sz}.png')

print('Icons generated!')
