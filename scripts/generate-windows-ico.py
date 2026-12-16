#!/usr/bin/env python3
"""Generate multi-resolution Windows ICO (assets/lan-mouse.ico) using Pillow."""

from __future__ import annotations

import argparse
import io
import math
import struct
from pathlib import Path

from PIL import Image, ImageDraw

SIZES = [16, 24, 32, 48, 64, 128, 256]


def lerp_color(c1: tuple[int, int, int], c2: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    return (
        int(round(c1[0] + (c2[0] - c1[0]) * t)),
        int(round(c1[1] + (c2[1] - c1[1]) * t)),
        int(round(c1[2] + (c2[2] - c1[2]) * t)),
    )


def render_master_icon(canvas: int = 1024) -> Image.Image:
    """Render the Lan Mouse icon at high resolution (1024x1024) for crisp downsampling."""
    img = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))

    # 1. Rounded-square dark slate tile with vertical gradient
    pad = int(round(canvas * 0.06))
    tile_box = (pad, pad, canvas - pad, canvas - pad)
    tile_radius = int(round((canvas - 2 * pad) * 0.23))

    grad = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))
    grad_draw = ImageDraw.Draw(grad)
    top_col = (30, 41, 59)      # #1E293B
    bot_col = (15, 23, 42)      # #0F172A
    for y in range(pad, canvas - pad + 1):
        t = (y - pad) / max(1, (canvas - 2 * pad))
        col = lerp_color(top_col, bot_col, t)
        grad_draw.line([(pad, y), (canvas - pad, y)], fill=(*col, 255))

    tile_mask = Image.new("L", (canvas, canvas), 0)
    ImageDraw.Draw(tile_mask).rounded_rectangle(tile_box, radius=tile_radius, fill=255)
    tile = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))
    tile.paste(grad, (0, 0), tile_mask)

    # Subtle cyan inner rim composited cleanly on top of the opaque tile
    rim_layer = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))
    rim_draw = ImageDraw.Draw(rim_layer)
    rim_width = max(2, int(round(canvas * 0.012)))
    rim_inset = pad + rim_width // 2
    rim_draw.rounded_rectangle(
        (rim_inset, rim_inset, canvas - rim_inset, canvas - rim_inset),
        radius=max(4, tile_radius - rim_width // 2),
        outline=(56, 189, 248, 68),
        width=rim_width,
    )
    tile = Image.alpha_composite(tile, rim_layer)
    img = Image.alpha_composite(img, tile)

    # 2. Emblem layer mapped from 128x128 SVG space into ~78% of tile
    emblem = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))
    scale = (canvas * 0.78) / 128.0
    offset = (canvas - 128.0 * scale) / 2.0

    def sx(x: float) -> float:
        return offset + x * scale

    def sy(y: float) -> float:
        return offset + y * scale

    def sr(v: float) -> float:
        return v * scale

    # Mouse body with transparent top notch & scroll-wheel channel cutout
    mouse_alpha = Image.new("L", (canvas, canvas), 0)
    ma_draw = ImageDraw.Draw(mouse_alpha)
    ma_draw.rounded_rectangle(
        (sx(44), sy(24), sx(84), sy(104)),
        radius=sr(20),
        fill=255,
    )
    ma_draw.rounded_rectangle(
        (sx(61.5), sy(22), sx(66.5), sy(39)),
        radius=sr(2.5),
        fill=0,
    )
    ma_draw.rounded_rectangle(
        (sx(57), sy(36), sx(71), sy(60)),
        radius=sr(7),
        fill=0,
    )

    mouse_fill = Image.new("RGBA", (canvas, canvas), (248, 250, 252, 255))  # #F8FAFC
    mouse_layer = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))
    mouse_layer.paste(mouse_fill, (0, 0), mouse_alpha)
    emblem = Image.alpha_composite(emblem, mouse_layer)

    e_draw = ImageDraw.Draw(emblem)

    # Scroll wheel pill (#38BDF8)
    e_draw.rounded_rectangle(
        (sx(60.5), sy(40), sx(67.5), sy(56)),
        radius=sr(3.5),
        fill=(56, 189, 248, 255),
    )

    def draw_smooth_arc(
        cx: float,
        cy: float,
        radius: float,
        start_deg: float,
        end_deg: float,
        width: float,
        color: tuple[int, int, int, int],
    ) -> None:
        # Draw along exact centerline radius so endpoints align perfectly with terminal nodes
        cap_r = sr(width) / 2.0
        steps = 120
        for i in range(steps + 1):
            t = i / steps
            deg = start_deg + (end_deg - start_deg) * t
            rad = math.radians(deg)
            px = sx(cx + radius * math.cos(rad))
            py = sy(cy + radius * math.sin(rad))
            e_draw.ellipse((px - cap_r, py - cap_r, px + cap_r, py + cap_r), fill=color)

    # Geometry matching SVG arcs:
    # Inner arc: chord (34,47)-(34,81), r=25
    inner_cx = 34.0 + math.sqrt(25.0**2 - 17.0**2)
    inner_half_deg = math.degrees(math.asin(17.0 / 25.0))
    # Outer arc: chord (23,36)-(23,92), r=37
    outer_cx = 23.0 + math.sqrt(37.0**2 - 28.0**2)
    outer_half_deg = math.degrees(math.asin(28.0 / 37.0))

    cyan_mid = (14, 165, 233, 255)   # #0EA5E9
    cyan_hi = (56, 189, 248, 255)    # #38BDF8

    # Left arcs (around 180 deg)
    draw_smooth_arc(inner_cx, 64.0, 25.0, 180.0 - inner_half_deg, 180.0 + inner_half_deg, 6.5, cyan_mid)
    draw_smooth_arc(outer_cx, 64.0, 37.0, 180.0 - outer_half_deg, 180.0 + outer_half_deg, 6.5, cyan_hi)

    # Right arcs (around 0 deg)
    right_inner_cx = 128.0 - inner_cx
    right_outer_cx = 128.0 - outer_cx
    draw_smooth_arc(right_inner_cx, 64.0, 25.0, -inner_half_deg, inner_half_deg, 6.5, cyan_mid)
    draw_smooth_arc(right_outer_cx, 64.0, 37.0, -outer_half_deg, outer_half_deg, 6.5, cyan_hi)

    # Terminal node dots on outer arcs
    node_r = sr(5.0)
    for nx, ny, col in (
        (23.0, 36.0, cyan_hi),
        (23.0, 92.0, cyan_hi),
        (105.0, 36.0, cyan_hi),
        (105.0, 92.0, cyan_hi),
    ):
        px, py = sx(nx), sy(ny)
        e_draw.ellipse((px - node_r, py - node_r, px + node_r, py + node_r), fill=col)

    return Image.alpha_composite(img, emblem)


def image_to_dib_bmp(im: Image.Image) -> bytes:
    """Encode an RGBA image as a 32-bit BGRA DIB with 1-bit AND mask for ICO."""
    w, h = im.size
    rgba = im.convert("RGBA")
    raw = rgba.tobytes()

    xor_rows = bytearray()
    and_stride = ((w + 31) // 32) * 4
    and_rows = bytearray()

    for y in range(h - 1, -1, -1):
        row_start = y * w * 4
        and_row = bytearray(and_stride)
        for x in range(w):
            i = row_start + x * 4
            r, g, b, a = raw[i], raw[i + 1], raw[i + 2], raw[i + 3]
            xor_rows.extend((b, g, r, a))
            if a == 0:
                and_row[x // 8] |= 1 << (7 - (x % 8))
        and_rows.extend(and_row)

    bih = struct.pack(
        "<IiiHHIIiiII",
        40,              # biSize
        w,               # biWidth
        h * 2,           # biHeight (XOR + AND)
        1,               # biPlanes
        32,              # biBitCount
        0,               # biCompression (BI_RGB)
        len(xor_rows) + len(and_rows),
        0, 0, 0, 0,
    )
    return bih + bytes(xor_rows) + bytes(and_rows)


def image_to_png(im: Image.Image) -> bytes:
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    return buf.getvalue()


def write_ico(master: Image.Image, out_path: Path, preview_path: Path | None = None) -> None:
    entries: list[tuple[int, bytes]] = []
    for size in SIZES:
        resized = master.resize((size, size), Image.Resampling.LANCZOS)
        if size == 256 and preview_path is not None:
            preview_path.parent.mkdir(parents=True, exist_ok=True)
            resized.save(preview_path, format="PNG")
        payload = image_to_png(resized) if size >= 256 else image_to_dib_bmp(resized)
        entries.append((size, payload))

    header = struct.pack("<HHH", 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    dir_entries = bytearray()
    data = bytearray()

    for size, payload in entries:
        dim = 0 if size >= 256 else size
        dir_entries.extend(
            struct.pack(
                "<BBBBHHII",
                dim,
                dim,
                0,
                0,
                1,
                32,
                len(payload),
                offset,
            )
        )
        data.extend(payload)
        offset += len(payload)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(header + bytes(dir_entries) + bytes(data))


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Lan Mouse Windows .ico")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "assets" / "lan-mouse.ico",
    )
    parser.add_argument("--preview", type=Path, default=None)
    args = parser.parse_args()

    master = render_master_icon(1024)
    write_ico(master, args.output, args.preview)
    print(f"Wrote {args.output} ({args.output.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
