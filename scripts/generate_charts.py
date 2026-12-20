#!/usr/bin/env python3
"""
Generate Excalidraw / Rough.js-style hand-drawn SVG bar charts for all 6 PQC
algorithms (ML-KEM-512/768/1024 and ML-DSA-44/65/87) across all 3 boards.

Zero external dependencies — uses Python 3 standard library only.
Output: docs/images/charts/{mlkem512,mlkem768,mlkem1024,mldsa44,mldsa65,mldsa87}.svg
"""

import math
import os
import random
from xml.sax.saxutils import escape

OUT_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "docs",
    "images",
    "charts",
)

FONT_STACK = "'Comic Sans MS', 'Chalkboard SE', 'Bradley Hand', 'Segoe Print', cursive, sans-serif"
INK = "#2B2D42"
MUTED = "#5C6274"
PAPER = "#FFFEFA"
GRID = "#E6E2D6"
CARD_BG = "#FAF8F1"

# Warm hand-drawn marker palette (pastel fill + richer ink hatch)
PALETTE_KEM = [
    ("KeyGen", "#8ECAE6", "#219EBC"),
    ("Encaps", "#FFB703", "#D97706"),
    ("Decaps", "#FB8500", "#C2410C"),
]

PALETTE_DSA = [
    ("KeyGen", "#90BE6D", "#3B7A2A"),
    ("Sign",   "#F94144", "#B91C1C"),
    ("Verify", "#577590", "#264653"),
]

# Warm median execution times (ms), 20 runs, hardware 32-bit DWT CYCCNT
DATASETS = [
    {
        "slug": "mlkem512",
        "title": "ML-KEM-512 (FIPS 203) — Execution Time by Stack",
        "subtitle": "Warm medians (20 runs, hardware 32-bit DWT CYCCNT) · Lower is faster · OpenSSL op = cached matrix A",
        "ops": PALETTE_KEM,
        "boards": [
            (
                "Nordic nRF7002 DK (M33 @ 128 MHz)",
                [
                    ("Oberon",       [2.89, 2.91, 3.21]),
                    ("wolfSSL",      [3.96, 4.37, 5.93]),
                    ("mlkem-native",    [5.07, 5.96, 7.50]),
                    ("OpenSSL",      [5.38, 3.72, 5.96]),
                ],
            ),
            (
                "Raspberry Pi Pico 2 (M33 @ 150 MHz)",
                [
                    ("wolfSSL",      [3.86, 4.32, 6.12]),
                    ("mlkem-native",    [4.38, 5.25, 6.52]),
                    ("OpenSSL",      [4.85, 3.43, 5.40]),
                ],
            ),
            (
                "MicroMod nRF52840 (M4F @ 64 MHz)",
                [
                    ("Oberon",       [6.04, 6.08, 6.64]),
                    ("wolfSSL",      [10.76, 11.48, 15.40]),
                    ("mlkem-native",    [13.79, 15.64, 19.64]),
                    ("OpenSSL",      [10.76, 7.42, 11.84]),
                ],
            ),
            (
                "Sony Spresense (M4F @ 156 MHz)",
                [
                    ("wolfSSL",      [4.96, 5.25, 7.00]),
                    ("mlkem-native", [6.73, 7.74, 9.59]),
                    ("OpenSSL",      [8.48, 4.45, 7.31]),
                ],
            ),
        ],
    },
    {
        "slug": "mlkem768",
        "title": "ML-KEM-768 (FIPS 203) — Execution Time by Stack",
        "subtitle": "Warm medians (20 runs, hardware 32-bit DWT CYCCNT) · Lower is faster · OpenSSL op = cached matrix A",
        "ops": PALETTE_KEM,
        "boards": [
            (
                "Nordic nRF7002 DK (M33 @ 128 MHz)",
                [
                    ("Oberon",       [4.65, 4.85, 5.25]),
                    ("wolfSSL",      [6.53, 7.35, 9.54]),
                    ("mlkem-native",    [8.39, 9.33, 11.45]),
                    ("OpenSSL",      [8.65, 4.97, 8.06]),
                ],
            ),
            (
                "Raspberry Pi Pico 2 (M33 @ 150 MHz)",
                [
                    ("wolfSSL",      [6.27, 7.00, 9.31]),
                    ("mlkem-native",    [7.21, 8.11, 10.09]),
                    ("OpenSSL",      [7.72, 4.50, 7.18]),
                ],
            ),
            (
                "MicroMod nRF52840 (M4F @ 64 MHz)",
                [
                    ("Oberon",       [9.75, 10.17, 10.92]),
                    ("wolfSSL",      [17.67, 19.49, 25.08]),
                    ("mlkem-native",    [22.81, 24.60, 30.18]),
                    ("OpenSSL",      [17.35, 9.92, 16.00]),
                ],
            ),
            (
                "Sony Spresense (M4F @ 156 MHz)",
                [
                    ("wolfSSL",      [8.19, 8.97, 11.46]),
                    ("mlkem-native", [11.31, 12.36, 14.95]),
                    ("OpenSSL",      [13.63, 5.62, 9.64]),
                ],
            ),
        ],
    },
    {
        "slug": "mlkem1024",
        "title": "ML-KEM-1024 (FIPS 203) — Execution Time by Stack",
        "subtitle": "Warm medians (20 runs, hardware 32-bit DWT CYCCNT) · Lower is faster · OpenSSL op = cached matrix A",
        "ops": PALETTE_KEM,
        "boards": [
            (
                "Nordic nRF7002 DK (M33 @ 128 MHz)",
                [
                    ("Oberon",       [7.47, 7.68, 8.18]),
                    ("wolfSSL",      [10.77, 11.78, 14.59]),
                    ("mlkem-native",    [13.16, 14.41, 17.15]),
                    ("OpenSSL",      [13.55, 6.61, 10.58]),
                ],
            ),
            (
                "Raspberry Pi Pico 2 (M33 @ 150 MHz)",
                [
                    ("wolfSSL",      [10.18, 10.96, 13.77]),
                    ("mlkem-native",    [11.26, 12.39, 14.99]),
                    ("OpenSSL",      [12.17, 5.89, 9.42]),
                ],
            ),
            (
                "MicroMod nRF52840 (M4F @ 64 MHz)",
                [
                    ("Oberon",       [15.71, 16.17, 17.11]),
                    ("wolfSSL",      [29.44, 31.63, 38.91]),
                    ("mlkem-native",    [35.95, 38.41, 45.57]),
                    ("OpenSSL",      [27.23, 13.22, 21.02]),
                ],
            ),
            (
                "Sony Spresense (M4F @ 156 MHz)",
                [
                    ("wolfSSL",      [13.67, 14.59, 17.84]),
                    ("mlkem-native", [17.81, 19.27, 22.72]),
                    ("OpenSSL",      [21.73, 7.43, 12.64]),
                ],
            ),
        ],
    },
    {
        "slug": "mldsa44",
        "title": "ML-DSA-44 (FIPS 204) — Execution Time by Stack",
        "subtitle": "Warm medians (20 runs, deterministic pure sign, msg=0x00..0x1F) · Lower is faster",
        "ops": PALETTE_DSA,
        "boards": [
            (
                "Nordic nRF7002 DK (M33 @ 128 MHz)",
                [
                    ("Oberon",       [11.44, 17.24, 11.37]),
                    ("wolfSSL",      [16.90, 21.77, 16.68]),
                    ("mldsa-native",    [18.60, 26.80, 19.03]),
                    ("OpenSSL",      [22.62, 41.25, 21.94]),
                ],
            ),
            (
                "Raspberry Pi Pico 2 (M33 @ 150 MHz)",
                [
                    ("wolfSSL",      [15.39, 19.94, 15.17]),
                    ("mldsa-native",    [16.06, 23.20, 16.42]),
                    ("OpenSSL",      [19.72, 34.24, 18.92]),
                ],
            ),
            (
                "MicroMod nRF52840 (M4F @ 64 MHz)",
                [
                    ("Oberon",       [24.00, 34.73, 23.38]),
                    ("wolfSSL",      [48.49, 58.45, 46.75]),
                    ("mldsa-native",    [51.14, 67.97, 50.95]),
                    ("OpenSSL",      [47.11, 83.25, 45.16]),
                ],
            ),
            (
                "Sony Spresense (M4F @ 156 MHz)",
                [
                    ("wolfSSL",      [22.70, 27.10, 22.79]),
                    ("mldsa-native", [25.31, 33.89, 24.94]),
                    ("OpenSSL",      [35.17, 52.03, 32.43]),
                ],
            ),
        ],
    },
    {
        "slug": "mldsa65",
        "title": "ML-DSA-65 (FIPS 204) — Execution Time by Stack",
        "subtitle": "Warm medians (20 runs, deterministic pure sign, msg=0x00..0x1F) · Lower is faster",
        "ops": PALETTE_DSA,
        "boards": [
            (
                "Nordic nRF7002 DK (M33 @ 128 MHz)",
                [
                    ("Oberon",       [20.09, 144.92, 19.34]),
                    ("wolfSSL",      [29.25, 74.27, 28.39]),
                    ("mldsa-native",    [31.90, 107.16, 31.50]),
                    ("OpenSSL",      [38.15, 187.30, 35.84]),
                ],
            ),
            (
                "Raspberry Pi Pico 2 (M33 @ 150 MHz)",
                [
                    ("wolfSSL",      [26.08, 66.58, 25.14]),
                    ("mldsa-native",    [27.62, 88.68, 27.20]),
                    ("OpenSSL",      [32.91, 145.67, 30.66]),
                ],
            ),
            (
                "MicroMod nRF52840 (M4F @ 64 MHz)",
                [
                    ("Oberon",       [42.31, 298.16, 40.06]),
                    ("wolfSSL",      [84.34, 193.06, 80.38]),
                    ("mldsa-native",    [88.75, 248.89, 85.70]),
                    ("OpenSSL",      [79.08, 358.09, 73.73]),
                ],
            ),
            (
                "Sony Spresense (M4F @ 156 MHz)",
                [
                    ("wolfSSL",      [39.47, 90.17, 39.20]),
                    ("mldsa-native", [43.99, 122.35, 42.35]),
                    ("OpenSSL",      [60.98, 210.69, 54.97]),
                ],
            ),
        ],
    },
    {
        "slug": "mldsa87",
        "title": "ML-DSA-87 (FIPS 204) — Execution Time by Stack",
        "subtitle": "Warm medians (20 runs, deterministic pure sign, msg=0x00..0x1F) · Lower is faster",
        "ops": PALETTE_DSA,
        "boards": [
            (
                "Nordic nRF7002 DK (M33 @ 128 MHz)",
                [
                    ("Oberon",       [33.99, 160.31, 33.47]),
                    ("wolfSSL",      [51.39, 93.28, 50.28]),
                    ("mldsa-native",    [55.13, 135.47, 55.70]),
                    ("OpenSSL",      [62.77, 206.99, 62.68]),
                ],
            ),
            (
                "Raspberry Pi Pico 2 (M33 @ 150 MHz)",
                [
                    ("wolfSSL",      [44.04, 80.42, 42.91]),
                    ("mldsa-native",    [46.17, 102.13, 46.13]),
                    ("OpenSSL",      [53.53, 160.74, 51.20]),
                ],
            ),
            (
                "MicroMod nRF52840 (M4F @ 64 MHz)",
                [
                    ("Oberon",       [71.78, 332.09, 69.81]),
                    ("wolfSSL",      [146.21, 244.78, 140.82]),
                    ("mldsa-native",    [151.00, 298.55, 148.24]),
                    ("OpenSSL",      [129.03, 393.80, 123.18]),
                ],
            ),
            (
                "Sony Spresense (M4F @ 156 MHz)",
                [
                    ("wolfSSL",      [68.54, 114.32, 68.62]),
                    ("mldsa-native", [75.05, 149.68, 73.44]),
                    ("OpenSSL",      [101.85, 244.98, 95.27]),
                ],
            ),
        ],
    },
]


def sketch_line(rng, x1, y1, x2, y2, rough=1.3):
    """Return an SVG quadratic-bezier path that looks hand-drawn."""
    dx, dy = x2 - x1, y2 - y1
    length = math.hypot(dx, dy)
    if length < 1e-3:
        return ""
    mid_x = (x1 + x2) / 2.0 + rng.uniform(-rough, rough)
    mid_y = (y1 + y2) / 2.0 + rng.uniform(-rough, rough)
    sx = x1 + rng.uniform(-rough * 0.4, rough * 0.4)
    sy = y1 + rng.uniform(-rough * 0.4, rough * 0.4)
    ex = x2 + rng.uniform(-rough * 0.4, rough * 0.4)
    ey = y2 + rng.uniform(-rough * 0.4, rough * 0.4)
    return f"M {sx:.1f} {sy:.1f} Q {mid_x:.1f} {mid_y:.1f} {ex:.1f} {ey:.1f}"


def sketch_double_line(rng, x1, y1, x2, y2, stroke=INK, width=1.8, rough=1.3, opacity=1.0):
    p1 = sketch_line(rng, x1, y1, x2, y2, rough=rough)
    p2 = sketch_line(rng, x1, y1, x2, y2, rough=rough * 0.85)
    return (
        f'<path d="{p1}" fill="none" stroke="{stroke}" stroke-width="{width}" '
        f'stroke-linecap="round" opacity="{opacity}"/>\n'
        f'<path d="{p2}" fill="none" stroke="{stroke}" stroke-width="{width * 0.75:.2f}" '
        f'stroke-linecap="round" opacity="{opacity * 0.65:.2f}"/>'
    )


def sketch_rect(rng, x, y, w, h, fill, hatch_color, stroke=INK, clip_id=None):
    """Draw a Rough.js-style hand-drawn bar with soft marker fill, diagonal hachure, and double ink outline."""
    out = []
    # Slightly wobbly filled polygon for marker feel
    j = 0.9
    pts = [
        (x + rng.uniform(-j, j), y + rng.uniform(-j, j)),
        (x + w + rng.uniform(-j, j), y + rng.uniform(-j, j)),
        (x + w + rng.uniform(-j, j), y + h + rng.uniform(-j, j)),
        (x + rng.uniform(-j, j), y + h + rng.uniform(-j, j)),
    ]
    poly = " ".join(f"{px:.1f},{py:.1f}" for px, py in pts)
    out.append(f'<polygon points="{poly}" fill="{fill}" fill-opacity="0.72" stroke="none"/>')

    # Hand-drawn diagonal hachure strokes clipped to the bar (combined into 1 path for compact SVG)
    if h > 3.5 and w > 3.5 and clip_id:
        out.append(
            f'<clipPath id="{clip_id}"><rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}"/></clipPath>'
        )
        step = 8.0
        offset = -h
        hatch_segs = []
        while offset < w + h:
            lx1 = x + offset
            ly1 = y + h + 2
            lx2 = x + offset + h * 0.65
            ly2 = y - 2
            hatch_segs.append(sketch_line(rng, lx1, ly1, lx2, ly2, rough=0.75))
            offset += step
        out.append(
            f'<path d="{" ".join(hatch_segs)}" clip-path="url(#{clip_id})" fill="none" '
            f'stroke="{hatch_color}" stroke-width="1.15" stroke-linecap="round" opacity="0.45"/>'
        )

    # Double sketchy ink border
    edges = [
        (x, y, x + w, y),
        (x + w, y, x + w, y + h),
        (x + w, y + h, x, y + h),
        (x, y + h, x, y),
    ]
    for ex1, ey1, ex2, ey2 in edges:
        out.append(sketch_double_line(rng, ex1, ey1, ex2, ey2, stroke=stroke, width=1.45, rough=0.9))
    return "\n".join(out)


def nice_max(val):
    """Compute a clean human-friendly Y-axis ceiling."""
    if val <= 0:
        return 10.0
    exp = 10 ** math.floor(math.log10(val))
    frac = val / exp
    if frac <= 1.2:
        step = 1.5
    elif frac <= 1.6:
        step = 2.0
    elif frac <= 2.4:
        step = 2.5
    elif frac <= 3.2:
        step = 4.0
    elif frac <= 4.5:
        step = 5.0
    elif frac <= 6.5:
        step = 7.5
    elif frac <= 8.5:
        step = 10.0
    else:
        step = 12.0
    return step * exp


def fmt_val(v):
    if v >= 100:
        return f"{v:.0f}"
    if v >= 10:
        return f"{v:.1f}"
    return f"{v:.2f}"


def render_chart(ds):
    rng = random.Random(hash(ds["slug"]) & 0xFFFFFFFF)
    W, H = 1260, 455
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">',
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="14" fill="{PAPER}"/>',
        # Hand-drawn outer frame
        sketch_double_line(rng, 10, 10, W - 10, 10, stroke="#CFC9B8", width=1.4, rough=1.8),
        sketch_double_line(rng, W - 10, 10, W - 10, H - 10, stroke="#CFC9B8", width=1.4, rough=1.8),
        sketch_double_line(rng, W - 10, H - 10, 10, H - 10, stroke="#CFC9B8", width=1.4, rough=1.8),
        sketch_double_line(rng, 10, H - 10, 10, 10, stroke="#CFC9B8", width=1.4, rough=1.8),
        # Title & subtitle
        f'<text x="{W/2:.1f}" y="38" text-anchor="middle" font-family="{FONT_STACK}" '
        f'font-size="22" font-weight="bold" fill="{INK}">{escape(ds["title"])}</text>',
        f'<text x="{W/2:.1f}" y="58" text-anchor="middle" font-family="{FONT_STACK}" '
        f'font-size="12.5" fill="{MUTED}">{escape(ds["subtitle"])}</text>',
    ]

    # Centered hand-drawn legend
    ops = ds["ops"]
    leg_w = 130
    leg_start = (W - leg_w * len(ops)) / 2.0
    for idx, (op_name, fill, hatch) in enumerate(ops):
        lx = leg_start + idx * leg_w
        ly = 72
        svg.append(sketch_rect(rng, lx, ly, 20, 14, fill, hatch, stroke=INK, clip_id=f"leg_{ds['slug']}_{idx}"))
        svg.append(
            f'<text x="{lx + 28:.1f}" y="{ly + 12:.1f}" font-family="{FONT_STACK}" '
            f'font-size="13.5" font-weight="bold" fill="{INK}">{escape(op_name)}</text>'
        )

    # Three board panels side-by-side
    panel_y = 104
    panel_h = 334
    margin_x = 24
    gap_x = 18
    panel_w = (W - 2 * margin_x - 2 * gap_x) / 3.0

    for b_idx, (board_title, stacks) in enumerate(ds["boards"]):
        px = margin_x + b_idx * (panel_w + gap_x)
        py = panel_y

        # Subtle sketchbook panel card
        svg.append(
            f'<rect x="{px:.1f}" y="{py:.1f}" width="{panel_w:.1f}" height="{panel_h:.1f}" '
            f'rx="10" fill="{CARD_BG}" stroke="#DFDACB" stroke-width="1.2" stroke-dasharray="6,3"/>'
        )
        svg.append(
            f'<text x="{px + panel_w / 2:.1f}" y="{py + 24:.1f}" text-anchor="middle" '
            f'font-family="{FONT_STACK}" font-size="14" font-weight="bold" fill="{INK}">'
            f'{escape(board_title)}</text>'
        )

        # Plot area inside panel
        plot_l = px + 52
        plot_r = px + panel_w - 16
        plot_t = py + 46
        plot_b = py + panel_h - 46
        plot_w = plot_r - plot_l
        plot_h = plot_b - plot_t

        max_val = max(v for _, vals in stacks for v in vals)
        y_max = nice_max(max_val * 1.12)

        # Y-axis label
        svg.append(
            f'<text x="{px + 16:.1f}" y="{(plot_t + plot_b)/2:.1f}" text-anchor="middle" '
            f'font-family="{FONT_STACK}" font-size="12" font-weight="bold" fill="{MUTED}" '
            f'transform="rotate(-90 {px + 16:.1f} {(plot_t + plot_b)/2:.1f})">Time (ms)</text>'
        )

        # Horizontal dashed grid lines + Y ticks
        n_ticks = 4
        for t in range(n_ticks + 1):
            frac = t / n_ticks
            ty = plot_b - frac * plot_h
            val = frac * y_max
            if t > 0:
                svg.append(
                    f'<path d="{sketch_line(rng, plot_l, ty, plot_r, ty, rough=0.7)}" '
                    f'fill="none" stroke="{GRID}" stroke-width="1.1" stroke-dasharray="4,4"/>'
                )
            lbl = f"{val:.0f}" if y_max >= 10 else f"{val:.1f}"
            svg.append(
                f'<text x="{plot_l - 8:.1f}" y="{ty + 4:.1f}" text-anchor="end" '
                f'font-family="{FONT_STACK}" font-size="11" fill="{MUTED}">{lbl}</text>'
            )

        # Hand-drawn X and Y axes with sketchy arrowheads
        svg.append(sketch_double_line(rng, plot_l, plot_b, plot_l, plot_t - 6, stroke=INK, width=1.8, rough=1.0))
        svg.append(sketch_double_line(rng, plot_l - 4, plot_t, plot_l, plot_t - 7, stroke=INK, width=1.6, rough=0.5))
        svg.append(sketch_double_line(rng, plot_l + 4, plot_t, plot_l, plot_t - 7, stroke=INK, width=1.6, rough=0.5))
        svg.append(sketch_double_line(rng, plot_l, plot_b, plot_r + 4, plot_b, stroke=INK, width=1.8, rough=1.0))

        # Grouped bars per stack
        n_stacks = len(stacks)
        group_w = plot_w / n_stacks
        bar_gap = 3.5
        inner_pad = group_w * 0.14
        bar_w = (group_w - 2 * inner_pad - 2 * bar_gap) / 3.0

        for s_idx, (stack_name, vals) in enumerate(stacks):
            gx = plot_l + s_idx * group_w
            for o_idx, val in enumerate(vals):
                bx = gx + inner_pad + o_idx * (bar_w + bar_gap)
                bh = max(2.0, (val / y_max) * plot_h)
                by = plot_b - bh
                _, fill, hatch = ops[o_idx]
                cid = f"c_{ds['slug']}_{b_idx}_{s_idx}_{o_idx}"
                svg.append(sketch_rect(rng, bx, by, bar_w, bh, fill, hatch, stroke=INK, clip_id=cid))

                # Value label above bar (slightly staggered if needed)
                svg.append(
                    f'<text x="{bx + bar_w / 2:.1f}" y="{by - 4:.1f}" text-anchor="middle" '
                    f'font-family="{FONT_STACK}" font-size="9.5" font-weight="bold" fill="{INK}">'
                    f'{fmt_val(val)}</text>'
                )

            # Stack name on X-axis
            svg.append(
                f'<text x="{gx + group_w / 2:.1f}" y="{plot_b + 19:.1f}" text-anchor="middle" '
                f'font-family="{FONT_STACK}" font-size="10.2" font-weight="bold" fill="{INK}">'
                f'{escape(stack_name)}</text>'
            )

        # X-axis caption
        svg.append(
            f'<text x="{(plot_l + plot_r) / 2:.1f}" y="{plot_b + 36:.1f}" text-anchor="middle" '
            f'font-family="{FONT_STACK}" font-size="11" fill="{MUTED}">Cryptographic Stack</text>'
        )

    if footer:
        foot_fs = min(10.8, (W - 60) / max(1, len(footer) * 0.56))
        svg.append(
            f'<text x="{W/2:.1f}" y="{H - 22:.1f}" text-anchor="middle" '
            f'font-family="{FONT_STACK}" font-size="{foot_fs:.1f}" fill="{MUTED}">{escape(footer)}</text>'
        )

    svg.append("</svg>\n")
    return "\n".join(svg)


PALETTE_MEM = [
    ("Static RAM",       "#4EA8DE", "#1D4ED8"),
    ("Peak Heap (DSA-87)", "#F4A261", "#C2410C"),
]

PALETTE_FLASH = [
    ("Crypto Lib",       "#2A9D8F", "#1B6B62"),
    ("Standalone Total", "#A8DADC", "#457B9D"),
]

BOARD_PERF_CHARTS = [
    {
        "slug": "nrf7002dk_perf",
        "title": "Nordic nRF7002 DK — Stack Comparison",
        "subtitle": "Arm Cortex-M33 @ 128 MHz · Warm medians (20 runs, 32-bit DWT CYCCNT) · Lower is faster",
        "panels": [
            (
                "ML-KEM-768 (FIPS 203)",
                PALETTE_KEM,
                [
                    ("Oberon",       [4.65, 4.85, 5.25]),
                    ("wolfSSL",      [6.53, 7.35, 9.54]),
                    ("mlkem-native", [8.39, 9.33, 11.45]),
                    ("OpenSSL",      [8.65, 4.97, 8.06]),
                ],
            ),
            (
                "ML-DSA-65 (FIPS 204)",
                PALETTE_DSA,
                [
                    ("Oberon",       [20.09, 144.92, 19.34]),
                    ("wolfSSL",      [29.25, 74.27, 28.39]),
                    ("mldsa-native", [31.90, 107.16, 31.50]),
                    ("OpenSSL",      [38.15, 187.30, 35.84]),
                ],
            ),
        ],
    },
    {
        "slug": "rpi_pico2_perf",
        "title": "Raspberry Pi Pico 2 — Stack Comparison",
        "subtitle": "RP2350A Cortex-M33 @ 150 MHz · Warm medians (20 runs, 32-bit DWT CYCCNT) · Lower is faster",
        "panels": [
            (
                "ML-KEM-768 (FIPS 203)",
                PALETTE_KEM,
                [
                    ("wolfSSL",      [6.27, 7.00, 9.31]),
                    ("mlkem-native", [7.21, 8.11, 10.09]),
                    ("OpenSSL",      [7.72, 4.50, 7.18]),
                ],
            ),
            (
                "ML-DSA-65 (FIPS 204)",
                PALETTE_DSA,
                [
                    ("wolfSSL",      [26.08, 66.58, 25.14]),
                    ("mldsa-native", [27.62, 88.68, 27.20]),
                    ("OpenSSL",      [32.91, 145.67, 30.66]),
                ],
            ),
        ],
    },
    {
        "slug": "micromod_nrf52840_perf",
        "title": "SparkFun MicroMod nRF52840 — Stack Comparison",
        "subtitle": "Arm Cortex-M4F @ 64 MHz · Warm medians (20 runs, 32-bit DWT CYCCNT) · Lower is faster",
        "panels": [
            (
                "ML-KEM-768 (FIPS 203)",
                PALETTE_KEM,
                [
                    ("Oberon",       [9.75, 10.17, 10.92]),
                    ("wolfSSL",      [17.67, 19.49, 25.08]),
                    ("mlkem-native", [22.81, 24.60, 30.18]),
                    ("OpenSSL",      [17.35, 9.92, 16.00]),
                ],
            ),
            (
                "ML-DSA-65 (FIPS 204)",
                PALETTE_DSA,
                [
                    ("Oberon",       [42.31, 298.16, 40.06]),
                    ("wolfSSL",      [84.34, 193.06, 80.38]),
                    ("mldsa-native", [88.75, 248.89, 85.70]),
                    ("OpenSSL",      [79.08, 358.09, 73.73]),
                ],
            ),
        ],
    },
    {
        "slug": "spresense_perf",
        "title": "Sony Spresense — Stack Comparison",
        "subtitle": "CXD5602 Cortex-M4F @ 156 MHz (NuttX 10.2.0, GCC 9.2.1) · Warm medians · Lower is faster",
        "panels": [
            (
                "ML-KEM-768 (FIPS 203)",
                PALETTE_KEM,
                [
                    ("wolfSSL",      [8.19, 8.97, 11.46]),
                    ("mlkem-native", [11.31, 12.36, 14.95]),
                    ("OpenSSL",      [13.63, 5.62, 9.64]),
                ],
            ),
            (
                "ML-DSA-65 (FIPS 204)",
                PALETTE_DSA,
                [
                    ("wolfSSL",      [39.47, 90.17, 39.20]),
                    ("mldsa-native", [43.99, 122.35, 42.35]),
                    ("OpenSSL",      [60.98, 210.69, 54.97]),
                ],
            ),
        ],
    },
]

BOARD_MEM_CHARTS = [
    {
        "slug": "nrf7002dk_memory",
        "title": "Nordic nRF7002 DK — Standalone Memory Footprint",
        "subtitle": "1 MB Flash / 448 KB SRAM · Single ML-KEM + ML-DSA stack + Zephyr RTOS · Lower is smaller",
        "footer": "Crypto Lib = pure PQC code/tables  |  Standalone Total = Crypto Lib + Zephyr RTOS & drivers (~43.2 KB)",
        "ram_cap_kb": 448,
        "flash_stacks": [
            ("Oberon+PSA",         [31.6, 74.8]),
            ("OpenSSL",            [29.8, 73.0]),
            ("mlkem/mldsa-native", [50.9, 94.1]),
            ("wolfSSL",            [51.8, 95.0]),
        ],
        "ram_stacks": [
            ("Oberon+PSA",         [72.4, 0.0]),
            ("OpenSSL",            [53.7, 185.0]),
            ("mlkem/mldsa-native", [53.6, 138.0]),
            ("wolfSSL",            [61.4, 105.0]),
        ],
    },
    {
        "slug": "rpi_pico2_memory",
        "title": "Raspberry Pi Pico 2 — Standalone Memory Footprint",
        "subtitle": "4 MB Flash / 520 KB SRAM · Single ML-KEM + ML-DSA stack + Zephyr RTOS · Lower is smaller",
        "footer": "Crypto Lib = pure PQC code/tables  |  Standalone Total = Crypto Lib + Zephyr RTOS & RP2350 HAL (~26.7 KB)",
        "ram_cap_kb": 520,
        "flash_stacks": [
            ("OpenSSL",            [29.9, 56.5]),
            ("mlkem/mldsa-native", [50.9, 77.6]),
            ("wolfSSL",            [51.8, 78.5]),
        ],
        "ram_stacks": [
            ("OpenSSL",            [50.8, 185.0]),
            ("mlkem/mldsa-native", [50.7, 138.0]),
            ("wolfSSL",            [58.5, 105.0]),
        ],
    },
    {
        "slug": "micromod_nrf52840_memory",
        "title": "SparkFun MicroMod nRF52840 — Standalone Memory Footprint",
        "subtitle": "936 KB Slot / 256 KB SRAM · Single ML-KEM + ML-DSA stack + Zephyr USB CDC · Lower is smaller",
        "footer": "Crypto Lib = pure PQC code/tables  |  Standalone Total = Crypto Lib + Zephyr RTOS & USB CDC (~65.4 KB)",
        "ram_cap_kb": 256,
        "flash_stacks": [
            ("Oberon+PSA",         [31.5, 97.0]),
            ("OpenSSL",            [28.8, 94.3]),
            ("mlkem/mldsa-native", [55.6, 121.0]),
            ("wolfSSL",            [51.7, 117.1]),
        ],
        "ram_stacks": [
            ("Oberon+PSA",         [48.5, 0.0]),
            ("OpenSSL",            [29.8, 185.0]),
            ("mlkem/mldsa-native", [29.8, 138.0]),
            ("wolfSSL",            [37.5, 105.0]),
        ],
    },
    {
        "slug": "spresense_memory",
        "title": "Sony Spresense — Memory Footprint (NuttX 10.2.0)",
        "subtitle": "1.5 MB Internal SRAM (XIP from SRAM) · libapps.a Crypto Lib vs. combined nuttx ELF (669.3 KB)",
        "footer": "Crypto Lib = pure PQC code/tables (wolfSSL unstripped)  |  Combined nuttx = 702.4 KB total inside 1.5 MB SRAM",
        "ram_cap_kb": 1536,
        "flash_stacks": [
            ("OpenSSL",            [30.0, 669.3]),
            ("mlkem/mldsa-native", [57.9, 669.3]),
            ("wolfSSL",            [113.0, 669.3]),
        ],
        "ram_stacks": [
            ("OpenSSL",            [33.1, 185.0]),
            ("mlkem/mldsa-native", [33.1, 138.0]),
            ("wolfSSL",            [33.1, 105.0]),
        ],
    },
]


def render_two_panel_chart(slug, title, subtitle, panels, y_label="Time (ms)", ref_lines=None, layout="horizontal", footer=None):
    """Render a crisp 2-panel (horizontal or vertical) hand-drawn SVG bar chart."""
    rng = random.Random(hash(slug) & 0xFFFFFFFF)
    if layout == "vertical":
        W = 780
        panel_y0 = 74
        panel_h = 335
        gap_y = 20
        footer_h = 30 if footer else 0
        H = panel_y0 + 2 * panel_h + gap_y + 22 + footer_h
        margin_x = 24
        panel_w = W - 2 * margin_x
    else:
        W, H = 1040, 445
        panel_y0 = 74
        panel_h = 352
        margin_x = 24
        gap_x = 22
        panel_w = (W - 2 * margin_x - gap_x) / 2.0

    title_fs = min(18.5, (W - 60) / max(1, len(title) * 0.62))
    sub_fs = min(12.0, (W - 60) / max(1, len(subtitle) * 0.56))
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">',
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="14" fill="{PAPER}"/>',
        sketch_double_line(rng, 10, 10, W - 10, 10, stroke="#CFC9B8", width=1.4, rough=1.8),
        sketch_double_line(rng, W - 10, 10, W - 10, H - 10, stroke="#CFC9B8", width=1.4, rough=1.8),
        sketch_double_line(rng, W - 10, H - 10, 10, H - 10, stroke="#CFC9B8", width=1.4, rough=1.8),
        sketch_double_line(rng, 10, H - 10, 10, 10, stroke="#CFC9B8", width=1.4, rough=1.8),
        f'<text x="{W/2:.1f}" y="36" text-anchor="middle" font-family="{FONT_STACK}" '
        f'font-size="{title_fs:.1f}" font-weight="bold" fill="{INK}">{escape(title)}</text>',
        f'<text x="{W/2:.1f}" y="56" text-anchor="middle" font-family="{FONT_STACK}" '
        f'font-size="{sub_fs:.1f}" fill="{MUTED}">{escape(subtitle)}</text>',
    ]

    for p_idx, (p_title, ops, stacks) in enumerate(panels):
        if layout == "vertical":
            px = margin_x
            py = panel_y0 + p_idx * (panel_h + gap_y)
        else:
            px = margin_x + p_idx * (panel_w + gap_x)
            py = panel_y0

        svg.append(
            f'<rect x="{px:.1f}" y="{py:.1f}" width="{panel_w:.1f}" height="{panel_h:.1f}" '
            f'rx="10" fill="{CARD_BG}" stroke="#DFDACB" stroke-width="1.2" stroke-dasharray="6,3"/>'
        )
        svg.append(
            f'<text x="{px + panel_w / 2:.1f}" y="{py + 24:.1f}" text-anchor="middle" '
            f'font-family="{FONT_STACK}" font-size="15" font-weight="bold" fill="{INK}">'
            f'{escape(p_title)}</text>'
        )

        # Panel legend
        n_ops = len(ops)
        leg_step = 152 if n_ops == 2 else 108
        leg_x0 = px + (panel_w - leg_step * n_ops) / 2.0 + 8
        for o_idx, (op_name, fill, hatch) in enumerate(ops):
            lx = leg_x0 + o_idx * leg_step
            ly = py + 34
            svg.append(sketch_rect(rng, lx, ly, 16, 12, fill, hatch, stroke=INK, clip_id=f"pl_{slug}_{p_idx}_{o_idx}"))
            svg.append(
                f'<text x="{lx + 22:.1f}" y="{ly + 10.5:.1f}" font-family="{FONT_STACK}" '
                f'font-size="11.5" font-weight="bold" fill="{INK}">{escape(op_name)}</text>'
            )

        plot_l = px + 56
        plot_r = px + panel_w - 18
        plot_t = py + 64
        plot_b = py + panel_h - 46
        plot_w = plot_r - plot_l
        plot_h = plot_b - plot_t

        max_val = max(v for _, vals in stacks for v in vals)
        ref_val = ref_lines[p_idx][0] if (ref_lines and ref_lines[p_idx]) else None
        if ref_val is not None:
            max_val = max(max_val, ref_val)
        y_max = nice_max(max_val * 1.12)

        cur_ylabel = y_label[p_idx] if isinstance(y_label, tuple) else y_label
        svg.append(
            f'<text x="{px + 17:.1f}" y="{(plot_t + plot_b)/2:.1f}" text-anchor="middle" '
            f'font-family="{FONT_STACK}" font-size="12" font-weight="bold" fill="{MUTED}" '
            f'transform="rotate(-90 {px + 17:.1f} {(plot_t + plot_b)/2:.1f})">{escape(cur_ylabel)}</text>'
        )

        n_ticks = 4
        for t in range(n_ticks + 1):
            frac = t / n_ticks
            ty = plot_b - frac * plot_h
            val = frac * y_max
            if t > 0:
                svg.append(
                    f'<path d="{sketch_line(rng, plot_l, ty, plot_r, ty, rough=0.7)}" '
                    f'fill="none" stroke="{GRID}" stroke-width="1.1" stroke-dasharray="4,4"/>'
                )
            lbl = f"{val:.0f}" if y_max >= 10 else f"{val:.1f}"
            svg.append(
                f'<text x="{plot_l - 8:.1f}" y="{ty + 4:.1f}" text-anchor="end" '
                f'font-family="{FONT_STACK}" font-size="11" fill="{MUTED}">{lbl}</text>'
            )

        # Optional reference ceiling line (e.g. 256 KB SRAM)
        if ref_val is not None:
            ry = plot_b - (ref_val / y_max) * plot_h
            ref_lbl = ref_lines[p_idx][1]
            svg.append(
                f'<path d="{sketch_line(rng, plot_l, ry, plot_r, ry, rough=0.8)}" '
                f'fill="none" stroke="#D62828" stroke-width="1.8" stroke-dasharray="7,4"/>'
            )
            svg.append(
                f'<text x="{plot_r - 2:.1f}" y="{ry - 5:.1f}" text-anchor="end" '
                f'font-family="{FONT_STACK}" font-size="10.5" font-weight="bold" fill="#D62828">'
                f'{escape(ref_lbl)}</text>'
            )

        svg.append(sketch_double_line(rng, plot_l, plot_b, plot_l, plot_t - 6, stroke=INK, width=1.8, rough=1.0))
        svg.append(sketch_double_line(rng, plot_l - 4, plot_t, plot_l, plot_t - 7, stroke=INK, width=1.6, rough=0.5))
        svg.append(sketch_double_line(rng, plot_l + 4, plot_t, plot_l, plot_t - 7, stroke=INK, width=1.6, rough=0.5))
        svg.append(sketch_double_line(rng, plot_l, plot_b, plot_r + 4, plot_b, stroke=INK, width=1.8, rough=1.0))

        n_stacks = len(stacks)
        group_w = plot_w / n_stacks
        bar_gap = 5.0 if n_ops == 2 else 4.0
        inner_pad = group_w * 0.14
        bar_w = (group_w - 2 * inner_pad - (n_ops - 1) * bar_gap) / n_ops

        for s_idx, (stack_name, vals) in enumerate(stacks):
            gx = plot_l + s_idx * group_w
            for o_idx, val in enumerate(vals):
                bx = gx + inner_pad + o_idx * (bar_w + bar_gap)
                bh = max(2.0, (val / y_max) * plot_h) if val > 0 else 2.0
                by = plot_b - bh
                _, fill, hatch = ops[o_idx]
                cid = f"tp_{slug}_{p_idx}_{s_idx}_{o_idx}"
                if val > 0:
                    svg.append(sketch_rect(rng, bx, by, bar_w, bh, fill, hatch, stroke=INK, clip_id=cid))
                label_txt = "0" if val == 0 else fmt_val(val)
                svg.append(
                    f'<text x="{bx + bar_w / 2:.1f}" y="{by - 4:.1f}" text-anchor="middle" '
                    f'font-family="{FONT_STACK}" font-size="10" font-weight="bold" fill="{INK}">'
                    f'{label_txt}</text>'
                )

            svg.append(
                f'<text x="{gx + group_w / 2:.1f}" y="{plot_b + 19:.1f}" text-anchor="middle" '
                f'font-family="{FONT_STACK}" font-size="11" font-weight="bold" fill="{INK}">'
                f'{escape(stack_name)}</text>'
            )

        svg.append(
            f'<text x="{(plot_l + plot_r) / 2:.1f}" y="{plot_b + 36:.1f}" text-anchor="middle" '
            f'font-family="{FONT_STACK}" font-size="11" fill="{MUTED}">Cryptographic Stack</text>'
        )

    if footer:
        foot_fs = min(10.8, (W - 60) / max(1, len(footer) * 0.56))
        svg.append(
            f'<text x="{W/2:.1f}" y="{H - 22:.1f}" text-anchor="middle" '
            f'font-family="{FONT_STACK}" font-size="{foot_fs:.1f}" fill="{MUTED}">{escape(footer)}</text>'
        )

    svg.append("</svg>\n")
    return "\n".join(svg)


def render_single_chart(slug, title, subtitle, ops, stacks):
    """Render one spacious single-panel hand-drawn SVG bar graph (Y = Time ms, X = Stack)."""
    rng = random.Random(hash(slug) & 0xFFFFFFFF)
    W, H = 780, 420
    title_fs = min(19.0, (W - 60) / max(1, len(title) * 0.62))
    sub_fs = min(12.0, (W - 60) / max(1, len(subtitle) * 0.56))
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">',
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="14" fill="{PAPER}"/>',
        sketch_double_line(rng, 10, 10, W - 10, 10, stroke="#CFC9B8", width=1.4, rough=1.8),
        sketch_double_line(rng, W - 10, 10, W - 10, H - 10, stroke="#CFC9B8", width=1.4, rough=1.8),
        sketch_double_line(rng, W - 10, H - 10, 10, H - 10, stroke="#CFC9B8", width=1.4, rough=1.8),
        sketch_double_line(rng, 10, H - 10, 10, 10, stroke="#CFC9B8", width=1.4, rough=1.8),
        f'<text x="{W/2:.1f}" y="38" text-anchor="middle" font-family="{FONT_STACK}" '
        f'font-size="{title_fs:.1f}" font-weight="bold" fill="{INK}">{escape(title)}</text>',
        f'<text x="{W/2:.1f}" y="58" text-anchor="middle" font-family="{FONT_STACK}" '
        f'font-size="{sub_fs:.1f}" fill="{MUTED}">{escape(subtitle)}</text>',
    ]

    leg_w = 128
    leg_start = (W - leg_w * len(ops)) / 2.0
    for idx, (op_name, fill, hatch) in enumerate(ops):
        lx = leg_start + idx * leg_w
        ly = 70
        svg.append(sketch_rect(rng, lx, ly, 20, 14, fill, hatch, stroke=INK, clip_id=f"sleg_{slug}_{idx}"))
        svg.append(
            f'<text x="{lx + 28:.1f}" y="{ly + 12:.1f}" font-family="{FONT_STACK}" '
            f'font-size="13.5" font-weight="bold" fill="{INK}">{escape(op_name)}</text>'
        )

    plot_l, plot_r = 86, W - 36
    plot_t, plot_b = 108, H - 62
    plot_w = plot_r - plot_l
    plot_h = plot_b - plot_t

    svg.append(
        f'<rect x="{plot_l - 48:.1f}" y="{plot_t - 14:.1f}" width="{plot_w + 66:.1f}" '
        f'height="{plot_h + 64:.1f}" rx="10" fill="{CARD_BG}" stroke="#DFDACB" '
        f'stroke-width="1.2" stroke-dasharray="6,3"/>'
    )

    max_val = max(v for _, vals in stacks for v in vals)
    y_max = nice_max(max_val * 1.14)

    svg.append(
        f'<text x="24" y="{(plot_t + plot_b)/2:.1f}" text-anchor="middle" '
        f'font-family="{FONT_STACK}" font-size="13.5" font-weight="bold" fill="{MUTED}" '
        f'transform="rotate(-90 24 {(plot_t + plot_b)/2:.1f})">Time (ms)</text>'
    )

    n_ticks = 5
    for t in range(n_ticks + 1):
        frac = t / n_ticks
        ty = plot_b - frac * plot_h
        val = frac * y_max
        if t > 0:
            svg.append(
                f'<path d="{sketch_line(rng, plot_l, ty, plot_r, ty, rough=0.8)}" '
                f'fill="none" stroke="{GRID}" stroke-width="1.1" stroke-dasharray="4,4"/>'
            )
        lbl = f"{val:.0f}" if y_max >= 10 else f"{val:.1f}"
        svg.append(
            f'<text x="{plot_l - 10:.1f}" y="{ty + 4:.1f}" text-anchor="end" '
            f'font-family="{FONT_STACK}" font-size="12" fill="{MUTED}">{lbl}</text>'
        )

    svg.append(sketch_double_line(rng, plot_l, plot_b, plot_l, plot_t - 6, stroke=INK, width=1.9, rough=1.0))
    svg.append(sketch_double_line(rng, plot_l - 4, plot_t, plot_l, plot_t - 7, stroke=INK, width=1.7, rough=0.5))
    svg.append(sketch_double_line(rng, plot_l + 4, plot_t, plot_l, plot_t - 7, stroke=INK, width=1.7, rough=0.5))
    svg.append(sketch_double_line(rng, plot_l, plot_b, plot_r + 6, plot_b, stroke=INK, width=1.9, rough=1.0))

    n_stacks = len(stacks)
    group_w = plot_w / n_stacks
    bar_gap = 6.0
    inner_pad = group_w * 0.16
    bar_w = (group_w - 2 * inner_pad - 2 * bar_gap) / 3.0

    for s_idx, (stack_name, vals) in enumerate(stacks):
        gx = plot_l + s_idx * group_w
        for o_idx, val in enumerate(vals):
            bx = gx + inner_pad + o_idx * (bar_w + bar_gap)
            bh = max(2.0, (val / y_max) * plot_h)
            by = plot_b - bh
            _, fill, hatch = ops[o_idx]
            cid = f"sc_{slug}_{s_idx}_{o_idx}"
            svg.append(sketch_rect(rng, bx, by, bar_w, bh, fill, hatch, stroke=INK, clip_id=cid))
            svg.append(
                f'<text x="{bx + bar_w / 2:.1f}" y="{by - 5:.1f}" text-anchor="middle" '
                f'font-family="{FONT_STACK}" font-size="11.5" font-weight="bold" fill="{INK}">'
                f'{fmt_val(val)}</text>'
            )

        svg.append(
            f'<text x="{gx + group_w / 2:.1f}" y="{plot_b + 22:.1f}" text-anchor="middle" '
            f'font-family="{FONT_STACK}" font-size="13.5" font-weight="bold" fill="{INK}">'
            f'{escape(stack_name)}</text>'
        )

    svg.append(
        f'<text x="{(plot_l + plot_r) / 2:.1f}" y="{plot_b + 43:.1f}" text-anchor="middle" '
        f'font-family="{FONT_STACK}" font-size="12.5" fill="{MUTED}">Cryptographic Stack</text>'
    )
    svg.append("</svg>\n")
    return "\n".join(svg)


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    for ds in DATASETS:
        alg_label = ds["title"].split("—")[0].strip()
        for board_title, stacks in ds["boards"]:
            if "nRF7002" in board_title:
                b_slug = "nrf7002dk"
            elif "Pico 2" in board_title:
                b_slug = "rpi_pico2"
            elif "Spresense" in board_title:
                b_slug = "spresense"
            else:
                b_slug = "micromod_nrf52840"
            slug = f"{b_slug}_{ds['slug']}"
            title = f"{alg_label} — {board_title}"
            path = os.path.join(OUT_DIR, f"{slug}.svg")
            with open(path, "w", encoding="utf-8") as f:
                f.write(render_single_chart(slug, title, ds["subtitle"], ds["ops"], stacks))
            print(f"Wrote {path} ({os.path.getsize(path)} bytes)")

    for bc in BOARD_PERF_CHARTS:
        path = os.path.join(OUT_DIR, f"{bc['slug']}.svg")
        with open(path, "w", encoding="utf-8") as f:
            f.write(
                render_two_panel_chart(
                    bc["slug"],
                    bc["title"],
                    bc["subtitle"],
                    bc["panels"],
                    y_label="Time (ms)",
                    layout="vertical",
                )
            )
        print(f"Wrote {path} ({os.path.getsize(path)} bytes)")

    for mc in BOARD_MEM_CHARTS:
        path = os.path.join(OUT_DIR, f"{mc['slug']}.svg")
        panels = [
            ("Flash Usage (KB)", PALETTE_FLASH, mc["flash_stacks"]),
            ("RAM & Peak Heap (KB)", PALETTE_MEM, mc["ram_stacks"]),
        ]
        ref_lines = [None, (mc["ram_cap_kb"], f"{mc['ram_cap_kb']} KB SRAM limit")]
        with open(path, "w", encoding="utf-8") as f:
            f.write(
                render_two_panel_chart(
                    mc["slug"],
                    mc["title"],
                    mc["subtitle"],
                    panels,
                    y_label=("Flash (KB)", "RAM (KB)"),
                    ref_lines=ref_lines,
                    layout="vertical",
                    footer=mc.get("footer"),
                )
            )
        print(f"Wrote {path} ({os.path.getsize(path)} bytes)")


if __name__ == "__main__":
    main()
