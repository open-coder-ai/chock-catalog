"""The night sky and sunrise behind the social cards, from palette.py's colours."""

import palette as p

_STARS = ((4, 8), (13, 4), (26, 11), (38, 3), (47, 14), (53, 6), (70, 12), (83, 4))
_STARS += ((91, 27), (94, 9), (97, 44), (66, 33), (2, 41), (91, 62), (76, 55))
_STOPS = (0, 0.1, 0.27, 0.52, 1)


def _radial(name, at, radii, stops):
    """A radial gradient centred on `at`, stretched to the two radii."""
    move = f"translate({at[0]:g} {at[1]:g}) scale({radii[0]:g} {radii[1]:g})"
    head = f'<radialGradient id="{name}" gradientUnits="userSpaceOnUse" '
    head += f'cx="0" cy="0" r="1" gradientTransform="{move}">'
    body = ""
    for off, colour, alpha in stops:
        body += f'<stop offset="{off:g}" stop-color="{colour}" stop-opacity="{alpha:g}"/>'
    return head + body + "</radialGradient>"


def sky(w, h):
    """The whole background of a `w` by `h` card: night, stars, sunrise, the earth."""
    half, rim = w / 2, h - 70
    top, middle, low = p.SKY["top"], p.SKY["middle"], p.SKY["low"]
    night = ((0, low, 1), (0.66, middle, 1), (1, top, 1))
    sun = ((0.04, p.SUN[0], 1), (0.16, p.SUN[1], 1), (0.4, p.SUN[2], 0.4))
    sun += ((0.78, p.SUN[2], 0),)
    earth = tuple((o, c, 1) for o, c in zip(_STOPS, p.EARTH, strict=True))
    out = "  <defs>" + _radial("night", (half, h), (w * 0.82, h * 0.7), night)
    out += _radial("sun", (half, rim), (w * 0.35, 90), sun)
    out += _radial("earth", (half, rim), (w * 0.51, 56), earth)
    out += f'<clipPath id="card"><rect width="{w:d}" height="{h:d}"/></clipPath></defs>\n'
    out += f'  <g clip-path="url(#card)"><rect width="{w:d}" height="{h:d}" fill="url(#night)"/>\n'
    for i, (x, y) in enumerate(_STARS):
        fill = p.STAR if i % 2 else p.INK
        at = f'cx="{x * w / 100:g}" cy="{y * h / 100:g}"'
        out += f'  <circle {at} r="1.6" fill="{fill}" opacity="0.6"/>\n'
    out += f'  <rect width="{w:d}" height="{h:d}" fill="url(#sun)"/>\n'
    out += f'  <ellipse cx="{half:g}" cy="{rim + 130:g}" rx="{w * 0.85:g}" ry="130" '
    out += f'fill="url(#earth)" stroke="{p.RIM}" stroke-width="2"/>\n'
    return out + "  </g>\n"
