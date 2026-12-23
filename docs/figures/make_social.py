"""GitHub social preview card: name, one line, one true number. One dark picture."""

from pathlib import Path

import palette as p
from make_enforcement import read_counts
from sky import sky

W, H = 1280, 640
HERE = Path(__file__).resolve().parent
DEST_SVG = HERE / "social-card.svg"
DEST_PNG = HERE / "social-card.png"


def render():
    t = p.theme("dark")
    counts = read_counts()
    total = sum(n for n, _, _ in counts)
    enforced = counts[0][0]

    svg = p.open_svg(
        W,
        H,
        t,
        "chock-catalog",
        f"chock-catalog: the policy catalog for chock. {enforced} of {total} policies are "
        "enforced at commit, not just advised.",
    )
    svg += sky(W, H)
    svg += p.text(96, 230, "chock-catalog", t["text"], 88, p.MONO, "700")
    svg += p.text(
        96,
        296,
        "policies for coding agents, labelled by what actually enforces them",
        p.SOFT,
        32,
    )
    svg += p.box(96, 350, 4, 92, t["gold"], rx=0)
    svg += p.text(
        128,
        394,
        f"{enforced} of {total} enforced at commit",
        t["gold"],
        40,
        weight="700",
    )
    svg += p.text(128, 434, "not just advised", t["secondary"], 24)
    return svg + p.close_svg()


def main():
    svg = render()
    with open(DEST_SVG, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(svg)
    print("wrote", DEST_SVG.name)

    # PNG conversion needs cairosvg, which the `figures` CI job deliberately does not
    # install (see VISUAL.md: "nothing in CI may depend on it"). Locally, regenerate and
    # commit the PNG by hand after a change here; in CI this step is a silent no-op and
    # only the SVG participates in the drift check.
    try:
        import cairosvg
    except ImportError:
        print("cairosvg not installed; skipped regenerating", DEST_PNG.name)
        return
    cairosvg.svg2png(url=str(DEST_SVG), write_to=str(DEST_PNG), output_width=W, output_height=H)
    print("wrote", DEST_PNG.name)


if __name__ == "__main__":
    main()
