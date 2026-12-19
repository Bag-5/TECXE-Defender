"""Build TECXE-Defender brand assets from the Gemini originals.

Inputs live in docs/brand/*-original.png; outputs are the app icon set,
Inno Setup wizard images and README-ready copies. Deterministic and
re-runnable: no network, no manual editing.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

BRAND = Path(__file__).resolve().parent
NAVY = (11, 18, 32)
CYAN = (125, 249, 255)
GREEN = (0, 255, 156)

ICON_SIZES = (16, 24, 32, 48, 64, 96, 128, 256)


def _trim_sparkle(image: Image.Image, margin: int = 10) -> Image.Image:
    """Crop the Gemini sparkle watermark sitting outside the rounded square."""
    width, height = image.size
    # The rounded square occupies roughly the middle 72% of the canvas; the
    # sparkle watermark sits just outside it in the corner.
    side = int(min(width, height) * 0.72) + margin * 2
    left = (width - side) // 2
    top = (height - side) // 2
    return image.crop((left, top, left + side, top + side))


def _square_icon(source: Path, destination: Path, trim: bool) -> Image.Image:
    image = Image.open(source).convert("RGBA")
    if trim:
        image = _trim_sparkle(image)
    image = image.resize((1024, 1024), Image.LANCZOS)
    image.save(destination)
    return image


def _wizard_image(icon: Image.Image, size: tuple[int, int], destination: Path) -> None:
    width, height = size
    canvas = Image.new("RGB", size, NAVY)
    draw = ImageDraw.Draw(canvas)
    # Subtle vertical accent line matching the product palette.
    draw.line([(0, 0), (0, height)], fill=CYAN, width=1)
    draw.line([(width - 1, 0), (width - 1, height)], fill=GREEN, width=1)
    badge = min(width - 16, height // 3)
    scaled = icon.resize((badge, badge), Image.LANCZOS)
    x = (width - badge) // 2
    y = (height - badge) // 2
    canvas.paste(scaled, (x, y), scaled)
    canvas.save(destination, format="BMP")


def main() -> None:
    dark = _square_icon(BRAND / "icon-dark-original.png", BRAND / "icon.png", trim=True)
    _square_icon(BRAND / "icon-light-original.png", BRAND / "icon-light.png", trim=True)

    dark.save(
        BRAND / "icon.ico",
        sizes=[(size, size) for size in ICON_SIZES],
    )
    _wizard_image(dark, (164, 314), BRAND / "installer-banner.bmp")
    _wizard_image(dark, (55, 58), BRAND / "installer-small.bmp")

    wordmark = Image.open(BRAND / "wordmark-dark-original.png").convert("RGB")
    wordmark.save(BRAND / "wordmark-dark.png")

    print("brand assets written to", BRAND)


if __name__ == "__main__":
    main()
