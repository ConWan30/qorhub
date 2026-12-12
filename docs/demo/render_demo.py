"""Render the illustrative 16-second loop locally: Pillow 13, DejaVu Sans, optional FFmpeg."""

from functools import lru_cache
from pathlib import Path
import shutil
import subprocess

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parents[1] / "assets"
W, H, FPS = 800, 400, 20
INK, CARD, WHITE = "#10132b", "#202443", "#f6f5ff"
MINT, PURPLE, MUTED, RED = "#57f2ca", "#ac9fff", "#c6c8e3", "#ff8292"
TITLES = ("Collect the records", "Check the links", "Check the signatures", "Read the right result")


@lru_cache(None)
def font(size, bold):
    return ImageFont.truetype("DejaVuSans" + ("-Bold" if bold else "") + ".ttf", size * 2)


def ease(x):
    x = min(1, max(0, x))
    return x * x * (3 - 2 * x)


def scene(index, t):
    image = Image.new("RGB", (W * 2, H * 2), INK)
    draw = ImageDraw.Draw(image)

    def text(x, y, label, size=20, color=WHITE, bold=False, anchor="mm"):
        draw.text((x * 2, y * 2), label, font=font(size, bold), fill=color, anchor=anchor)

    def box(x, y, w, h, color=CARD, edge=None):
        draw.rounded_rectangle((2*x, 2*y, 2*(x+w), 2*(y+h)), 22, color, edge, 3)

    def path(points, color=PURPLE, width=3):
        draw.line([(x * 2, y * 2) for x, y in points], color, width * 2, joint="curve")

    def dot(x, y, color=MINT):
        draw.ellipse((2*x-11, 2*y-11, 2*x+11, 2*y+11), color)

    text(35, 34, "QorHub   /   PIPELINE WALKTHROUGH", 16, MINT, True, "lm")
    text(760, 34, f"0{index+1}   /   04", 16, PURPLE, True, "rm")
    text(33, 82, TITLES[index], 35, WHITE, True, "lm")
    for i in range(4):
        x = 36 + 184*i
        path([(x, 370), (x+174, 370)], CARD, 5)
        path([(x, 370), (x+174*min(1, max(0, index-i+t/4)), 370)], MINT, 5)

    if index == 0:
        for i, label in enumerate(("Build → Review", "Match receipt", "QorTrio sidecar")):
            y = 151 + i*73
            p = ease((t-i*.36)/1.65)
            path([(290, y), (374, y), (442, 224), (515, 224)])
            dot(290 + 225*p, y + (224-y)*ease((p-.33)*2.2))
            x = 36 + 25*ease((t-i*.36)/.7)
            box(x, y-26, 230, 52, CARD, PURPLE)
            text(x+115, y, label, 21, WHITE, True)
        box(515, 163, 246, 122, "#143037", MINT)
        text(638, 204, "Local checks", 25, MINT, True)
        text(638, 246, "No upload", 20)
    elif index == 1:
        box(36, 121, 728, 65)
        text(183, 153, '{ "b": 2, "a": 1 }', 23)
        text(400, 153, "JCS  →", 22, MINT, True)
        text(607, 153, '{"a":1,"b":2}', 23, MINT if t > .6 else MUTED)
        path([(134, 257), (659, 257)], PURPLE)
        dot(134+525*ease((t-.6)/2), 257)
        for i, name in enumerate(("Root", "Build", "Review")):
            x = 36 + i*265
            color = MINT if t > .55+i else PURPLE
            box(x, 222, 198, 70, CARD, color)
            text(x+99, 257, name, 23, color, True)
        text(400, 329, "Log chain   /   Each link names the previous SHA-256", 20, MUTED)
    elif index == 2:
        text(36, 132, "Receipt   /   key_id = SHA-256(public key)[:16 hex]", 20, MUTED, False, "lm")
        for i, label in enumerate(("Original", "Edited score")):
            y = 202 + i*87
            done = t > 1+i*.85
            color = (MINT, RED)[i] if done else PURPLE
            box(36, y-33, 728, 66, CARD, color)
            text(58, y, label, 21, WHITE, True, "lm")
            text(375, y, "Pinned Ed25519", 19, MUTED)
            if done:
                text(645, y, ("VALID", "REJECT")[i], 23, color, True)
            else:
                dot(560 + 165*ease(t/(1+i*.85)), color=color, y=y)
        text(400, 338, "Changing signed bytes invalidates the signature.", 18, MUTED)
    else:
        box(36, 120, 728, 70, "#143037", MINT)
        text(204, 155, "Full log replay", 23, WHITE, True)
        text(594, 155, "ACCEPT", 27, MINT, True)
        text(400, 225, "Separate checks and tools", 19, MUTED)
        for i, (label, detail) in enumerate((("/check", "Wasm checks"), ("Python Graph", "Lessons"), ("UE5", "C99 wrapper"))):
            x = 36 + 247*i
            y = 253 + 30*(1-ease((t-.45)/.85))
            box(x, y, 234, 83, CARD, PURPLE)
            text(x+117, y+25, label, 21, PURPLE, True)
            text(x+117, y+57, detail, 18)
    return image.resize((W, H), Image.Resampling.LANCZOS)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    video = None
    if shutil.which("ffmpeg"):
        video = subprocess.Popen([
            "ffmpeg", "-loglevel", "error", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24",
            "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-", "-an", "-c:v", "mpeg4",
            "-threads", "1", "-q:v", "3", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
            str(OUT / "qorhub-demo.mp4")], stdin=subprocess.PIPE)
    frames = []
    # One palette for the entire loop keeps stationary labels from shimmering.
    sheet = Image.new("RGB", (W, 4*H))
    for i in range(4):
        sheet.paste(scene(i, 3), (0, H*i))
    palette = sheet.quantize(128)
    for n in range(16*FPS):
        i, t = divmod(n/FPS, 4)
        frame = scene(int(i), t)
        if t > 3.6:
            cut = round(W * ease((t-3.6)/.4))
            frame.paste(scene((int(i)+1)%4, 0).crop((0, 0, cut, H)))
            ImageDraw.Draw(frame).line((cut, 0, cut, H), MINT, 4)
        if video:
            video.stdin.write(frame.tobytes())
        frames.append(frame.quantize(palette=palette, dither=Image.Dither.NONE))
    if video:
        video.stdin.close()
        if video.wait():
            raise SystemExit("MP4 encoding failed")
    frames[0].save(OUT / "qorhub-demo.gif", save_all=True, append_images=frames[1:],
                   duration=1000//FPS, loop=0, optimize=False)


if __name__ == "__main__":
    main()
