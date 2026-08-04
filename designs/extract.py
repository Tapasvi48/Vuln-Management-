"""Pull screenshots + HTML out of a Stitch generate_screen_from_text response.

Stitch nests the useful payload three levels deep and stringifies parts of it, so this
normalizes: result -> content[0].text (JSON string) -> outputComponents[].design.screens[].
`screens` and `htmlCode` both arrive as either real objects or Python-repr strings depending
on the field, hence the literal_eval fallback.
"""

import ast
import json
import sys
import urllib.request
from pathlib import Path


def coerce(value):
    """Stitch returns some nested fields as Python-repr strings rather than JSON."""
    if isinstance(value, (list, dict)):
        return value
    try:
        return ast.literal_eval(value)
    except (ValueError, SyntaxError):
        return value


def fetch(url: str) -> str:
    with urllib.request.urlopen(url) as resp:
        return resp.read().decode("utf-8", errors="replace")


def html_of(screen) -> str:
    """The markup, which Stitch hands back as a file reference rather than inline text.

    htmlCode is {"name", "downloadUrl", "mimeType"} - writing the dict (or its downloadUrl)
    straight to disk yields a 262-char URL instead of the page, so it has to be fetched.
    """
    code = coerce(screen.get("htmlCode"))
    if isinstance(code, str):
        return code
    if isinstance(code, dict):
        if isinstance(code.get("downloadUrl"), str):
            return fetch(code["downloadUrl"])
        for key in ("code", "html", "content", "source"):
            if isinstance(code.get(key), str):
                return code[key]
    return ""


def main(response_path: str, stem: str) -> None:
    payload = json.load(open(response_path, encoding="utf-8"))
    outer = payload["result"]["content"][0]["text"]
    data = json.loads(outer)

    out_dir = Path(__file__).parent
    for component in data.get("outputComponents", []):
        design = component.get("design")
        if not design:
            continue
        for screen in coerce(design.get("screens")) or []:
            markup = html_of(screen)
            if markup:
                (out_dir / f"{stem}.html").write_text(markup, encoding="utf-8")

            shot = screen.get("screenshot") or {}
            url = shot.get("downloadUrl")
            if url:
                with urllib.request.urlopen(url) as resp:
                    (out_dir / f"{stem}.png").write_bytes(resp.read())

            print(
                f"{stem}: html={len(markup)} chars "
                f"screen={screen.get('name', '').rsplit('/', 1)[-1]} "
                f"{screen.get('width')}x{screen.get('height')}"
            )


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
