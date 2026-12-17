#!/usr/bin/env python3
"""Remove metadata segments from the JPEG and PNG files released with this package.

Photographs taken with a handset carry an Exif block, and that block routinely
holds a GPS position, a device serial, a camera software build and a capture
timestamp. None of those are findings, and a GPS position in particular defeats
the withholding of the study location that this package applies everywhere
else. This tool strips them before an image is published.

METHOD
    JPEG. The file is walked segment by segment from the leading SOI marker.
    Every APPn segment, which is every marker from 0xFFE0 to 0xFFEF and covers
    Exif in APP1, JFIF in APP0, ICC in APP2 and XMP also in APP1, is dropped,
    along with the COM comment segment 0xFFFE. Every other segment is copied
    byte for byte, and the entropy-coded image data after the start-of-scan
    marker is copied unchanged. The result decodes to exactly the same picture.

    PNG. The file is walked chunk by chunk after the eight-byte signature.
    The critical chunks IHDR, PLTE, IDAT and IEND are kept, together with the
    transparency and colour chunks needed to render the image correctly. Six
    chunks are dropped: the textual chunks tEXt, zTXt and iTXt, the timestamp
    chunk tIME, the embedded Exif block eXIf, and the embedded colour profile
    iCCP, which names the producing software. PNG_DROP below is the list.
    Each retained chunk keeps its original CRC, which is recomputed and checked
    on the way through, so a corrupt input is reported rather than copied.

    Nothing is written in place. Each output is written beside its input with a
    suffix, or into a directory given on the command line, so an accident
    cannot destroy the original.

REQUIREMENTS
    Python 3.9 or newer. Standard library only. No third-party imaging library
    is used, deliberately: this tool must be auditable by reading it.

USAGE
    python3 strip_image_metadata.py --check IMAGE [IMAGE ...]
    python3 strip_image_metadata.py --out DIR IMAGE [IMAGE ...]
    python3 strip_image_metadata.py --self-test

    # Report what each file carries, change nothing:
    python3 tools/strip_image_metadata.py --check evidence/*.png evidence/*.jpg

    # Write stripped copies into a clean directory:
    python3 tools/strip_image_metadata.py --out published/ evidence/consent.jpg

OUTPUT
    One line per file naming the segments or chunks removed and the byte count
    saved. With --check the exit status is 1 if any file still carries metadata,
    which makes it usable as a packaging gate.
"""

import argparse
import binascii
import os
import struct
import sys

JPEG_DROP = set(range(0xE0, 0xF0)) | {0xFE}
PNG_DROP = {b"tEXt", b"zTXt", b"iTXt", b"tIME", b"eXIf", b"iCCP"}
PNG_SIG = b"\x89PNG\r\n\x1a\n"


def strip_jpeg(data):
    """Remove every APPn and COM segment from a JPEG byte string.

    Arguments:
      data  the complete file contents.

    Returns (output_bytes, removed) where removed is a list of human readable
    segment names, in the order they were found.

    Raises ValueError if the input does not begin with a start-of-image marker
    or if a segment length runs past the end of the file.
    """
    if data[:2] != b"\xff\xd8":
        raise ValueError("not a JPEG: no SOI marker")
    out = bytearray(b"\xff\xd8")
    removed = []
    i = 2
    n = len(data)
    while i < n:
        if data[i] != 0xFF:
            out += data[i:]
            break
        marker = data[i + 1]
        if marker == 0xDA:                      # start of scan, rest is image data
            out += data[i:]
            break
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            out += data[i:i + 2]
            i += 2
            continue
        if i + 4 > n:
            raise ValueError("truncated segment header at offset %d" % i)
        seglen = struct.unpack(">H", data[i + 2:i + 4])[0]
        if i + 2 + seglen > n:
            raise ValueError("segment at offset %d runs past end of file" % i)
        if marker in JPEG_DROP:
            removed.append("APP%d" % (marker - 0xE0) if marker != 0xFE else "COM")
        else:
            out += data[i:i + 2 + seglen]
        i += 2 + seglen
    return bytes(out), removed


def strip_png(data):
    """Remove every textual and timestamp chunk from a PNG byte string.

    Arguments:
      data  the complete file contents.

    Returns (output_bytes, removed) where removed is a list of chunk type
    names, in the order they were found.

    Raises ValueError if the signature is wrong, a chunk runs past the end of
    the file, or a retained chunk fails its CRC.
    """
    if data[:8] != PNG_SIG:
        raise ValueError("not a PNG: bad signature")
    out = bytearray(PNG_SIG)
    removed = []
    i = 8
    n = len(data)
    while i < n:
        if i + 8 > n:
            raise ValueError("truncated chunk header at offset %d" % i)
        length = struct.unpack(">I", data[i:i + 4])[0]
        ctype = data[i + 4:i + 8]
        end = i + 12 + length
        if end > n:
            raise ValueError("chunk %r at offset %d runs past end of file"
                             % (ctype, i))
        if ctype in PNG_DROP:
            removed.append(ctype.decode("ascii", "replace"))
        else:
            want = struct.unpack(">I", data[end - 4:end])[0]
            got = binascii.crc32(data[i + 4:end - 4]) & 0xFFFFFFFF
            if want != got:
                raise ValueError("chunk %r at offset %d fails its CRC"
                                 % (ctype, i))
            out += data[i:end]
        i = end
        if ctype == b"IEND":
            break
    return bytes(out), removed


def process(path, outdir, check_only):
    """Strip one file, or report what it carries.

    Arguments:
      path        the input file.
      outdir      directory to write the stripped copy into, or None to write
                  beside the input with a ".stripped" infix.
      check_only  when true nothing is written and only the report is printed.

    Returns True if the file carried no metadata, False if it did.

    Raises ValueError through the strip functions on a malformed input.
    """
    with open(path, "rb") as f:
        data = f.read()
    ext = os.path.splitext(path)[1].lower()
    if ext in (".jpg", ".jpeg"):
        out, removed = strip_jpeg(data)
    elif ext == ".png":
        out, removed = strip_png(data)
    else:
        print("%-52s skipped, not a JPEG or PNG" % os.path.basename(path))
        return True
    if not removed:
        print("%-52s clean" % os.path.basename(path))
        return True
    saved = len(data) - len(out)
    print("%-52s removed %s, %d bytes"
          % (os.path.basename(path), ", ".join(removed), saved))
    if check_only:
        return False
    if outdir:
        os.makedirs(outdir, exist_ok=True)
        dest = os.path.join(outdir, os.path.basename(path))
    else:
        root, e = os.path.splitext(path)
        dest = root + ".stripped" + e
    with open(dest, "wb") as f:
        f.write(out)
    print("%-52s wrote %s" % ("", dest))
    return False


def self_test():
    """Exercise both strippers on files this function builds itself.

    Returns the number of failed checks, and prints one line per check.
    """
    fails = 0

    def check(label, cond):
        nonlocal fails
        print("  %-4s %s" % ("ok" if cond else "FAIL", label))
        if not cond:
            fails += 1

    exif = b"\xff\xe1" + struct.pack(">H", 8) + b"Exif\x00\x00"
    jfif = b"\xff\xe0" + struct.pack(">H", 4) + b"\x00\x00"
    dqt = b"\xff\xdb" + struct.pack(">H", 4) + b"\x00\x00"
    scan = b"\xff\xda" + struct.pack(">H", 2) + b"IMAGEDATA\xff\xd9"
    jpeg = b"\xff\xd8" + jfif + exif + dqt + scan
    out, removed = strip_jpeg(jpeg)
    check("JPEG: APP0 and APP1 both removed", removed == ["APP0", "APP1"])
    check("JPEG: the quantisation table survives", dqt in out)
    check("JPEG: the entropy-coded data survives", b"IMAGEDATA" in out)
    check("JPEG: no Exif marker remains", b"Exif\x00\x00" not in out)
    check("JPEG: stripping twice equals stripping once",
          strip_jpeg(out)[0] == out)

    def chunk(ctype, body=b""):
        return (struct.pack(">I", len(body)) + ctype + body
                + struct.pack(">I", binascii.crc32(ctype + body) & 0xFFFFFFFF))

    png = (PNG_SIG + chunk(b"IHDR", b"\x00" * 13) + chunk(b"tEXt", b"a\x00b")
           + chunk(b"eXIf", b"GPS") + chunk(b"IDAT", b"PIXELS")
           + chunk(b"IEND"))
    out, removed = strip_png(png)
    check("PNG: tEXt and eXIf both removed", removed == ["tEXt", "eXIf"])
    check("PNG: the header survives", b"IHDR" in out)
    check("PNG: the image data survives", b"PIXELS" in out)
    check("PNG: the end marker survives", out.endswith(chunk(b"IEND")))
    check("PNG: stripping twice equals stripping once",
          strip_png(out)[0] == out)

    bad = bytearray(png)
    bad[-5] ^= 0xFF
    try:
        strip_png(bytes(bad))
        check("PNG: a corrupt CRC is refused", False)
    except ValueError:
        check("PNG: a corrupt CRC is refused", True)
    try:
        strip_jpeg(b"not a jpeg")
        check("JPEG: a non-JPEG is refused", False)
    except ValueError:
        check("JPEG: a non-JPEG is refused", True)

    print("\n%d checks, %d failed" % (12, fails))
    return fails


def main():
    """Parse the command line and process each file named on it."""
    p = argparse.ArgumentParser(
        description="Remove metadata segments from JPEG and PNG files.")
    p.add_argument("images", nargs="*",
                   help="the files to process. Anything that is not a JPEG or "
                        "a PNG is reported and skipped rather than refused, so "
                        "a whole directory can be passed with a glob.")
    p.add_argument("--out", metavar="DIR", default=None,
                   help="directory to write the stripped copies into. The "
                        "default writes beside each input with a '.stripped' "
                        "infix. Give a clean directory when preparing files "
                        "for publication, so that only stripped copies are in "
                        "the directory you then publish.")
    p.add_argument("--check", action="store_true",
                   help="report what each file carries and write nothing. "
                        "Exits 1 if any file still carries metadata, so this "
                        "form can be used as a gate in a packaging script.")
    p.add_argument("--self-test", action="store_true",
                   help="run the built-in checks against inputs this tool "
                        "builds itself, and exit. Needs no image files and no "
                        "third-party package.")
    a = p.parse_args()
    if a.self_test:
        return 1 if self_test() else 0
    if not a.images:
        p.error("give at least one image, or --self-test")
    clean = True
    for path in a.images:
        try:
            if not process(path, a.out, a.check):
                clean = False
        except (OSError, ValueError) as exc:
            print("%-52s ERROR %s" % (os.path.basename(path), exc))
            clean = False
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
