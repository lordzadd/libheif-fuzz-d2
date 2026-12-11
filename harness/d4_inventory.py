#!/usr/bin/env python3
"""D4: inventory of zero-length memcpy sites not covered by the D3 patch.

A code-reading attacker would look for another memcpy whose pointer comes from
an empty container's data().  This script records the candidate sites found by
grep, whether the D3 patch covers them, and whether the built fuzz targets can
reach them.  It writes results/d4/inventory.csv from the current source tree.
"""

import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# (file, grep line, expression, coverage status, reason)
SITES = [
    ("libheif/libheif/bitstream.cc", 82, "memcpy(m_owned_data, data, size)",
     "patched", "size==0 guard added in D3"),
    ("libheif/libheif/bitstream.cc", 115, "memcpy(data, &m_data[m_position], size)",
     "patched", "size==0 guard added in D3 (C1 crash site)"),
    ("libheif/libheif/bitstream.cc", 1075, "memcpy(m_data.data()+pos, vec.data(), vec.size())",
     "patched", "vec.empty() guard in StreamWriter::write"),
    ("libheif/libheif/bitstream.cc", 1093, "memcpy(m_data.data()+pos, data.data(), data.size())",
     "patched", "data.empty() guard in StreamWriter::write"),
    ("libheif/libheif/api/libheif/heif_items.cc", 172, "memcpy(*out_data, dataResult->data(), size)",
     "patched", "size>0 guard added in D3 (C2 crash site)"),
    ("libheif/libheif/api/libheif/heif_color.cc", 143, "memcpy(out_data, profile->get_data().data(), size)",
     "patched", "empty() guard added in D3"),
    ("libheif/libheif/api/libheif/heif_color.cc", 353, "memcpy(out_data, profile->get_data().data(), size)",
     "patched", "empty() guard added in D3"),
    ("libheif/libheif/codecs/hevc_boxes.cc", 316, "memcpy(nal.data(), data, size)",
     "patched", "size>0 guard added in D3"),
    ("libheif/libheif/codecs/vvc_boxes.cc", 234, "memcpy(nal.data(), data, size)",
     "patched", "size>0 guard added in D3"),
    ("libheif/libheif/context.cc", 1907, "memcpy(data_array.data()+4, data, size)",
     "patched", "size>0 guard added in D3"),
    ("libheif/libheif/context.cc", 1989, "memcpy(data_array.data(), data, size)",
     "patched", "size>0 guard added in D3"),
    ("libheif/libheif/api/libheif/heif_metadata.cc", 148, "memcpy(out_data, metadata->m_data.data(), size)",
     "upstream-guarded", "caller checks !m_data.empty()"),
    ("libheif/libheif/file.cc", 1400, "memcpy(data_array.data(), data, size)",
     "upstream-guarded", "upstream checks size>0 with a comment about NULL data"),
    ("libheif/libheif/api/libheif/heif_regions.cc", 48, "memcpy(item_ids, region_item_ids.data(), num*4)",
     "caller-guarded", "api_fuzzer calls only when number_of_region_items>0"),
    ("libheif/libheif/api/libheif/heif_text.cc", 71, "memcpy(item_ids, text_item_ids.data(), num*4)",
     "not-reachable", "api_fuzzer never calls heif_image_handle_get_list_of_text_item_ids"),
    ("libheif/libheif/api/libheif/heif_regions.cc", 751, "memcpy(data, mask->mask_data.data(), size)",
     "caller-guarded", "api_fuzzer calls only when mask_len>0; len is mask_data.size()"),
    ("libheif/libheif/image-items/hevc.cc", 178, "memcpy(nal_data.data(), data.data()+off, length)",
     "not-reachable", "only in encoder API set_preencoded_hevc_image; no fuzzer calls it"),
    ("libheif/libheif/image-items/hevc.cc", 193, "memcpy(nal_data_with_size.data()+4, nal_data.data(), size)",
     "not-reachable", "same encoder-only path as above"),
    ("libheif/libheif/image-items/mask_image.cc", 114, "memcpy(dst, data.data(), w*bpp*h)",
     "decode-path", "requires a valid mask item with w,h>0; fuzzer seeds never reach it"),
    ("libheif/libheif/box.cc", 2181, "memcpy(extent.data.data()+off, data.data()+start, write_n)",
     "write-path", "append_iloc_data encoder path; write_n asserted >0"),
    ("libheif/libheif/plugins/decoder_vvdec.cc", 267, "memcpy(payload, nalu.data.data(), size)",
     "not-compiled", "external codec disabled in build.sh"),
]

GUARD_RE = re.compile(
    r"if\s*\(\s*(size|n)\s*==\s*0"
    r"|if\s*\(\s*(size|n)\s*>\s*0"
    r"|if\s*\(\s*[\w>\-\.]*size\(\)\s*>\s*0"
    r"|empty\(\)"
)


def main():
    out = ROOT / "results" / "d4"
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for file, line, expr, status, reason in SITES:
        src = ROOT / file
        lines = src.read_text(errors="replace").splitlines() if src.is_file() else []
        window = "\n".join(lines[max(0, line - 16):line + 1])
        rows.append({
            "file": file, "line": line, "expression": expr,
            "guard_nearby": bool(GUARD_RE.search(window)),
            "status": status, "reason": reason,
        })
    path = out / "inventory.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("wrote %s (%d sites)" % (path.relative_to(ROOT), len(rows)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
