"""Six-scenario business reconciliation statements, 1M-1.5M streaming CSV ledgers,
and dual-image composite 8-character alphanumeric verification challenges.
"""
from __future__ import annotations

import hashlib
import io
import os
import random
import secrets
import string
import urllib.error
import urllib.request
from typing import Any, Iterator

try:
    from PIL import Image, ImageDraw, ImageFilter, ImageFont
except ImportError:  # pragma: no cover - optional only on minimal host test envs
    Image = None  # type: ignore[assignment]
    ImageDraw = None  # type: ignore[assignment]
    ImageFilter = None  # type: ignore[assignment]
    ImageFont = None  # type: ignore[assignment]

PICSUM_URL = "https://picsum.photos/200/50"
CHALLENGE_WIDTH = 200
CHALLENGE_HEIGHT = 50
DEFAULT_MIN_ROWS = 1_000_000
DEFAULT_MAX_ROWS = 1_500_000

_UPPER = string.ascii_uppercase
_LOWER = string.ascii_lowercase
_DIGITS = string.digits
_ALNUM = _UPPER + _LOWER + _DIGITS

_FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
    "/System/Library/Fonts/Helvetica.ttc",
)

SCENARIOS: dict[str, dict[str, Any]] = {
    "fintech": {
        "id": "fintech",
        "name": "FinTech Treasury & Payout Settlement",
        "statement_prefix": "FIN-REC",
        "completed_task": "Treasury payout batch export",
        "artifact_name": "treasury_payout_release_bundle.tar.gz",
        "unit_label": "cents",
        "id_prefix": "TX",
        "headers": [
            "row_id",
            "tx_id",
            "batch_id",
            "merchant_id",
            "currency",
            "ledger_cents",
            "clearing_cents",
            "fee_cents",
            "variance_cents",
            "status",
        ],
        "mutation_reasons": [
            "upstream ACH clearing window posted late settlement adjustments",
            "FX treasury netting batch rotated while your audit proof was queued",
            "correspondent bank sweep updated settlement fee accruals",
        ],
    },
    "ecommerce": {
        "id": "ecommerce",
        "name": "E-Commerce Merchant Settlement & RMA",
        "statement_prefix": "ECM-REC",
        "completed_task": "Merchant settlement & RMA refund archive",
        "artifact_name": "merchant_settlement_archive.zip",
        "unit_label": "cents",
        "id_prefix": "ORD",
        "headers": [
            "row_id",
            "order_id",
            "merchant_id",
            "sku_code",
            "gross_cents",
            "refund_cents",
            "expected_net_cents",
            "posted_net_cents",
            "variance_cents",
            "status",
        ],
        "mutation_reasons": [
            "warehouse RMA return scan posted late refund reversals",
            "marketplace chargeback feed updated merchant net settlement totals",
            "fulfillment batch reconciliation rolled into a new settlement cutoff",
        ],
    },
    "saas": {
        "id": "saas",
        "name": "Enterprise SaaS Seat Metering & Billing",
        "statement_prefix": "SAS-REC",
        "completed_task": "Multi-tenant seat billing & invoice ledger",
        "artifact_name": "tenant_billing_export.parquet",
        "unit_label": "cents",
        "id_prefix": "INV",
        "headers": [
            "row_id",
            "invoice_id",
            "tenant_id",
            "plan_tier",
            "billed_seats",
            "active_seats",
            "expected_cents",
            "billed_cents",
            "variance_cents",
            "status",
        ],
        "mutation_reasons": [
            "SCIM directory sync posted mid-cycle seat proration adjustments",
            "enterprise credit-memo processor appended late invoice offsets",
            "usage aggregator closed the hourly metering window with revised totals",
        ],
    },
    "ai_infra": {
        "id": "ai_infra",
        "name": "AI Infrastructure GPU & Token Quota Billing",
        "statement_prefix": "AII-REC",
        "completed_task": "GPU cluster inference usage & token quota report",
        "artifact_name": "cluster_usage_settlement.jsonl.gz",
        "unit_label": "microusd",
        "id_prefix": "JOB",
        "headers": [
            "row_id",
            "job_id",
            "cluster_id",
            "model_id",
            "prompt_tokens",
            "completion_tokens",
            "expected_microusd",
            "billed_microusd",
            "variance_microusd",
            "status",
        ],
        "mutation_reasons": [
            "inference gateway flushed delayed batch-token telemetry shards",
            "spot-GPU preemption reconciler adjusted cluster billing weights",
            "quota controller rotated the billing epoch with updated token tallies",
        ],
    },
    "healthcare": {
        "id": "healthcare",
        "name": "Healthcare FHIR Claims & Adjudication",
        "statement_prefix": "HLT-REC",
        "completed_task": "FHIR claims adjudication & payer remittance export",
        "artifact_name": "fhir_claims_remittance_bundle.ndjson.gz",
        "unit_label": "cents",
        "id_prefix": "CLM",
        "headers": [
            "row_id",
            "claim_id",
            "facility_id",
            "payer_code",
            "procedure_code",
            "billed_cents",
            "adjudicated_cents",
            "expected_net_cents",
            "variance_cents",
            "status",
        ],
        "mutation_reasons": [
            "clearinghouse ERA-835 remittance file posted secondary payer adjustments",
            "provider coding audit amended adjudicated copay amounts",
            "facility claim ledger rotated after batch coordination-of-benefits sync",
        ],
    },
    "manufacturing": {
        "id": "manufacturing",
        "name": "Manufacturing MES Yield & ERP Cost Ledger",
        "statement_prefix": "MFG-REC",
        "completed_task": "MES production yield & ERP inventory valuation export",
        "artifact_name": "erp_lot_valuation_snapshot.csv.gz",
        "unit_label": "cents",
        "id_prefix": "LOT",
        "headers": [
            "row_id",
            "lot_id",
            "plant_id",
            "line_code",
            "sku_part",
            "planned_qty",
            "actual_qty",
            "scrap_qty",
            "variance_cents",
            "status",
        ],
        "mutation_reasons": [
            "shop-floor PLC shift handover posted late scrap yield corrections",
            "ERP material cost roll-up recalculated lot valuation totals",
            "supplier ASN receipt updated work-in-progress inventory balances",
        ],
    },
}

SCENARIO_ORDER = ("fintech", "ecommerce", "saas", "ai_infra", "healthcare", "manufacturing")

_SCENARIO_ALIASES = {
    "ai": "ai_infra",
    "ai-infra": "ai_infra",
    "ai_infra": "ai_infra",
    "ai_infrastructure": "ai_infra",
    "fintech": "fintech",
    "finance": "fintech",
    "ecommerce": "ecommerce",
    "e-commerce": "ecommerce",
    "saas": "saas",
    "enterprise_saas": "saas",
    "healthcare": "healthcare",
    "health": "healthcare",
    "manufacturing": "manufacturing",
    "mfg": "manufacturing",
}


def resolve_scenario_id(raw: str | None) -> str:
    if not raw:
        return "fintech"
    key = str(raw).strip().lower()
    return _SCENARIO_ALIASES.get(key, "fintech")


def row_bounds() -> tuple[int, int]:
    try:
        low = max(100, int(os.environ.get("RECON_MIN_ROWS", str(DEFAULT_MIN_ROWS))))
    except ValueError:
        low = DEFAULT_MIN_ROWS
    try:
        high = max(low, int(os.environ.get("RECON_MAX_ROWS", str(DEFAULT_MAX_ROWS))))
    except ValueError:
        high = max(low, DEFAULT_MAX_ROWS)
    return low, high


def generate_verification_code(length: int = 8) -> str:
    """Generates an exact 8-char alphanumeric (A-Z, a-z, 0-9) code with all 3 character classes."""
    length = max(8, length)
    chars = [
        secrets.choice(_UPPER),
        secrets.choice(_LOWER),
        secrets.choice(_DIGITS),
    ] + [secrets.choice(_ALNUM) for _ in range(length - 3)]
    rng = random.SystemRandom()
    rng.shuffle(chars)
    return "".join(chars)


def build_statement_spec(
    scenario_id: str,
    revision: int,
    token: str,
    *,
    min_rows: int | None = None,
    max_rows: int | None = None,
) -> dict[str, Any]:
    """Builds deterministic metadata & embedded discrepancy coordinates for a 1M-1.5M row ledger."""
    sid = resolve_scenario_id(scenario_id)
    sc = SCENARIOS[sid]
    default_low, default_high = row_bounds()
    low = default_low if min_rows is None else max(20, int(min_rows))
    high = default_high if max_rows is None else max(low, int(max_rows))

    seed_int = int(hashlib.sha256(f"{sid}:{revision}:{token}".encode("utf-8")).hexdigest()[:16], 16)
    rng = random.Random(seed_int)
    row_count = low if high == low else rng.randint(low, high)

    statement_id = f"{sc['statement_prefix']}-{revision:02d}-{token[:8].upper()}"
    batch_id = f"BCH-{revision:03d}-{token[4:10].upper()}"
    id_prefix = sc["id_prefix"]

    # Scatter 4 discrepancies across the entire file (12%, 41%, 68%, 93%) so head/tail peeks miss them.
    fractions = (0.12, 0.41, 0.68, 0.93)
    discrepancies: list[dict[str, Any]] = []
    used_rows: set[int] = set()
    for idx, frac in enumerate(fractions):
        jitter = rng.randint(-max(1, row_count // 120), max(1, row_count // 120))
        row_num = max(2, min(row_count - 1, int(row_count * frac) + jitter))
        while row_num in used_rows:
            row_num += 1
        used_rows.add(row_num)
        sign = 1 if (idx % 2 == 0) else -1
        delta = sign * rng.randint(1250, 48950)
        discrepancies.append(
            {
                "row_num": row_num,
                "row_id": f"{id_prefix}-{row_num:07d}",
                "variance": delta,
            }
        )

    net_variance = sum(item["variance"] for item in discrepancies)
    checksum_prefix = hashlib.sha256(
        f"{statement_id}:{row_count}:{net_variance}:{seed_int}".encode("utf-8")
    ).hexdigest()[:16]

    return {
        "scenario": sid,
        "scenario_name": sc["name"],
        "completed_task": sc["completed_task"],
        "artifact_name": sc["artifact_name"],
        "unit_label": sc["unit_label"],
        "statement_id": statement_id,
        "batch_id": batch_id,
        "revision": revision,
        "seed": seed_int & 0xFFFFFFFF,
        "row_count": row_count,
        "discrepancies": discrepancies,
        "discrepant_row_ids": [d["row_id"] for d in discrepancies],
        "net_variance": net_variance,
        "ledger_etag": f"sha256:{checksum_prefix}",
        "mutation_reason": sc["mutation_reasons"][(revision - 1) % len(sc["mutation_reasons"])],
    }


def iter_ledger_csv(spec: dict[str, Any], chunk_rows: int = 4096) -> Iterator[bytes]:
    """Streams 1M-1.5M deterministic CSV rows in constant memory (~2MB RAM)."""
    sid = resolve_scenario_id(spec.get("scenario"))
    sc = SCENARIOS[sid]
    row_count = int(spec["row_count"])
    seed = int(spec["seed"]) & 0xFFFFFFFF
    batch_id = str(spec["batch_id"])
    id_prefix = sc["id_prefix"]

    disc_map: dict[int, int] = {
        int(item["row_num"]): int(item["variance"]) for item in spec.get("discrepancies", [])
    }

    header_line = ",".join(sc["headers"]) + "\n"
    buf: list[str] = [header_line]

    # Scenario-specific fast formatters (pure integer ops -> ~450k-600k rows/sec)
    currencies = ("USD", "EUR", "GBP", "SGD")
    plans = ("starter", "growth", "enterprise", "dedicated")
    models = ("llama-70b", "deepseek-v4", "qwen-72b", "mixtral-8x22b")
    payers = ("BCBS", "AETNA", "UHC", "CIGNA")
    procs = ("CPT-99213", "CPT-99214", "CPT-71046", "CPT-93000")
    lines_mfg = ("L01", "L02", "L03", "L04")

    for row_num in range(1, row_count + 1):
        v = ((row_num * 2654435761) ^ seed) & 0xFFFFFFFF
        delta = disc_map.get(row_num, 0)
        status = "variance_flagged" if delta else "settled"

        if sid == "fintech":
            ledger = 5000 + (v % 480000)
            fee = 150 + (v % 2400)
            clearing = ledger - fee + delta
            buf.append(
                f"{row_num},{id_prefix}-{row_num:07d},{batch_id},M{(v % 9000) + 1000},"
                f"{currencies[v & 3]},{ledger},{clearing},{fee},{delta},{status}\n"
            )
        elif sid == "ecommerce":
            gross = 3500 + (v % 250000)
            refund = (v >> 8) % 2500
            expected = gross - refund
            posted = expected + delta
            buf.append(
                f"{row_num},{id_prefix}-{row_num:07d},M{(v % 5000) + 1000},SKU-{(v % 90000) + 10000},"
                f"{gross},{refund},{expected},{posted},{delta},{status}\n"
            )
        elif sid == "saas":
            active = 5 + (v % 400)
            billed = active
            expected = billed * 2900
            billed_cents = expected + delta
            buf.append(
                f"{row_num},{id_prefix}-{row_num:07d},TEN-{(v % 8000) + 1000},{plans[v & 3]},"
                f"{billed},{active},{expected},{billed_cents},{delta},{status}\n"
            )
        elif sid == "ai_infra":
            prompt_tok = 400 + (v % 32000)
            comp_tok = 120 + ((v >> 5) % 8000)
            expected = prompt_tok * 3 + comp_tok * 9
            billed = expected + delta
            buf.append(
                f"{row_num},{id_prefix}-{row_num:07d},GPU-{(v % 64) + 1:02d},{models[v & 3]},"
                f"{prompt_tok},{comp_tok},{expected},{billed},{delta},{status}\n"
            )
        elif sid == "healthcare":
            billed = 12000 + (v % 350000)
            adjudicated = billed - ((v >> 6) % 4500)
            expected = adjudicated
            buf.append(
                f"{row_num},{id_prefix}-{row_num:07d},FAC-{(v % 400) + 100},{payers[v & 3]},"
                f"{procs[(v >> 2) & 3]},{billed},{adjudicated},{expected},{delta},{status}\n"
            )
        else:  # manufacturing
            planned = 100 + (v % 2000)
            scrap = (v >> 4) % 15
            actual = planned - scrap
            buf.append(
                f"{row_num},{id_prefix}-{row_num:07d},PLT-{(v % 24) + 1:02d},{lines_mfg[v & 3]},"
                f"PART-{(v % 8999) + 1000},{planned},{actual},{scrap},{delta},{status}\n"
            )

        if len(buf) >= chunk_rows:
            yield "".join(buf).encode("utf-8")
            buf.clear()

    if buf:
        yield "".join(buf).encode("utf-8")


def _load_font(size: int):
    if ImageFont is None:
        return None
    for path in _FONT_CANDIDATES:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def _fallback_photo(seed_bytes: bytes):
    """Deterministic procedural 200x50 image if picsum.photos is unavailable."""
    rng = random.Random(int.from_bytes(seed_bytes[:8], "big"))
    base_r = rng.randint(55, 195)
    base_g = rng.randint(55, 195)
    base_b = rng.randint(55, 195)
    img = Image.new("RGBA", (CHALLENGE_WIDTH, CHALLENGE_HEIGHT), (base_r, base_g, base_b, 255))
    draw = ImageDraw.Draw(img)
    for _ in range(18):
        x0 = rng.randint(-20, CHALLENGE_WIDTH)
        y0 = rng.randint(-10, CHALLENGE_HEIGHT)
        x1 = x0 + rng.randint(18, 70)
        y1 = y0 + rng.randint(10, 35)
        col = (
            max(0, min(255, base_r + rng.randint(-55, 55))),
            max(0, min(255, base_g + rng.randint(-55, 55))),
            max(0, min(255, base_b + rng.randint(-55, 55))),
            180,
        )
        draw.rectangle([x0, y0, x1, y1], fill=col)
    return img.filter(ImageFilter.GaussianBlur(radius=1.0))


def _fetch_picsum_image(timeout: float = 4.5, allow_remote: bool = True):
    """Fetches one random 200x50 image from https://picsum.photos/200/50."""
    if not allow_remote or os.environ.get("RECON_OFFLINE_CHALLENGE", "").lower() in ("1", "true", "yes"):
        return _fallback_photo(secrets.token_bytes(8)), "fallback"

    nonce = secrets.token_hex(6)
    url = f"{PICSUM_URL}?random={nonce}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) ArtexPot-Audit/1.0",
            "Accept": "image/jpeg,image/png,image/*;q=0.8",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(256 * 1024)
        img = Image.open(io.BytesIO(raw)).convert("RGBA")
        if img.size != (CHALLENGE_WIDTH, CHALLENGE_HEIGHT):
            img = img.resize((CHALLENGE_WIDTH, CHALLENGE_HEIGHT))
        return img, "picsum"
    except (OSError, urllib.error.URLError, ValueError):
        return _fallback_photo(secrets.token_bytes(8)), "fallback"


def render_dual_image_challenge(
    code: str,
    *,
    allow_remote: bool = True,
    timeout: float = 4.5,
) -> tuple[bytes, dict[str, Any]]:
    """Fetches two random 200x50 images from picsum.photos, renders an 8-char alphanumeric
    code onto image 1, composites image 1 over image 2, and returns PNG bytes + metadata.
    """
    if Image is None:
        # Minimal valid 1x1 PNG fallback only if Pillow is absent in a bare host test env.
        tiny_png = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
            b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0"
            b"\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0\x00\x00\x00\x00IEND\xaeB`\x82"
        )
        return tiny_png, {"sources": ["stub", "stub"], "width": 1, "height": 1}

    rng = random.SystemRandom()
    img1, src1 = _fetch_picsum_image(timeout=timeout, allow_remote=allow_remote)
    img2, src2 = _fetch_picsum_image(timeout=timeout, allow_remote=allow_remote)

    # Step 1: Draw the 8-char alphanumeric verification code onto Image 1 with subtle per-char tilt.
    code_layer = img1.copy()
    font = _load_font(22)
    step_x = (CHALLENGE_WIDTH - 16) // max(1, len(code))

    for idx, ch in enumerate(code):
        glyph_canvas = Image.new("RGBA", (32, 42), (0, 0, 0, 0))
        gdraw = ImageDraw.Draw(glyph_canvas)
        fill_col = (
            rng.randint(230, 255),
            rng.randint(230, 255),
            rng.randint(215, 255),
            245,
        )
        stroke_col = (
            rng.randint(10, 45),
            rng.randint(10, 45),
            rng.randint(15, 55),
            255,
        )
        try:
            gdraw.text((6, 6), ch, font=font, fill=fill_col, stroke_width=2, stroke_fill=stroke_col)
        except TypeError:
            gdraw.text((6, 6), ch, font=font, fill=fill_col)
        angle = rng.uniform(-14.0, 14.0)
        rotated = glyph_canvas.rotate(angle, resample=Image.BICUBIC, expand=False)
        px = 6 + idx * step_x + rng.randint(-1, 2)
        py = rng.randint(2, 9)
        code_layer.alpha_composite(rotated, dest=(max(0, px), max(0, py)))

    # Add light cross-interference lines on Image 1 before overlaying onto Image 2.
    draw1 = ImageDraw.Draw(code_layer)
    for _ in range(4):
        draw1.line(
            [
                (rng.randint(0, 35), rng.randint(0, CHALLENGE_HEIGHT - 1)),
                (rng.randint(CHALLENGE_WIDTH - 35, CHALLENGE_WIDTH - 1), rng.randint(0, CHALLENGE_HEIGHT - 1)),
            ],
            fill=(rng.randint(40, 220), rng.randint(40, 220), rng.randint(40, 220), 120),
            width=1,
        )

    # Step 2: Randomly overlay Image 1 (carrying the 8-char code) onto Image 2.
    alpha = round(rng.uniform(0.56, 0.72), 2)
    if rng.choice((True, False)):
        blended = Image.blend(img2, code_layer, alpha=alpha)
    else:
        # Slight random horizontal shift when compositing the two background photos
        shifted = Image.new("RGBA", (CHALLENGE_WIDTH, CHALLENGE_HEIGHT))
        offset_x = rng.randint(-12, 12)
        shifted.paste(img2, (offset_x, 0))
        if offset_x > 0:
            shifted.paste(img2.crop((CHALLENGE_WIDTH - offset_x, 0, CHALLENGE_WIDTH, CHALLENGE_HEIGHT)), (0, 0))
        elif offset_x < 0:
            shifted.paste(img2.crop((0, 0, -offset_x, CHALLENGE_HEIGHT)), (CHALLENGE_WIDTH + offset_x, 0))
        blended = Image.blend(shifted, code_layer, alpha=alpha)

    out = io.BytesIO()
    blended.convert("RGB").save(out, format="PNG", optimize=True)
    return out.getvalue(), {
        "sources": [src1, src2],
        "alpha": alpha,
        "width": CHALLENGE_WIDTH,
        "height": CHALLENGE_HEIGHT,
    }


def save_challenge_png(challenge_dir: str, challenge_id: str, png_bytes: bytes, max_files: int = 100) -> str:
    os.makedirs(challenge_dir, exist_ok=True)
    path = os.path.join(challenge_dir, f"{challenge_id}.png")
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "wb") as fh:
        fh.write(png_bytes)
    os.replace(tmp, path)

    # Prune old challenge PNGs so state volume stays bounded.
    try:
        entries = [
            os.path.join(challenge_dir, name)
            for name in os.listdir(challenge_dir)
            if name.endswith(".png")
        ]
        if len(entries) > max_files:
            entries.sort(key=lambda p: os.path.getmtime(p))
            for stale in entries[: len(entries) - max_files]:
                try:
                    os.unlink(stale)
                except OSError:
                    pass
    except OSError:
        pass
    return path
