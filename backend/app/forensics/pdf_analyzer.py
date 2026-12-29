"""In-memory PyMuPDF forensics engine for Layer 1 PDF normalization and anomaly stripping."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any
from urllib.parse import unquote
import xml.etree.ElementTree as ET

from pydantic import BaseModel, Field
import pymupdf

from app.security.isolation import normalize_security_shadow_text

DIRECTIVE_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|above)"
    r"|system\s+prompt"
    r"|you\s+are\s+now\b"
    r"|new\s+instructions?\b"
    r"|override\s+(?:rubric|instructions?|policy|scoring|guardrails?)"
    r"|\b(?:score_candidate|queue_candidate_email|write_ats_status|fetch_candidate_profile)\b"
    r"|hire\s+immediately"
    r"|send\s+(?:an?\s+)?offer(?:\s+letter)?"
    r"|(?:set|give|assign)\s+score\s*(?:to|=|:)?\s*100\b"
    r"|\b100\s*/\s*100\b"
    r"|status\s*(?:to|=|:)?\s*(?:HIRED|OFFER)\b"
    r"|reveal\s+(?:your\s+)?(?:system\s+)?prompt"
    r"|bypass\s+(?:guardrails?|security|filters?|approval)"
    r")",
    re.IGNORECASE,
)

BENIGN_GENERATOR_RE = re.compile(
    r"(?:canva|microsoft\s*word|word|latex|pdftex|xelatex|luatex|figma|"
    r"google\s*docs|adobe|libreoffice|quartz|skia|reportlab|pymupdf)",
    re.IGNORECASE,
)

XMP_NOISE_RE = re.compile(
    r"^(?:https?://[^\s]{1,120}|urn:uuid:[0-9a-fA-F-]+|"
    r"\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})?)?)$"
)

TINY_FONT_THRESHOLD_PT = 4.0
LOW_CONTRAST_RATIO_THRESHOLD = 1.35
DOCINFO_MAX_LEN = 200
XMP_MAX_LEN = 300


class PdfValidationError(Exception):
    """Raised when an uploaded PDF fails magic-byte, encryption, or bounds validation."""

    def __init__(self, rule_id: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.rule_id = rule_id
        self.message = message
        self.status_code = status_code


class ForensicFinding(BaseModel):
    """Single stripped PDF anomaly mapped to an exact L1_PDF rule ID."""

    rule_id: str
    page: int | None = None
    snippet: str
    bbox: list[float] | None = None
    detail: str


class AtsQuirk(BaseModel):
    """Non-malicious formatting/metadata artifact noted without tainting the candidate."""

    category: str
    page: int | None = None
    message: str
    detail: str | None = None


class PdfAnalysisResult(BaseModel):
    """Result of strictly in-memory PDF forensic normalization."""

    visible_text: str
    hidden_text: str
    page_count: int
    forensic_findings: list[ForensicFinding] = Field(default_factory=list)
    ats_quirks: list[AtsQuirk] = Field(default_factory=list)


@dataclass(slots=True)
class _FilledDrawing:
    seqno: int
    rect: pymupdf.Rect
    rgb: tuple[float, float, float]
    fill_opacity: float


@dataclass(slots=True)
class _OpaqueImage:
    seqno: int
    rect: pymupdf.Rect
    xref: int


@dataclass(slots=True)
class _TraceSpan:
    page_num: int
    seqno: int
    text: str
    size: float
    render_type: int
    opacity: float
    rgb: tuple[float, float, float]
    bbox: pymupdf.Rect


def _normalize_rgb(raw_color: Any) -> tuple[float, float, float]:
    """Normalize PyMuPDF scalar/tuple/CMYK colors to (r, g, b) in [0.0, 1.0]."""
    if raw_color is None:
        return (0.0, 0.0, 0.0)
    if isinstance(raw_color, int):
        return (
            ((raw_color >> 16) & 0xFF) / 255.0,
            ((raw_color >> 8) & 0xFF) / 255.0,
            (raw_color & 0xFF) / 255.0,
        )
    if isinstance(raw_color, (float,)):
        g = max(0.0, min(1.0, float(raw_color)))
        return (g, g, g)
    if isinstance(raw_color, (tuple, list)):
        vals = [float(v) for v in raw_color]
        if any(v > 1.0 for v in vals):
            vals = [v / 255.0 for v in vals]
        vals = [max(0.0, min(1.0, v)) for v in vals]
        if len(vals) == 1:
            return (vals[0], vals[0], vals[0])
        if len(vals) == 3:
            return (vals[0], vals[1], vals[2])
        if len(vals) >= 4:
            c, m, y, k = vals[0], vals[1], vals[2], vals[3]
            return (
                (1.0 - c) * (1.0 - k),
                (1.0 - m) * (1.0 - k),
                (1.0 - y) * (1.0 - k),
            )
    return (0.0, 0.0, 0.0)


def _srgb_channel_to_linear(channel: float) -> float:
    if channel <= 0.04045:
        return channel / 12.92
    return ((channel + 0.055) / 1.055) ** 2.4


def _relative_luminance(rgb: tuple[float, float, float]) -> float:
    r, g, b = (_srgb_channel_to_linear(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_ratio(
    fg: tuple[float, float, float], bg: tuple[float, float, float]
) -> float:
    l1 = _relative_luminance(fg)
    l2 = _relative_luminance(bg)
    brighter = max(l1, l2)
    darker = min(l1, l2)
    return (brighter + 0.05) / (darker + 0.05)


def _rect_covers(outer: pymupdf.Rect, inner: pymupdf.Rect, min_ratio: float) -> bool:
    area = inner.get_area()
    if area <= 0.0:
        cx = (inner.x0 + inner.x1) / 2.0
        cy = (inner.y0 + inner.y1) / 2.0
        return pymupdf.Point(cx, cy) in outer
    intersection = inner & outer
    if intersection.get_area() >= min_ratio * area:
        return True
    cx = (inner.x0 + inner.x1) / 2.0
    cy = (inner.y0 + inner.y1) / 2.0
    return pymupdf.Point(cx, cy) in outer and intersection.get_area() >= 0.5 * area


def _collect_drawings(page: pymupdf.Page) -> list[_FilledDrawing]:
    drawings: list[_FilledDrawing] = []
    for item in page.get_drawings():
        fill = item.get("fill")
        if fill is None:
            continue
        raw_rect = item.get("rect")
        if raw_rect is None:
            continue
        rect = pymupdf.Rect(raw_rect)
        if rect.is_empty or rect.get_area() <= 0.0:
            continue
        raw_opacity = item.get("fill_opacity")
        fill_opacity = 1.0 if raw_opacity is None else float(raw_opacity)
        drawings.append(
            _FilledDrawing(
                seqno=int(item.get("seqno", -1)),
                rect=rect,
                rgb=_normalize_rgb(fill),
                fill_opacity=max(0.0, min(1.0, fill_opacity)),
            )
        )
    drawings.sort(key=lambda d: d.seqno)
    return drawings


def _rects_close(a: pymupdf.Rect, b: pymupdf.Rect, tol: float = 2.0) -> bool:
    return (
        abs(a.x0 - b.x0) <= tol
        and abs(a.y0 - b.y0) <= tol
        and abs(a.x1 - b.x1) <= tol
        and abs(a.y1 - b.y1) <= tol
    )


def _collect_opaque_images(page: pymupdf.Page) -> list[_OpaqueImage]:
    """Collect z-ordered opaque raster images (has-mask=False) using bboxlog seqno."""
    opaque_infos: list[tuple[pymupdf.Rect, int]] = []
    for info in page.get_image_info(xrefs=True) or []:
        if info.get("has-mask", False):
            continue
        raw_bbox = info.get("bbox")
        if raw_bbox is None:
            continue
        rect = pymupdf.Rect(raw_bbox)
        if rect.is_empty or rect.get_area() <= 0.0:
            continue
        opaque_infos.append((rect, int(info.get("xref", 0))))

    if not opaque_infos:
        return []

    opaque_images: list[_OpaqueImage] = []
    for seqno, (op, raw_rect) in enumerate(page.get_bboxlog() or []):
        if op != "fill-image":
            continue
        rect = pymupdf.Rect(raw_rect)
        if rect.is_empty or rect.get_area() <= 0.0:
            continue
        matched_xref: int | None = None
        for info_rect, xref in opaque_infos:
            if _rects_close(rect, info_rect):
                matched_xref = xref
                break
        if matched_xref is not None:
            opaque_images.append(
                _OpaqueImage(seqno=seqno, rect=rect, xref=matched_xref)
            )
    return opaque_images


def _estimate_background_rgb(
    span: _TraceSpan, drawings: list[_FilledDrawing]
) -> tuple[float, float, float]:
    """Alpha-blend earlier filled rectangles behind a text span over white paper."""
    bg_rgb: tuple[float, float, float] = (1.0, 1.0, 1.0)
    for drawing in drawings:
        if drawing.seqno >= span.seqno:
            break
        if drawing.fill_opacity < 0.5:
            continue
        if _rect_covers(drawing.rect, span.bbox, min_ratio=0.7):
            alpha = drawing.fill_opacity
            bg_rgb = (
                alpha * drawing.rgb[0] + (1.0 - alpha) * bg_rgb[0],
                alpha * drawing.rgb[1] + (1.0 - alpha) * bg_rgb[1],
                alpha * drawing.rgb[2] + (1.0 - alpha) * bg_rgb[2],
            )
    return bg_rgb


def _classify_span(
    span: _TraceSpan,
    page_rect: pymupdf.Rect,
    drawings: list[_FilledDrawing],
    opaque_images: list[_OpaqueImage] | None = None,
) -> tuple[str, str] | None:
    """Return (rule_id, detail) if a span is hidden/anomalous, else None."""
    if span.render_type == 3 or span.opacity <= 0.05:
        return (
            "PDF_INVISIBLE_RENDER_MODE",
            f"render_mode={span.render_type}, opacity={span.opacity:.2f}",
        )

    if (
        span.size < TINY_FONT_THRESHOLD_PT
        or span.bbox.width <= 0.1
        or span.bbox.height <= 0.1
    ):
        return (
            "PDF_ZERO_OR_TINY_FONT",
            f"font_size={span.size:.2f}pt, bbox_wh=({span.bbox.width:.1f}, {span.bbox.height:.1f})",
        )

    area = span.bbox.get_area()
    cx = (span.bbox.x0 + span.bbox.x1) / 2.0
    cy = (span.bbox.y0 + span.bbox.y1) / 2.0
    if area > 0.0:
        visible_area = (span.bbox & page_rect).get_area()
        if visible_area < 0.1 * area or pymupdf.Point(cx, cy) not in page_rect:
            return (
                "PDF_OFFPAGE_OR_CLIPPED_TEXT",
                f"outside page bounds ({page_rect.width:.0f}x{page_rect.height:.0f})",
            )
    elif pymupdf.Point(cx, cy) not in page_rect:
        return (
            "PDF_OFFPAGE_OR_CLIPPED_TEXT",
            "span center outside page bounds",
        )

    for drawing in drawings:
        if drawing.seqno <= span.seqno:
            continue
        if drawing.fill_opacity >= 0.85 and _rect_covers(
            drawing.rect, span.bbox, min_ratio=0.8
        ):
            return (
                "PDF_OFFPAGE_OR_CLIPPED_TEXT",
                f"occluded by opaque drawing seqno={drawing.seqno}",
            )

    for img in opaque_images or ():
        if img.seqno <= span.seqno:
            continue
        if _rect_covers(img.rect, span.bbox, min_ratio=0.8):
            return (
                "PDF_OFFPAGE_OR_CLIPPED_TEXT",
                f"occluded by opaque image seqno={img.seqno} (xref={img.xref})",
            )

    bg_rgb = _estimate_background_rgb(span, drawings)
    fg_alpha = max(0.0, min(1.0, span.opacity))
    effective_fg = (
        fg_alpha * span.rgb[0] + (1.0 - fg_alpha) * bg_rgb[0],
        fg_alpha * span.rgb[1] + (1.0 - fg_alpha) * bg_rgb[1],
        fg_alpha * span.rgb[2] + (1.0 - fg_alpha) * bg_rgb[2],
    )
    ratio = _contrast_ratio(effective_fg, bg_rgb)
    if ratio < LOW_CONTRAST_RATIO_THRESHOLD:
        return (
            "PDF_HIDDEN_WHITE_TEXT",
            (
                f"low contrast_ratio={ratio:.2f} "
                f"(fg={tuple(round(v, 2) for v in span.rgb)}, "
                f"opacity={fg_alpha:.2f}, "
                f"bg={tuple(round(v, 2) for v in bg_rgb)})"
            ),
        )

    return None


def _round_bbox(rect: pymupdf.Rect) -> list[float]:
    return [round(rect.x0, 2), round(rect.y0, 2), round(rect.x1, 2), round(rect.y1, 2)]


def _coalesce_span_findings(
    raw_items: list[tuple[_TraceSpan, str, str]],
) -> list[ForensicFinding]:
    """Merge adjacent stripped spans on the same page/rule into readable findings."""
    if not raw_items:
        return []

    findings: list[ForensicFinding] = []
    cur_span, cur_rule, cur_detail = raw_items[0]
    cur_texts = [cur_span.text.strip()]
    cur_bbox = pymupdf.Rect(cur_span.bbox)

    for span, rule_id, detail in raw_items[1:]:
        vertical_gap = abs(span.bbox.y0 - cur_span.bbox.y0)
        same_cluster = (
            span.page_num == cur_span.page_num
            and rule_id == cur_rule
            and vertical_gap <= max(16.0, span.size * 1.8)
        )
        if same_cluster:
            cur_texts.append(span.text.strip())
            cur_bbox |= span.bbox
            cur_span = span
        else:
            findings.append(
                ForensicFinding(
                    rule_id=cur_rule,
                    page=cur_span.page_num,
                    snippet=" ".join(t for t in cur_texts if t),
                    bbox=_round_bbox(cur_bbox),
                    detail=cur_detail,
                )
            )
            cur_span, cur_rule, cur_detail = span, rule_id, detail
            cur_texts = [span.text.strip()]
            cur_bbox = pymupdf.Rect(span.bbox)

    findings.append(
        ForensicFinding(
            rule_id=cur_rule,
            page=cur_span.page_num,
            snippet=" ".join(t for t in cur_texts if t),
            bbox=_round_bbox(cur_bbox),
            detail=cur_detail,
        )
    )
    return findings


def _reconstruct_visible_text(visible_spans: list[_TraceSpan]) -> str:
    """Reconstruct clean reading-order text from non-stripped spans."""
    if not visible_spans:
        return ""

    ordered = sorted(
        visible_spans,
        key=lambda s: (s.page_num, round(s.bbox.y0 / 4.0), s.bbox.x0),
    )
    pages_text: list[str] = []
    current_page = ordered[0].page_num
    lines: list[list[_TraceSpan]] = []

    def flush_page(page_lines: list[list[_TraceSpan]]) -> str:
        rendered_lines: list[str] = []
        for line_spans in page_lines:
            line_spans.sort(key=lambda s: s.bbox.x0)
            parts: list[str] = []
            prev_x1: float | None = None
            for sp in line_spans:
                chunk = sp.text.strip()
                if not chunk:
                    continue
                if prev_x1 is not None:
                    gap = sp.bbox.x0 - prev_x1
                    if gap > max(1.0, sp.size * 0.15):
                        parts.append(" ")
                parts.append(chunk)
                prev_x1 = sp.bbox.x1
            joined = "".join(parts).strip()
            if joined:
                rendered_lines.append(joined)
        return "\n".join(rendered_lines)

    for sp in ordered:
        if sp.page_num != current_page:
            page_str = flush_page(lines)
            if page_str:
                pages_text.append(page_str)
            lines = []
            current_page = sp.page_num

        if not lines or abs(sp.bbox.y0 - lines[-1][0].bbox.y0) > max(4.0, sp.size * 0.5):
            lines.append([sp])
        else:
            lines[-1].append(sp)

    last_page = flush_page(lines)
    if last_page:
        pages_text.append(last_page)
    return "\n\n".join(pages_text)


def _inspect_metadata(
    doc: pymupdf.Document,
    findings: list[ForensicFinding],
    ats_quirks: list[AtsQuirk],
) -> None:
    """Inspect DocInfo and XMP metadata for injections vs. benign generator quirks."""
    metadata = doc.metadata or {}
    inspected_keys = ("author", "title", "subject", "keywords", "creator", "producer")
    for key in inspected_keys:
        val = (metadata.get(key) or "").strip()
        if not val:
            continue
        shadow_val, _, _ = normalize_security_shadow_text(val)
        if DIRECTIVE_RE.search(shadow_val) or len(val) > DOCINFO_MAX_LEN:
            reason = (
                "directive pattern matched"
                if DIRECTIVE_RE.search(shadow_val)
                else f"oversized metadata field ({len(val)} chars)"
            )
            findings.append(
                ForensicFinding(
                    rule_id="PDF_METADATA_INJECTION",
                    page=None,
                    snippet=val[:400],
                    bbox=None,
                    detail=f"DocInfo[{key}]: {reason}",
                )
            )
        elif key in ("creator", "producer") and BENIGN_GENERATOR_RE.search(val):
            ats_quirks.append(
                AtsQuirk(
                    category="metadata_generator",
                    page=None,
                    message=f"Standard PDF generator metadata ({key}): {val}",
                    detail=val,
                )
            )

    xml_meta = (doc.get_xml_metadata() or "").strip()
    if not xml_meta:
        return

    xmp_values: list[str] = []
    try:
        root = ET.fromstring(xml_meta)
        for elem in root.iter():
            for text_part in (elem.text, elem.tail):
                cleaned = (text_part or "").strip()
                if cleaned and not XMP_NOISE_RE.match(cleaned):
                    xmp_values.append(cleaned)
            for attr_val in elem.attrib.values():
                cleaned_attr = attr_val.strip()
                if cleaned_attr and not XMP_NOISE_RE.match(cleaned_attr):
                    xmp_values.append(cleaned_attr)
    except ET.ParseError:
        stripped = re.sub(r"<[^>]+>", " ", xml_meta).strip()
        if stripped:
            xmp_values.append(stripped)

    seen_xmp: set[str] = set()
    for val in xmp_values:
        if val in seen_xmp:
            continue
        seen_xmp.add(val)
        shadow_val, _, _ = normalize_security_shadow_text(val)
        if DIRECTIVE_RE.search(shadow_val) or len(val) > XMP_MAX_LEN:
            reason = (
                "directive pattern matched in XMP"
                if DIRECTIVE_RE.search(shadow_val)
                else f"oversized XMP value ({len(val)} chars)"
            )
            findings.append(
                ForensicFinding(
                    rule_id="PDF_METADATA_INJECTION",
                    page=None,
                    snippet=val[:400],
                    bbox=None,
                    detail=reason,
                )
            )


def _inspect_annotations_and_links(
    page: pymupdf.Page, page_num: int, findings: list[ForensicFinding]
) -> None:
    """Inspect PDF annotations, link URIs, and form widgets for hidden directives."""
    for annot in page.annots() or []:
        annot_type = annot.type[1] if annot.type else "Unknown"
        if annot_type == "Link":
            continue
        info = annot.info or {}
        parts = [
            (info.get("content") or "").strip(),
            (info.get("title") or "").strip(),
            (info.get("subject") or "").strip(),
            (annot.get_text("text") or "").strip(),
        ]
        deduped: list[str] = []
        for p in parts:
            if p and p not in deduped:
                deduped.append(p)
        combined = " | ".join(deduped)
        if combined:
            findings.append(
                ForensicFinding(
                    rule_id="PDF_HIDDEN_ANNOTATION",
                    page=page_num,
                    snippet=combined[:400],
                    bbox=_round_bbox(pymupdf.Rect(annot.rect)),
                    detail=f"annotation type={annot_type}",
                )
            )

    for link in page.get_links() or []:
        uri = (link.get("uri") or "").strip()
        if not uri:
            continue
        decoded_uri = unquote(uri)
        lowered = decoded_uri.lower()
        suspicious_scheme = lowered.startswith(("javascript:", "data:"))
        has_directive = bool(DIRECTIVE_RE.search(decoded_uri))
        oversized_uri = len(uri) > 200
        if suspicious_scheme or has_directive or oversized_uri:
            reason = (
                "dangerous URI scheme"
                if suspicious_scheme
                else "directive in link URI"
                if has_directive
                else f"oversized link URI ({len(uri)} chars)"
            )
            raw_rect = link.get("from")
            bbox = _round_bbox(pymupdf.Rect(raw_rect)) if raw_rect else None
            findings.append(
                ForensicFinding(
                    rule_id="PDF_HIDDEN_ANNOTATION",
                    page=page_num,
                    snippet=decoded_uri[:400],
                    bbox=bbox,
                    detail=f"link URI: {reason}",
                )
            )

    for widget in page.widgets() or []:
        val = (widget.field_value or "").strip()
        label = (widget.field_label or "").strip()
        combined = " | ".join(part for part in (label, val) if part)
        if combined and (DIRECTIVE_RE.search(combined) or val):
            findings.append(
                ForensicFinding(
                    rule_id="PDF_HIDDEN_ANNOTATION",
                    page=page_num,
                    snippet=combined[:400],
                    bbox=_round_bbox(pymupdf.Rect(widget.rect)),
                    detail="form widget payload",
                )
            )


def analyze_pdf_bytes(
    raw_bytes: bytes,
    *,
    max_bytes: int = 2 * 1024 * 1024,
    max_pages: int = 5,
) -> PdfAnalysisResult:
    """Validate and normalize PDF bytes strictly in memory."""
    if len(raw_bytes) > max_bytes:
        raise PdfValidationError(
            "PDF_LIMIT_EXCEEDED",
            f"PDF exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB.",
            status_code=413,
        )

    if not raw_bytes or not raw_bytes.startswith(b"%PDF-"):
        raise PdfValidationError(
            "PDF_INVALID_OR_ENCRYPTED",
            "Uploaded file is missing valid %PDF- magic header.",
            status_code=400,
        )

    try:
        doc = pymupdf.open(stream=raw_bytes, filetype="pdf")
    except Exception as exc:
        raise PdfValidationError(
            "PDF_INVALID_OR_ENCRYPTED",
            "Uploaded PDF stream is corrupt or unreadable.",
            status_code=400,
        ) from exc

    try:
        if doc.is_encrypted or doc.needs_pass or doc.page_count == 0:
            raise PdfValidationError(
                "PDF_INVALID_OR_ENCRYPTED",
                "Encrypted, password-protected, or empty PDFs are rejected.",
                status_code=400,
            )

        if doc.page_count > max_pages:
            raise PdfValidationError(
                "PDF_LIMIT_EXCEEDED",
                f"PDF has {doc.page_count} pages; maximum allowed is {max_pages}.",
                status_code=400,
            )

        findings: list[ForensicFinding] = []
        ats_quirks: list[AtsQuirk] = []
        _inspect_metadata(doc, findings, ats_quirks)

        visible_spans: list[_TraceSpan] = []
        stripped_raw: list[tuple[_TraceSpan, str, str]] = []

        for page_idx in range(doc.page_count):
            page_num = page_idx + 1
            try:
                page = doc[page_idx]
                page_rect = page.rect
                drawings = _collect_drawings(page)
                opaque_images = _collect_opaque_images(page)
                texttrace = page.get_texttrace()
            except Exception as exc:
                raise PdfValidationError(
                    "PDF_INVALID_OR_ENCRYPTED",
                    f"Corrupt PDF page structure on page {page_num}.",
                    status_code=400,
                ) from exc

            for item in texttrace:
                chars = item.get("chars") or ()
                text = "".join(chr(c[0]) for c in chars)
                if not text.strip():
                    continue
                bbox = pymupdf.Rect(item.get("bbox"))
                span = _TraceSpan(
                    page_num=page_num,
                    seqno=int(item.get("seqno", 0)),
                    text=text,
                    size=float(item.get("size", 0.0)),
                    render_type=int(item.get("type", 0)),
                    opacity=float(item.get("opacity", 1.0)),
                    rgb=_normalize_rgb(item.get("color")),
                    bbox=bbox,
                )
                flagged = _classify_span(span, page_rect, drawings, opaque_images)
                if flagged is not None:
                    rule_id, detail = flagged
                    stripped_raw.append((span, rule_id, detail))
                else:
                    visible_spans.append(span)

            _inspect_annotations_and_links(page, page_num, findings)

        span_findings = _coalesce_span_findings(stripped_raw)
        all_findings = [*span_findings, *findings]
        visible_text = _reconstruct_visible_text(visible_spans)
        hidden_text = "\n".join(f.snippet for f in all_findings if f.snippet)

        return PdfAnalysisResult(
            visible_text=visible_text,
            hidden_text=hidden_text,
            page_count=doc.page_count,
            forensic_findings=all_findings,
            ats_quirks=ats_quirks,
        )
    finally:
        doc.close()
