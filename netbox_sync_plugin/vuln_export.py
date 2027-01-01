"""Streamed, permission-scoped CSV, JSON, Asset Summary CSV, and XLSX vulnerability exports."""
from collections import defaultdict
import csv
import io
import json
import re
import tempfile

from django.db.models import Case, IntegerField, Q, Value, When
from django.http import HttpResponse, StreamingHttpResponse
from django.utils import timezone

from .vuln_access import visible_findings

EXPORT_FORMATS = ("csv", "summary_csv", "json", "xlsx")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SEV_RANK = {"critical": 1, "high": 2, "medium": 3, "low": 4, "unknown": 5}

FINDING_HEADERS = (
    "Asset",
    "Kind",
    "Site",
    "Role",
    "Vendor",
    "Model",
    "Detected Version",
    "CVE ID",
    "Severity",
    "CVSS",
    "CISA KEV",
    "KEV Due Date",
    "Confidence",
    "Status",
    "Source",
    "Remediation",
    "Reference URL",
    "First Seen",
    "Last Seen",
    "Triage Note",
)
FINDING_COL_WIDTHS = (24, 14, 16, 16, 14, 22, 18, 18, 11, 8, 10, 13, 15, 13, 20, 42, 42, 20, 20, 32)

SUMMARY_HEADERS = (
    "Asset",
    "Kind",
    "Site",
    "Role",
    "Vendor",
    "Model",
    "Detected Version",
    "Total Findings",
    "Critical",
    "High",
    "Medium",
    "Low",
    "KEV Count",
    "Top CVEs",
)
SUMMARY_COL_WIDTHS = (24, 14, 16, 16, 14, 22, 18, 14, 10, 10, 10, 10, 11, 48)


def safe_csv_value(value):
    """Neutralize spreadsheet formula injection while preserving numbers and blanks."""
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return value
    text = str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


def _safe_slug(raw, fallback="all"):
    slug = re.sub(r"[^a-z0-9_-]+", "-", str(raw or "").strip().lower()).strip("-")
    return slug[:32] or fallback


def parse_export_filters(params):
    """Normalize supported GET filter parameters for vulnerability exports."""
    sev = str(params.get("severity") or "").strip().lower()
    if sev not in ("critical", "high", "medium", "low"):
        sev = ""
    status = str(params.get("status") or "open").strip().lower()
    if status not in ("open", "acknowledged", "mitigated", "false_positive", "all"):
        status = "open"
    vendor = str(params.get("vendor") or "").strip().lower()
    object_kind = str(params.get("object_kind") or "").strip().lower()
    if object_kind not in ("device", "vm"):
        object_kind = ""
    kev_only = str(params.get("kev") or "").strip() == "1"
    query = str(params.get("q") or "").strip()
    return {
        "severity": sev,
        "status": status,
        "vendor": vendor,
        "object_kind": object_kind,
        "kev": kev_only,
        "q": query,
    }


def _severity_order_expr():
    return Case(
        When(advisory__is_kev=True, then=Value(0)),
        When(advisory__severity="critical", then=Value(1)),
        When(advisory__severity="high", then=Value(2)),
        When(advisory__severity="medium", then=Value(3)),
        When(advisory__severity="low", then=Value(4)),
        default=Value(5),
        output_field=IntegerField(),
    )


_KIND_LABELS = {"device": "Device", "vm": "Virtual machine"}


def filtered_findings_queryset(user, filters):
    """Return permission-scoped DeviceVulnerability queryset matching export filters."""
    qs = (
        visible_findings(user)
        .select_related("advisory", "source")
        .defer("advisory__summary", "advisory__affected_ranges")
    )
    if filters["object_kind"]:
        qs = qs.filter(object_kind=filters["object_kind"])
    if filters["status"] and filters["status"] != "all":
        qs = qs.filter(status=filters["status"])
    if filters["severity"]:
        qs = qs.filter(advisory__severity=filters["severity"])
    if filters["vendor"]:
        qs = qs.filter(vendor__iexact=filters["vendor"])
    if filters["kev"]:
        qs = qs.filter(advisory__is_kev=True)
    if filters["q"]:
        q = filters["q"]
        qs = qs.filter(
            Q(device_name__icontains=q)
            | Q(advisory__cve_id__icontains=q)
            | Q(advisory__summary__icontains=q)
            | Q(vendor__icontains=q)
            | Q(model_name__icontains=q)
            | Q(site_name__icontains=q)
            | Q(detected_version__icontains=q)
        )
    return qs.annotate(_sev_rank=_severity_order_expr()).order_by(
        "_sev_rank", "-advisory__cvss_score", "device_name", "advisory__cve_id"
    )


def _export_filename(prefix, filters, ext):
    parts = [prefix]
    if filters["object_kind"]:
        parts.append(_safe_slug(filters["object_kind"]))
    if filters["vendor"]:
        parts.append(_safe_slug(filters["vendor"]))
    if filters["kev"]:
        parts.append("kev")
    if filters["severity"]:
        parts.append(_safe_slug(filters["severity"]))
    parts.append(timezone.now().strftime("%Y%m%d"))
    return f"{'-'.join(parts)}.{ext}"


def _finding_tuple(item):
    adv = item.advisory
    cvss = float(adv.cvss_score) if adv.cvss_score is not None else ""
    return (
        item.device_name,
        item.get_object_kind_display(),
        item.site_name,
        item.role_name,
        item.vendor,
        item.model_name,
        item.detected_version,
        adv.cve_id,
        adv.severity,
        cvss,
        "Yes" if adv.is_kev else "No",
        adv.kev_due_date.isoformat() if adv.kev_due_date else "",
        item.match_confidence,
        item.status,
        item.source.name if item.source else adv.source_provider,
        adv.remediation,
        adv.reference_url,
        item.first_seen_at.isoformat() if item.first_seen_at else "",
        item.last_seen_at.isoformat() if item.last_seen_at else "",
        item.triage_note,
    )


def _finding_dict(item):
    adv = item.advisory
    return {
        "uuid": str(item.uuid),
        "device_name": item.device_name,
        "object_kind": item.object_kind,
        "netbox_object_id": item.netbox_object_id,
        "site_name": item.site_name,
        "role_name": item.role_name,
        "vendor": item.vendor,
        "model_name": item.model_name,
        "detected_version": item.detected_version,
        "cve_id": adv.cve_id,
        "severity": adv.severity,
        "cvss_score": float(adv.cvss_score) if adv.cvss_score is not None else None,
        "is_kev": bool(adv.is_kev),
        "kev_due_date": adv.kev_due_date.isoformat() if adv.kev_due_date else None,
        "match_confidence": item.match_confidence,
        "status": item.status,
        "source": item.source.name if item.source else adv.source_provider,
        "remediation": adv.remediation,
        "reference_url": adv.reference_url,
        "first_seen_at": item.first_seen_at.isoformat() if item.first_seen_at else None,
        "last_seen_at": item.last_seen_at.isoformat() if item.last_seen_at else None,
        "triage_note": item.triage_note,
    }


def _build_asset_summary(qs):
    """Aggregate per-asset counts and top 10 CVEs in a single lightweight values_list pass."""
    assets = {}
    totals = defaultdict(int)
    top_limit = 10
    rows_qs = qs.values_list(
        "object_kind",
        "netbox_object_id",
        "device_name",
        "site_name",
        "role_name",
        "vendor",
        "model_name",
        "detected_version",
        "advisory__cve_id",
        "advisory__severity",
        "advisory__cvss_score",
        "advisory__is_kev",
    )
    for (
        object_kind,
        obj_id,
        device_name,
        site_name,
        role_name,
        vendor,
        model_name,
        detected_version,
        cve_id,
        severity,
        cvss_score,
        is_kev,
    ) in rows_qs.iterator(chunk_size=2000):
        key = (object_kind, obj_id)
        row = assets.get(key)
        if row is None:
            row = {
                "device_name": device_name,
                "kind_label": _KIND_LABELS.get(object_kind, object_kind),
                "site_name": site_name,
                "role_name": role_name,
                "vendor": vendor,
                "model_name": model_name,
                "detected_version": detected_version,
                "total": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "kev": 0,
                "top_cves": [],
            }
            assets[key] = row
        row["total"] += 1
        totals["total"] += 1
        sev = (severity or "unknown").lower()
        if sev in ("critical", "high", "medium", "low"):
            row[sev] += 1
            totals[sev] += 1
        if is_kev:
            row["kev"] += 1
            totals["kev"] += 1
        if len(row["top_cves"]) < top_limit:
            cvss = float(cvss_score) if cvss_score is not None else -1.0
            rank = (0 if is_kev else 1, _SEV_RANK.get(sev, 5), -cvss, cve_id)
            row["top_cves"].append((rank, cve_id))

    ordered = sorted(
        assets.values(),
        key=lambda r: (-r["kev"], -r["critical"], -r["high"], -r["total"], r["device_name"].lower()),
    )
    summary_rows = []
    for r in ordered:
        top = [cve for _, cve in sorted(r["top_cves"], key=lambda x: x[0])]
        summary_rows.append((
            r["device_name"],
            r["kind_label"],
            r["site_name"],
            r["role_name"],
            r["vendor"],
            r["model_name"],
            r["detected_version"],
            r["total"],
            r["critical"],
            r["high"],
            r["medium"],
            r["low"],
            r["kev"],
            ", ".join(top),
        ))
    totals["assets"] = len(summary_rows)
    return summary_rows, dict(totals)


def _apply_download_headers(response, filename):
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "no-store"
    return response


def _csv_row_bytes(values):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([safe_csv_value(v) for v in values])
    return buf.getvalue().encode("utf-8")


def stream_findings_csv(qs, filters):
    """Stream filtered findings as UTF-8 BOM CSV."""
    def gen():
        yield "\ufeff".encode("utf-8")
        yield _csv_row_bytes(FINDING_HEADERS)
        for item in qs.iterator(chunk_size=1000):
            yield _csv_row_bytes(_finding_tuple(item))

    resp = StreamingHttpResponse(gen(), content_type="text/csv; charset=utf-8")
    return _apply_download_headers(resp, _export_filename("netbox-vulnerabilities", filters, "csv"))


def stream_asset_summary_csv(qs, filters):
    """Export per-asset vulnerability summary as UTF-8 BOM CSV."""
    rows, _ = _build_asset_summary(qs)

    def gen():
        yield "\ufeff".encode("utf-8")
        yield _csv_row_bytes(SUMMARY_HEADERS)
        for row in rows:
            yield _csv_row_bytes(row)

    resp = StreamingHttpResponse(gen(), content_type="text/csv; charset=utf-8")
    return _apply_download_headers(resp, _export_filename("netbox-vulnerability-summary", filters, "csv"))


def stream_findings_json(qs, filters):
    """Stream filtered findings as a JSON object without the 250-row API cap."""
    generated = timezone.now().isoformat()

    def gen():
        prefix = json.dumps({
            "generated_at": generated,
            "filters": filters,
        })[:-1]
        yield (prefix + ', "results": [').encode("utf-8")
        first = True
        count = 0
        for item in qs.iterator(chunk_size=1000):
            if not first:
                yield b","
            first = False
            count += 1
            yield json.dumps(_finding_dict(item)).encode("utf-8")
        yield f'], "count": {count}}}'.encode("utf-8")

    resp = StreamingHttpResponse(gen(), content_type="application/json; charset=utf-8")
    return _apply_download_headers(resp, _export_filename("netbox-vulnerabilities", filters, "json"))


def _excel_col_letter(idx):
    letters = []
    n = idx
    while n > 0:
        n, rem = divmod(n - 1, 26)
        letters.append(chr(65 + rem))
    return "".join(reversed(letters))


def _set_col_widths(ws, widths):
    for idx, width in enumerate(widths, start=1):
        ws.column_dimensions[_excel_col_letter(idx)].width = width


def _write_only_header(ws, values, bold_font, header_fill, WriteOnlyCell):
    cells = []
    for text in values:
        cell = WriteOnlyCell(ws, value=text)
        cell.font = bold_font
        cell.fill = header_fill
        cells.append(cell)
    ws.append(cells)


def build_xlsx_response(qs, filters):
    """Build a streamed 2-sheet XLSX workbook (Summary + Findings) via openpyxl write_only mode."""
    try:
        from openpyxl import Workbook
        from openpyxl.cell import WriteOnlyCell
        from openpyxl.styles import Font, PatternFill
    except ImportError:
        return HttpResponse(
            "XLSX export requires openpyxl on the server.",
            status=503,
            content_type="text/plain; charset=utf-8",
        )

    tmp = tempfile.NamedTemporaryFile(suffix=".xlsx", delete=False)
    tmp_path = tmp.name
    tmp.close()

    import os
    wb = Workbook(write_only=True)
    bold = Font(bold=True)
    header_fill = PatternFill(fill_type="solid", start_color="E2E8F0", end_color="E2E8F0")

    ws_sum = wb.create_sheet(title="Summary")
    ws_findings = wb.create_sheet(title="Findings")
    _set_col_widths(ws_sum, SUMMARY_COL_WIDTHS)
    _set_col_widths(ws_findings, FINDING_COL_WIDTHS)
    ws_findings.freeze_panes = "A2"

    _write_only_header(ws_findings, FINDING_HEADERS, bold, header_fill, WriteOnlyCell)

    assets = {}
    totals = defaultdict(int)
    top_limit = 10
    finding_count = 0

    values_qs = qs.values_list(
        "object_kind",
        "netbox_object_id",
        "device_name",
        "site_name",
        "role_name",
        "vendor",
        "model_name",
        "detected_version",
        "advisory__cve_id",
        "advisory__severity",
        "advisory__cvss_score",
        "advisory__is_kev",
        "advisory__kev_due_date",
        "match_confidence",
        "status",
        "source__name",
        "advisory__source_provider",
        "advisory__remediation",
        "advisory__reference_url",
        "first_seen_at",
        "last_seen_at",
        "triage_note",
    )

    for (
        object_kind,
        obj_id,
        device_name,
        site_name,
        role_name,
        vendor,
        model_name,
        detected_version,
        cve_id,
        severity,
        cvss_score,
        is_kev,
        kev_due_date,
        match_confidence,
        status,
        source_name,
        source_provider,
        remediation,
        reference_url,
        first_seen_at,
        last_seen_at,
        triage_note,
    ) in values_qs.iterator(chunk_size=2000):
        finding_count += 1
        kind_label = _KIND_LABELS.get(object_kind, object_kind)
        cvss = float(cvss_score) if cvss_score is not None else ""
        ws_findings.append([
            safe_csv_value(v)
            for v in (
                device_name,
                kind_label,
                site_name,
                role_name,
                vendor,
                model_name,
                detected_version,
                cve_id,
                severity,
                cvss,
                "Yes" if is_kev else "No",
                kev_due_date.isoformat() if kev_due_date else "",
                match_confidence,
                status,
                source_name or source_provider or "",
                remediation,
                reference_url,
                first_seen_at.isoformat() if first_seen_at else "",
                last_seen_at.isoformat() if last_seen_at else "",
                triage_note,
            )
        ])

        key = (object_kind, obj_id)
        arow = assets.get(key)
        if arow is None:
            arow = {
                "device_name": device_name,
                "kind_label": kind_label,
                "site_name": site_name,
                "role_name": role_name,
                "vendor": vendor,
                "model_name": model_name,
                "detected_version": detected_version,
                "total": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "kev": 0,
                "top_cves": [],
            }
            assets[key] = arow
        arow["total"] += 1
        totals["total"] += 1
        sev = (severity or "unknown").lower()
        if sev in ("critical", "high", "medium", "low"):
            arow[sev] += 1
            totals[sev] += 1
        if is_kev:
            arow["kev"] += 1
            totals["kev"] += 1
        if len(arow["top_cves"]) < top_limit:
            cvss_num = float(cvss_score) if cvss_score is not None else -1.0
            rank = (0 if is_kev else 1, _SEV_RANK.get(sev, 5), -cvss_num, cve_id)
            arow["top_cves"].append((rank, cve_id))

    active_filters = ", ".join(
        f"{k}={v}" for k, v in filters.items() if v not in ("", False)
    ) or "status=open"
    ws_sum.append([WriteOnlyCell(ws_sum, value="NetBox Vulnerability Report")])
    ws_sum.append(["Generated (UTC)", timezone.now().strftime("%Y-%m-%d %H:%M:%S")])
    ws_sum.append(["Filters", safe_csv_value(active_filters)])
    ws_sum.append(["Affected Assets", len(assets)])
    ws_sum.append(["Total Findings", totals.get("total", 0)])
    ws_sum.append(["Critical", totals.get("critical", 0)])
    ws_sum.append(["High", totals.get("high", 0)])
    ws_sum.append(["Medium", totals.get("medium", 0)])
    ws_sum.append(["Low", totals.get("low", 0)])
    ws_sum.append(["CISA KEV", totals.get("kev", 0)])
    ws_sum.append([])
    _write_only_header(ws_sum, SUMMARY_HEADERS, bold, header_fill, WriteOnlyCell)

    ordered_assets = sorted(
        assets.values(),
        key=lambda r: (-r["kev"], -r["critical"], -r["high"], -r["total"], r["device_name"].lower()),
    )
    for r in ordered_assets:
        top = [cve for _, cve in sorted(r["top_cves"], key=lambda x: x[0])]
        ws_sum.append([
            safe_csv_value(r["device_name"]),
            safe_csv_value(r["kind_label"]),
            safe_csv_value(r["site_name"]),
            safe_csv_value(r["role_name"]),
            safe_csv_value(r["vendor"]),
            safe_csv_value(r["model_name"]),
            safe_csv_value(r["detected_version"]),
            r["total"],
            r["critical"],
            r["high"],
            r["medium"],
            r["low"],
            r["kev"],
            safe_csv_value(", ".join(top)),
        ])

    try:
        wb.save(tmp_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

    def file_stream():
        try:
            with open(tmp_path, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    yield chunk
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    resp = StreamingHttpResponse(
        file_stream(),
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    return _apply_download_headers(resp, _export_filename("netbox-vulnerabilities", filters, "xlsx"))
