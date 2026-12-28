import os

import httpx


NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CANDIDATE_NOTE = (
    "Keyword discovery only; verify affected product, version range "
    "and vendor package status."
)


class AdvisoryLookupError(Exception):
    """Safe, user-facing failure for NVD advisory candidate lookup."""


async def search_nvd_candidates(keyword="PHP", limit=20):
    params = {
        "keywordSearch": keyword,
        "resultsPerPage": max(1, min(limit, 100)),
    }
    headers = {"User-Agent": "PSAMT/0.1.0 security-research"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key

    try:
        async with httpx.AsyncClient(timeout=25, headers=headers) as client:
            response = await client.get(NVD_URL, params=params)
    except httpx.TimeoutException:
        raise AdvisoryLookupError(
            "NVD API request timed out."
        ) from None
    except httpx.HTTPStatusError as exc:
        status_code = (
            exc.response.status_code
            if exc.response is not None
            else "unknown"
        )
        raise AdvisoryLookupError(
            f"NVD request failed with HTTP status {status_code}."
        ) from None
    except (httpx.RequestError, OSError):
        raise AdvisoryLookupError(
            "Unable to reach the NVD API."
        ) from None

    if not 200 <= response.status_code < 300:
        raise AdvisoryLookupError(
            f"NVD request failed with HTTP status "
            f"{response.status_code}."
        )

    try:
        data = response.json()
    except (ValueError, TypeError):
        raise AdvisoryLookupError(
            "NVD API returned invalid JSON."
        ) from None

    if not isinstance(data, dict):
        raise AdvisoryLookupError(
            "NVD API returned an unexpected response format."
        )

    vulnerabilities = data.get("vulnerabilities")

    if not isinstance(vulnerabilities, list):
        raise AdvisoryLookupError(
            "NVD API returned an unexpected response format."
        )

    candidates = []

    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue

        cve = item.get("cve")
        if not isinstance(cve, dict):
            continue

        cve_id = cve.get("id")
        if not isinstance(cve_id, str) or not cve_id.strip():
            continue

        descriptions = cve.get("descriptions")
        if not isinstance(descriptions, list):
            descriptions = []

        description = next(
            (
                entry.get("value", "")
                for entry in descriptions
                if isinstance(entry, dict)
                and entry.get("lang") == "en"
                and isinstance(entry.get("value"), str)
            ),
            "",
        )
        published = cve.get("published")
        last_modified = cve.get("lastModified")

        candidates.append({
            "cve_id": cve_id,
            "published": (
                published if isinstance(published, str) else None
            ),
            "last_modified": (
                last_modified
                if isinstance(last_modified, str)
                else None
            ),
            "description": description[:1200],
            "source": "NVD",
            "match_status": "POTENTIAL_MATCH",
            "note": CANDIDATE_NOTE,
        })

    return {
        "source": "NVD",
        "keyword": keyword,
        "count": len(candidates),
        "candidates": candidates,
    }
