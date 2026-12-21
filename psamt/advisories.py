import os
import httpx

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

async def search_nvd_candidates(keyword="PHP", limit=20):
    params = {"keywordSearch": keyword, "resultsPerPage": max(1, min(limit, 100))}
    headers = {"User-Agent": "PSAMT/0.1.0 security-research"}
    if os.getenv("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    async with httpx.AsyncClient(timeout=25, headers=headers) as client:
        response = await client.get(NVD_URL, params=params)
        response.raise_for_status()
        data = response.json()
    candidates = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        descriptions = cve.get("descriptions", [])
        desc = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
        metrics = cve.get("metrics", {})
        candidates.append({
            "cve_id": cve.get("id"),
            "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "description": desc[:1200],
            "source": "NVD",
            "match_status": "POTENTIAL_MATCH",
            "note": "Keyword discovery only; verify affected product, version range and vendor package status."
        })
    return {"source": "NVD", "keyword": keyword, "count": len(candidates), "candidates": candidates}
