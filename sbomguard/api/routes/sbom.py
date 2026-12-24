"""
SBOMGuard — SBOM Generation API Routes
Endpoints for generating, retrieving, listing, comparing, and deleting SBOMs.
"""

from fastapi import APIRouter, File, Form, HTTPException, UploadFile, Request
from typing import Optional
from urllib.parse import urlparse
import os
import subprocess
import ssl
import webbrowser
import httpx

from sbomguard.core.generator import SBOMGenerator
from sbomguard.core.sbom_manager import SBOMManager

router = APIRouter(prefix="/api/v1/sbom", tags=["SBOM"])

generator = SBOMGenerator()
manager = SBOMManager()


@router.post("/generate")
async def generate_sbom(
    file: UploadFile = File(...),
    format: str = Form("cyclonedx"),
    project_name: Optional[str] = Form(None),
):
    """
    Generate an SBOM from an uploaded manifest file.

    Accepts: requirements.txt (.txt), package.json (.json), pom.xml (.xml), go.mod, Gemfile.lock
    Formats: cyclonedx, spdx, swid
    """
    try:
        content = await file.read()
        content_str = content.decode("utf-8")

        result = generator.generate(
            content=content_str,
            filename=file.filename or "unknown",
            output_format=format,
            project_name=project_name,
        )

        return {
            "status": "success",
            "message": f"SBOM generated with {result['component_count']} components",
            "data": result,
        }

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"SBOM generation failed: {str(e)}")


@router.get("/list")
async def list_sboms():
    """List all generated SBOMs."""
    sboms = manager.list_all()
    return {"status": "success", "count": len(sboms), "data": sboms}


@router.get("/{sbom_id}")
async def get_sbom(sbom_id: str):
    """Retrieve a specific SBOM by its ID."""
    sbom = manager.get(sbom_id)
    if not sbom:
        raise HTTPException(status_code=404, detail=f"SBOM not found: {sbom_id}")
    return {"status": "success", "data": sbom}


@router.get("/download/{sbom_id}")
async def download_sbom(sbom_id: str, as_xml: bool = False):
    """Download the raw SBOM document as JSON or ISO/IEC 19770-2 SWID XML."""
    sbom = manager.get(sbom_id)
    if not sbom:
        raise HTTPException(status_code=404, detail=f"SBOM not found: {sbom_id}")
    if as_xml and sbom.get("format", "").lower() == "swid":
        from fastapi.responses import Response
        from sbomguard.core.formats.swid import generate_swid_xml

        xml_body = generate_swid_xml(sbom)
        filename = f"{sbom.get('name', 'sbom')}-{sbom_id[:8]}-swid.xml"
        return Response(
            content=xml_body,
            media_type="application/swid+xml",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )
    from fastapi.responses import JSONResponse
    doc = sbom.get("document", sbom)
    filename = f"{sbom.get('name', 'sbom')}-{sbom_id[:8]}.json"
    return JSONResponse(
        content=doc,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.delete("/{sbom_id}")
async def delete_sbom(sbom_id: str):
    """Delete an SBOM."""
    deleted = manager.delete(sbom_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"SBOM not found: {sbom_id}")
    return {"status": "success", "message": f"SBOM {sbom_id} deleted"}


from fastapi import Request

@router.post("/compare")
async def compare_sboms(
    request: Request,
    sbom_a_id: Optional[str] = None,
    sbom_b_id: Optional[str] = None,
):
    """Compare two SBOMs and return version drift analysis."""
    a_id = sbom_a_id
    b_id = sbom_b_id

    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        try:
            body = await request.json()
            if isinstance(body, dict):
                a_id = body.get("sbom_a_id") or a_id
                b_id = body.get("sbom_b_id") or b_id
        except Exception:
            pass
    elif "form" in content_type:
        try:
            form = await request.form()
            a_id = form.get("sbom_a_id") or a_id
            b_id = form.get("sbom_b_id") or b_id
        except Exception:
            pass

    if not a_id or not b_id:
        raise HTTPException(status_code=400, detail="Both sbom_a_id and sbom_b_id are required.")

    try:
        diff = manager.compare(a_id, b_id)
        return {"status": "success", "data": diff}
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/validate/{sbom_id}")
async def validate_sbom(sbom_id: str):
    """Validate an SBOM for completeness."""
    sbom = manager.get(sbom_id)
    if not sbom:
        raise HTTPException(status_code=404, detail=f"SBOM not found: {sbom_id}")
    report = manager.validate(sbom)
    return {"status": "success", "data": report}


@router.post("/open-browser")
async def open_in_system_browser(request: Request):
    """
    Launch chosen browser (Google Chrome, Firefox, or Safari) on the host machine
    to search for dependency manifests online. Opens only the search URL in that browser.
    """
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    url = (body.get("url") or "https://www.google.com").strip()
    browser_choice = (body.get("browser") or "Google Chrome").strip().lower()

    bundle_map = {
        "safari": ("com.apple.Safari", "Safari"),
        "firefox": ("org.mozilla.firefox", "Firefox"),
        "chrome": ("com.google.Chrome", "Google Chrome"),
        "google chrome": ("com.google.Chrome", "Google Chrome"),
    }
    bundle_id, app_name = bundle_map.get(browser_choice, ("com.google.Chrome", "Google Chrome"))

    opened = False
    # 1. Prefer macOS bundle identifier to strictly open the requested browser
    try:
        subprocess.Popen(["open", "-b", bundle_id, url])
        opened = True
    except Exception:
        pass

    # 2. Fallback to open -a application name
    if not opened:
        try:
            subprocess.Popen(["open", "-a", app_name, url])
            opened = True
        except Exception:
            pass

    # 3. Fallback to generic webbrowser
    if not opened:
        try:
            import webbrowser
            webbrowser.open(url)
            opened = True
        except Exception:
            pass

    return {
        "status": "success",
        "message": f"Browser launched: {app_name} for {url}",
        "url": url,
        "browser": app_name,
        "bundle_id": bundle_id,
        "opened": opened,
    }


def _build_manifest_candidate_urls(raw_url: str, target_filename: str) -> list[str]:
    """Resolve web repo, tree, blob, and raw URLs into raw manifest candidate URLs."""
    parsed = urlparse(raw_url)
    host = parsed.netloc.lower()
    path_parts = [p for p in parsed.path.strip("/").split("/") if p]
    clean_target = (target_filename or "requirements.txt").lstrip("/")

    candidates: list[str] = []

    if "github.com" in host:
        if "/blob/" in parsed.path:
            candidates.append(
                raw_url.replace("github.com", "raw.githubusercontent.com", 1).replace("/blob/", "/", 1)
            )
        elif "/tree/" in parsed.path and len(path_parts) >= 4:
            owner, repo = path_parts[0], path_parts[1]
            rest = "/".join(path_parts[3:])  # branch[/subdir...]
            candidates.append(f"https://raw.githubusercontent.com/{owner}/{repo}/{rest}/{clean_target}")
        elif len(path_parts) == 2:
            owner, repo = path_parts[0], path_parts[1].removesuffix(".git")
            candidates.extend([
                f"https://raw.githubusercontent.com/{owner}/{repo}/main/{clean_target}",
                f"https://raw.githubusercontent.com/{owner}/{repo}/master/{clean_target}",
            ])

    elif "gitlab.com" in host:
        if "/-/blob/" in parsed.path:
            candidates.append(raw_url.replace("/-/blob/", "/-/raw/", 1))
        elif len(path_parts) == 2:
            owner, repo = path_parts[0], path_parts[1].removesuffix(".git")
            candidates.extend([
                f"https://gitlab.com/{owner}/{repo}/-/raw/main/{clean_target}",
                f"https://gitlab.com/{owner}/{repo}/-/raw/master/{clean_target}",
            ])

    if raw_url not in candidates:
        candidates.append(raw_url)

    return candidates


def _looks_like_html(content_type: str, text: str) -> bool:
    ctype = (content_type or "").lower()
    if "text/html" in ctype or "application/xhtml" in ctype:
        return True
    head = text.lstrip()[:120].lower()
    return head.startswith("<!doctype html") or head.startswith("<html")


@router.post("/fetch-url")
async def fetch_manifest_from_url(request: Request):
    """
    Fetch a manifest file directly from the internet (GitHub repo/blob/raw, GitLab, package registries).
    Supports both direct file URLs and repository root URLs paired with a target manifest filename.
    """
    body = await request.json()
    url = (body.get("url") or "").strip()
    target_filename = (body.get("filename") or "requirements.txt").strip() or "requirements.txt"

    if not url:
        raise HTTPException(status_code=400, detail="URL is required.")

    # Allow shorthand GitHub owner/repo input
    if "://" not in url and "/" in url and "." not in url.split("/")[0]:
        url = f"https://github.com/{url.lstrip('/')}"

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(status_code=400, detail="Please enter a valid http:// or https:// URL.")

    try:
        import certifi
        ssl_verify: ssl.SSLContext | bool = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        ssl_verify = True

    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; SBOMGuard/2.0)",
        "Accept": "text/plain,application/json,application/xml,text/xml,*/*",
    }

    candidates = _build_manifest_candidate_urls(url, target_filename)
    last_error = "Manifest file could not be downloaded."

    try:
        # Prefer IPv4 transport to avoid macOS Python IPv6 stalls, with standard fallback
        timeout_cfg = httpx.Timeout(15.0, connect=8.0)
        async with httpx.AsyncClient(
            timeout=timeout_cfg,
            follow_redirects=True,
            verify=ssl_verify,
            transport=httpx.AsyncHTTPTransport(local_address="0.0.0.0"),
        ) as client:
            for candidate in candidates:
                try:
                    resp = await client.get(candidate, headers=headers)
                    if resp.status_code == 404:
                        last_error = f"404 Not Found at {candidate}"
                        continue
                    resp.raise_for_status()

                    content = resp.text
                    ctype = resp.headers.get("content-type", "")
                    if _looks_like_html(ctype, content) and not candidate.lower().endswith(".html"):
                        last_error = f"URL returned an HTML webpage instead of a manifest file ({candidate})"
                        continue

                    path_part = candidate.split("?")[0].rstrip("/")
                    filename = path_part.split("/")[-1] or target_filename
                    return {
                        "status": "success",
                        "data": {
                            "filename": filename,
                            "content": content,
                            "source_url": candidate,
                        },
                    }
                except httpx.HTTPStatusError as exc:
                    last_error = f"HTTP {exc.response.status_code} from {candidate}"
                except Exception as exc:
                    msg = str(exc).strip() or type(exc).__name__
                    last_error = f"{msg} ({candidate})"
    except Exception as outer_exc:
        last_error = str(outer_exc).strip() or repr(outer_exc)

    raise HTTPException(
        status_code=400,
        detail=f"Unable to fetch manifest from remote website: {last_error}",
    )

