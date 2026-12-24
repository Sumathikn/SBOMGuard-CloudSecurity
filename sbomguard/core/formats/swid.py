"""
SBOMGuard — ISO/IEC 19770-2 SWID Format Handler
Generates ISO/IEC 19770-2 (SWID Tag) JSON and XML documents from SBOM objects.
"""

from datetime import datetime, timezone
from typing import Any
from xml.etree.ElementTree import Element, SubElement, tostring
from xml.dom import minidom

from sbomguard.models import SBOM, Component


SWID_XML_NAMESPACE = "http://standards.iso.org/iso/19770/-2/2015/schema.xsd"


def generate_swid(sbom: SBOM) -> dict[str, Any]:
    """
    Generate an ISO/IEC 19770-2:2015 compliant SWID tag corpus JSON document
    representing the project and its dependency components.
    Spec: https://csrc.nist.gov/publications/detail/nistir/8060/final
    """
    timestamp = sbom.created_at or datetime.now(timezone.utc).isoformat()
    root_tag_id = f"sbomguard:{sbom.id}"

    component_tags = [
        _component_to_swid_tag(comp, idx, root_tag_id, timestamp)
        for idx, comp in enumerate(sbom.components)
    ]

    links = [
        {
            "rel": "requires",
            "href": f"swid:{tag['tagId']}",
            "artifact": tag["name"],
            "use": "required" if sbom.components[idx].is_direct else "optional",
        }
        for idx, tag in enumerate(component_tags)
    ]

    return {
        "swidStandard": "ISO/IEC 19770-2:2015",
        "schema": SWID_XML_NAMESPACE,
        "tagId": root_tag_id,
        "name": sbom.name or "Unknown Project",
        "version": sbom.version or "1.0.0",
        "versionScheme": "semver",
        "tagVersion": 0,
        "corpus": True,
        "patch": False,
        "supplemental": False,
        "media": "application/swid+json",
        "metadata": {
            "timestamp": timestamp,
            "sourceFile": sbom.source_file,
            "manifestType": sbom.manifest_type.value if sbom.manifest_type else None,
            "qualityScore": sbom.quality_score,
        },
        "entity": [
            {
                "name": sbom.tool_name,
                "regid": "sbomguard.io",
                "role": ["tagCreator", "softwareCreator"],
            }
        ],
        "links": links,
        "payload": {
            "directory": [
                {
                    "name": sbom.source_file or "manifest",
                    "componentCount": len(component_tags),
                }
            ]
        },
        "softwareIdentities": component_tags,
    }


def _component_to_swid_tag(
    comp: Component,
    index: int,
    parent_tag_id: str,
    timestamp: str,
) -> dict[str, Any]:
    """Convert a Component model into an ISO/IEC 19770-2 primary SWID tag dict."""
    safe_name = comp.name.replace(" ", "-")
    tag_id = comp.purl or f"sbomguard:component:{index}:{safe_name}@{comp.version}"

    meta: dict[str, Any] = {
        "edition": comp.ecosystem or "unknown",
        "colloquialVersion": comp.version,
        "productFamily": comp.type.value if comp.type else "library",
        "dependencyScope": "direct" if comp.is_direct else "transitive",
        "dependencyDepth": comp.depth,
    }
    if comp.description:
        meta["summary"] = comp.description
    if comp.license:
        meta["license"] = comp.license
    if comp.purl:
        meta["persistentId"] = comp.purl

    tag: dict[str, Any] = {
        "tagId": tag_id,
        "name": comp.name,
        "version": comp.version,
        "versionScheme": "semver",
        "tagVersion": 0,
        "corpus": False,
        "patch": False,
        "supplemental": False,
        "purl": comp.purl,
        "ecosystem": comp.ecosystem,
        "is_direct": comp.is_direct,
        "depth": comp.depth,
        "entity": [
            {
                "name": comp.supplier or comp.ecosystem or "Upstream Maintainer",
                "regid": f"pkg.{comp.ecosystem or 'generic'}",
                "role": ["softwareCreator"],
            },
            {
                "name": "SBOMGuard",
                "regid": "sbomguard.io",
                "role": ["tagCreator"],
            },
        ],
        "meta": meta,
        "links": [
            {
                "rel": "parent",
                "href": f"swid:{parent_tag_id}",
                "timestamp": timestamp,
            }
        ],
    }

    if comp.hashes:
        tag["payload"] = {
            "file": [
                {
                    "name": f"{comp.name}-{comp.version}",
                    **{f"hash-{alg.lower()}": val for alg, val in comp.hashes.items()},
                }
            ]
        }

    return tag


def generate_swid_xml(sbom_dict: dict[str, Any]) -> str:
    """
    Serialize an SBOM or generated SWID dict into an ISO/IEC 19770-2:2015 XML document.
    """
    doc = sbom_dict.get("document") or sbom_dict
    tag_id = str(doc.get("tagId") or f"sbomguard:{sbom_dict.get('id', 'unknown')}")
    name = str(doc.get("name") or sbom_dict.get("name") or "Unknown Project")
    version = str(doc.get("version") or sbom_dict.get("version") or "1.0.0")

    root = Element(
        "SoftwareIdentity",
        {
            "xmlns": SWID_XML_NAMESPACE,
            "name": name,
            "tagId": tag_id,
            "tagVersion": str(doc.get("tagVersion", 0)),
            "version": version,
            "versionScheme": str(doc.get("versionScheme", "semver")),
            "corpus": "true",
        },
    )

    entities = doc.get("entity") or [
        {"name": "SBOMGuard", "regid": "sbomguard.io", "role": ["tagCreator", "softwareCreator"]}
    ]
    for ent in entities:
        roles = ent.get("role") or ["tagCreator"]
        SubElement(
            root,
            "Entity",
            {
                "name": str(ent.get("name", "SBOMGuard")),
                "regid": str(ent.get("regid", "sbomguard.io")),
                "role": " ".join(roles),
            },
        )

    identities = doc.get("softwareIdentities") or sbom_dict.get("components") or []
    payload = SubElement(root, "Payload")
    for idx, item in enumerate(identities):
        comp_name = str(item.get("name", f"component-{idx}"))
        comp_ver = str(item.get("version", "unknown"))
        comp_tag = str(item.get("tagId") or item.get("purl") or f"{comp_name}@{comp_ver}")
        SubElement(
            root,
            "Link",
            {
                "rel": "requires",
                "href": f"swid:{comp_tag}",
            },
        )
        res_attrs = {
            "type": "package",
            "name": comp_name,
            "version": comp_ver,
        }
        if item.get("purl"):
            res_attrs["purl"] = str(item["purl"])
        if item.get("ecosystem"):
            res_attrs["ecosystem"] = str(item["ecosystem"])
        SubElement(payload, "Resource", res_attrs)

    rough_xml = tostring(root, encoding="utf-8")
    parsed_xml = minidom.parseString(rough_xml)
    return parsed_xml.toprettyxml(indent="  ", encoding="utf-8").decode("utf-8")
