"""
Unit tests for ISO/IEC 19770-2 SWID format generation and XML serialization.
"""
import xml.etree.ElementTree as ET

from sbomguard.models import SBOM, Component, ComponentType, SBOMFormat
from sbomguard.core.formats.swid import generate_swid, generate_swid_xml
from sbomguard.core.generator import SBOMGenerator
from sbomguard.core.sbom_manager import SBOMManager


class TestSWIDGenerator:
    def test_generate_swid_document(self):
        comp1 = Component(
            name="fastapi",
            version="0.111.0",
            purl="pkg:pypi/fastapi@0.111.0",
            ecosystem="pypi",
            type=ComponentType.FRAMEWORK,
            license="MIT",
            supplier="Sebastián Ramírez",
            hashes={"sha256": "deadbeef1234"},
            is_direct=True,
        )
        comp2 = Component(
            name="starlette",
            version="0.37.2",
            purl="pkg:pypi/starlette@0.37.2",
            ecosystem="pypi",
            type=ComponentType.LIBRARY,
            license="BSD-3-Clause",
            is_direct=False,
        )

        sbom = SBOM(
            name="api-gateway",
            format=SBOMFormat.SWID,
            source_file="requirements.txt",
            components=[comp1, comp2],
            component_count=2,
        )

        doc = generate_swid(sbom)

        assert doc["swidStandard"] == "ISO/IEC 19770-2:2015"
        assert doc["corpus"] is True
        assert doc["name"] == "api-gateway"
        assert len(doc["softwareIdentities"]) == 2
        assert len(doc["links"]) == 2
        assert doc["links"][0]["rel"] == "requires"
        assert doc["links"][0]["use"] == "required"
        assert doc["links"][1]["use"] == "optional"

        first = doc["softwareIdentities"][0]
        assert first["name"] == "fastapi"
        assert first["purl"] == "pkg:pypi/fastapi@0.111.0"
        assert first["meta"]["dependencyScope"] == "direct"
        assert first["payload"]["file"][0]["hash-sha256"] == "deadbeef1234"

    def test_generate_swid_xml(self):
        comp = Component(
            name="requests",
            version="2.31.0",
            purl="pkg:pypi/requests@2.31.0",
            ecosystem="pypi",
            is_direct=True,
        )
        sbom = SBOM(
            name="web-client",
            format=SBOMFormat.SWID,
            components=[comp],
            component_count=1,
        )
        swid_json = generate_swid(sbom)
        xml_str = generate_swid_xml({"name": "web-client", "document": swid_json})

        root = ET.fromstring(xml_str)
        assert root.tag.endswith("SoftwareIdentity")
        assert root.attrib["name"] == "web-client"
        assert root.attrib["corpus"] == "true"

    def test_generator_supports_swid_and_diff(self, tmp_path, monkeypatch):
        monkeypatch.setattr("sbomguard.core.generator.SBOM_STORAGE_DIR", tmp_path)
        monkeypatch.setattr("sbomguard.core.generator.save_sbom", lambda *a, **kw: None)

        gen = SBOMGenerator()
        res_a = gen.generate(
            content="requests==2.30.0\nflask==2.3.0\n",
            filename="requirements.txt",
            output_format="swid",
            project_name="svc",
        )
        res_b = gen.generate(
            content="requests==2.31.0\nflask==2.3.0\n",
            filename="requirements.txt",
            output_format="swid",
            project_name="svc",
        )

        assert res_a["format"] == "swid"
        assert res_a["document"]["swidStandard"] == "ISO/IEC 19770-2:2015"
        assert (tmp_path / f"{res_a['sbom_id']}.json").exists()

        mgr = SBOMManager()
        diff = mgr.compare_sbom_dicts(res_a["document"], res_b["document"])
        assert diff["stats"]["modified_count"] == 1
        assert diff["version_changes"][0]["name"] == "requests"
