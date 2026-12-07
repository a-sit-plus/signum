"""Check the staged ML-DSA variants, their versions and dependencies, the modulator metadata of the JOSE/COSE ML-DSA
bridges, and the embedded Swift libraries."""

import json
from pathlib import Path
import sys
from xml.etree import ElementTree
from zipfile import ZipFile


def metadata_files(repository, artifact, version):
    """The POM and Gradle module metadata of artifact:version (resolving timestamped snapshot file names)."""
    directory = repository / artifact / version
    filenames = {"pom": f"{artifact}-{version}.pom", "module": f"{artifact}-{version}.module"}
    if version.endswith("-SNAPSHOT"):
        snapshot = ElementTree.parse(directory / "maven-metadata.xml")
        for node in snapshot.findall(".//snapshotVersion"):
            extension = node.findtext("extension")
            if extension in filenames and node.find("classifier") is None:
                filenames[extension] = f"{artifact}-{node.findtext('value')}.{extension}"
    if not (directory / filenames["pom"]).is_file():
        raise ValueError(f"Missing POM for {artifact}:{version}")
    return directory / filenames["pom"], directory / filenames["module"]


def module_metadata(repository, artifact, version):
    return json.loads(metadata_files(repository, artifact, version)[1].read_text())["variants"]


def target_artifacts(variants):
    return {variant["available-at"]["module"] for variant in variants if "available-at" in variant}


def dependencies(repository, artifact, version):
    """The (module, version) pairs of every dependency in the POM and the Gradle module metadata."""
    pom_file, module_file = metadata_files(repository, artifact, version)
    pom = ElementTree.parse(pom_file)
    namespace = {"m": "http://maven.apache.org/POM/4.0.0"}
    found = {
        (node.findtext("m:artifactId", namespaces=namespace), node.findtext("m:version", namespaces=namespace))
        for node in pom.findall(".//m:dependencies/m:dependency", namespace)
    }
    for variant in json.loads(module_file.read_text())["variants"]:
        for dependency in variant.get("dependencies", []):
            found.add((dependency["module"], dependency.get("version", {}).get("requires")))
    return found


MODULATION_ATTRIBUTE = "at.asitplus.modulation.v0.carrier"


def modulation(repository, artifact, version):
    """The modulation (modulator 0.1.0) that artifact:version carries on its common metadata variant, as a dict."""
    for variant in module_metadata(repository, artifact, version):
        if variant["name"] == "metadataApiElements":
            value = variant.get("attributes", {}).get(MODULATION_ATTRIBUTE)
            if value is None:
                raise ValueError(f"{artifact}:{version} carries no {MODULATION_ATTRIBUTE} attribute")
            return dict(line.split("=", 1) for line in value.splitlines() if "=" in line)
    raise ValueError(f"{artifact}:{version} has no metadataApiElements variant")


def expected_modulation(carriers, signal):
    """The flattened modulation properties of modulator 0.1.0 for (artifact, version) carriers and signal."""
    expected = {}
    for prefix, (artifact, version) in [(f"carriers.{i}", c) for i, c in enumerate(carriers)] + [("signal", signal)]:
        expected[f"{prefix}.group"] = "at.asitplus.signum"
        expected[f"{prefix}.artifact"] = artifact
        expected[f"{prefix}.version.preferredVersion"] = version
    return expected


def main():
    repository = Path(sys.argv[1]) / "at/asitplus/signum"
    versions = dict(
        line.split("=", 1)
        for line in Path(sys.argv[2]).read_text().splitlines()
        if line.startswith(("indispensableVersion=", "supremeVersion=", "mldsaVersion="))
    )
    data_version = versions["indispensableVersion"]
    operation_version = versions["supremeVersion"]
    mldsa_version = versions["mldsaVersion"]

    for base, base_version, addon in (
        ("indispensable", data_version, "indispensable-mldsa"),
        ("supreme", operation_version, "supreme-mldsa"),
        ("indispensable-mldsa", mldsa_version, "josef-mldsa"),
        ("indispensable-mldsa", mldsa_version, "cosef-mldsa"),
    ):
        base_targets = target_artifacts(module_metadata(repository, base, base_version))
        addon_targets = target_artifacts(module_metadata(repository, addon, mldsa_version))
        expected = {target.replace(base, addon, 1) for target in base_targets}
        if addon_targets != expected or not addon_targets:
            raise ValueError(f"{addon} targets differ from {base}: expected {expected}, found {addon_targets}")
        for artifact in addon_targets:
            module_metadata(repository, artifact, mldsa_version)

    # Both ML-DSA modules carry mldsaVersion; their dependencies on the base modules carry the base versions.
    expected_dependencies = {
        "indispensable-mldsa": {("indispensable", data_version)},
        "supreme-mldsa": {("indispensable-mldsa", mldsa_version), ("supreme", operation_version)},
        "josef-mldsa": {("indispensable-josef", data_version), ("indispensable-mldsa", mldsa_version)},
        "cosef-mldsa": {("indispensable-cosef", data_version), ("indispensable-mldsa", mldsa_version)},
    }
    for artifact, required in expected_dependencies.items():
        found = dependencies(repository, artifact, mldsa_version)
        missing = required - found
        if missing:
            raise ValueError(f"{artifact}:{mldsa_version} lacks dependencies {missing}; found {found}")

    # The bridges are published with modulator: the JOSE/COSE carrier announces its bridge, so that consumers applying
    # modulator pull it in once they depend on both carriers. modulator 0.1.0 stores one modulation per carrier, so
    # indispensable-mldsa, which carries both bridges, announces only one of them (the other is found via its JOSE/COSE
    # carrier).
    bridges = {
        bridge: expected_modulation([(carrier, data_version), ("indispensable-mldsa", mldsa_version)], (bridge, mldsa_version))
        for bridge, carrier in (("josef-mldsa", "indispensable-josef"), ("cosef-mldsa", "indispensable-cosef"))
    }
    for bridge, carrier in (("josef-mldsa", "indispensable-josef"), ("cosef-mldsa", "indispensable-cosef")):
        found = modulation(repository, carrier, data_version)
        if found != bridges[bridge]:
            raise ValueError(f"{carrier}:{data_version} announces {found}, expected {bridges[bridge]}")
    found = modulation(repository, "indispensable-mldsa", mldsa_version)
    if found not in bridges.values():
        raise ValueError(f"indispensable-mldsa:{mldsa_version} announces {found}, expected one of {list(bridges.values())}")

    for target in ("iosarm64", "iossimulatorarm64"):
        directory = repository / f"supreme-mldsa-{target}" / mldsa_version
        for library in directory.glob("*.klib"):
            with ZipFile(library) as archive:
                if any(entry.endswith("/libMlDsaSwift.a") for entry in archive.namelist()):
                    break
        else:
            raise ValueError(f"{directory} is missing the embedded ML-DSA Swift library")


if __name__ == "__main__":
    main()
