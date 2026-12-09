# Bundled XML schemas

Used for offline XSD validation of generated XACML (`raivana.generators.xacml.validate_xacml_xsd`).

| File | Source | Change |
|---|---|---|
| `xacml-core-v3-schema-wd-17.xsd` | OASIS XACML 3.0 core schema, http://docs.oasis-open.org/xacml/3.0/xacml-core-v3-schema-wd-17.xsd (Copyright OASIS Open 2010) | `schemaLocation` of the `xml` namespace import points at the local `xml.xsd` so validation needs no network; line endings normalised |
| `xml.xsd` | W3C schema for the `xml:` namespace, https://www.w3.org/2001/xml.xsd | none |

Both files remain the property of their respective copyright holders and are redistributed unmodified
apart from the change noted above.
