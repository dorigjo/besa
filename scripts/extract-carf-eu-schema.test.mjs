import assert from "node:assert/strict";
import test from "node:test";
import { parseFormexSections } from "./extract-carf-eu-schema.mjs";

const asXml = (source) => new TextEncoder().encode(source);

test("Formex parser preserves nested text and extracts escaped XSD markup as text", () => {
  const sections = parseFormexSections(asXml(
    '<?PAGE NO="1"?><DOCUMENT><GR.SEQ LEVEL="1"><TITLE>CARF <EM>XML</EM></TITLE>' +
    '<P>&lt;xsd:schema&gt;&lt;xsd:element name=&quot;item&quot;/&gt;&lt;/xsd:schema&gt;</P>' +
    "</GR.SEQ></DOCUMENT>",
  ));
  assert.equal(sections.length, 1);
  assert.match(sections[0].text, /CARF XML/);
  assert.deepEqual(sections[0].paragraphs, ['<xsd:schema><xsd:element name="item"/></xsd:schema>']);
});

test("Formex parser decodes XML entities once and honors quotation markers", () => {
  const [section] = parseFormexSections(asXml(
    '<DOCUMENT><GR.SEQ LEVEL="1"><TITLE>CARF XML</TITLE>' +
    '<P><QUOT.START/>&amp;lt;xsd:schema&amp;gt; &#x26;lt; <QUOT.END/></P>' +
    "</GR.SEQ></DOCUMENT>",
  ));
  assert.deepEqual(section.paragraphs, ['"&lt;xsd:schema&gt; &lt; "']);
});

test("Formex parser rejects malformed, truncated and mismatched markup", () => {
  for (const xml of [
    "<DOCUMENT><GR.SEQ LEVEL='1'></DOCUMENT>",
    "<DOCUMENT><P>unterminated",
    "<DOCUMENT><P></DOCUMENT>",
    "<DOCUMENT><P>&unknown;</P></DOCUMENT>",
  ]) {
    assert.throws(() => parseFormexSections(asXml(xml)));
  }
});

test("Formex parser rejects DTDs and external entity declarations", () => {
  for (const xml of [
    '<!DOCTYPE DOCUMENT><DOCUMENT/>',
    '<!DOCTYPE DOCUMENT [<!ENTITY x SYSTEM "file:///secret">]><DOCUMENT/>',
    '<!ENTITY x SYSTEM "https://example.invalid/evil"><DOCUMENT/>',
  ]) {
    assert.throws(() => parseFormexSections(asXml(xml)), /DTD and entity declarations|DOCTYPE/i);
  }
});

test("Formex parser only accepts the source format's bounded PAGE processing instructions", () => {
  assert.throws(() => parseFormexSections(asXml('<?xml-stylesheet href="https://example.invalid/x"?><DOCUMENT/>')),
    /unexpected processing instruction/);
  assert.throws(() => parseFormexSections(asXml('<?PAGE NO="999999999999999999999999999999999"?><DOCUMENT/>')),
    /unexpected processing instruction/);
});

test("encoded markup remains character data and cannot introduce Formex nodes", () => {
  const [section] = parseFormexSections(asXml(
    '<DOCUMENT><GR.SEQ LEVEL="1"><TITLE>CARF XML</TITLE>' +
    '<P>&lt;script&gt;not markup&lt;/script&gt;&lt;xsd:schema/&gt;</P></GR.SEQ></DOCUMENT>',
  ));
  assert.equal(section.paragraphs[0], "<script>not markup</script><xsd:schema/>");
  assert.equal(section.paragraphs.length, 1);
});

test("Formex parser bounds input size and nesting depth", () => {
  assert.throws(() => parseFormexSections(new Uint8Array(500_001)), /oversized/);
  const deeplyNested = `<DOCUMENT>${"<A>".repeat(130)}x${"</A>".repeat(130)}</DOCUMENT>`;
  assert.throws(() => parseFormexSections(asXml(deeplyNested)), /complexity limit/);
});
