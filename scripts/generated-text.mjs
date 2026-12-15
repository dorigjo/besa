export function normalizeGeneratedText(text) {
  return text.replace(/\r\n/gu, "\n");
}
