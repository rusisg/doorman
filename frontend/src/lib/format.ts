/**
 * Strip raw Markdown formatting markers from plain-text LLM summaries
 * while preserving SWE technical tokens like C#, snake_case tool names
 * (score_candidate), and RULE_IDS (PDF_HIDDEN_WHITE_TEXT).
 */
const ATX_HEADING_RE = /^[ \t]{0,3}#{1,6}[ \t]+/gm;
const BOLD_ASTERISK_RE =
  /(?<![A-Za-z0-9])\*\*([^*\s](?:[^*\n]*?[^*\s])?)\*\*(?![A-Za-z0-9])/g;
const BOLD_UNDERSCORE_RE =
  /(?<!\w)__([^\s_](?:(?:(?!__)[^\n])*?[^\s_])?)__(?!\w)/g;
const INLINE_CODE_RE = /(?<!`)`(?!`)([^`\n]+?)(?<!`)`(?!`)/g;

export function formatPlainSummary(text: string): string {
  if (!text) return "";
  return text
    .replace(ATX_HEADING_RE, "")
    .replace(BOLD_ASTERISK_RE, "$1")
    .replace(BOLD_UNDERSCORE_RE, "$1")
    .replace(INLINE_CODE_RE, "$1")
    .trim();
}
