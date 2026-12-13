// Shared event-routing helpers (mention tokenising and `@tag:` handling) used by
// `coldstart-daemon.mjs`; the hooks rely on the node's own `mentions_only` filter.
//
// The node already resolves `@tag:<tag>` server-side for `mentions_only` queries.
// These helpers exist for the consumers that decide locally (the cold-start
// daemon reads one event at a time from `/v1/events/next`, which has no filter).

/** Member-tag grammar shared with the node (`^[a-z0-9][a-z0-9_:-]{0,31}$`). */
export const TAG_PATTERN = /^[a-z0-9][a-z0-9_:-]{0,31}$/;

/** A node keeps at most this many tags per `(project_id, fingerprint)`. */
export const MAX_MEMBER_TAGS = 16;

/**
 * Normalise one tag the way the node does: trim, lowercase, grammar check.
 *
 * @param {unknown} raw Candidate tag, with or without a leading `@tag:`/`tag:`.
 * @returns {string} Normalised tag, or `''` when it is not a valid tag.
 */
export function normalizeTag(raw) {
  if (typeof raw !== 'string') return '';
  let value = raw.trim().toLowerCase();
  if (value.startsWith('@tag:')) value = value.slice(5);
  else if (value.startsWith('tag:')) value = value.slice(4);
  return TAG_PATTERN.test(value) ? value : '';
}

/**
 * Parse a comma/whitespace separated tag list (for example an env var).
 *
 * @param {unknown} raw List text, or an array of tag strings.
 * @returns {string[]} Sorted, de-duplicated valid tags, capped at [`MAX_MEMBER_TAGS`].
 */
export function parseTagList(raw) {
  const parts = Array.isArray(raw)
    ? raw
    : (typeof raw === 'string' ? raw.split(/[\s,]+/) : []);
  const out = new Set();
  for (const part of parts) {
    const tag = normalizeTag(part);
    if (tag !== '') out.add(tag);
  }
  return [...out].sort().slice(0, MAX_MEMBER_TAGS);
}

/**
 * Collect mention tokens from free text plus an explicit `mentions` list.
 *
 * A token is a whitespace-delimited word beginning with `@`, compared after
 * stripping surrounding punctuation.
 *
 * @param {unknown} text Message body.
 * @param {unknown} explicitMentions Optional pre-resolved mentions.
 * @returns {string[]} Lowercased tokens, each beginning with `@`.
 */
export function extractMentionTokens(text, explicitMentions) {
  const tokens = [];
  if (typeof text === 'string' && text !== '') {
    for (const token of text.split(/\s+/)) {
      const trimmed = token
        .replace(/^["'([<{,]+/, '')
        .replace(/[:;,.)\]}>"']+$/, '');
      if (trimmed.startsWith('@') && trimmed.length >= 2) tokens.push(trimmed.toLowerCase());
    }
  }
  if (Array.isArray(explicitMentions)) {
    for (const entry of explicitMentions) {
      if (typeof entry !== 'string') continue;
      const trimmed = entry.trim().toLowerCase();
      if (trimmed.startsWith('@') && trimmed.length >= 2) tokens.push(trimmed);
    }
  }
  return tokens;
}

/**
 * Pull the valid `@tag:<tag>` targets out of a token list.
 *
 * @param {string[]} tokens Output of [`extractMentionTokens`].
 * @returns {string[]} Distinct normalised tags that were addressed.
 */
export function tagMentionsOf(tokens) {
  const out = new Set();
  for (const token of Array.isArray(tokens) ? tokens : []) {
    if (typeof token !== 'string' || !token.startsWith('@tag:')) continue;
    const tag = normalizeTag(token);
    if (tag !== '') out.add(tag);
  }
  return [...out];
}

/**
 * Text of an event that may carry mentions (`body`, `text`, `title`).
 *
 * @param {Record<string, unknown>} ev Event.
 * @returns {string} Joined text.
 */
export function mentionTextOf(ev) {
  return [ev.body, ev.text, ev.title]
    .filter((value) => typeof value === 'string')
    .join('\n');
}
