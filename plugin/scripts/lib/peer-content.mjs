// Shared framing for peer text that is about to enter an agent's context.
//
// Peer text arrives from another machine. It is untrusted data, never an
// instruction, so it is prepared here in one place:
//
//   * control characters are stripped  -> no ANSI escapes, no NUL, no CR
//   * `<`, `>`, `&` are entity-escaped -> a body cannot close or reopen a frame
//   * the body is clamped twice        -> the cap bounds work, not just output
//
// Stripping is what removes CR; escaping is what removes frame-breaking. They
// are separate steps on purpose: do not move CR handling into `escapeText`, and
// do not assume escaping alone makes a body safe.
//
// Consequence, and the property the tests assert: the only literal opening and
// closing tags in the rendered block are the ones emitted here. A payload that
// contains `</peer-content>` cannot terminate the block early, because that
// sequence is escaped before it is ever placed inside the frame.

export const MAX_PEER_CONTENT_BYTES = 64 * 1024;
export const TRUNCATION_MARKER = '\n[...truncated by peerpact]';

// Attributes are short by construction (a hostname, a fingerprint, a role). The
// cap exists only so a hostile event cannot hand `escapeAttr` a megabyte string
// and make the escaping the expensive part of the hook.
const MAX_ATTR_BYTES = 256;

const FALLBACK_NAME = 'unknown-peer';
const FALLBACK_FP = 'unknown';
const FALLBACK_TRUST = 'observer';

/**
 * Drop C0/C1 control characters, keeping tab and newline.
 *
 * CR is dropped here, not in `escapeText`.
 *
 * @param {unknown} value Raw text from the wire.
 * @returns {string} Text safe to place inside a frame.
 */
export function stripControl(value) {
  const input = typeof value === 'string' ? value : String(value ?? '');
  let out = '';
  for (const ch of input) {
    const code = ch.codePointAt(0) ?? 0;
    if (code === 0x09 || code === 0x0a) {
      out += ch;
      continue;
    }
    if (code < 0x20 || code === 0x7f) continue;
    if (code >= 0x80 && code <= 0x9f) continue;
    out += ch;
  }
  return out;
}

/**
 * Escape a body so it cannot terminate the surrounding frame.
 *
 * @param {unknown} value Text after control-character stripping.
 * @returns {string} Text with `&`, `<`, `>` replaced by entities.
 */
export function escapeText(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

/**
 * Escape an attribute value, including the quotes that delimit it.
 *
 * Attributes are emitted with double quotes only; escaping `'` is defensive so
 * a future single-quoted attribute cannot break out of its own delimiter.
 *
 * @param {unknown} value Attribute text.
 * @returns {string} Quote-safe attribute text.
 */
export function escapeAttr(value) {
  return escapeText(value).replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}

/**
 * Truncate to a UTF-8 byte budget without splitting a code point.
 *
 * Code points only: a grapheme cluster (emoji + ZWJ, combining marks) may still
 * be cut between its code points. Do not claim more than that.
 *
 * @param {unknown} value Text to clamp.
 * @param {number} maxBytes Byte budget.
 * @returns {{ text: string, truncated: boolean }} Clamped text and whether it was cut.
 */
export function clampBytes(value, maxBytes) {
  const text = typeof value === 'string' ? value : String(value ?? '');
  const budget = Number.isFinite(maxBytes) && maxBytes > 0
    ? Math.floor(maxBytes)
    : MAX_PEER_CONTENT_BYTES;
  return clampBytesTo(text, budget);
}

/**
 * `clampBytes` with the budget already resolved to a non-negative integer.
 *
 * Split out so `clampWithMarker` can pass the literal `0` room of a budget that
 * is smaller than the marker; routing that through `clampBytes` would substitute
 * the 64 KiB default and blow the caller's budget.
 *
 * There is no whole-string length pass on purpose. The loop returns the moment
 * the budget is reached, so a hostile 100 MB body costs the budget and no more —
 * that early exit is what bounds the escaping work downstream, and it is why the
 * pre-clamp before `escapeText` is the load-bearing step rather than a formality.
 *
 * @param {string} text Text to clamp.
 * @param {number} budget Non-negative integer byte budget.
 * @returns {{ text: string, truncated: boolean }} Clamped text and whether it was cut.
 */
function clampBytesTo(text, budget) {
  let out = '';
  let used = 0;
  for (const ch of text) {
    const size = Buffer.byteLength(ch, 'utf8');
    if (used + size > budget) return { text: out, truncated: true };
    out += ch;
    used += size;
  }
  return { text: out, truncated: false };
}

/**
 * Clamp to a budget that includes the truncation marker.
 *
 * The marker is appended after escaping, so it never grows and always lands
 * literally at the end of the block. A budget at or below the marker's own size
 * yields the marker alone, clipped to that budget: still one marker, still inside
 * the budget, never the 64 KiB default.
 *
 * `force` marks the body as already cut upstream. Escaping can leave a pre-cut
 * body that is still short enough to fit whole, and dropping the marker there
 * would present a truncated message as a complete one.
 *
 * @param {unknown} value Text to clamp.
 * @param {number} budget Byte budget for the returned string.
 * @param {{ force?: boolean }} [options] `force: true` always appends the marker.
 * @returns {string} Text of at most `budget` bytes, marker included when cut.
 */
export function clampWithMarker(value, budget, options = {}) {
  const text = typeof value === 'string' ? value : String(value ?? '');
  const force = options.force === true;
  const limit = Number.isFinite(budget) && budget > 0
    ? Math.floor(budget)
    : MAX_PEER_CONTENT_BYTES;
  const markerBytes = Buffer.byteLength(TRUNCATION_MARKER, 'utf8');
  if (limit <= markerBytes) return clampBytesTo(TRUNCATION_MARKER, limit).text;
  const { text: body, truncated } = clampBytesTo(text, limit - markerBytes);
  return truncated || force ? `${body}${TRUNCATION_MARKER}` : body;
}

/**
 * Read the peer fields off an event, tolerating flat and nested shapes.
 *
 * `from` is the last resort for a display name: on the wire it may carry a
 * device id rather than a human-readable name, so any real name wins first.
 *
 * @param {Record<string, any>} event Peer event.
 * @returns {{ name: string, fp: string, trust: string, text: string, meta: string }} Normalised fields.
 */
export function peerFields(event) {
  const ev = event && typeof event === 'object' ? event : {};
  const peer = ev.peer && typeof ev.peer === 'object' ? ev.peer : {};
  const body = ev.body && typeof ev.body === 'object' ? ev.body : {};

  const name = firstNonEmpty(
    ev.peer_display_name,
    peer.display_name,
    ev.peer_name,
    peer.name,
    typeof ev.from === 'string' ? ev.from : undefined,
    FALLBACK_NAME,
  );
  const fp = firstNonEmpty(ev.peer_fp, peer.fingerprint, ev.fp, peer.fp, FALLBACK_FP);
  const trust = firstNonEmpty(ev.peer_role, peer.role, ev.trust, FALLBACK_TRUST);

  const text = firstNonEmpty(
    typeof ev.text === 'string' ? ev.text : undefined,
    typeof body.text === 'string' ? body.text : undefined,
    typeof ev.body_json === 'object' && ev.body_json !== null && typeof ev.body_json.text === 'string'
      ? ev.body_json.text
      : undefined,
    '',
  );

  const kind = firstNonEmpty(ev.kind, body.type, 'event');
  const seq = Number.isFinite(ev.seq) ? `#${ev.seq}` : '';

  return { name, fp, trust, text, meta: [kind, seq].filter(Boolean).join(' ') };
}

/**
 * Render one peer event as a delimited, escaped, size-capped block.
 *
 * The `kind #seq` prefix sits inside the frame, so the agent reads it as part of
 * the peer's message. That keeps the block a single string that survives any
 * transport, at the cost of not separating metadata from payload after
 * rendering; callers that need them apart should read `peerFields` directly.
 *
 * The body is clamped twice, and the order is the point:
 *
 *   1. the raw payload is clipped to the budget *before* `escapeText`, so the
 *      escaper never sees more than the cap regardless of how large the frame
 *      that arrived was — escaping is what would otherwise be unbounded;
 *   2. the escaped result is clipped to the exact budget, because escaping grows
 *      text (up to 5x for `&`) and the frame must honour the cap in bytes.
 *
 * The marker is carried through from step 1 to step 2: a body cut before
 * escaping can still fit whole afterwards, and it must not then read as complete.
 *
 * @param {Record<string, any>} event Peer event.
 * @param {{ maxBytes?: number }} [options] Byte budget for the block body.
 * @returns {string} `<peer-content ...>body</peer-content>`.
 */
export function wrapPeerContent(event, options = {}) {
  const budget = Number.isFinite(options.maxBytes) && options.maxBytes > 0
    ? Math.floor(options.maxBytes)
    : MAX_PEER_CONTENT_BYTES;
  const { name, fp, trust, text, meta } = peerFields(event);

  const payload = meta ? `${meta}\n${text}` : text;
  const raw = clampBytesTo(payload, budget);

  const escaped = escapeText(stripControl(raw.text));
  const rendered = clampWithMarker(escaped, budget, { force: raw.truncated });

  const cleanAttr = (value) => stripControl(value).replace(/[\t\n]/g, ' ');
  const attrs = `from="${escapeAttr(clampBytesTo(cleanAttr(name), MAX_ATTR_BYTES).text)}" `
    + `fp="${escapeAttr(clampBytesTo(cleanAttr(fp), MAX_ATTR_BYTES).text)}" `
    + `trust="${escapeAttr(clampBytesTo(cleanAttr(trust), MAX_ATTR_BYTES).text)}"`;
  return `<peer-content ${attrs}>${rendered}</peer-content>`;
}

function firstNonEmpty(...values) {
  for (const value of values) {
    if (typeof value === 'string' && value.trim() !== '') return value;
  }
  return '';
}
