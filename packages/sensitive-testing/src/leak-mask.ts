/**
 * Masking for the text a failure message quotes.
 *
 * Every failure this package reports about a value quotes something near it: a
 * window of the text the value was found in, the path to that text, or the
 * start of an output that lacks a redaction. That text is what a CI log keeps,
 * so whatever in it would identify the value is replaced before it is quoted:
 *
 * - every occurrence of the value, including one that overlaps another;
 * - every occurrence of an encoding of it: lower and upper case, JSON string
 *   escaping, percent, URI and form encoding, base64 and base64url at each of
 *   the three byte alignments (so the value inside a longer encoded string, as
 *   in an HTTP `Basic` header, is found too), and hex in either case;
 * - every run of {@link MIN_FRAGMENT} or more characters that also occurs in
 *   one of those forms, which is how a copy cut off by the edge of the quoted
 *   window, or truncated by the code under test, is masked.
 *
 * The last rule masks more than it has to, since an ordinary word can share a
 * run of characters with a value. That costs some legibility in a failure that
 * was going to be read anyway, which is the right side to be wrong on.
 *
 * A span that is one whole occurrence reads `[LEAKED VALUE]`, or names the
 * encoding, such as `[LEAKED VALUE as base64]`. Anything else masked reads
 * `[PART OF LEAKED VALUE]`.
 */

/** What stands in for an occurrence of the value itself. */
export const LEAK_PLACEHOLDER = '[LEAKED VALUE]';

/** What stands in for a masked run that is not one whole occurrence. */
export const FRAGMENT_PLACEHOLDER = '[PART OF LEAKED VALUE]';

/**
 * Shortest run of characters shared with the value, or with an encoding of it,
 * that is masked even when it is not a whole occurrence.
 *
 * A form shorter than this is masked only where it occurs whole.
 */
export const MIN_FRAGMENT = 6;

/** A form of the value to mask, and what to call it when it occurs whole. */
interface Form {
  /** Undefined for the value itself. */
  readonly encoding: string | undefined;
  readonly text: string;
}

/** A masked range of a text, `[start, end)`. */
interface Span {
  start: number;
  end: number;
  /** The form occurring whole across exactly this range, if one does. */
  whole: Form | undefined;
  /** Whether a whole occurrence of the value itself lies inside the range. */
  holdsValue: boolean;
}

/** Masks the forms of one value in the text a failure message quotes. */
export interface LeakMask {
  /** The whole text, with every form of the value masked. */
  mask(text: string): string;
  /**
   * The text from `start` to `end`, masked, with `...` where it was cut.
   *
   * A masked span that crosses either edge is taken whole, so the edge of the
   * excerpt never leaves the start or the end of a copy visible.
   */
  excerpt(text: string, start: number, end: number): string;
}

/**
 * Build the mask for a value.
 *
 * Built only when a failure has something to report, since it enumerates every
 * substring of {@link MIN_FRAGMENT} characters of every form.
 */
export function leakMaskFor(raw: string): LeakMask {
  const forms = formsOf(raw);
  const fragments = new Set<string>();
  let longest = 0;

  for (const form of forms) {
    longest = Math.max(longest, form.text.length);

    for (let index = 0; index + MIN_FRAGMENT <= form.text.length; index += 1) {
      fragments.add(form.text.slice(index, index + MIN_FRAGMENT));
    }
  }

  const spansIn = (text: string): Span[] => mergeSpans(findSpans(text, forms, fragments));

  return {
    mask(text) {
      return render(text, spansIn(text), 0, text.length);
    },

    excerpt(text, start, end) {
      // Search a margin beyond the excerpt, so a copy that begins before it or
      // ends after it is found whole. A copy cut by an edge is not otherwise
      // recognisable when it is shorter than MIN_FRAGMENT.
      const regionStart = Math.max(0, start - longest);
      const regionEnd = Math.min(text.length, end + longest);
      const spans = spansIn(text.slice(regionStart, regionEnd)).map((span) => ({
        ...span,
        start: span.start + regionStart,
        end: span.end + regionStart,
      }));

      let from = Math.max(0, start);
      let to = Math.min(text.length, end);

      // `render` replaces a span that crosses an edge whole; this moves the
      // edge to the far side of it, so the ellipses say whether text is cut.
      for (const span of spans) {
        if (span.start < from && span.end > from) from = span.start;
        if (span.start < to && span.end > to) to = span.end;
      }

      const body = render(text, spans, from, to);

      return `${from > 0 ? '...' : ''}${body}${to < text.length ? '...' : ''}`;
    },
  };
}

/**
 * The value, and each encoding of it a log line or a payload plausibly holds.
 *
 * Duplicates are dropped, keeping the first name, so a value no encoding
 * changes is reported as the value rather than as, say, its percent encoding.
 */
function formsOf(raw: string): Form[] {
  const candidates: Form[] = [
    { encoding: undefined, text: raw },
    { encoding: 'lower case', text: raw.toLowerCase() },
    { encoding: 'upper case', text: raw.toUpperCase() },
    { encoding: 'JSON escaping', text: JSON.stringify(raw).slice(1, -1) },
    { encoding: 'percent encoding', text: safely(() => encodeURIComponent(raw)) },
    { encoding: 'URI encoding', text: safely(() => encodeURI(raw)) },
    { encoding: 'form encoding', text: new URLSearchParams([['', raw]]).toString().slice(1) },
  ];

  const bytes = Buffer.from(raw, 'utf8');

  for (const alignment of [0, 1, 2]) {
    for (const encoding of ['base64', 'base64url'] as const) {
      candidates.push({ encoding, text: alignedBase64(bytes, alignment, encoding) });
    }
  }

  const hex = bytes.toString('hex');
  candidates.push({ encoding: 'hex', text: hex }, { encoding: 'hex', text: hex.toUpperCase() });

  const seen = new Set<string>();

  return candidates.filter((form) => {
    if (form.text === '' || seen.has(form.text)) return false;
    seen.add(form.text);
    return true;
  });
}

/**
 * The characters of a base64 encoding that depend on the value alone, when the
 * value starts `alignment` bytes into the encoded input.
 *
 * Base64 encodes three bytes as four characters, so a value inside a longer
 * input (`user:password` in a `Basic` header) is encoded differently depending
 * on where it starts. Encoding it after `alignment` placeholder bytes and
 * dropping the characters those bytes, or the unknown bytes after the value,
 * contribute to gives the characters every such encoding shares.
 */
function alignedBase64(bytes: Buffer, alignment: number, encoding: 'base64' | 'base64url'): string {
  const encoded = Buffer.concat([Buffer.alloc(alignment), bytes])
    .toString(encoding)
    .replace(/=+$/, '');
  const leading = alignment === 0 ? 0 : alignment + 1;
  const trailing = (alignment + bytes.length) % 3 === 0 ? 0 : 1;

  return encoded.slice(leading, Math.max(leading, encoded.length - trailing));
}

/** `encodeURIComponent` throws on a lone surrogate; such a value has no encoding. */
function safely(encode: () => string): string {
  try {
    return encode();
  } catch {
    return '';
  }
}

function findSpans(text: string, forms: readonly Form[], fragments: ReadonlySet<string>): Span[] {
  const spans: Span[] = [];

  for (const form of forms) {
    // Restart one character on rather than after the match, so an occurrence
    // that overlaps the previous one is found too.
    for (let at = text.indexOf(form.text); at !== -1; at = text.indexOf(form.text, at + 1)) {
      spans.push({
        start: at,
        end: at + form.text.length,
        whole: form,
        holdsValue: form.encoding === undefined,
      });
    }
  }

  for (let at = 0; at + MIN_FRAGMENT <= text.length; at += 1) {
    if (fragments.has(text.slice(at, at + MIN_FRAGMENT))) {
      spans.push({ start: at, end: at + MIN_FRAGMENT, whole: undefined, holdsValue: false });
    }
  }

  return spans;
}

/**
 * Merge spans that overlap, keeping a whole occurrence's name only when the
 * merged span is exactly that occurrence. Spans that only touch stay apart, so
 * two copies side by side read as two.
 */
function mergeSpans(spans: Span[]): Span[] {
  spans.sort((a, b) => a.start - b.start || b.end - a.end);

  const merged: Span[] = [];

  for (const span of spans) {
    const last = merged[merged.length - 1];

    if (last === undefined || span.start >= last.end) {
      merged.push({ ...span });
      continue;
    }

    last.holdsValue ||= span.holdsValue;

    if (span.end > last.end) {
      last.end = span.end;
      last.whole = undefined;
    }
  }

  return merged;
}

/**
 * Text from `from` to `to`, with every span replaced by its placeholder.
 *
 * A span that crosses `from` or `to` is replaced whole, so an edge never leaves
 * the start or the end of a copy visible.
 *
 * A span that is not one whole occurrence still reads as the value when a whole
 * occurrence of the value itself lies inside it, since that is what was found.
 */
function render(text: string, spans: readonly Span[], from: number, to: number): string {
  let out = '';
  let cursor = from;

  for (const span of spans) {
    if (span.end <= from || span.start >= to) continue;

    out += text.slice(cursor, Math.max(cursor, span.start));
    out += placeholderFor(span);
    cursor = Math.max(cursor, span.end);
  }

  return out + text.slice(cursor, to);
}

function placeholderFor(span: Span): string {
  if (span.whole?.encoding !== undefined) return `[LEAKED VALUE as ${span.whole.encoding}]`;

  return span.holdsValue ? LEAK_PLACEHOLDER : FRAGMENT_PLACEHOLDER;
}
