import zlib from 'node:zlib';
import { DecodedField } from './types.js';
import { classifyKeyAndValue } from './vendors.js';

const BASE64_LIKE = /^[A-Za-z0-9+/_-]{8,}={0,2}$/;

function isMostlyPrintableText(text: string): boolean {
  if (!text) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (
      code === 9 ||
      code === 10 ||
      code === 13 ||
      (code >= 32 && code <= 126) ||
      code >= 160
    ) {
      printable++;
    }
  }
  return printable / text.length >= 0.85;
}

export function tryDecodeBase64(input: string): {
  text: string;
  layer: string;
} | null {
  const trimmed = input.trim();
  if (trimmed.length < 8 || trimmed.length > 65_536) return null;
  if (!BASE64_LIKE.test(trimmed)) return null;

  // Normalize Base64URL to standard Base64 with padding
  let normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  const mod = normalized.length % 4;
  if (mod === 1) return null;
  if (mod > 0) {
    normalized += '='.repeat(4 - mod);
  }

  try {
    const buf = Buffer.from(normalized, 'base64');
    if (buf.length < 4) return null;

    // Check gzip magic header 0x1f 0x8b
    if (buf[0] === 0x1f && buf[1] === 0x8b) {
      try {
        const unzipped = zlib.gunzipSync(buf).toString('utf8');
        if (isMostlyPrintableText(unzipped)) {
          return { text: unzipped, layer: 'base64+gzip' };
        }
      } catch {
        // Ignore corrupt gzip
      }
    }

    const utf8 = buf.toString('utf8');
    if (!isMostlyPrintableText(utf8)) return null;
    // Reject accidental binary/random ascii collisions unless JSON, URL, or key=val structure
    if (
      utf8.startsWith('{') ||
      utf8.startsWith('[') ||
      utf8.includes('=') ||
      utf8.includes('://') ||
      utf8.includes(':')
    ) {
      return { text: utf8, layer: 'base64' };
    }
    return null;
  } catch {
    return null;
  }
}

export function trySafeUriDecode(input: string): string | null {
  if (!/%[0-9A-Fa-f]{2}/.test(input)) return null;
  try {
    const decoded = decodeURIComponent(input.replace(/\+/g, ' '));
    return decoded !== input ? decoded : null;
  } catch {
    return null;
  }
}

function tryParseJson(input: string): unknown | undefined {
  const trimmed = input.trim();
  if (
    !(
      (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']'))
    )
  ) {
    return undefined;
  }
  try {
    return JSON.parse(trimmed);
  } catch {
    return undefined;
  }
}

function extractUrlQueryPairs(urlString: string): Array<[string, string]> | null {
  try {
    const parsed = new URL(urlString);
    const entries = [...parsed.searchParams.entries()];
    return entries.length > 0 ? entries : null;
  } catch {
    return null;
  }
}

function extractFormQueryPairs(raw: string): Array<[string, string]> | null {
  if (!raw.includes('=') || raw.trim().startsWith('{')) return null;
  if (/^https?:\/\//i.test(raw.trim())) return null;
  const parts = raw.split('&');
  if (parts.length === 0) return null;
  const out: Array<[string, string]> = [];
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx <= 0) return null;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!/^[A-Za-z0-9_.$[\]-]{1,64}$/.test(key)) return null;
    out.push([key, trySafeUriDecode(val) ?? val]);
  }
  return out.length > 0 ? out : null;
}

export function decodeStructuredValue(
  location: DecodedField['location'],
  pathPrefix: string,
  rawValue: string,
  layers: string[] = [],
  depth = 0
): DecodedField[] {
  const results: DecodedField[] = [];
  const trimmed = rawValue.trim();

  if (depth >= 4) {
    const match = classifyKeyAndValue(pathPrefix, trimmed);
    const field: DecodedField = {
      location,
      path: pathPrefix,
      rawValue,
      decodedValue: trimmed,
      encodingLayers: layers,
    };
    if (match) field.sensitiveMatch = match;
    results.push(field);
    return results;
  }

  // 1. URI decode layer if encoded
  const uriDecoded = trySafeUriDecode(trimmed);
  if (uriDecoded !== null && uriDecoded !== trimmed) {
    return decodeStructuredValue(
      location,
      pathPrefix,
      uriDecoded,
      [...layers, 'urldecode'],
      depth + 1
    );
  }

  // 2. JSON object/array layer
  const jsonVal = tryParseJson(trimmed);
  if (jsonVal !== undefined && jsonVal !== null && typeof jsonVal === 'object') {
    const jsonLayers = [...layers, 'json'];
    if (Array.isArray(jsonVal)) {
      for (let i = 0; i < jsonVal.length; i++) {
        const item = jsonVal[i];
        const childPath = `${pathPrefix}[${i}]`;
        if (item !== null && typeof item === 'object') {
          results.push(
            ...decodeStructuredValue(location, childPath, JSON.stringify(item), jsonLayers, depth + 1)
          );
        } else {
          results.push(
            ...decodeStructuredValue(location, childPath, String(item ?? ''), jsonLayers, depth + 1)
          );
        }
      }
    } else {
      for (const [k, v] of Object.entries(jsonVal as Record<string, unknown>)) {
        const childPath = pathPrefix ? `${pathPrefix}.${k}` : k;
        if (v !== null && typeof v === 'object') {
          results.push(
            ...decodeStructuredValue(location, childPath, JSON.stringify(v), jsonLayers, depth + 1)
          );
        } else {
          results.push(
            ...decodeStructuredValue(location, childPath, String(v ?? ''), jsonLayers, depth + 1)
          );
        }
      }
    }
    return results;
  }

  // 3. Base64 / Base64+Gzip layer
  const b64 = tryDecodeBase64(trimmed);
  if (b64) {
    return decodeStructuredValue(
      location,
      pathPrefix,
      b64.text,
      [...layers, b64.layer],
      depth + 1
    );
  }

  // 4. Nested URL with query params inside a parameter (e.g., dl=https://app.com/chat?title=...)
  if (/^https?:\/\//i.test(trimmed)) {
    const directMatch = classifyKeyAndValue(pathPrefix, trimmed);
    const baseField: DecodedField = {
      location,
      path: pathPrefix,
      rawValue,
      decodedValue: trimmed,
      encodingLayers: layers,
    };
    if (directMatch) baseField.sensitiveMatch = directMatch;
    results.push(baseField);

    const urlPairs = extractUrlQueryPairs(trimmed);
    if (urlPairs) {
      for (const [qk, qv] of urlPairs) {
        results.push(
          ...decodeStructuredValue(
            location,
            `${pathPrefix}?${qk}`,
            qv,
            [...layers, 'url-param'],
            depth + 1
          )
        );
      }
    }
    return results;
  }

  // 5. Embedded form-encoded query string inside a decoded payload
  const formPairs = extractFormQueryPairs(trimmed);
  if (formPairs && (layers.length > 0 || formPairs.length > 1)) {
    for (const [fk, fv] of formPairs) {
      results.push(
        ...decodeStructuredValue(
          location,
          pathPrefix ? `${pathPrefix}.${fk}` : fk,
          fv,
          [...layers, 'form'],
          depth + 1
        )
      );
    }
    return results;
  }

  // Leaf scalar value
  const match = classifyKeyAndValue(pathPrefix, trimmed);
  const leaf: DecodedField = {
    location,
    path: pathPrefix,
    rawValue,
    decodedValue: trimmed,
    encodingLayers: layers,
  };
  if (match) leaf.sensitiveMatch = match;
  results.push(leaf);
  return results;
}

export function decodeRequestArtifacts(input: {
  url: string;
  headers?: Array<{ name: string; value: string }>;
  bodyText?: string;
}): DecodedField[] {
  const fields: DecodedField[] = [];

  try {
    const parsedUrl = new URL(input.url);
    for (const [k, v] of parsedUrl.searchParams.entries()) {
      fields.push(...decodeStructuredValue('query', k, v, []));
    }
  } catch {
    // Ignore malformed URL
  }

  if (input.bodyText && input.bodyText.trim().length > 0) {
    fields.push(...decodeStructuredValue('body', 'body', input.bodyText, []));
  }

  if (input.headers) {
    for (const h of input.headers) {
      const lower = h.name.toLowerCase();
      if (lower === 'cookie') {
        const cookiePairs = h.value.split(';').map((c) => c.trim()).filter(Boolean);
        for (const pair of cookiePairs) {
          const eqIdx = pair.indexOf('=');
          if (eqIdx > 0) {
            const cname = pair.slice(0, eqIdx).trim();
            const cval = pair.slice(eqIdx + 1).trim();
            const match = classifyKeyAndValue('cookie', `${cname}=${cval}`);
            const f: DecodedField = {
              location: 'cookie',
              path: `cookie.${cname}`,
              rawValue: cval,
              decodedValue: cval,
              encodingLayers: [],
            };
            if (match) f.sensitiveMatch = match;
            fields.push(f);
          }
        }
      } else {
        fields.push(...decodeStructuredValue('header', lower, h.value, []));
      }
    }
  }

  return fields;
}
