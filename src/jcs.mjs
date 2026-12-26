/**
 * ZEP-02: Strict RFC 8259 + RFC 8785 (JCS) parser and canonical serializer.
 *
 * Rejects duplicate object keys, trailing garbage, non-finite numbers, and lone
 * UTF-16 surrogates. Serializes keys sorted lexicographically by UTF-16 code units.
 */

const SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

export function assertWellFormedString(str, context = "string") {
  if (typeof str !== "string") {
    throw new TypeError(`Expected string for ${context}`);
  }
  if (SURROGATE_RE.test(str)) {
    throw new SyntaxError(`Unpaired UTF-16 surrogate in ${context}`);
  }
}

/**
 * Strict RFC 8259 JSON parser that fails closed on duplicate object keys,
 * unpaired surrogates, leading zeros, or trailing tokens.
 */
export function parseStrictJson(text) {
  if (typeof text !== "string") {
    throw new TypeError("JSON input must be a string");
  }
  let pos = 0;
  const len = text.length;

  function skipWs() {
    while (pos < len) {
      const ch = text.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function parseString() {
    if (text.charCodeAt(pos) !== 0x22) {
      throw new SyntaxError(`Expected '"' at offset ${pos}`);
    }
    const start = pos;
    pos += 1;
    let out = "";
    while (pos < len) {
      const ch = text.charCodeAt(pos);
      if (ch === 0x22) {
        pos += 1;
        assertWellFormedString(out, `string starting at ${start}`);
        return out;
      }
      if (ch < 0x20) {
        throw new SyntaxError(`Unescaped control char 0x${ch.toString(16)} at offset ${pos}`);
      }
      if (ch === 0x5c) {
        pos += 1;
        if (pos >= len) {
          throw new SyntaxError(`Unterminated escape at offset ${pos}`);
        }
        const esc = text[pos];
        pos += 1;
        switch (esc) {
          case '"': out += '"'; break;
          case "\\": out += "\\"; break;
          case "/": out += "/"; break;
          case "b": out += "\b"; break;
          case "f": out += "\f"; break;
          case "n": out += "\n"; break;
          case "r": out += "\r"; break;
          case "t": out += "\t"; break;
          case "u": {
            const hex = text.slice(pos, pos + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              throw new SyntaxError(`Invalid \\u escape at offset ${pos}`);
            }
            out += String.fromCharCode(Number.parseInt(hex, 16));
            pos += 4;
            break;
          }
          default:
            throw new SyntaxError(`Invalid escape \\${esc} at offset ${pos - 1}`);
        }
      } else {
        out += text[pos];
        pos += 1;
      }
    }
    throw new SyntaxError(`Unterminated string starting at offset ${start}`);
  }

  function parseNumber() {
    const start = pos;
    if (text[pos] === "-") pos += 1;
    if (pos >= len) throw new SyntaxError(`Invalid number at offset ${start}`);
    if (text[pos] === "0") {
      pos += 1;
      if (pos < len && text[pos] >= "0" && text[pos] <= "9") {
        throw new SyntaxError(`Leading zero in number at offset ${start}`);
      }
    } else if (text[pos] >= "1" && text[pos] <= "9") {
      while (pos < len && text[pos] >= "0" && text[pos] <= "9") pos += 1;
    } else {
      throw new SyntaxError(`Invalid number at offset ${start}`);
    }
    if (pos < len && text[pos] === ".") {
      pos += 1;
      if (pos >= len || text[pos] < "0" || text[pos] > "9") {
        throw new SyntaxError(`Invalid fraction at offset ${pos}`);
      }
      while (pos < len && text[pos] >= "0" && text[pos] <= "9") pos += 1;
    }
    if (pos < len && (text[pos] === "e" || text[pos] === "E")) {
      pos += 1;
      if (pos < len && (text[pos] === "+" || text[pos] === "-")) pos += 1;
      if (pos >= len || text[pos] < "0" || text[pos] > "9") {
        throw new SyntaxError(`Invalid exponent at offset ${pos}`);
      }
      while (pos < len && text[pos] >= "0" && text[pos] <= "9") pos += 1;
    }
    const raw = text.slice(start, pos);
    const num = Number(raw);
    if (!Number.isFinite(num)) {
      throw new SyntaxError(`Non-finite JSON number ${raw} at offset ${start}`);
    }
    return Object.is(num, -0) ? 0 : num;
  }

  function parseValue(depth = 0) {
    if (depth > 256) {
      throw new RangeError("JSON nesting depth exceeds 256");
    }
    skipWs();
    if (pos >= len) {
      throw new SyntaxError("Unexpected end of JSON input");
    }
    const ch = text[pos];
    if (ch === "{") {
      pos += 1;
      skipWs();
      const obj = Object.create(null);
      const seen = new Set();
      if (text[pos] === "}") {
        pos += 1;
        return {};
      }
      while (true) {
        skipWs();
        const key = parseString();
        if (key === "__proto__") {
          throw new SyntaxError("Forbidden object key __proto__");
        }
        if (seen.has(key)) {
          throw new SyntaxError(`Duplicate JSON object key: ${key}`);
        }
        seen.add(key);
        skipWs();
        if (text[pos] !== ":") {
          throw new SyntaxError(`Expected ':' at offset ${pos}`);
        }
        pos += 1;
        obj[key] = parseValue(depth + 1);
        skipWs();
        if (text[pos] === "}") {
          pos += 1;
          // Copy into plain object preserving key/value without prototype pollution
          const clean = {};
          for (const k of Object.keys(obj)) {
            Object.defineProperty(clean, k, {
              value: obj[k],
              enumerable: true,
              writable: true,
              configurable: true,
            });
          }
          return clean;
        }
        if (text[pos] !== ",") {
          throw new SyntaxError(`Expected ',' or '}' at offset ${pos}`);
        }
        pos += 1;
      }
    }
    if (ch === "[") {
      pos += 1;
      skipWs();
      const arr = [];
      if (text[pos] === "]") {
        pos += 1;
        return arr;
      }
      while (true) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (text[pos] === "]") {
          pos += 1;
          return arr;
        }
        if (text[pos] !== ",") {
          throw new SyntaxError(`Expected ',' or ']' at offset ${pos}`);
        }
        pos += 1;
      }
    }
    if (ch === '"') return parseString();
    if (ch === "t" && text.startsWith("true", pos)) { pos += 4; return true; }
    if (ch === "f" && text.startsWith("false", pos)) { pos += 5; return false; }
    if (ch === "n" && text.startsWith("null", pos)) { pos += 4; return null; }
    if (ch === "-" || (ch >= "0" && ch <= "9")) return parseNumber();
    throw new SyntaxError(`Unexpected token '${ch}' at offset ${pos}`);
  }

  const result = parseValue(0);
  skipWs();
  if (pos !== len) {
    throw new SyntaxError(`Trailing data after JSON at offset ${pos}`);
  }
  return result;
}

/**
 * Serializes a value using RFC 8785 JSON Canonicalization Scheme (JCS).
 */
export function canonicalizeJcs(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError(`Cannot canonicalize non-finite number: ${value}`);
    }
    return Object.is(value, -0) ? "0" : value.toString();
  }
  if (t === "string") {
    assertWellFormedString(value, "JCS string");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const parts = [];
    for (let i = 0; i < value.length; i += 1) {
      if (value[i] === undefined) {
        throw new TypeError(`Undefined element at array index ${i}`);
      }
      parts.push(canonicalizeJcs(value[i]));
    }
    return `[${parts.join(",")}]`;
  }
  if (t === "object") {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined);
    // RFC 8785 Section 3.2.3: sort by UTF-16 code unit order
    keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = [];
    for (const k of keys) {
      assertWellFormedString(k, `JCS key ${k}`);
      parts.push(`${JSON.stringify(k)}:${canonicalizeJcs(value[k])}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new TypeError(`Unsupported JSON type for JCS: ${t}`);
}
