import type { JsonValue } from "./types.ts";

const MAX_DEPTH = 512;
const fatalUtf8 = new TextDecoder("utf-8", { fatal: true });

/** Decode exact UTF-8 bytes, rejecting invalid sequences. */
export function decodeUtf8(bytes: Uint8Array): string {
  return fatalUtf8.decode(bytes);
}

/**
 * Parse RFC 8259 JSON, rejecting a duplicate member name at any depth, which
 * `JSON.parse` silently accepts (last one wins). Throws `SyntaxError`.
 */
export function parseStrictJson(input: string | Uint8Array): JsonValue {
  const text = typeof input === "string" ? input : decodeUtf8(input);
  let index = 0;

  const fail = (message: string): never => {
    throw new SyntaxError(`${message} at offset ${index}`);
  };
  const whitespace = (): void => {
    while (index < text.length) {
      const code = text.charCodeAt(index);
      if (code === 0x20 || code === 0x0a || code === 0x0d || code === 0x09) index++;
      else break;
    }
  };
  const literal = (word: string, result: JsonValue): JsonValue => {
    if (text.startsWith(word, index)) {
      index += word.length;
      return result;
    }
    return fail("invalid literal");
  };
  const string = (): string => {
    // index is at the opening quote
    index++;
    let result = "";
    let start = index;
    for (;;) {
      if (index >= text.length) fail("unterminated string");
      const code = text.charCodeAt(index);
      if (code === 0x22) {
        result += text.slice(start, index);
        index++;
        return result;
      }
      if (code < 0x20) fail("control character in string");
      if (code === 0x5c) {
        result += text.slice(start, index);
        index++;
        const escape = text[index];
        switch (escape) {
          case '"': result += '"'; break;
          case "\\": result += "\\"; break;
          case "/": result += "/"; break;
          case "b": result += "\b"; break;
          case "f": result += "\f"; break;
          case "n": result += "\n"; break;
          case "r": result += "\r"; break;
          case "t": result += "\t"; break;
          case "u": {
            const hex = text.slice(index + 1, index + 5);
            if (!/^[0-9A-Fa-f]{4}$/.test(hex)) fail("invalid unicode escape");
            result += String.fromCharCode(Number.parseInt(hex, 16));
            index += 4;
            break;
          }
          default:
            fail("invalid escape");
        }
        index++;
        start = index;
        continue;
      }
      index++;
    }
  };
  const number = (): number => {
    const match = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
    match.lastIndex = index;
    const found = match.exec(text);
    if (!found || found[0] === "" || found[0] === "-") return fail("invalid number");
    index += found[0].length;
    const value = Number(found[0]);
    if (!Number.isFinite(value)) fail("number out of range");
    return value;
  };
  const value = (depth: number): JsonValue => {
    if (depth > MAX_DEPTH) fail("nesting too deep");
    whitespace();
    const char = text[index];
    switch (char) {
      case "{": {
        index++;
        const object: Record<string, JsonValue> = {};
        const seen = new Set<string>();
        whitespace();
        if (text[index] === "}") {
          index++;
          return object;
        }
        for (;;) {
          whitespace();
          if (text[index] !== '"') fail("expected member name");
          const key = string();
          if (seen.has(key)) fail("duplicate member");
          seen.add(key);
          whitespace();
          if (text[index] !== ":") fail("expected colon");
          index++;
          const member = value(depth + 1);
          Object.defineProperty(object, key, { value: member, enumerable: true, writable: true, configurable: true });
          whitespace();
          if (text[index] === ",") {
            index++;
            continue;
          }
          if (text[index] === "}") {
            index++;
            return object;
          }
          fail("expected comma or closing brace");
        }
      }
      case "[": {
        index++;
        const array: JsonValue[] = [];
        whitespace();
        if (text[index] === "]") {
          index++;
          return array;
        }
        for (;;) {
          array.push(value(depth + 1));
          whitespace();
          if (text[index] === ",") {
            index++;
            continue;
          }
          if (text[index] === "]") {
            index++;
            return array;
          }
          fail("expected comma or closing bracket");
        }
      }
      case '"':
        return string();
      case "t":
        return literal("true", true);
      case "f":
        return literal("false", false);
      case "n":
        return literal("null", null);
      default:
        return number();
    }
  };

  const result = value(0);
  whitespace();
  if (index !== text.length) fail("trailing data");
  return result;
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Deep JSON equality (member order is irrelevant). */
export function jsonEqual(left: unknown, right: unknown): boolean {
  if (left === right) return true;
  if (Array.isArray(left)) {
    return Array.isArray(right) && left.length === right.length && left.every((item, i) => jsonEqual(item, right[i]));
  }
  if (isObject(left) && isObject(right)) {
    const keys = Object.keys(left);
    return keys.length === Object.keys(right).length && keys.every((key) => Object.hasOwn(right, key) && jsonEqual(left[key], right[key]));
  }
  return false;
}
