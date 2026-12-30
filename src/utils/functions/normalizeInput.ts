const HTML_ENTITIES: Record<string, string> = {
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  amp: '&',
  sol: '/',
  colon: ':',
  lpar: '(',
  rpar: ')',
};

/**
 * Devuelve variantes de un texto para el escaneo: original, URL-decoded
 * (hasta dos veces), con entidades HTML resueltas y con escapes de
 * JavaScript resueltos. Así se detectan payloads ofuscados como
 * `%3Cscript%3E`, `&lt;script&gt;`, `&#60script` o `\u003cscript`.
 *
 * @param input - Texto original a normalizar.
 * @returns Lista de variantes únicas, empezando por el original.
 */
export function normalizeInput(input: string): string[] {
  const variants = new Set<string>([input]);
  let current = input;

  for (let i = 0; i < 2; i += 1) {
    const decoded = decodeUriOnce(current);
    if (decoded === current) {
      break;
    }
    variants.add(decoded);
    current = decoded;
  }

  for (const variant of [...variants]) {
    const htmlDecoded = decodeHtmlEntities(variant);
    variants.add(htmlDecoded);
    variants.add(decodeJsEscapes(htmlDecoded));
    variants.add(decodeJsEscapes(variant));
  }

  return [...variants];
}

function decodeUriOnce(input: string): string {
  try {
    return decodeURIComponent(input.replace(/\+/g, ' '));
  } catch {
    return input;
  }
}

function fromCodePoint(code: number, original: string): string {
  if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) {
    return original;
  }
  return String.fromCodePoint(code);
}

// Browsers also accept entities without the trailing ";" (`&lt`, `&#60`),
// so the semicolon is optional here.
function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&(lt|gt|quot|apos|amp|sol|colon|lpar|rpar);?/gi, (entity, name: string) => {
      return HTML_ENTITIES[name.toLowerCase()] ?? entity;
    })
    .replace(
      /&#(?:x([0-9a-f]{1,6})|([0-9]{1,7}));?/gi,
      (match, hex: string | undefined, dec: string | undefined) => {
        const code =
          hex !== undefined
            ? Number.parseInt(hex, 16)
            : Number.parseInt(dec as string, 10);
        return fromCodePoint(code, match);
      },
    );
}

function decodeJsEscapes(input: string): string {
  return input.replace(
    /\\(?:u\{([0-9a-f]{1,6})\}|u([0-9a-f]{4})|x([0-9a-f]{2}))/gi,
    (match, braced?: string, u4?: string, x2?: string) => {
      const hex = braced ?? u4 ?? x2 ?? '';
      return fromCodePoint(Number.parseInt(hex, 16), match);
    },
  );
}
