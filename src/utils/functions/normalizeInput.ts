const HTML_ENTITIES: Record<string, string> = {
  '&lt;': '<',
  '&gt;': '>',
  '&quot;': '"',
  '&#39;': "'",
  '&apos;': "'",
  '&amp;': '&',
};

/**
 * Devuelve variantes de un texto para el escaneo: original, URL-decoded
 * y con entidades HTML básicas resueltas. Así se detectan payloads
 * ofuscados como `%3Cscript%3E` o `&lt;script&gt;`.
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
    if (htmlDecoded !== variant) {
      variants.add(htmlDecoded);
    }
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

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&(lt|gt|quot|apos|amp);/gi, (entity) => {
      return HTML_ENTITIES[entity.toLowerCase()] ?? entity;
    })
    .replace(/&#(x?[0-9a-f]+);/gi, (match, value: string) => {
      const code =
        value[0] === 'x' || value[0] === 'X'
          ? Number.parseInt(value.slice(1), 16)
          : Number.parseInt(value, 10);
      if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) {
        return match;
      }
      return String.fromCodePoint(code);
    });
}
