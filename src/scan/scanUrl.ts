import { ScanOptions } from '../interfaces/ITScanOptions';
import { checkDetectors } from '../utils/functions/checkDetectors';

/**
 * Escanea una URL dada en busca de problemas basados en las opciones proporcionadas.
 * Además de la URL completa, revisa las claves y valores de la query string.
 *
 * @param url - La URL que se va a escanear.
 * @param options - Las opciones para el escaneo.
 * @returns Un array de cadenas que representan los problemas detectados.
 *
 * @autor Andres Gutierrez Velez
 * @fecha 21/06/2024
 * @correoDeContacto sr.willardkraft@gmail.com
 */
export function scanUrl(url: string, options: ScanOptions): string[] {
  const issues: string[] = [];

  if (options.values !== false) {
    checkDetectors(url, 'URL', issues, options);
  }

  try {
    const parsed = new URL(url, 'http://localhost');
    parsed.searchParams.forEach((value, key) => {
      if (options.keys) {
        checkDetectors(key, key, issues, options, true);
      }
      if (options.values !== false) {
        checkDetectors(value, key, issues, options);
      }
    });
  } catch {
    // Si la URL no se puede parsear, el escaneo de la cadena completa ya se hizo.
  }

  return issues;
}
