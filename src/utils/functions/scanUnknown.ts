import { ScanOptions } from '../../interfaces/ITScanOptions';
import { MAX_SCAN_DEPTH } from '../constants/scanConstants';
import { checkDetectors } from './checkDetectors';

/**
 * Recorre un valor desconocido y aplica los detectores a cada hoja.
 * Los objetos y arrays anidados se escanean en profundidad, sin serializar
 * el árbol entero a JSON antes de analizarlo.
 *
 * @param value - Valor a escanear.
 * @param key - Clave asociada al valor.
 * @param issues - Lista de problemas detectados.
 * @param options - Opciones de escaneo.
 * @param depth - Profundidad actual del recorrido.
 */
export function scanUnknown(
  value: unknown,
  key: string,
  issues: string[],
  options: ScanOptions,
  depth: number = 0,
): void {
  if (value == null || depth > MAX_SCAN_DEPTH) {
    return;
  }

  if (typeof value === 'string') {
    checkDetectors(value, key, issues, options);
    return;
  }

  if (typeof value === 'number' || typeof value === 'boolean') {
    checkDetectors(String(value), key, issues, options);
    return;
  }

  if (typeof File !== 'undefined' && value instanceof File) {
    checkDetectors(value.name, key, issues, options);
    return;
  }

  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      scanUnknown(item, `${key}[${index}]`, issues, options, depth + 1);
    });
    return;
  }

  if (typeof value === 'object') {
    Object.entries(value as Record<string, unknown>).forEach(
      ([childKey, childValue]) => {
        if (options.keys) {
          checkDetectors(childKey, childKey, issues, options, true);
        }
        if (options.values !== false) {
          scanUnknown(childValue, childKey, issues, options, depth + 1);
        }
      },
    );
  }
}
