import { ScanOptions } from '../interfaces/ITScanOptions';
import { checkDetectors } from '../utils/functions/checkDetectors';
import {
  createScanState,
  scanUnknown,
} from '../utils/functions/scanUnknown';

/**
 * Escanea el cuerpo de una solicitud HTTP y busca posibles problemas de seguridad.
 *
 * @param body - El cuerpo de la solicitud HTTP.
 * @param options - Opciones de escaneo.
 * @returns Un array de cadenas que representan los problemas encontrados en el escaneo.
 *
 * @remarks
 * Esta función escanea el cuerpo de una solicitud HTTP en busca de posibles problemas de seguridad.
 * Puede escanear las claves y/o los valores del cuerpo, dependiendo de las opciones proporcionadas.
 * Los objetos y arrays anidados se recorren en profundidad.
 * Los problemas encontrados se agregan a un array y se devuelven al final del escaneo.
 * @author Andres Gutierrez Velez
 * @since 21/06/2024
 * @contact sr.willardkraft@gmail.com
 */
export function scanBody(body: unknown, options: ScanOptions): string[] {
  const issues: string[] = [];
  const { keys, values } = options;
  const state = createScanState();

  if (body == null || typeof body !== 'object') {
    if (values !== false && body != null) {
      scanUnknown(body, 'body', issues, options, 0, state);
    }
    return issues;
  }

  if (Array.isArray(body)) {
    if (values !== false) {
      scanUnknown(body, 'body', issues, options, 0, state);
    }
    return issues;
  }

  const record = body as Record<string, unknown>;

  if (keys) {
    Object.keys(record).forEach((key) => {
      checkDetectors(key, key, issues, options, true);
    });
  }

  if (values !== false) {
    Object.entries(record).forEach(([key, value]) => {
      scanUnknown(value, key, issues, options, 0, state);
    });
  }

  return issues;
}
