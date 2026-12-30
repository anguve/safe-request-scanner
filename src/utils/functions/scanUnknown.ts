import { ScanOptions } from '../../interfaces/ITScanOptions';
import { ALERT_MESSAGES } from '../constants/alertConstants';
import { MAX_SCAN_DEPTH, MAX_SCAN_NODES } from '../constants/scanConstants';
import { checkDetectors, pushIssue, toSafeText } from './checkDetectors';

/** Shared counters for one walk over a body or form. */
export interface ScanState {
  nodes: number;
}

export function createScanState(): ScanState {
  return { nodes: 0 };
}

/**
 * Recorre un valor desconocido y aplica los detectores a cada hoja.
 * Los objetos y arrays anidados se escanean en profundidad, sin serializar
 * el árbol entero a JSON antes de analizarlo.
 *
 * Si se supera la profundidad máxima o el número máximo de valores, se
 * reporta como problema: un payload escondido más abajo no pasa en silencio.
 *
 * @param value - Valor a escanear.
 * @param key - Clave asociada al valor.
 * @param issues - Lista de problemas detectados.
 * @param options - Opciones de escaneo.
 * @param depth - Profundidad actual del recorrido.
 * @param state - Contadores compartidos del recorrido.
 */
export function scanUnknown(
  value: unknown,
  key: string,
  issues: string[],
  options: ScanOptions,
  depth: number = 0,
  state: ScanState = createScanState(),
): void {
  if (value == null) {
    return;
  }

  state.nodes += 1;
  if (state.nodes > MAX_SCAN_NODES) {
    pushIssue(issues, ALERT_MESSAGES.maxNodesExceeded(MAX_SCAN_NODES));
    return;
  }

  if (typeof value === 'string') {
    checkDetectors(value, key, issues, options);
    return;
  }

  if (
    typeof value === 'number' ||
    typeof value === 'boolean' ||
    typeof value === 'bigint'
  ) {
    checkDetectors(String(value), key, issues, options);
    return;
  }

  if (typeof File !== 'undefined' && value instanceof File) {
    checkDetectors(value.name, key, issues, options);
    return;
  }

  if (typeof value !== 'object') {
    return;
  }

  if (depth >= MAX_SCAN_DEPTH) {
    pushIssue(
      issues,
      ALERT_MESSAGES.maxDepthExceeded(toSafeText(key), MAX_SCAN_DEPTH),
    );
    return;
  }

  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      scanUnknown(item, `${key}[${index}]`, issues, options, depth + 1, state);
    });
    return;
  }

  Object.entries(value as Record<string, unknown>).forEach(
    ([childKey, childValue]) => {
      if (options.keys) {
        checkDetectors(childKey, childKey, issues, options, true);
      }
      if (options.values !== false) {
        scanUnknown(childValue, childKey, issues, options, depth + 1, state);
      }
    },
  );
}
