/** Shared code lives in lib/. Import it from any file with `@lib/index`. */
export function logInfo(log: FnLog, message: string, data?: Record<string, unknown>): void {
  log.info(message, data);
}
