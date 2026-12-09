/**
 * Keysquid mark: a minimal squid swimming up and to the right, two eyes and
 * four tentacles. One colour only (even-odd fill), so it works in black,
 * white or any single ink.
 */
export const KEYSQUID_MARK_PATH =
  "M37.07 10.93C41.64 15.49 41.03 22.78 36.16 27.65L30.39 33.43L14.57 17.61L20.35 11.84C25.22 6.97 32.51 6.36 37.07 10.93ZM23.09 15.79A2.15 2.15 0 1 0 26.13 18.83A2.15 2.15 0 1 0 23.09 15.79ZM29.17 21.87A2.15 2.15 0 1 0 32.21 24.91A2.15 2.15 0 1 0 29.17 21.87ZM12.08 20.11A1.81 1.81 0 0 1 14.64 22.66L9.28 28.01A1.81 1.81 0 0 1 6.73 25.46ZM16.52 24.55A1.81 1.81 0 0 1 19.07 27.1L11.29 34.89A1.81 1.81 0 0 1 8.74 32.33ZM20.9 28.93A1.81 1.81 0 0 1 23.45 31.48L15.67 39.26A1.81 1.81 0 0 1 13.11 36.71ZM25.34 33.36A1.81 1.81 0 0 1 27.89 35.92L22.54 41.27A1.81 1.81 0 0 1 19.99 38.72Z";

/** Tight square around the mark. */
export const KEYSQUID_MARK_VIEWBOX = "5 4.8 38.5 38.5";

export function LogoMark({ size = 28, light = false }: { size?: number; light?: boolean; spin?: boolean }) {
  return (
    <svg width={size} height={size} viewBox={KEYSQUID_MARK_VIEWBOX} aria-hidden="true" className="shrink-0">
      <path fillRule="evenodd" fill={light ? "#FFFFFF" : "currentColor"} d={KEYSQUID_MARK_PATH} />
    </svg>
  );
}

/** Mark plus the "Keysquid" wordmark. */
export function Logo({ className = "", light = false }: { className?: string; light?: boolean; spin?: boolean }) {
  return (
    <span className={`inline-flex items-center gap-2.5 font-display text-[19px] font-semibold tracking-[-0.02em] ${light ? "text-white" : "text-steel-900"} ${className}`}>
      <LogoMark light={light} />
      <span>Keysquid</span>
    </span>
  );
}
