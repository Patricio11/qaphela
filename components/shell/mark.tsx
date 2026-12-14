/** The mark: a magnifier over a grid of cells with one cell marked. Ink on the panel, no gradient. */
export function Mark({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true" className="shrink-0 text-ink">
      <rect x="2.75" y="2.75" width="14.5" height="14.5" rx="2" stroke="currentColor" strokeWidth="1.5" />
      <path d="M7.6 2.75v14.5M12.4 2.75v14.5M2.75 7.6h14.5M2.75 12.4h14.5" stroke="currentColor" strokeWidth="1" opacity="0.45" />
      <rect x="8.1" y="8.1" width="3.8" height="3.8" fill="currentColor" />
      <circle cx="10" cy="10" r="5.1" stroke="currentColor" strokeWidth="1.5" />
      <path d="M14 14l7 7" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}
