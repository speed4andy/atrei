interface BrandMarkProps {
  size?: number;
}

export function BrandMark({ size = 38 }: BrandMarkProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      fill="none"
      role="img"
      aria-label="ATREI"
      className="brand-mark"
    >
      <defs>
        <linearGradient id="atrei-mark-grad" x1="6" y1="4" x2="42" y2="45" gradientUnits="userSpaceOnUse">
          <stop stopColor="#5eead4" />
          <stop offset="0.55" stopColor="#2dd4bf" />
          <stop offset="1" stopColor="#0f8f8a" />
        </linearGradient>
      </defs>
      <path
        d="M24 3.5 41.5 13.25v21.5L24 44.5 6.5 34.75v-21.5L24 3.5Z"
        fill="url(#atrei-mark-grad)"
      />
      <path
        d="M24 7.2 38.2 15.1v18.2L24 41.2 9.8 33.3V15.1L24 7.2Z"
        stroke="rgba(3,20,24,0.35)"
        strokeWidth="1.2"
      />
      <path
        d="M15.6 33.5 23.9 12.8h.2l8.3 20.7h-4.3l-1.7-4.5h-5.3l-1.7 4.5h-3.8Zm6.6-7.8h3.2L24 21.2l-1.8 4.5Z"
        fill="#041b1d"
      />
    </svg>
  );
}

export function BrandLockup({ compact = false }: { compact?: boolean }) {
  return (
    <div className={`brand-lockup${compact ? " compact" : ""}`}>
      <BrandMark size={compact ? 32 : 38} />
      {!compact && (
        <div className="brand-text">
          <span className="brand-name">ATREI</span>
          <span className="brand-sub">safe-by-default security</span>
        </div>
      )}
    </div>
  );
}
