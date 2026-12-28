import React from 'react';

interface VeklomMarkProps {
  size?: number;
  variant?: 'dark' | 'light' | 'monochrome';
  className?: string;
}

/**
 * Official VEKLOM Master Mark (64x64 geometric grid, flat vector, dual-surface).
 * - Outer Hexagon + bold central V + thin inner cyan corner brackets (32px+ only).
 * - Micro variant (<=24px) drops inner cyan brackets and thickens solid V for crispness.
 * - Zero gradients, zero drop shadows, zero glows, zero amber.
 */
export const VeklomMark: React.FC<VeklomMarkProps> = ({
  size = 36,
  variant = 'dark',
  className = '',
}) => {
  const isMicro = size <= 24;
  const structural =
    variant === 'light'
      ? '#0B4F6C'
      : variant === 'monochrome'
        ? '#111111'
        : '#FFFFFF';
  const accent = variant === 'light' ? '#06B6D4' : '#22D3EE';

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="VEKLOM Master Mark"
      role="img"
    >
      {/* Outer Hexagon */}
      <polygon
        points="32,4 56,18 56,46 32,60 8,46 8,18"
        stroke={structural}
        strokeWidth={isMicro ? 5.5 : 4.5}
        strokeLinejoin="miter"
      />

      {/* Inner Cyan Corner Brackets (32px+ only, non-monochrome) */}
      {!isMicro && variant !== 'monochrome' && (
        <g stroke={accent} strokeWidth="2.4" strokeLinecap="square">
          {/* Top chevron */}
          <polyline points="21,18 32,12 43,18" />
          {/* Left-bottom bracket */}
          <polyline points="15,24 15,41 25,47" />
          {/* Right-bottom bracket */}
          <polyline points="49,24 49,41 39,47" />
        </g>
      )}

      {/* Bold Central V (60°/30° apex aligned to hexagon facets) */}
      <polygon
        points={
          isMicro
            ? '17,19 25,19 32,37 39,19 47,19 32,50'
            : '19,20 26.5,20 32,35.5 37.5,20 45,20 32,48.5'
        }
        fill={structural}
      />
    </svg>
  );
};
