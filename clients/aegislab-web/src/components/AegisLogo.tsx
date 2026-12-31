export function AegisLogo({ size = 24 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 28 28"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <path
        d="M14 2.25L24.25 6.5V13.8C24.25 19.65 19.86 24.48 14 25.85C8.14 24.48 3.75 19.65 3.75 13.8V6.5L14 2.25Z"
        stroke="currentColor"
        strokeWidth="1.7"
        strokeLinejoin="miter"
      />
      <path
        d="M14 7.5L19.2 18.75H16.65L15.45 16H12.55L11.35 18.75H8.8L14 7.5ZM14 11.45L13.25 13.65H14.75L14 11.45Z"
        fill="currentColor"
      />
      <rect x="13.25" y="19.8" width="1.5" height="2.4" fill="#3b82f6" />
    </svg>
  );
}
