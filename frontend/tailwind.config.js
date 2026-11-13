/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        // ----------------------------------------------------------------
        // Terminal chrome: strictly green phosphor on black.
        // ----------------------------------------------------------------
        term: {
          black: '#000503',
          void: '#000000',
          panel: '#01120a',
          raised: '#02190f',
          hover: '#032a1a',
        },
        // Panel / surface scale
        surface: {
          DEFAULT: '#01120a',
          card: '#01170d',
          hover: '#032a1a',
          border: '#0b4b2e',
        },
        // Phosphor green ramp
        phos: {
          900: '#02150d',
          800: '#042a1b',
          700: '#074a2e',
          600: '#0a6b43',
          500: '#0f9a60',
          400: '#17c97e',
          300: '#2bf79a',
          200: '#6cffbd',
          100: '#b4ffdd',
          glow: '#00ff88',
        },
        // Severity accents - used ONLY on severity-bearing elements so the
        // overall interface stays green/black.
        sev: {
          critical: '#ff2d55',
          high: '#ffb627',
          medium: '#00e7ff',
          low: '#00ff88',
          info: '#0f9a60',
        },
        // Backwards-compatible aliases used across existing components
        cyber: {
          red: '#ff2d55',
          amber: '#ffb627',
          emerald: '#00ff88',
          blue: '#00e7ff',
          cyan: '#00ff88',
          purple: '#2bf79a',
        },
        background: '#000503',
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'IBM Plex Mono', 'Fira Code', 'Consolas', 'monospace'],
        sans: ['JetBrains Mono', 'IBM Plex Mono', 'Consolas', 'monospace'],
      },
      boxShadow: {
        phos: '0 0 12px -2px rgba(0, 255, 136, 0.45)',
        'phos-lg': '0 0 28px -6px rgba(0, 255, 136, 0.55)',
        'phos-inset': 'inset 0 0 24px -12px rgba(0, 255, 136, 0.6)',
      },
      keyframes: {
        scan: {
          '0%': { transform: 'translateY(-100%)' },
          '100%': { transform: 'translateY(2000%)' },
        },
        flicker: {
          '0%, 100%': { opacity: '1' },
          '92%': { opacity: '1' },
          '94%': { opacity: '0.72' },
          '96%': { opacity: '1' },
        },
        blink: {
          '0%, 49%': { opacity: '1' },
          '50%, 100%': { opacity: '0' },
        },
        sweep: {
          '0%': { transform: 'rotate(0deg)' },
          '100%': { transform: 'rotate(360deg)' },
        },
      },
      animation: {
        scan: 'scan 7s linear infinite',
        flicker: 'flicker 6s linear infinite',
        blink: 'blink 1.1s step-end infinite',
        sweep: 'sweep 3.6s linear infinite',
      },
    },
  },
  plugins: [],
}
