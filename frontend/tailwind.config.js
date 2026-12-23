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
        // ------------------------------------------------------------------
        // Phosphor ramp. Every step from 500 upward clears WCAG AA (4.5:1)
        // against the #04110b ground, so no text token is unreadable.
        // 700 and below are reserved for borders and dividers, never body text.
        // ------------------------------------------------------------------
        phos: {
          950: '#04110b',  // page ground
          900: '#071c12',  // panel ground
          850: '#0b2718',  // raised panel
          800: '#14402a',  // hairline border
          700: '#1f6244',  // border / divider
          600: '#3cb782',  // muted text      ~5.6:1
          500: '#58d79f',  // secondary text  ~8.0:1
          400: '#7eecbb',  // body text      ~10.5:1
          300: '#a8f8d2',  // emphasis       ~13.0:1
          200: '#d2ffec',  // strong
          100: '#effff8',  // max
          glow: '#00ff95', // accent / headings
        },

        // Panel surfaces
        surface: {
          DEFAULT: '#071c12',
          card: '#0b2718',
          hover: '#123523',
          border: '#1f6244',
        },

        // Severity accents. Each is lifted for legibility on a dark ground and
        // is used ONLY on severity-bearing elements, so the interface reads
        // green-on-black overall.
        sev: {
          critical: '#ff4d6d',
          high: '#ffc247',
          medium: '#45d7ff',
          low: '#2bf79a',
          info: '#58d79f',
        },

        // Aliases retained for components that still reference the old names
        cyber: {
          red: '#ff4d6d',
          amber: '#ffc247',
          emerald: '#2bf79a',
          blue: '#45d7ff',
          cyan: '#00ff95',
          purple: '#a8f8d2',
        },
        background: '#04110b',
      },

      fontFamily: {
        mono: ['JetBrains Mono', 'IBM Plex Mono', 'Fira Code', 'Consolas', 'monospace'],
        sans: ['JetBrains Mono', 'IBM Plex Mono', 'Consolas', 'monospace'],
      },

      boxShadow: {
        phos: '0 0 14px -2px rgba(0, 255, 149, 0.35)',
        'phos-lg': '0 0 30px -6px rgba(0, 255, 149, 0.45)',
        panel: '0 2px 18px -6px rgba(0, 0, 0, 0.85)',
      },

      keyframes: {
        scan: {
          '0%': { transform: 'translateY(-100%)' },
          '100%': { transform: 'translateY(2000%)' },
        },
        blink: {
          '0%, 49%': { opacity: '1' },
          '50%, 100%': { opacity: '0' },
        },
      },
      animation: {
        scan: 'scan 9s linear infinite',
        blink: 'blink 1.1s step-end infinite',
      },
    },
  },
  plugins: [],
}
