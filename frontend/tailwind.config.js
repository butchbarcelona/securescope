/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      fontFamily: {
        mono: ['JetBrains Mono', 'Fira Code', 'Cascadia Code', 'monospace'],
      },
      colors: {
        cyber: {
          bg:      '#0a0e1a',
          surface: '#0f1624',
          card:    '#141c2e',
          border:  '#1e2d47',
          green:   '#00ff88',
          cyan:    '#00d4ff',
          blue:    '#3b82f6',
          red:     '#ff3366',
          orange:  '#ff6b35',
          yellow:  '#ffd700',
          purple:  '#8b5cf6',
        },
      },
      animation: {
        'pulse-slow': 'pulse 3s cubic-bezier(0.4,0,0.6,1) infinite',
        'scan-line': 'scanLine 2s linear infinite',
        'glow': 'glow 2s ease-in-out infinite alternate',
      },
      keyframes: {
        scanLine: {
          '0%':   { transform: 'translateY(-100%)' },
          '100%': { transform: 'translateY(400%)' },
        },
        glow: {
          '0%':   { textShadow: '0 0 4px #00ff88' },
          '100%': { textShadow: '0 0 16px #00ff88, 0 0 32px #00ff8844' },
        },
      },
    },
  },
  plugins: [],
}
