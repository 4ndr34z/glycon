/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "./glycon/templates/**/*.html",
    "./glycon/static/js/**/*.js"
  ],
  darkMode: 'class',
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'Consolas', 'Monaco', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      colors: {
        slate: {
          50:  'rgb(var(--c-slate-50) / <alpha-value>)',
          100: 'rgb(var(--c-slate-100) / <alpha-value>)',
          200: 'rgb(var(--c-slate-200) / <alpha-value>)',
          300: 'rgb(var(--c-slate-300) / <alpha-value>)',
          400: 'rgb(var(--c-slate-400) / <alpha-value>)',
          500: 'rgb(var(--c-slate-500) / <alpha-value>)',
          600: 'rgb(var(--c-slate-600) / <alpha-value>)',
          700: 'rgb(var(--c-slate-700) / <alpha-value>)',
          800: 'rgb(var(--c-slate-800) / <alpha-value>)',
          900: 'rgb(var(--c-slate-900) / <alpha-value>)',
          950: 'rgb(var(--c-slate-950) / <alpha-value>)',
        },
        emerald: {
          50:  'rgb(var(--c-pri-50) / <alpha-value>)',
          100: 'rgb(var(--c-pri-100) / <alpha-value>)',
          200: 'rgb(var(--c-pri-200) / <alpha-value>)',
          300: 'rgb(var(--c-pri-300) / <alpha-value>)',
          400: 'rgb(var(--c-pri-400) / <alpha-value>)',
          500: 'rgb(var(--c-pri-500) / <alpha-value>)',
          600: 'rgb(var(--c-pri-600) / <alpha-value>)',
          700: 'rgb(var(--c-pri-700) / <alpha-value>)',
          800: 'rgb(var(--c-pri-800) / <alpha-value>)',
          900: 'rgb(var(--c-pri-900) / <alpha-value>)',
          950: 'rgb(var(--c-pri-950) / <alpha-value>)',
        },
        cyan: {
          50:  'rgb(var(--c-sec-50) / <alpha-value>)',
          100: 'rgb(var(--c-sec-100) / <alpha-value>)',
          200: 'rgb(var(--c-sec-200) / <alpha-value>)',
          300: 'rgb(var(--c-sec-300) / <alpha-value>)',
          400: 'rgb(var(--c-sec-400) / <alpha-value>)',
          500: 'rgb(var(--c-sec-500) / <alpha-value>)',
          600: 'rgb(var(--c-sec-600) / <alpha-value>)',
          700: 'rgb(var(--c-sec-700) / <alpha-value>)',
          800: 'rgb(var(--c-sec-800) / <alpha-value>)',
          900: 'rgb(var(--c-sec-900) / <alpha-value>)',
          950: 'rgb(var(--c-sec-950) / <alpha-value>)',
        },
        tactical: {
          950: '#060911',
          900: '#0b101d',
          850: '#101729',
          800: '#161f35',
          700: '#212e4d',
        }
      },
      boxShadow: {
        'glow-emerald': '0 0 20px -3px rgb(var(--c-pri-500) / 0.28)',
        'glow-cyan': '0 0 20px -3px rgb(var(--c-sec-500) / 0.28)',
        'glow-rose': '0 0 20px -3px rgba(244, 63, 94, 0.25)',
      }
    }
  },
  plugins: []
}
