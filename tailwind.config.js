/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ['./src/**/*.{js,jsx}', './electron/**/*.html'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        sentinel: {
          navy: '#0F1B2D',
          slate: '#1E2D40',
          blue: '#1A56DB',
          teal: '#0EA5E9',
          green: '#10B981',
          amber: '#F59E0B',
          red: '#EF4444',
          gray: '#6B7280',
        },
      },
      animation: {
        'pulse-slow': 'pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite',
        'spin-slow': 'spin 3s linear infinite',
        'fade-in': 'fadeIn 0.3s ease-in-out',
      },
      keyframes: {
        fadeIn: {
          '0%': { opacity: '0', transform: 'translateY(4px)' },
          '100%': { opacity: '1', transform: 'translateY(0)' },
        },
      },
    },
  },
  plugins: [],
};
