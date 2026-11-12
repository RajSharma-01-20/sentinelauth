/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        // IBM Plex Sans JP carries Latin and Japanese in one coherent family.
        sans: ['"IBM Plex Sans JP"', '"IBM Plex Sans"', "system-ui", '"Hiragino Sans"', '"Yu Gothic UI"', "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
    },
  },
  plugins: [],
};
