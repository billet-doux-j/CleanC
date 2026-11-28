/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./dist/**/*.html", "./dist/js/**/*.js"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        canvas: "#0D1117",
        surface: "#161B22",
        border: "#30363D",
        ink: {
          primary: "#F0F6FC",
          muted: "#8B949E"
        },
        semantic: {
          safe: "#2EA043",
          accent: "#2F81F7",
          warn: "#D29922",
          danger: "#F85149"
        }
      }
    }
  },
  plugins: []
};
