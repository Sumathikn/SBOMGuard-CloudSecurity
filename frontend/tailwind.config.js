/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        app: {
          main: "var(--bg-main)",
          sidebar: "var(--bg-sidebar)",
          header: "var(--bg-header)",
          card: "var(--bg-card)",
          elevated: "var(--bg-elevated)",
          "table-header": "var(--bg-table-header)",
          "table-hover": "var(--bg-table-hover)",
        },
        accent: {
          primary: "var(--accent-primary)",
          secondary: "var(--accent-secondary)",
        },
        ink: {
          primary: "var(--text-primary)",
          secondary: "var(--text-secondary)",
          muted: "var(--text-muted)",
          "on-accent": "var(--text-on-accent)",
        },
        line: {
          DEFAULT: "var(--border-color)",
          subtle: "var(--border-subtle)",
        },
        severity: {
          critical: "#F43F5E",
          high: "#F97316",
          medium: "#EAB308",
          low: "#60A5FA",
          success: "#34D399",
          unknown: "#94A3B8",
        },
      },
      fontFamily: {
        sans: ["'Inter'", "system-ui", "-apple-system", "sans-serif"],
        mono: ["'JetBrains Mono'", "monospace"],
      },
      fontSize: {
        xs: ["0.8125rem", { lineHeight: "1.25rem" }],     // 13px minimum
        sm: ["0.9375rem", { lineHeight: "1.45rem" }],     // 15px body/table
        base: ["1rem", { lineHeight: "1.6rem" }],         // 16px primary body
        lg: ["1.25rem", { lineHeight: "1.75rem" }],       // 20px section titles
        xl: ["1.375rem", { lineHeight: "1.9rem" }],       // 22px section titles
        "2xl": ["1.75rem", { lineHeight: "2.2rem" }],     // 28px page titles
        "3xl": ["1.875rem", { lineHeight: "2.35rem" }],   // 30px h1/metrics
      },
      boxShadow: {
        panel: "var(--shadow-panel)",
        card: "var(--shadow-card)",
      },
    },
  },
  plugins: [],
};
