import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        obsidian: {
          950: "#05070E", // App background
          900: "#0B101D", // Elevated cards & sidebar
          850: "#111827", // Hover & inputs
          800: "#1E293B", // Active states
          700: "rgba(255, 255, 255, 0.08)", // Hairline borders
          600: "rgba(255, 255, 255, 0.14)", // Hover borders
        },
        slateText: {
          primary: "#FAFAFA",
          secondary: "#A1A1AA",
          muted: "#71717A",
        },
        kavachEmerald: {
          DEFAULT: "#38BDF8",
          hover: "#0EA5E9",
          light: "#7DD3FC",
          glow: "rgba(56, 189, 248, 0.20)",
        },
        kavachIndigo: {
          DEFAULT: "#6366F1",
          hover: "#4F46E5",
          light: "#818CF8",
          glow: "rgba(99, 102, 241, 0.20)",
        },
        kavachCyan: {
          DEFAULT: "#06B6D4",
          glow: "rgba(6, 182, 212, 0.20)",
        },
        kavachAmber: {
          DEFAULT: "#F59E0B",
          glow: "rgba(245, 158, 11, 0.15)",
        },
        kavachCrimson: {
          DEFAULT: "#EF4444",
          glow: "rgba(239, 68, 68, 0.15)",
        },
      },
      fontFamily: {
        sans: ["var(--font-jakarta)", "Plus Jakarta Sans", "Inter", "-apple-system", "BlinkMacSystemFont", "Segoe UI", "sans-serif"],
        mono: ["var(--font-mono)", "JetBrains Mono", "SFMono-Regular", "Menlo", "Monaco", "Consolas", "monospace"],
      },
      borderColor: {
        hairline: "rgba(255, 255, 255, 0.08)",
        "hairline-hover": "rgba(255, 255, 255, 0.16)",
      },
    },
  },
  plugins: [],
};
export default config;
