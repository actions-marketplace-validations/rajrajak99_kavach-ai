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
          950: "#040714", // Deep midnight cyber-sapphire background
          900: "#091026", // Elevated cyber cards & sidebar
          850: "#0F1734", // Hover & inputs
          800: "#172247", // Active states
          700: "rgba(56, 189, 248, 0.18)", // Cyber hairline borders
          600: "rgba(129, 140, 248, 0.30)", // Hover borders
        },
        slateText: {
          primary: "#F8FAFC",
          secondary: "#94A3B8",
          muted: "#64748B",
        },
        kavachEmerald: {
          DEFAULT: "#38BDF8",
          hover: "#0EA5E9",
          light: "#7DD3FC",
          glow: "rgba(56, 189, 248, 0.28)",
        },
        kavachIndigo: {
          DEFAULT: "#6366F1",
          hover: "#4F46E5",
          light: "#818CF8",
          glow: "rgba(99, 102, 241, 0.28)",
        },
        kavachViolet: {
          DEFAULT: "#7C3AED",
          hover: "#6D28D9",
          light: "#A78BFA",
          glow: "rgba(124, 58, 237, 0.28)",
        },
        kavachCyan: {
          DEFAULT: "#06B6D4",
          glow: "rgba(6, 182, 212, 0.25)",
        },
        kavachAmber: {
          DEFAULT: "#F59E0B",
          glow: "rgba(245, 158, 11, 0.18)",
        },
        kavachCrimson: {
          DEFAULT: "#EF4444",
          glow: "rgba(239, 68, 68, 0.18)",
        },
      },
      fontFamily: {
        sans: ["var(--font-jakarta)", "Plus Jakarta Sans", "Inter", "-apple-system", "BlinkMacSystemFont", "Segoe UI", "sans-serif"],
        mono: ["var(--font-mono)", "JetBrains Mono", "SFMono-Regular", "Menlo", "Monaco", "Consolas", "monospace"],
      },
      borderColor: {
        hairline: "rgba(56, 189, 248, 0.16)",
        "hairline-hover": "rgba(129, 140, 248, 0.34)",
      },
    },
  },
  plugins: [],
};
export default config;
