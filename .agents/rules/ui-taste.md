---
trigger: glob
globs: "**/*.tsx,**/*.jsx,**/*.css,**/*.html"
description: Enforces intentional visual hierarchy and blocks generic AI-slop defaults.
---

# UI Taste & Anti-Slop Guardrails

1. Read `DESIGN.md` before styling any component. Use exact CSS variables defined there.
2. Never default to Inter, Roboto, or Space Grotesk, purple-indigo hero gradients, centered two-button hero blocks, three uniform icon cards, or repetitive fade-up scroll animations.
3. Avoid generic marketing copy ("seamless", "empower", "cutting-edge", "effortless"). Use concrete verb + object button labels.
4. Every screen must fit cleanly on a 390px mobile viewport without horizontal overflow.
